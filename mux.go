package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxClients  = 256
	maxBinds    = 16              // same limit as OpenSSH's agent
	maxBindSize = 16 * 1024       // they are kept; real ones are a few KB at most
	signTimeout = 5 * time.Minute // a human may have to approve it
)

// bodyTimeout is how long a client has to finish a message it has started.
var bodyTimeout = 10 * time.Second

// server answers one socket.
type server struct {
	ctx      context.Context // ends when the server stops
	name     string          // for touch-id prompts
	all      bool            // every key, no allowlist
	dir      string          // runtime directory; upstreams may not live here
	keysPath string
	log      *log.Logger  // signatures made; never limited
	noise    *limitedLog  // everything a client can cause without one
	build    string       // which ssh-sieve program this is; see buildID
	signing  atomic.Int32 // sign requests not yet answered

	asking  chan struct{}        // holds one item while a touch-id prompt is up
	refused map[string]time.Time // last no for each key; for the holder of asking

	mu   sync.Mutex
	idle map[net.Conn]time.Time // clients between requests, and since when
}

func (s *server) setIdle(c net.Conn, idle bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idle == nil {
		s.idle = map[net.Conn]time.Time{}
	}
	if idle {
		s.idle[c] = time.Now()
	} else {
		delete(s.idle, c)
	}
}

// evictIdle disconnects the client that has been idle longest, so that
// forgotten connections cannot block the socket.
func (s *server) evictIdle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var oldest net.Conn
	for c, t := range s.idle {
		if oldest == nil || t.Before(s.idle[oldest]) {
			oldest = c
		}
	}
	if oldest == nil {
		return false
	}
	delete(s.idle, oldest)
	oldest.Close()
	return true
}

// clientLimit leaves most file descriptors for config files and upstreams.
func clientLimit() int {
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l) == nil && l.Cur < 4*maxClients {
		return max(1, int(l.Cur/4))
	}
	return maxClients
}

func (s *server) serve(l net.Listener) error {
	slots := make(chan struct{}, clientLimit())
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			s.noise.Printf("accept: %v", err)
			s.evictIdle() // probably out of file descriptors
			time.Sleep(200 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			if !s.evictIdle() {
				s.noise.Printf("refused a client: %d are busy", cap(slots))
				c.Close()
				continue
			}
			slots <- struct{}{} // the evicted client is on its way out
		}
		s.setIdle(c, true) // from the start, or a burst would leave nobody to evict
		go func() {
			defer func() { s.setIdle(c, false); c.Close(); <-slots }()
			if err := s.handle(c); err != nil && !errors.Is(err, net.ErrClosed) {
				s.noise.Printf("client: %v", err)
			}
		}()
	}
}

func (s *server) handle(c net.Conn) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ses := newSession(cfg, s.dir, s.noise)
	r := bufio.NewReader(c)
	ses.untilGone = func() (context.Context, func()) { return s.untilGone(c, r) }
	for {
		c.SetDeadline(time.Time{})
		s.setIdle(c, true)
		_, err := r.Peek(1) // a client may stay idle, but not stop mid-message
		s.setIdle(c, false)
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		c.SetDeadline(time.Now().Add(bodyTimeout))
		msg, err := readMessage(r)
		if err != nil {
			return err
		}
		if err := s.reply(c, ses, msg); err != nil {
			return err
		}
	}
}

func (s *server) reply(c net.Conn, ses *session, msg []byte) error {
	if msg[0] == msgSignRequest {
		s.signing.Add(1)
		defer s.signing.Add(-1)
	}
	reply, err := s.answer(ses, msg)
	if err != nil {
		return err
	}
	c.SetDeadline(time.Now().Add(bodyTimeout))
	return writeMessage(c, reply)
}

// answer handles the only three requests a client may make. Everything else
// (add, remove, lock, smartcards, unknown extensions) would change or probe
// the upstream agents, so it is refused here and never forwarded.
func (s *server) answer(ses *session, msg []byte) ([]byte, error) {
	refuse := []byte{msgFailure}
	switch {
	case isExtension(msg, extPing):
		busy := byte(0)
		if s.signing.Load() > 0 {
			busy = 1
		}
		return append(appendString([]byte{msgSuccess}, []byte(s.build)), busy), nil
	case isExtension(msg, extSessionBind):
		return ses.bind(msg)
	case msg[0] != msgListRequest && msg[0] != msgSignRequest:
		s.noise.Printf("refused request type %d", msg[0])
		return refuse, nil
	}

	// The allowlist is read for every request, and after waiting for any
	// upstream, so that removing a key takes effect at once.
	if msg[0] == msgListRequest {
		ids := ses.list()
		allowed, err := s.allowlist()
		if err != nil {
			s.noise.Printf("refusing everything: %v", err)
			return refuse, nil
		}
		var visible []identity
		for _, id := range ids {
			if allowed.permits(id.blob) {
				visible = append(visible, id)
			}
		}
		reply, n := encodeIdentities(visible)
		if n < len(visible) {
			s.noise.Printf("too many keys for one reply: left out the last %d", len(visible)-n)
		}
		return reply, nil
	}

	blob, data, err := parseSignRequest(msg)
	if err != nil {
		s.noise.Printf("refused sign request: %v", err)
		return refuse, nil
	}
	if err = s.check(blob); err != nil {
		s.noise.Printf("refused sign request for %s: %v", fingerprint(blob), err)
		return refuse, nil
	}
	k, ok := ses.find(blob)
	if !ok {
		s.noise.Printf("sign request for %s: no agent has it", fingerprint(blob))
		return refuse, nil
	}
	if err = s.check(blob); err != nil {
		s.noise.Printf("refused sign request for %s: %v", fingerprint(blob), err)
		return refuse, nil
	}
	desc := fmt.Sprintf("%q (%s) from %s %s", k.comment, fingerprint(blob), ses.cfg.upstreams[k.upstream].name, purpose(blob, data))
	s.noise.Printf("sign request for %s", desc)
	if name, needed := ses.cfg.needsTouch(blob); needed {
		ctx, stop := ses.untilGone()
		err := s.touch(ctx, blob, s.touchReason(name, purpose(blob, data)))
		stop()
		if err == nil {
			err = s.check(blob) // the list may have changed meanwhile
		}
		if err != nil {
			s.noise.Printf("not signed: %s: %v", desc, err)
			return refuse, nil
		}
		desc += ", approved with touch-id"
	}
	// Only the agent we chose is asked. Falling through to another holder of
	// the same key would let it sign after the user said no to the first.
	reply, err := ses.roundtrip(k.upstream, msg, signTimeout)
	if err != nil {
		ses.routes = nil // the agent went away: look again next time
	}
	if err != nil || reply[0] != msgSignResponse {
		s.noise.Printf("not signed: %s (error: %v)", desc, err)
		return refuse, nil
	}
	if err := s.check(blob); err != nil {
		s.log.Printf("signature with %s withheld: %v", desc, err)
		return refuse, nil
	}
	s.log.Printf("signed with %s", desc)
	return reply, nil
}

// touchReason completes the sentence "osascript is trying to...".
func (s *server) touchReason(key, purpose string) string {
	who := s.name
	if s.all {
		who = "a program using the --all socket"
	}
	return fmt.Sprintf("let %s use the SSH key %s %s", who, plain(key), purpose)
}

func (s *server) allowlist() (*allowlist, error) {
	if s.all {
		return &allowlist{all: true}, nil
	}
	return readAllowlist(s.keysPath)
}

func (s *server) check(blob []byte) error {
	a, err := s.allowlist()
	if err == nil && !a.permits(blob) {
		err = errors.New("not allowed on this socket")
	}
	return err
}

type route struct {
	upstream int
	comment  string
}

// session is what one client has told us and learned from us. Connections to
// the upstream agents last for one request, so idle clients hold none, and each
// one gets the client's session binds afresh.
type session struct {
	cfg    *config
	dir    string
	noise  logger
	binds  [][]byte
	routes map[string]route

	untilGone func() (context.Context, func()) // see server.untilGone
}

func newSession(cfg *config, dir string, l logger) *session {
	return &session{cfg: cfg, dir: dir, noise: l}
}

// each runs f for every upstream at once. f may only touch its own index.
func (s *session) each(f func(i int)) {
	var wg sync.WaitGroup
	for i := range s.cfg.upstreams {
		wg.Add(1)
		go func() { defer wg.Done(); f(i) }()
	}
	wg.Wait()
}

// connect opens upstream i and replays the client's session binds.
// OpenSSH's agent relies on them to apply
// destination constraints, so the agent must see all of them or none: if some
// fail (say, it was unlocked half way) a forwarding hop would go unnoticed.
// Refusing them all is what an agent without support for binds does.
func (s *session) connect(i int) (c net.Conn, err error) {
	path, err := s.cfg.upstreams[i].socket(s.dir)
	if err != nil {
		return nil, err
	}
	if err := s.checkNotSelf(path); err != nil {
		return nil, err
	}
	if c, err = net.DialTimeout("unix", path, s.cfg.timeout); err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(s.cfg.timeout))
	accepted := 0
	for _, b := range s.binds {
		reply, err := exchange(c, b)
		if err != nil {
			c.Close()
			return nil, err
		}
		if reply[0] == msgSuccess {
			accepted++
		}
	}
	if accepted != 0 && accepted != len(s.binds) {
		c.Close()
		return nil, errors.New("agent accepted only some session binds")
	}
	return c, nil
}

// checkNotSelf stops an upstream being one of our own sockets, under whatever
// name, which would loop.
func (s *session) checkNotSelf(path string) error {
	up, err := os.Stat(path)
	if err != nil {
		return err
	}
	own, err := filepath.Glob(filepath.Join(s.dir, "*.sock"))
	if err != nil {
		return err
	}
	for _, o := range own {
		if st, err := os.Stat(o); err == nil && os.SameFile(up, st) {
			return fmt.Errorf("%s is one of ssh-sieve's own sockets", path)
		}
	}
	return nil
}

func exchange(c net.Conn, msg []byte) ([]byte, error) {
	if err := writeMessage(c, msg); err != nil {
		return nil, err
	}
	return readMessage(c)
}

func (s *session) roundtrip(i int, msg []byte, timeout time.Duration) ([]byte, error) {
	c, err := s.connect(i)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	return exchange(c, msg)
}

// bind only stores the message, for connect to deliver. ssh waits for the
// answer, so asking the agents now would let a slow one freeze its session.
func (s *session) bind(msg []byte) ([]byte, error) {
	if len(s.binds) == maxBinds || len(msg) > maxBindSize {
		return nil, errors.New("too many session binds, or one too long")
	}
	s.binds = append(s.binds, msg)
	return []byte{msgSuccess}, nil
}

func (s *session) listOne(i int) ([]identity, error) {
	reply, err := s.roundtrip(i, []byte{msgListRequest}, s.cfg.timeout)
	if err != nil {
		return nil, err
	}
	return parseIdentities(reply)
}

// list merges all agents' keys in config order. When several hold the same
// key, the first wins. An agent that is down or slow is skipped.
func (s *session) list() []identity {
	found := make([][]identity, len(s.cfg.upstreams))
	s.each(func(i int) {
		var err error
		if found[i], err = s.listOne(i); err != nil {
			s.noise.Printf("upstream %s skipped: %v", s.cfg.upstreams[i].name, err)
		}
	})
	s.routes = map[string]route{}
	var all []identity
	for i, ids := range found {
		for _, id := range ids {
			if _, dup := s.routes[string(id.blob)]; !dup {
				s.routes[string(id.blob)] = route{i, strings.ToValidUTF8(id.comment, "?")}
				all = append(all, id)
			}
		}
	}
	return all
}

func (s *session) find(blob []byte) (route, bool) {
	if r, ok := s.routes[string(blob)]; ok {
		return r, true
	}
	s.list()
	r, ok := s.routes[string(blob)]
	return r, ok
}
