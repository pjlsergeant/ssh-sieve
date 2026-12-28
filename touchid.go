package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// osascript shows the Touch ID prompt. It is the only way to reach Apple's
// LocalAuthentication framework without cgo, which would tie builds to a Mac.
// The tests build with another program here.
var osascript = "/usr/bin/osascript"

const (
	touchTimeout = time.Minute // an unanswered prompt goes away

	// How long to wait before asking again after a prompt that did not end in
	// a yes. It doubles each time, or a host could wear the user down.
	minPause = 5 * time.Second
	maxPause = 10 * time.Minute
)

// touchScript prints approved only if the user approved. Policy 2 is Touch ID
// or a watch, or else the password, so that it works with the lid closed.
const touchScript = `
ObjC.import('Foundation');
ObjC.import('LocalAuthentication');
function run(argv) {
	const why = e => { try { return ObjC.unwrap(e.localizedDescription) + ' (code ' + e.code + ')'; } catch (_) { return 'no details'; } };
	const ctx = $.LAContext.alloc.init, err = Ref();
	if (!ctx.canEvaluatePolicyError(2, err)) return 'unavailable: ' + why(err[0]);
	let result = null;
	ctx.evaluatePolicyLocalizedReasonReply(2, $(argv[0]), (ok, e) => { result = ok ? 'approved' : 'refused: ' + why(e); });
	const end = Date.now() + 60000; // in case ssh-sieve is not there to stop us
	while (result === null && Date.now() < end) {
		$.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.1));
	}
	return result || 'timed out';
}`

var errGone = errors.New("the client left before touch-id was answered")

type pause struct {
	until  time.Time
	length time.Duration
}

// touch asks the user to approve the use of a key. Only a nil error is a yes.
// There is one prompt at a time, over all sockets, and it goes away when ctx ends.
func (s *server) touch(ctx context.Context, blob []byte, reason string) error {
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return errGone
	}
	b, _ := plainKey(blob)
	key := string(b)
	last := s.pauses[key]
	if time.Now().Before(last.until) {
		return fmt.Errorf("not asking about this key again until %s", last.until.Format(time.TimeOnly))
	}
	lock, err := openLock(filepath.Join(s.dir, "touch-id")) // no suffix: it is not a socket's
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		if ok, err := tryLock(lock); err != nil {
			return err
		} else if ok {
			break
		}
		select {
		case <-ctx.Done():
			return errGone
		case <-time.After(50 * time.Millisecond):
		}
	}
	limited, cancel := context.WithTimeout(ctx, touchTimeout)
	defer cancel()
	cmd := exec.CommandContext(limited, osascript, "-l", "JavaScript", "-e", touchScript, reason)
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	answer := strings.TrimSpace(string(out))
	if ctx.Err() == nil && err == nil && answer == "approved" {
		delete(s.pauses, key)
		return nil
	}
	length := min(max(2*last.length, minPause), maxPause)
	s.pauses[key] = pause{time.Now().Add(length), length}
	if ctx.Err() != nil {
		return errGone
	}
	if limited.Err() != nil {
		return errors.New("touch-id prompt timed out")
	}
	return fmt.Errorf("touch-id prompt: %q (error: %v) %q", answer, err, stderr.String())
}

// untilGone returns a context that ends when the client disconnects. The caller
// must call stop before using the connection again.
func untilGone(c net.Conn, r *bufio.Reader) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Whatever the client sends meanwhile stays in r, for later.
		for {
			if _, err := r.Peek(r.Buffered() + 1); errors.Is(err, bufio.ErrBufferFull) {
				return // too much to see past
			} else if err != nil {
				cancel()
				return
			}
		}
	}()
	return ctx, func() {
		c.SetReadDeadline(time.Now())
		<-done
		c.SetReadDeadline(time.Time{})
		cancel()
	}
}

// needsTouch reports whether a key is, or shares its private key with, one that
// has a touch-id line, and what to call it: the name of the file on that line,
// since several keys may have the same comment.
func (c *config) needsTouch(blob []byte) (name string, needed bool) {
	if len(c.touch) == 0 {
		return "", false
	}
	key, ok := plainKey(blob)
	if !ok { // we cannot tell, so ask
		return fingerprint(blob), true
	}
	name, needed = c.touch[string(key)]
	return name, needed
}

// plainKey returns the plain key inside a certificate, since a signature by one
// is as good as a signature by the other. Any other key is returned as it is.
// It reports false for a certificate it cannot read.
func plainKey(blob []byte) ([]byte, bool) {
	typ, b, err := takeString(blob)
	if err != nil {
		return blob, false
	}
	base, isCert := strings.CutSuffix(string(typ), "-cert-v01@openssh.com")
	if !isCert {
		return blob, !strings.Contains(string(typ), "-cert-")
	}
	fields := 0
	switch base {
	case "ssh-ed25519":
		fields = 1
	case "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		fields = 2
	case "sk-ssh-ed25519":
		base, fields = base+"@openssh.com", 2
	case "sk-ecdsa-sha2-nistp256":
		base, fields = base+"@openssh.com", 3
	default:
		return blob, false
	}
	if _, b, err = takeString(b); err != nil { // nonce
		return blob, false
	}
	key := appendString(nil, []byte(base))
	for range fields {
		var f []byte
		if f, b, err = takeString(b); err != nil {
			return blob, false
		}
		key = appendString(key, f)
	}
	return key, true
}
