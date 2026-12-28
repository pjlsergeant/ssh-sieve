// ssh-sieve puts one SSH agent socket in front of several agents, and makes
// per-host sockets that expose only chosen keys.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const usage = `usage:
  ssh-sieve ensure NAME KEY.pub...   socket ~/.ssh-sieve/NAME.sock with only these keys
  ssh-sieve ensure --all             socket ~/.ssh-sieve/+all.sock with every key
  ssh-sieve status                   show agents, their keys, and sockets
  ssh-sieve stop NAME | --all        stop a socket (--all is the one with every key)
  ssh-sieve stop --every             stop every socket
  ssh-sieve version                  show which build this is
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ssh-sieve:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	bad := errors.New("bad arguments\n" + usage)
	if len(args) == 0 {
		return bad
	}
	cmd, args := args[0], args[1:]
	switch {
	case cmd == "help" || cmd == "--help" || cmd == "-h":
		fmt.Print(usage)
		return nil
	case cmd == "ensure" && len(args) == 1 && args[0] == "--all":
		return ensure(allName, nil)
	case cmd == "ensure" && len(args) >= 2 && args[0] != allName && !strings.HasPrefix(args[0], "-"):
		return ensure(args[0], args[1:])
	case cmd == "serve" && len(args) == 1: // started by ensure
		return serve(args[0])
	case cmd == "status" && len(args) == 0:
		return status()
	case cmd == "version" && len(args) == 0:
		return version()
	case cmd == "stop" && len(args) == 1 && args[0] == "--every":
		return stopEvery()
	case cmd == "stop" && len(args) == 1 && args[0] == "--all":
		return stop(allName)
	case cmd == "stop" && len(args) == 1 && args[0] != allName:
		return stop(args[0])
	}
	return bad
}

// files are the runtime files for one socket.
//
// Two locks: the server holds lock for as long as it runs, so it says who owns
// the socket. ensure and stop hold control while they work, so that they do
// not overlap.
type files struct{ dir, sock, keys, lock, control, log string }

// allName is the socket that gives every key. No host socket can be called
// this, so a host can never end up with it, whatever else goes wrong.
const allName = "+all"

var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]*$`)

func filesFor(name string) (files, error) {
	if name != allName && !validName.MatchString(name) {
		return files{}, fmt.Errorf("invalid socket name %q", name)
	}
	dir, err := runtimeDir()
	if err != nil {
		return files{}, err
	}
	base := filepath.Join(dir, name)
	f := files{dir, base + ".sock", base + ".keys", base + ".lock", base + ".control", base + ".log"}
	if len(f.sock) > 103 { // sun_path on macOS
		return files{}, fmt.Errorf("socket path is too long: %s", f.sock)
	}
	return f, nil
}

// runtimeDir returns ~/.ssh-sieve, insisting that only this user can enter it.
func runtimeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".ssh-sieve")
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode().Perm()&0o077 != 0 || !ok || int(sys.Uid) != os.Getuid() {
		return "", fmt.Errorf("%s must be a directory that only you can access (chmod 700)", dir)
	}
	return dir, nil
}

// alive reports whether an ssh-sieve server answers on the socket.
func alive(sock string) bool {
	_, _, ok := ping(sock)
	return ok
}

// ping asks the server on the socket which build it is, and whether a sign
// request is waiting. The first version sent neither, so its build is "".
func ping(sock string) (build string, busy, ok bool) {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return "", false, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	reply, err := exchange(c, appendString([]byte{msgExtension}, []byte(extPing)))
	if err != nil || reply[0] != msgSuccess {
		return "", false, false
	}
	b, rest, err := takeString(reply[1:])
	return string(b), err == nil && bytes.Equal(rest, []byte{1}), true
}

// buildID identifies this program by its contents, so that any rebuild that
// changes something counts as another version, without anyone numbering them.
func buildID() (string, error) {
	path := "/proc/self/exe" // still right if the file has been replaced
	if runtime.GOOS != "linux" {
		var err error
		if path, err = os.Executable(); err != nil {
			return "", err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

func version() error {
	id, err := buildID()
	if err != nil {
		return err
	}
	fmt.Printf("ssh-sieve build %s", id)
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			fmt.Printf(", version %s", v) // the git tag, for a release
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				fmt.Printf(", revision %s", s.Value)
			} else if s.Key == "vcs.modified" && s.Value == "true" {
				fmt.Print(" with changes")
			}
		}
	}
	fmt.Println()
	return nil
}

// tryLock reports false if someone else holds the lock.
func tryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot lock %s: %w", f.Name(), err)
	}
	return true, nil
}

func waitLock(f *os.File, d time.Duration) (bool, error) {
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if ok, err := tryLock(f); ok || err != nil || time.Now().After(end) {
			return ok, err
		}
	}
}

func openLock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}

// takeControl waits for any other ensure or stop of this socket to finish.
func takeControl(f files) (*os.File, error) {
	c, err := openLock(f.control)
	if err != nil {
		return nil, err
	}
	ok, err := waitLock(c, 15*time.Second)
	if err == nil && !ok {
		err = fmt.Errorf("another ssh-sieve command is stuck on %s", f.sock)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// ensure is run by ssh on every connection, so it is quiet and quick when the
// socket already exists. Any error leaves ssh without the socket.
func ensure(name string, keyFiles []string) error {
	f, err := filesFor(name)
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := recordEnvSock(cfg, f.dir); err != nil {
		return err
	}
	control, err := takeControl(f)
	if err != nil {
		return err
	}
	defer control.Close()
	var want []byte // read under control, so that the latest ensure wins
	if name != allName {
		var keys []identity
		for _, p := range keyFiles {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			k, err := parsePublicKeys(p, data)
			if err != nil {
				return err
			}
			keys = append(keys, k...)
		}
		want = formatPublicKeys(keys)
	}
	// Every check comes before the new list is written: if ensure fails, open
	// sessions must not gain keys.
	mine, err := buildID()
	if err != nil {
		return err
	}
	build, busy, running := ping(f.sock)
	if running && build != mine {
		if busy {
			fmt.Fprintf(os.Stderr, "ssh-sieve: %s is still the old version, because a request is waiting for approval\n", name)
		} else if err := stopServer(f); err != nil {
			return err
		} else {
			running = false
		}
	}
	if !running {
		if err := clearOldServer(f); err != nil {
			return err
		}
	}
	if have, err := os.ReadFile(f.keys); name != allName && (err != nil || !bytes.Equal(have, want)) {
		if err := writeAtomic(f.keys, want); err != nil {
			return err
		}
	}
	if running {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Not our stdio: ssh would wait for it to close.
	cmd := exec.Command(exe, "serve", name)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return startServer(cmd, f, 5*time.Second)
}

// startServer leaves nothing behind if it fails: a server that came up late
// would undo a stop that happened in the meantime.
func startServer(cmd *exec.Cmd, f files, timeout time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if alive(f.sock) {
			return nil
		}
	}
	cmd.Process.Kill()
	cmd.Wait()
	return fmt.Errorf("%s did not start; see %s", f.sock, f.log)
}

// clearOldServer tidies up after a server that crashed: its pid, which may by
// now belong to another process, and its socket. A running one is left alone,
// unless its socket file has been deleted and nobody can reach it.
func clearOldServer(f files) error {
	lock, err := openLock(f.lock)
	if err != nil {
		return err
	}
	defer lock.Close()
	free, err := tryLock(lock)
	if err != nil {
		return err
	}
	if !free {
		if _, err := os.Lstat(f.sock); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s is not answering; stop it with ssh-sieve stop, and see %s", f.sock, f.log)
		}
		if err := terminate(lock); err != nil {
			return err
		}
	}
	return resetServer(lock, f)
}

// terminate stops the server that holds lock and takes the lock. The caller
// must have control: then no other server can start, and since ensure clears
// old pids, the pid in the file is the running server's.
func terminate(lock *os.File) error {
	data, err := io.ReadAll(lock)
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 1 {
		return errors.New("the server is still starting; try again")
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	ok, err := waitLock(lock, 2*time.Second)
	if err == nil && !ok { // frozen; it still holds the lock, so the pid is still its own
		syscall.Kill(pid, syscall.SIGKILL)
		ok, err = waitLock(lock, time.Second)
	}
	if err == nil && !ok {
		err = fmt.Errorf("process %d did not stop", pid)
	}
	return err
}

// resetServer must be called with the server lock held.
func resetServer(lock *os.File, f files) error {
	if err := lock.Truncate(0); err != nil {
		return err
	}
	st, err := os.Lstat(f.sock)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if st.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket", f.sock)
	}
	return os.Remove(f.sock)
}

func writeAtomic(path string, data []byte) error {
	t, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(data)
	if err = errors.Join(err, t.Close()); err != nil {
		return err
	}
	return os.Rename(t.Name(), path)
}

func serve(name string) error {
	syscall.Umask(0o077)
	f, err := filesFor(name)
	if err != nil {
		return err
	}
	l := log.New(&cappedLog{path: f.log}, "", log.LstdFlags)
	if err = serveFiles(name, f, l); err != nil {
		l.Printf("stopped: %v", err)
	}
	return err
}

func serveFiles(name string, f files, l *log.Logger) error {
	// Whoever holds the lock owns the socket path. It is held until exit, so
	// one server can never remove another's socket.
	lock, err := openLock(f.lock)
	if err != nil {
		return err
	}
	defer lock.Close()
	if ok, err := waitLock(lock, time.Second); err != nil {
		return err
	} else if !ok {
		return errors.New("another server already has this socket")
	}
	if err := resetServer(lock, f); err != nil {
		return err
	}
	if _, err := lock.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0); err != nil {
		return err
	}
	build, err := buildID()
	if err != nil {
		return err
	}
	ln, err := net.Listen("unix", f.sock)
	if err != nil {
		return err
	}
	stopping := make(chan os.Signal, 1)
	signal.Notify(stopping, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-stopping; ln.Close() }() // Close also removes the socket
	go func() {
		// Without its lock file, stop cannot find this server. Exit at once,
		// leaving the socket path alone: another server may own it by now.
		for ownsPath(lock) {
			time.Sleep(time.Second)
		}
		l.Printf("stopped: %s was deleted", f.lock)
		os.Exit(1)
	}()
	l.Printf("listening on %s, build %s", f.sock, build)
	ctx, cancel := context.WithCancel(context.Background())
	s := &server{ctx: ctx, name: name, asking: make(chan struct{}, 1), refused: map[string]time.Time{}, build: build, dir: f.dir, keysPath: f.keys, all: name == allName, log: l, noise: &limitedLog{to: l}}
	err = s.serve(ln)
	cancel()
	select { // take any prompt down before leaving
	case s.asking <- struct{}{}:
	case <-time.After(time.Second):
	}
	return err
}

// ownsPath reports whether the file is still the one at its path.
func ownsPath(f *os.File) bool {
	at, err := os.Stat(f.Name())
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	st, err := f.Stat()
	return err != nil || os.SameFile(at, st)
}

type logger interface{ Printf(string, ...any) }

// limitedLog drops lines beyond noisePerHour. The log has a size limit, so
// without this a host could push out the record of what it signed by sending
// requests that are refused.
type limitedLog struct {
	to      logger
	mu      sync.Mutex
	since   time.Time
	written int
	dropped int
}

const noisePerHour = 200

func (l *limitedLog) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.since) > time.Hour {
		if l.dropped > 0 {
			l.to.Printf("left out %d lines", l.dropped)
		}
		l.since, l.written, l.dropped = time.Now(), 0, 0
	}
	if l.written == noisePerHour {
		if l.dropped == 0 {
			l.to.Printf("too many lines: for the next hour, only signatures are logged")
		}
		l.dropped++
		return
	}
	l.written++
	l.to.Printf(format, args...)
}

// cappedLog appends to a file and keeps one old copy, so that a noisy client
// cannot fill the disk.
type cappedLog struct{ path string }

func (c *cappedLog) Write(p []byte) (int, error) {
	if st, err := os.Stat(c.path); err == nil && st.Size() > 10<<20 {
		os.Rename(c.path, c.path+".old")
	}
	f, err := os.OpenFile(c.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Write(p)
}

func stop(name string) error {
	f, err := filesFor(name)
	if err != nil {
		return err
	}
	_, noLock := os.Lstat(f.lock)
	if _, noSock := os.Lstat(f.sock); noLock != nil && noSock != nil {
		return fmt.Errorf("no socket called %s", name)
	}
	// If only the lock was deleted, the server cannot be found, but it exits by
	// itself within about a second.
	control, err := takeControl(f)
	if err != nil {
		return err
	}
	defer control.Close()
	if err := stopServer(f); err != nil {
		return err
	}
	if err := os.Remove(f.keys); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// stopServer stops the server, if there is one. The caller must have control.
func stopServer(f files) error {
	lock, err := openLock(f.lock)
	if err != nil {
		return err
	}
	defer lock.Close()
	free, err := tryLock(lock)
	if err != nil {
		return err
	}
	if !free {
		if err := terminate(lock); err != nil {
			return err
		}
	}
	return resetServer(lock, f)
}

func stopEvery() error {
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	names, err := socketNames(dir, ".lock", ".sock")
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if err := stop(name); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// socketNames lists the sockets that have a file with any of these suffixes.
func socketNames(dir string, suffixes ...string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range entries {
		for _, s := range suffixes {
			if name, ok := strings.CutSuffix(d.Name(), s); ok && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func status() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	if err := recordEnvSock(cfg, dir); err != nil {
		return err
	}
	ses := newSession(cfg, dir, log.New(io.Discard, "", 0))
	ids, errs := make([][]identity, len(cfg.upstreams)), make([]error, len(cfg.upstreams))
	ses.each(func(i int) { ids[i], errs[i] = ses.listOne(i) })
	fmt.Println("Agents:")
	comments := map[string]string{}
	for i, u := range cfg.upstreams {
		if errs[i] != nil {
			fmt.Printf("  %s: unavailable: %v\n", u.name, errs[i])
			continue
		}
		fmt.Printf("  %s: %d keys\n", u.name, len(ids[i]))
		for _, id := range ids[i] {
			note := ""
			if _, ok := cfg.needsTouch(id.blob); ok {
				note = " (touch-id)"
			}
			fmt.Printf("    %s %q%s\n", fingerprint(id.blob), id.comment, note)
			comments[string(id.blob)] = id.comment
		}
	}
	fmt.Println("Sockets:")
	mine, err := buildID()
	if err != nil {
		return err
	}
	stateOf := func(name string) string {
		build, _, ok := ping(filepath.Join(dir, name+".sock"))
		switch {
		case !ok:
			return "stopped"
		case build != mine:
			return "running another version"
		}
		return "running"
	}
	if state := stateOf(allName); state != "stopped" {
		fmt.Printf("  --all (%s): every key\n", state)
	}
	names, err := socketNames(dir, ".keys", ".sock")
	if err != nil {
		return err
	}
	for _, name := range names {
		if name == allName {
			continue
		}
		state := stateOf(name)
		a, err := readAllowlist(filepath.Join(dir, name+".keys"))
		switch {
		case err != nil:
			fmt.Printf("  %s (%s): refusing everything: %v\n", name, state, err)
		default:
			fmt.Printf("  %s (%s): %d keys\n", name, state, len(a.keys))
			for blob := range a.keys {
				c, held := comments[blob]
				if !held {
					fmt.Printf("    %s not in any agent\n", fingerprint([]byte(blob)))
					continue
				}
				fmt.Printf("    %s %q\n", fingerprint([]byte(blob)), c)
			}
		}
	}
	return nil
}
