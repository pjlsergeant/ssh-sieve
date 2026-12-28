package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// osascript shows the Touch ID prompt. It is the only way to reach Apple's
// LocalAuthentication framework without cgo, which would tie builds to a Mac.
// The tests build with another program here.
var osascript = "/usr/bin/osascript"

const (
	touchTimeout = time.Minute      // an unanswered prompt goes away
	touchPause   = 10 * time.Second // after a no, so that a host cannot nag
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

var errGone = errors.New("the client left, or the server stopped, before touch-id was answered")

// touch asks the user to approve the use of a key. Only a nil error is a yes.
// There is one prompt at a time, and it goes away when ctx ends.
func (s *server) touch(ctx context.Context, blob []byte, reason string) error {
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return errGone
	}
	key, _ := plainKey(blob)
	if time.Since(s.refused[string(key)]) < touchPause {
		return errors.New("a prompt for this key was refused moments ago")
	}
	limited, cancel := context.WithTimeout(ctx, touchTimeout)
	defer cancel()
	cmd := exec.CommandContext(limited, osascript, "-l", "JavaScript", "-e", touchScript, reason)
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	answer := strings.TrimSpace(string(out))
	if ctx.Err() != nil {
		return errGone
	}
	if err == nil && answer == "approved" {
		return nil
	}
	s.refused[string(key)] = time.Now()
	if limited.Err() != nil {
		return errors.New("touch-id prompt timed out")
	}
	return fmt.Errorf("touch-id prompt: %q (error: %v) %q", answer, err, stderr.String())
}

// untilGone returns a context that ends when the client disconnects or the
// server stops. The caller must call stop before using the connection again.
func (s *server) untilGone(c net.Conn, r *bufio.Reader) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	c.SetReadDeadline(time.Time{})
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
