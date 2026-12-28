package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests run the real muxPath against OpenSSH's own programs.

var muxPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "amx")
	if err != nil {
		panic(err)
	}
	muxPath = filepath.Join(dir, "ssh-sieve")
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.osascript=fake-osascript", "-o", muxPath, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type env struct {
	t    *testing.T
	home string
}

func newEnv(t *testing.T) *env {
	t.Parallel()
	home, err := os.MkdirTemp("/tmp", "am") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t, home}
	t.Cleanup(func() {
		keys, _ := filepath.Glob(home + "/.ssh-sieve/*.lock")
		for _, k := range keys {
			name := strings.TrimSuffix(filepath.Base(k), ".lock")
			if name == allName {
				name = "--all"
			}
			e.try("stop", name)
		}
		if t.Failed() {
			logs, _ := filepath.Glob(home + "/.ssh-sieve/*.log")
			for _, l := range logs {
				b, _ := os.ReadFile(l)
				t.Logf("%s:\n%s", l, b)
			}
		}
		os.RemoveAll(home)
	})
	return e
}

func (e *env) path(p string) string { return filepath.Join(e.home, p) }
func (e *env) sock(n string) string { return e.path(".ssh-sieve/" + n + ".sock") }

func (e *env) write(p, s string) {
	e.t.Helper()
	os.MkdirAll(filepath.Dir(e.path(p)), 0o700)
	if err := os.WriteFile(e.path(p), []byte(s), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) cmd(agent, name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Env = []string{"HOME=" + e.home, "PATH=" + e.home + "/bin:" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + agent}
	return c
}

func (e *env) try(args ...string) (string, error) {
	c := e.cmd("", muxPath, args...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		return "", err
	}
	defer time.AfterFunc(8*time.Second, func() {
		e.t.Errorf("ssh-sieve %v did not finish", args)
		c.Process.Kill()
	}).Stop()
	err := c.Wait()
	return out.String(), err
}

func (e *env) mux(args ...string) {
	e.t.Helper()
	if out, err := e.try(args...); err != nil {
		e.t.Fatalf("ssh-sieve %v: %v\n%s", args, err, out)
	}
}

func (e *env) key(names ...string) {
	e.t.Helper()
	for _, n := range names {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", n, "-f", e.path(n)).CombinedOutput(); err != nil {
			e.t.Fatal(string(out))
		}
	}
}

func (e *env) agent(name string, keys ...string) string {
	e.t.Helper()
	s := e.path(name + ".agent")
	c := exec.Command("ssh-agent", "-D", "-a", s)
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	e.wait("agent", func() bool { return dials(s) })
	for _, k := range keys {
		e.add(s, k)
	}
	return s
}

func await(t *testing.T, c chan bool) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent was never asked")
	}
}

func dials(sock string) bool {
	c, err := net.Dial("unix", sock)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func (e *env) add(sock string, args ...string) {
	e.t.Helper()
	args[len(args)-1] = e.path(args[len(args)-1])
	if out, err := e.cmd(sock, "ssh-add", append([]string{"-q"}, args...)...).CombinedOutput(); err != nil {
		e.t.Fatalf("ssh-add: %s", out)
	}
}

func (e *env) wait(what string, f func() bool) {
	e.t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			e.t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// config names each upstream after its position: a0, a1...
func (e *env) config(extra string, socks ...string) {
	s := extra + "\n"
	for i, p := range socks {
		s += fmt.Sprintf("upstream a%d %s\n", i, p)
	}
	e.write(".config/ssh-sieve/config", s)
}

// list returns the comments of the visible keys, in order.
func (e *env) list(sock string) string {
	out, err := e.cmd(sock, "ssh-add", "-L").Output()
	if err != nil {
		if strings.Contains(string(out), "no identities") {
			return ""
		}
		return "error: " + err.Error()
	}
	var names []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		names = append(names, strings.Fields(l)[2])
	}
	return strings.Join(names, " ")
}

func (e *env) wantList(sock, want string) {
	e.t.Helper()
	if got := e.list(sock); got != want {
		e.t.Errorf("%s lists %q, want %q", filepath.Base(sock), got, want)
	}
}

// signs makes a real signature and verifies it against the public key.
func (e *env) signs(sock, key string) bool {
	e.t.Helper()
	pub := e.path("only-" + key + ".pub") // no private key beside it to fall back to
	b, err := os.ReadFile(e.path(key + ".pub"))
	if err != nil {
		e.t.Fatal(err)
	}
	os.WriteFile(pub, b, 0o600)
	c := e.cmd(sock, "ssh-keygen", "-q", "-Y", "sign", "-n", "t", "-f", pub)
	c.Stdin = strings.NewReader("data")
	sig, err := c.Output()
	if err != nil {
		return false
	}
	os.WriteFile(pub+".sig", sig, 0o600)
	os.WriteFile(pub+".allowed", append([]byte("me "), b...), 0o600)
	v := e.cmd("", "ssh-keygen", "-Y", "verify", "-n", "t", "-I", "me", "-f", pub+".allowed", "-s", pub+".sig")
	v.Stdin = strings.NewReader("data")
	if out, err := v.CombinedOutput(); err != nil {
		e.t.Fatalf("bad signature: %s", out)
	}
	return true
}

func (e *env) wantSign(sock, key string, want bool) {
	e.t.Helper()
	if got := e.signs(sock, key); got != want {
		e.t.Errorf("%s signs with %s: %v, want %v", filepath.Base(sock), key, got, want)
	}
	// ssh-keygen will not even ask for a key it was not shown, so ask directly.
	if !want {
		if r := e.raw(sock, signRequest(e.blob(key))); r[0] != msgFailure {
			e.t.Errorf("%s answers a direct request to sign with %s", filepath.Base(sock), key)
		}
	}
}

// fakeAgent answers each request with f; a nil answer means never reply.
func (e *env) fakeAgent(name string, f func([]byte) []byte) string {
	s := e.path(name + ".agent")
	l, err := net.Listen("unix", s)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					m, err := readMessage(c)
					if err != nil {
						return
					}
					if r := f(m); r != nil {
						writeMessage(c, r)
					}
				}
			}()
		}
	}()
	return s
}

func (e *env) blob(key string) []byte {
	b, err := os.ReadFile(e.path(key + ".pub"))
	if err != nil {
		e.t.Fatal(err)
	}
	k, err := parsePublicKeys(key, b)
	if err != nil {
		e.t.Fatal(err)
	}
	return k[0].blob
}

func (e *env) raw(sock string, msg []byte) []byte {
	e.t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r, err := exchange(c, msg)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func listAnswer(ids []identity) []byte { b, _ := encodeIdentities(ids); return b }

func signRequest(blob []byte) []byte {
	b := appendString([]byte{msgSignRequest}, blob)
	return append(appendString(b, []byte("data")), 0, 0, 0, 0)
}

func TestRoutesToWhicheverAgentHasTheKey(t *testing.T) {
	e := newEnv(t)
	e.key("one", "two", "three", "stranger")
	e.config("", e.agent("x", "one"), e.agent("y", "two"), e.agent("z", "three", "one"))
	e.mux("ensure", "--all")
	e.wantList(e.sock("+all"), "one two three")
	for _, k := range []string{"one", "two", "three"} {
		e.wantSign(e.sock("+all"), k, true)
	}
	e.wantSign(e.sock("+all"), "stranger", false)
}

func TestSocketOnlyUsesItsOwnKeys(t *testing.T) {
	e := newEnv(t)
	e.key("work", "deploy", "home")
	e.config("", e.agent("x", "work", "home"), e.agent("y", "deploy"))
	e.mux("ensure", "workbox", e.path("work.pub"), e.path("deploy.pub"))
	e.mux("ensure", "homebox", e.path("home.pub"))
	e.wantList(e.sock("workbox"), "work deploy")
	e.wantList(e.sock("homebox"), "home")
	e.wantSign(e.sock("workbox"), "work", true)
	e.wantSign(e.sock("workbox"), "deploy", true)
	e.wantSign(e.sock("workbox"), "home", false) // hidden and unusable
	e.wantSign(e.sock("homebox"), "work", false)
}

func TestChangingTheAllowlistTakesEffectOnOpenConnections(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	e.config("", e.agent("x", "a", "b"))
	e.mux("ensure", "h", e.path("a.pub"), e.path("b.pub"))
	c, err := net.Dial("unix", e.sock("h"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r, err := exchange(c, signRequest(e.blob("b"))); err != nil || r[0] != msgSignResponse {
		t.Fatal("b should sign at first", r, err)
	}
	e.mux("ensure", "h", e.path("a.pub"))
	if r, err := exchange(c, signRequest(e.blob("b"))); err != nil || r[0] != msgFailure {
		t.Error("b still signs after removal", r, err)
	}
	e.wantList(e.sock("h"), "a")
	os.Remove(e.path(".ssh-sieve/h.keys"))
	e.wantSign(e.sock("h"), "a", false) // no allowlist means nothing, not everything
}

func TestClientsCannotChangeAgents(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b", "new")
	up := e.agent("x", "a", "b")
	e.config("", up)
	e.mux("ensure", "h", e.path("a.pub"))
	e.mux("ensure", "--all")
	for _, s := range []string{e.sock("h"), e.sock("+all")} {
		if e.cmd(s, "ssh-add", "-D").Run() == nil {
			t.Error("remove-all was accepted")
		}
		if e.cmd(s, "ssh-add", "-q", e.path("new")).Run() == nil {
			t.Error("add was accepted")
		}
		if e.cmd(s, "ssh-add", "-d", e.path("a.pub")).Run() == nil {
			t.Error("remove was accepted")
		}
		for typ := 0; typ < 256; typ++ {
			if typ == msgListRequest {
				continue
			}
			if r := e.raw(s, []byte{byte(typ), 0, 0, 0, 0}); r[0] != msgFailure {
				t.Errorf("request type %d got reply %d", typ, r[0])
			}
		}
	}
	e.wantList(up, "a b")
	e.wantSign(up, "a", true) // and it was not locked
}

func TestDownAndHungAgentsAreSkipped(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	hung := e.fakeAgent("hung", func([]byte) []byte { return nil })
	junk := e.fakeAgent("junk", func([]byte) []byte { return []byte{msgListAnswer, 255, 255, 255, 255} })
	e.config("timeout 300ms", e.path("missing"), hung, junk, e.agent("x", "a"))
	e.mux("ensure", "--all")
	start := time.Now()
	e.wantList(e.sock("+all"), "a")
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("listing took %v", d)
	}
	e.wantSign(e.sock("+all"), "a", true)
}

func TestRefusalIsNotRetriedOnAnotherAgent(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	var asked atomic.Int32
	denies := e.fakeAgent("denies", func(m []byte) []byte {
		if m[0] == msgListRequest {
			return listAnswer([]identity{{e.blob("a"), "a"}})
		}
		asked.Add(1)
		return []byte{msgFailure}
	})
	e.config("", denies, e.agent("x", "a"))
	e.mux("ensure", "--all")
	if r := e.raw(e.sock("+all"), signRequest(e.blob("a"))); r[0] != msgFailure || asked.Load() != 1 {
		t.Errorf("reply %d after asking the first agent %d times", r[0], asked.Load())
	}
}

func TestSlowApprovalOutlastsTheTimeout(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	slow := e.fakeAgent("slow", func(m []byte) []byte {
		if m[0] == msgListRequest {
			return listAnswer([]identity{{e.blob("a"), "a"}})
		}
		time.Sleep(600 * time.Millisecond)
		return appendString([]byte{msgSignResponse}, []byte("sig"))
	})
	e.config("timeout 200ms", slow)
	e.mux("ensure", "--all")
	if r := e.raw(e.sock("+all"), signRequest(e.blob("a"))); r[0] != msgSignResponse {
		t.Errorf("got reply %d", r[0])
	}
}

func TestNeverConnectsToItself(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	os.Symlink(e.sock("+all"), e.path("alias"))
	e.config("", e.sock("+all"), e.path("alias"), e.path("hard"), e.agent("x", "a"))
	e.mux("ensure", "--all")
	if err := os.Link(e.sock("+all"), e.path("hard")); err != nil {
		t.Fatal(err)
	}
	e.wantList(e.sock("+all"), "a")
	b, _ := os.ReadFile(e.path(".ssh-sieve/+all.log"))
	if n := bytes.Count(b, []byte("own sockets")); n != 3 {
		t.Errorf("self-connection refused %d times, want 3", n)
	}
}

func TestConcurrentEnsureAndServeKeepOneServer(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := e.try("ensure", "--all"); err != nil {
				t.Errorf("%v: %s", err, out)
			}
		}()
	}
	wg.Wait()
	pid, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	e.try("serve", "+all") // a second server must leave the first alone
	e.wantList(e.sock("+all"), "a")
	if now, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock")); !bytes.Equal(pid, now) {
		t.Errorf("server changed from %s to %s", pid, now)
	}
}

func TestRestartAfterCrashAndStop(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "--all")
	pid, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	exec.Command("kill", "-9", string(pid)).Run()
	e.wait("crash", func() bool { return !alive(e.sock("+all")) })
	if _, err := os.Lstat(e.sock("+all")); err != nil {
		t.Fatal("expected a stale socket to test with")
	}
	e.mux("ensure", "--all")
	e.wantList(e.sock("+all"), "a")
	e.mux("stop", "--all")
	if _, err := os.Lstat(e.sock("+all")); err == nil {
		t.Error("socket left after stop")
	}

	e.mux("ensure", "--all")
	pid, _ = os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	exec.Command("kill", "-9", string(pid)).Run()
	e.wait("crash", func() bool { return !alive(e.sock("+all")) })
	e.mux("stop", "--all")
	if _, err := os.Lstat(e.sock("+all")); err == nil {
		t.Error("socket left after stopping a crashed server")
	}
}

func TestStopAndEnsureDoNotOverlap(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "h", e.path("a.pub"))
	for range 8 {
		var wg sync.WaitGroup
		for _, args := range [][]string{{"stop", "h"}, {"ensure", "h", e.path("a.pub")}, {"stop", "h"}, {"ensure", "h", e.path("a.pub")}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if out, err := e.try(args...); err != nil {
					t.Errorf("%v: %s", args, out)
				}
			}()
		}
		wg.Wait()
		_, errKeys := os.Stat(e.path(".ssh-sieve/h.keys"))
		if up := alive(e.sock("h")); up != (errKeys == nil) {
			t.Fatalf("server running: %v, but allowlist: %v", up, errKeys)
		}
	}
	e.mux("ensure", "h", e.path("a.pub"))
	e.wantList(e.sock("h"), "a")
}

func TestIdleClientsDoNotBlockTheSocket(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "--all")
	for range maxClients + 20 {
		c, err := net.Dial("unix", e.sock("+all"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	e.mux("ensure", "--all")
	e.wantList(e.sock("+all"), "a")
}

func TestRecoversWhenTheSocketFileIsDeleted(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "--all")
	os.Remove(e.sock("+all"))
	e.mux("ensure", "--all")
	e.wantList(e.sock("+all"), "a")
}

func TestNoHostSocketCanGiveEveryKey(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	e.config("", e.agent("x", "a", "b"))
	e.mux("ensure", "all", e.path("a.pub")) // a host called "all"
	e.mux("ensure", "--all")
	e.wantList(e.sock("all"), "a")
	e.wantList(e.sock("+all"), "a b")
	for _, args := range [][]string{{"ensure", "+all", e.path("a.pub")}, {"ensure", "--all", "all"}, {"stop", "+all"}} {
		if _, err := e.try(args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	e.write(".ssh-sieve/all.keys", "*\n")
	e.wantSign(e.sock("all"), "a", false)
	os.Remove(e.path(".ssh-sieve/all.keys"))
	e.wantSign(e.sock("all"), "b", false)
}

func TestFileDescriptorsAreNotExhaustedByIdleClients(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"), e.agent("y"), e.agent("z"))
	if out, err := e.cmd("", "sh", "-c", "ulimit -n 60; exec "+muxPath+" ensure --all").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	for range 100 {
		c, err := net.Dial("unix", e.sock("+all"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		exchange(c, []byte{msgListRequest})
	}
	e.mux("ensure", "--all")
}

func TestUnresponsiveServerIsReportedQuickly(t *testing.T) {
	e := newEnv(t)
	e.config("", "/nonexistent")
	e.mux("ensure", "--all")
	pid, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	exec.Command("kill", "-STOP", string(pid)).Run()
	defer exec.Command("kill", "-CONT", string(pid)).Run()
	e.wait("the server to stop answering", func() bool { return !alive(e.sock("+all")) })
	start := time.Now()
	out, err := e.try("ensure", "--all")
	if err == nil || !strings.Contains(out, "not answering") || time.Since(start) > 3*time.Second {
		t.Errorf("err %v after %v: %s", err, time.Since(start), out)
	}
}

func TestKeyRemovedDuringApproval(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	asked := make(chan bool, 1)
	up := e.fakeAgent("slow", func(m []byte) []byte {
		if m[0] == msgListRequest {
			return listAnswer([]identity{{e.blob("a"), "a"}, {e.blob("b"), "b"}})
		}
		asked <- true
		time.Sleep(500 * time.Millisecond)
		return appendString([]byte{msgSignResponse}, []byte("sig"))
	})
	e.config("", up)
	e.mux("ensure", "h", e.path("a.pub"), e.path("b.pub"))
	reply := make(chan []byte, 1)
	go func() { reply <- e.raw(e.sock("h"), signRequest(e.blob("b"))) }()
	await(t, asked)
	e.mux("ensure", "h", e.path("a.pub"))
	if r := <-reply; r[0] != msgFailure {
		t.Error("signature with a removed key was returned")
	}
}

func TestPartlyAcceptedBindsAreNotUsed(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	var binds atomic.Int32
	up := e.fakeAgent("half", func(m []byte) []byte {
		if m[0] != msgExtension {
			t.Error("used although it accepted only some binds")
		}
		if binds.Add(1)%2 == 1 {
			return []byte{msgFailure}
		}
		return []byte{msgSuccess}
	})
	os.Mkdir(e.path("dir"), 0o700)
	ses := newSession(&config{upstreams: []upstream{{"u", up}}, timeout: time.Second}, e.path("dir"), log.New(io.Discard, "", 0))
	b := appendString([]byte{msgExtension}, []byte(extSessionBind))
	ses.binds = [][]byte{b, b}
	if _, err := ses.roundtrip(0, signRequest(e.blob("a")), time.Second); err == nil {
		t.Error("no error")
	}
}

func TestKeyRemovedWhileARequestWaits(t *testing.T) {
	for _, req := range []string{"list", "sign"} {
		t.Run(req, func(t *testing.T) {
			e := newEnv(t)
			e.key("a", "b")
			listing := make(chan bool, 1)
			var signed atomic.Bool
			up := e.fakeAgent("slow", func(m []byte) []byte {
				if m[0] == msgSignRequest {
					signed.Store(true)
					return appendString([]byte{msgSignResponse}, []byte("sig"))
				}
				listing <- true
				time.Sleep(500 * time.Millisecond)
				return listAnswer([]identity{{e.blob("a"), "a"}, {e.blob("b"), "b"}})
			})
			e.config("", up)
			e.mux("ensure", "h", e.path("a.pub"), e.path("b.pub"))
			msg := []byte{msgListRequest}
			if req == "sign" {
				msg = signRequest(e.blob("b"))
			}
			reply := make(chan []byte, 1)
			go func() { reply <- e.raw(e.sock("h"), msg) }()
			await(t, listing)
			e.mux("ensure", "h", e.path("a.pub"))
			if r := <-reply; bytes.Contains(r, e.blob("b")) || signed.Load() {
				t.Error("removed key was still used")
			}
		})
	}
}

func TestEveryRequestCarriesTheBinds(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	var binds atomic.Int32
	up := e.fakeAgent("count", func(m []byte) []byte {
		if m[0] == msgListRequest {
			return listAnswer([]identity{{e.blob("a"), "a"}})
		}
		binds.Add(1)
		return []byte{msgSuccess}
	})
	os.Mkdir(e.path("dir"), 0o700)
	ses := newSession(&config{upstreams: []upstream{{"u", up}}, timeout: time.Second}, e.path("dir"), log.New(io.Discard, "", 0))
	ses.bind(appendString([]byte{msgExtension}, []byte(extSessionBind)))
	for want := int32(1); want <= 3; want++ {
		if ids := ses.list(); len(ids) != 1 || binds.Load() != want {
			t.Errorf("%d keys after %d binds, want %d", len(ids), binds.Load(), want)
		}
	}
}

func TestStalledMessageIsDropped(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	os.MkdirAll(dir+"/.config/ssh-sieve", 0o700)
	os.WriteFile(dir+"/.config/ssh-sieve/config", []byte("upstream x /nonexistent\n"), 0o600)
	old := bodyTimeout
	bodyTimeout = 100 * time.Millisecond
	defer func() { bodyTimeout = old }()
	done := make(chan error, 1)
	go func() { done <- (&server{dir: dir, log: log.New(io.Discard, "", 0)}).handle(b) }()
	time.Sleep(300 * time.Millisecond) // idle is fine
	select {
	case err := <-done:
		t.Fatal("idle client dropped:", err)
	default:
	}
	a.Write([]byte{0, 0}) // half a header
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("client stalled in the header was kept")
	}
}

func TestOversizedListIsCutToFit(t *testing.T) {
	var ids []identity
	for i := range 40 {
		ids = append(ids, identity{bytes.Repeat([]byte{byte(i)}, 10_000), "c"})
	}
	b, n := encodeIdentities(ids)
	got, err := parseIdentities(b)
	if err != nil || len(b) > maxMessage || n != len(got) || n < 20 {
		t.Errorf("%d bytes, %d keys, err %v", len(b), n, err)
	}
}

func TestLongListIsCutToOpenSSHsLimit(t *testing.T) {
	if _, n := encodeIdentities(make([]identity, 3000)); n != 2048 {
		t.Errorf("%d keys", n)
	}
}

func TestFailedEnsureGrantsNothing(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	e.config("", e.agent("x", "a", "b"))
	e.mux("ensure", "h", e.path("a.pub"))
	pid, _ := os.ReadFile(e.path(".ssh-sieve/h.lock"))
	exec.Command("kill", "-STOP", string(pid)).Run()
	e.wait("the server to stop answering", func() bool { return !alive(e.sock("h")) })
	_, err := e.try("ensure", "h", e.path("a.pub"), e.path("b.pub"))
	exec.Command("kill", "-CONT", string(pid)).Run()
	if err == nil {
		t.Error("ensure succeeded")
	}
	e.wantList(e.sock("h"), "a")
	e.wantSign(e.sock("h"), "b", false)
}

func TestSlowAgentDoesNotDelayBinds(t *testing.T) {
	e := newEnv(t)
	e.config("timeout 5s", e.fakeAgent("hung", func([]byte) []byte { return nil }))
	e.mux("ensure", "--all")
	start := time.Now()
	e.raw(e.sock("+all"), appendString([]byte{msgExtension}, []byte(extSessionBind)))
	if d := time.Since(start); d > time.Second {
		t.Errorf("bind took %v", d)
	}
}

func TestStopKillsAFrozenServer(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "--all")
	pid, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	exec.Command("kill", "-STOP", string(pid)).Run()
	e.wait("the server to stop answering", func() bool { return !alive(e.sock("+all")) })
	e.mux("stop", "--all")
	e.mux("ensure", "--all")
	e.wantList(e.sock("+all"), "a")
}

func TestServerThatStartsTooSlowlyIsKilled(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := startServer(cmd, files{sock: "/nonexistent"}, 50*time.Millisecond); err == nil {
		t.Error("no error")
	}
	if cmd.ProcessState == nil {
		t.Error("still running")
	}
}

func TestHugeBindIsRefused(t *testing.T) {
	ses := newSession(&config{}, "", nil)
	b := appendString([]byte{msgExtension}, []byte(extSessionBind))
	if _, err := ses.bind(append(b, make([]byte, maxBindSize)...)); err == nil || len(ses.binds) != 0 {
		t.Error("kept")
	}
}

func TestREADMEConfigLoads(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var conf string
	for i, block := range strings.Split(string(readme), "```") {
		if i%2 == 1 && strings.HasPrefix(block, "\n") { // fenced, with no language
			conf += block
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	defer func(s string) { osascript = s }(osascript)
	osascript = "true"
	os.Mkdir(filepath.Join(home, ".ssh"), 0o700)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(home, ".ssh/deploy")).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	p, _ := configPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(conf), 0o600)
	c, err := loadConfig()
	if err != nil || len(c.upstreams) != 2 || c.timeout != 3*time.Second || len(c.touch) != 1 {
		t.Errorf("%+v, %v from:\n%s", c, err, conf)
	}
}

// The README's ssh rules must never fall back to forwarding every key.
func TestREADMESSHConfigFailsClosed(t *testing.T) {
	e := newEnv(t)
	readme, _ := os.ReadFile("README.md")
	_, conf, _ := strings.Cut(string(readme), "```ssh-config\n")
	conf, _, _ = strings.Cut(conf, "```")
	e.write("fake", "#!/bin/sh\nexit $FAKE\n")
	os.Chmod(e.path("fake"), 0o700)
	conf = strings.ReplaceAll(conf, "~/bin/ssh-sieve", e.path("fake")) + "ForwardAgent yes\n"
	e.write("ssh_config", conf)
	for _, fake := range []string{"0", "1"} {
		for _, host := range []string{"workbox", "WORKBOX"} { // not with -A: see the README
			c := e.cmd("", "ssh", "-F", e.path("ssh_config"), "-G", host)
			c.Env = append(c.Env, "FAKE="+fake)
			out, err := c.Output()
			if err != nil || !strings.Contains(string(out), "/.ssh-sieve/"+host+".sock\n") {
				t.Errorf("ensure exits %s, ssh %s: %v\n%s", fake, host, err, out)
			}
		}
	}
}

func TestDoesNotDeleteOrdinaryFiles(t *testing.T) {
	e := newEnv(t)
	e.config("", "/nonexistent")
	e.write(".ssh-sieve/notes.sock", "important")
	if _, err := e.try("serve", "notes"); err == nil {
		t.Error("serve succeeded")
	}
	if b, _ := os.ReadFile(e.path(".ssh-sieve/notes.sock")); string(b) != "important" {
		t.Error("file was changed")
	}
}

func TestBadSetupIsAnError(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	pub := e.path("a.pub")
	fails := func(why string, args ...string) {
		t.Helper()
		if out, err := e.try(args...); err == nil || !strings.Contains(out, why) {
			t.Errorf("ssh-sieve %v: err %v, output %q, want %q", args, err, out, why)
		}
	}
	fails("no config file", "ensure", "h", pub)
	for conf, why := range map[string]string{
		"allowed_processes git": "unknown setting", "upstream x": "expected", "upstream x rel/path": "must start",
		"upstream x /a\nupstream x /b": "twice", "timeout soon\nupstream x /a": "duration", "touch-id " + pub + "\nupstream x /a": "only works on macOS",
		"notify no\nupstream x /a": "unknown setting", "# empty": "no upstream", "upstream x ${HOME}/a": "or be exactly", "upstream x ${SSH_AUTH_SOCK": "or be exactly", "upstream x ${SSH_AUTH_SOCK}/a": "or be exactly", "upstream x $SSH_AUTH_SOCK": "or be exactly", "upstream x /a # note": "own line",
		"timeout 1s\ntimeout 2s\nupstream x /a": "twice",
	} {
		e.write(".config/ssh-sieve/config", conf)
		fails(why, "ensure", "h", pub)
	}
	e.config("", "/nonexistent")
	e.write("empty.pub", "# nothing\n")
	e.write("junk.pub", "ssh-ed25519 AAAA\n")
	fails("private key", "ensure", "h", e.path("a"))
	fails("no such file", "ensure", "h", e.path("missing.pub"))
	fails("no public keys", "ensure", "h", e.path("empty.pub"))
	fails("not a public key", "ensure", "h", e.path("junk.pub"))
	fails("invalid socket name", "ensure", "../h", pub)
	fails("too long", "ensure", strings.Repeat("h", 100), pub)
	fails("bad arguments", "ensure", "h")
	os.Chmod(e.path(".ssh-sieve"), 0o755)
	fails("only you can access", "ensure", "h", pub)
	os.Chmod(e.path(".ssh-sieve"), 0o700)
}

func TestLogSaysWhatASignatureIsFor(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "workbox", e.path("a.pub"))
	e.wantSign(e.sock("workbox"), "a", true)
	e.raw(e.sock("workbox"), signRequest(e.blob("a")))
	b, _ := os.ReadFile(e.path(".ssh-sieve/workbox.log"))
	for _, want := range []string{"signed with \"a\" (SHA256:", "from a0 for t\n", "from a0 for UNRECOGNISED data\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q is not in the log:\n%s", want, b)
		}
	}
}

func TestPurpose(t *testing.T) {
	str := func(ss ...string) (b []byte) {
		for _, s := range ss {
			b = appendString(b, []byte(s))
		}
		return b
	}
	login := func(user, method, key string, extra ...string) string {
		b := append(str("session"), 50)
		b = append(append(b, str(user, "ssh-connection", method)...), 1)
		return string(append(b, str(append([]string{"alg", key}, extra...)...)...))
	}
	sig := func(ns string) string { return "SSHSIG" + string(str(ns, "", "sha512", "hash")) }
	const bound = "publickey-hostbound-v00@openssh.com"
	const unknown = "for UNRECOGNISED data"
	for _, c := range []struct{ data, want string }{
		{login("root", "publickey", "K"), "to log in as root"},
		{login("root", bound, "K", "hostkey"), "to log in as root"},
		{login("a b\n", "publickey", "K"), `to log in as "a b\n"`},
		{login("", "publickey", "K"), `to log in as ""`},
		{sig("git"), "for git signing"},
		{sig("git signing"), `for "git signing"`},
		{sig("byre-credentials-unlock"), "for byre-credentials-unlock"},
		{sig(strings.Repeat("x", 65)), `for "` + strings.Repeat("x", 64) + `"...`},
		{login("root", "publickey", "another key"), "to log in as root with ANOTHER key or certificate than requested"},
		{login("root", "publickey", "K", "extra"), unknown},
		{login("root", bound, "K"), unknown},
		{login("root", "password", "K"), unknown},
		{login("root", "publickey", "K") + "x", unknown},
		{sig("git") + "x", unknown},
		{sig(""), unknown},
		{"", unknown},
		{"data", unknown},
	} {
		if got := purpose([]byte("K"), []byte(c.data)); got != c.want {
			t.Errorf("%q: %s, want %s", c.data, got, c.want)
		}
		if c.want == unknown {
			continue
		}
		for i := range c.data { // no cut-off version may be recognised
			if got := purpose([]byte("K"), []byte(c.data[:i])); got != unknown {
				t.Errorf("%q: %s", c.data[:i], got)
			}
		}
	}
}

// otherBuild returns a copy of ssh-sieve that counts as another version.
func (e *env) otherBuild() string {
	b, err := os.ReadFile(muxPath)
	if err != nil {
		e.t.Fatal(err)
	}
	e.write("other-build", string(b)+"x")
	os.Chmod(e.path("other-build"), 0o700)
	return e.path("other-build")
}

func TestEnsureReplacesOtherVersions(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	asked, answer := make(chan bool, 1), make(chan bool)
	slow := e.fakeAgent("slow", func(m []byte) []byte {
		if m[0] == msgListRequest {
			return listAnswer([]identity{{e.blob("b"), "b"}})
		}
		asked <- true
		<-answer
		return appendString([]byte{msgSignResponse}, []byte("sig"))
	})
	e.config("", e.agent("x", "a"), slow)
	other := e.otherBuild()
	ensure := func(exe string, keys ...string) string {
		t.Helper()
		args := []string{"ensure", "h"}
		for _, k := range keys {
			args = append(args, e.path(k+".pub"))
		}
		out, err := e.cmd("", exe, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	pid := func() string { b, _ := os.ReadFile(e.path(".ssh-sieve/h.lock")); return string(b) }
	ensure(muxPath, "a", "b")
	first := pid()
	ensure(muxPath, "a", "b")
	if pid() != first {
		t.Fatal("restarted without an upgrade")
	}

	reply := make(chan []byte, 1)
	go func() { reply <- e.raw(e.sock("h"), signRequest(e.blob("b"))) }()
	await(t, asked)
	if out := ensure(other, "b"); pid() != first || !strings.Contains(out, "old version") {
		t.Fatalf("a waiting request was cut off: %s", out)
	}
	e.wantList(e.sock("h"), "b") // the new list applies all the same
	answer <- true
	if r := <-reply; r[0] != msgSignResponse {
		t.Error("the waiting request failed")
	}
	if out, _ := e.cmd("", other, "status").CombinedOutput(); !strings.Contains(string(out), "h (running another version)") {
		t.Errorf("status: %s", out)
	}
	e.wait("the old version to be replaced", func() bool { ensure(other, "a", "b"); return pid() != first })
	e.wantList(e.sock("h"), "a b")
	if out, _ := e.cmd("", other, "status").CombinedOutput(); !strings.Contains(string(out), "h (running)") {
		t.Errorf("status: %s", out)
	}
}

func TestStopEvery(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("stop", "--every") // nothing to stop
	e.mux("ensure", "--all")
	e.mux("ensure", "h1", e.path("a.pub"))
	e.mux("ensure", "h2", e.path("a.pub"))
	e.mux("stop", "--every")
	for _, n := range []string{"+all", "h1", "h2"} {
		if alive(e.sock(n)) {
			t.Errorf("%s still runs", n)
		}
	}
	e.mux("stop", "--every") // again
	if out, err := e.try("version"); err != nil || !strings.HasPrefix(out, "ssh-sieve build ") {
		t.Errorf("version: %v %s", err, out)
	}
}

func TestAHostCannotFlushItsSignaturesFromTheLog(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	e.config("", e.agent("x", "a", "b"))
	e.mux("ensure", "h", e.path("a.pub"))
	e.wantSign(e.sock("h"), "a", true)
	c, err := net.Dial("unix", e.sock("h"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 3000 {
		msg := []byte{99}
		if i%2 == 0 {
			msg = signRequest(e.blob("b"))
		}
		if r, err := exchange(c, msg); err != nil || r[0] != msgFailure {
			t.Fatal(r, err)
		}
	}
	e.wantSign(e.sock("h"), "a", true)
	b, _ := os.ReadFile(e.path(".ssh-sieve/h.log"))
	if n := strings.Count(string(b), "\n"); n > noisePerHour+10 {
		t.Errorf("%d lines", n)
	}
	if n := strings.Count(string(b), "signed with"); n != 2 {
		t.Errorf("%d signatures in the log, want 2", n)
	}
}

func TestDeletedRuntimeFiles(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.config("", e.agent("x", "a"))
	e.mux("ensure", "h", e.path("a.pub"))
	os.Remove(e.path(".ssh-sieve/h.keys"))
	if out, _ := e.try("status"); !strings.Contains(out, "h (running): refusing everything") {
		t.Errorf("status: %s", out)
	}

	e.mux("ensure", "--all")
	c, err := net.Dial("unix", e.sock("+all")) // an open session
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r, err := exchange(c, signRequest(e.blob("a"))); err != nil || r[0] != msgSignResponse {
		t.Fatal(r, err)
	}
	os.Remove(e.path(".ssh-sieve/+all.lock"))
	e.mux("stop", "--every")
	if dials(e.sock("+all")) {
		t.Error("still reachable")
	}
	e.mux("ensure", "--all") // a new server, which the old one must not disturb
	e.wait("the old server to drop the open session", func() bool {
		_, err := exchange(c, signRequest(e.blob("a")))
		return err != nil
	})
	e.wantSign(e.sock("+all"), "a", true)
}

func TestCertificates(t *testing.T) {
	e := newEnv(t)
	e.key("ca", "user", "plain")
	if out, err := e.cmd("", "ssh-keygen", "-q", "-s", e.path("ca"), "-I", "me", "-n", "dev", e.path("user.pub")).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	e.config("", e.agent("x", "plain", "user")) // ssh-add also loads user-cert.pub
	e.mux("ensure", "--all")
	e.mux("ensure", "h", e.path("user-cert.pub"))
	e.wantList(e.sock("+all"), "plain user user")
	e.wantList(e.sock("h"), "user")
	for _, s := range []string{"+all", "h"} {
		if r := e.raw(e.sock(s), signRequest(e.blob("user-cert"))); r[0] != msgSignResponse {
			t.Errorf("%s does not sign with the certificate", s)
		}
	}
	e.wantSign(e.sock("h"), "user", false)
}

// Key types we have never heard of must work: ssh-sieve only passes them on.
func TestUnknownKeyType(t *testing.T) {
	e := newEnv(t)
	const typ = "ssh-mldsa44-ed25519"
	blob := appendString(appendString(nil, []byte(typ)), make([]byte, 1344))
	e.write("pq.pub", typ+" "+base64.StdEncoding.EncodeToString(blob)+" pq\n")
	e.key("other")
	e.config("", e.agent("x", "other"), e.fakeAgent("pq", func(m []byte) []byte {
		switch m[0] {
		case msgListRequest:
			return listAnswer([]identity{{blob, "pq"}})
		case msgSignRequest:
			return appendString([]byte{msgSignResponse}, make([]byte, 2500))
		}
		return []byte{msgFailure}
	}))
	e.mux("ensure", "--all")
	e.mux("ensure", "h", e.path("pq.pub"))
	for s, want := range map[string]int{"+all": 2, "h": 1} {
		if ids, err := parseIdentities(e.raw(e.sock(s), []byte{msgListRequest})); err != nil || len(ids) != want {
			t.Errorf("%s: %d keys, %v", s, len(ids), err)
		}
		if r := e.raw(e.sock(s), signRequest(blob)); r[0] != msgSignResponse || len(r) != 2505 {
			t.Errorf("%s: bad signature, %d bytes", s, len(r))
		}
	}
}

func TestUpstreamFromSSHAuthSock(t *testing.T) {
	e := newEnv(t)
	e.key("fixed", "one", "two", "far")
	one, two, far := e.agent("1", "one"), e.agent("2", "two"), e.agent("3", "far")
	e.config("", e.agent("x", "fixed"), envSock)
	ensure := func(sock string, env ...string) {
		t.Helper()
		c := e.cmd(sock, muxPath, "ensure", "--all")
		c.Env = append(c.Env, env...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	const ssh = "SSH_CONNECTION=192.0.2.1 5000 192.0.2.2 22"
	all := e.sock("+all")

	ensure(far, ssh) // nothing known yet, and a forwarded agent must not become it
	e.wantList(all, "fixed")
	e.wantSign(all, "far", false)
	if out, _ := e.try("status"); !strings.Contains(out, "a1: unavailable: agent not known yet") {
		t.Errorf("status: %s", out)
	}

	pid, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock"))
	ensure(one)
	e.wantList(all, "fixed one")
	e.wantSign(all, "one", true)

	os.Symlink(e.path(".ssh-sieve"), e.path("link"))
	for what, set := range map[string]func(){
		"unset":            func() { ensure("") },
		"ssh-sieve itself": func() { ensure(all) },
		"not running yet":  func() { ensure(e.sock("other")) },
		"through a link":   func() { ensure(e.path("link/+all.sock")) },
		"forwarded":        func() { ensure(far, ssh) },
		"gone":             func() { ensure(e.path("gone.agent")) },
		"relative":         func() { ensure("2.agent") },
	} {
		set()
		if got := e.list(all); got != "fixed one" {
			t.Errorf("%s: lists %q", what, got)
		}
	}

	ensure(two) // after logging in again
	e.wantList(all, "fixed two")
	e.wantSign(all, "one", false)
	if now, _ := os.ReadFile(e.path(".ssh-sieve/+all.lock")); string(now) != string(pid) {
		t.Error("the server was restarted")
	}

	os.Remove(two) // gone: unavailable, not replaced
	ensure("")
	e.wantList(all, "fixed")

	os.Remove(e.path(".ssh-sieve/" + envSockFile))
	if out, err := e.cmd(one, muxPath, "status").CombinedOutput(); err != nil || !strings.Contains(string(out), "a1: 1 keys") {
		t.Errorf("status does not record it: %v %s", err, out)
	}
	e.wantList(all, "fixed one")
}

func TestStatus(t *testing.T) {
	e := newEnv(t)
	e.key("a", "b")
	e.config("", e.agent("x", "a"), e.path("missing"))
	e.mux("ensure", "h", e.path("a.pub"), e.path("b.pub"))
	out, err := e.try("status")
	for _, want := range []string{"a0: 1 keys", "a1: unavailable", "h (running): 2 keys", "not in any agent"} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("status lacks %q (err %v):\n%s", want, err, out)
		}
	}
}

func TestUndeliveredBindIsNeverDropped(t *testing.T) {
	// If a bind cannot be delivered, the agent must not be used at all: it
	// would take the connection for a local one and skip its restrictions.
	e := newEnv(t)
	e.key("a")
	var mu sync.Mutex
	unboundSign := false
	up := e.fakeAgent("nobind", func(m []byte) []byte {
		switch m[0] {
		case msgListRequest:
			return listAnswer([]identity{{e.blob("a"), "a"}})
		case msgExtension:
			return nil // hangs
		}
		mu.Lock()
		unboundSign = true
		mu.Unlock()
		return appendString([]byte{msgSignResponse}, []byte("sig"))
	})
	ses := newSession(&config{upstreams: []upstream{{"u", up}}, timeout: 200 * time.Millisecond}, e.home+"/bin", log.New(io.Discard, "", 0))
	os.Mkdir(e.path("bin"), 0o700)
	if _, ok := ses.find(e.blob("a")); !ok {
		t.Fatal("key should be found before the bind")
	}
	if r, err := ses.bind(appendString([]byte{msgExtension}, []byte(extSessionBind))); err != nil || r[0] != msgSuccess {
		t.Fatal(r, err)
	}
	if _, err := ses.roundtrip(0, signRequest(e.blob("a")), time.Second); err == nil {
		t.Error("signed on a connection whose bind was lost")
	}
	mu.Lock()
	defer mu.Unlock()
	if unboundSign {
		t.Error("the agent saw a sign request without its bind")
	}
}

func TestSSHConfig(t *testing.T) {
	e := newEnv(t)
	e.key("host", "login", "work", "home")
	pub := func(k string) string { b, _ := os.ReadFile(e.path(k + ".pub")); return string(b) }
	e.write("authorized", pub("login")+pub("work")+pub("home"))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	e.write("sshd.conf", fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nStrictModes no\nUsePAM no\nPidFile none\n",
		port, e.path("host"), e.path("authorized")))
	sshd := "/usr/sbin/sshd"
	d := exec.Command(sshd, "-D", "-f", e.path("sshd.conf"), "-E", e.path("sshd.log"))
	if err := d.Start(); err != nil {
		t.Skip("no sshd: ", err)
	}
	t.Cleanup(func() { d.Process.Kill(); d.Wait() })
	e.wait("sshd", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	e.write("known", fmt.Sprintf("[127.0.0.1]:%d %s", port, pub("host")))

	up2 := e.agent("y", "work")
	e.config("", e.agent("x", "login", "home"), up2)
	e.write("ssh_config", fmt.Sprintf(`
Match exec "%[1]s ensure --all"
    IdentityAgent %[2]s/.ssh-sieve/+all.sock
Match originalhost workbox exec "%[1]s ensure %%n %[2]s/work.pub"
Match originalhost broken exec "%[1]s ensure %%n %[2]s/missing.pub"
Match originalhost workbox,broken
    ForwardAgent %[2]s/.ssh-sieve/%%n.sock
Match originalhost plain
    ForwardAgent no
Host *
    ForwardAgent yes
    HostName 127.0.0.1
    Port %[3]d
    BatchMode yes
    UserKnownHostsFile %[2]s/known
`, muxPath, e.home, port))
	ssh := func(host, remote string, opts ...string) string {
		// No SSH_AUTH_SOCK: IdentityAgent alone has to be enough.
		args := append([]string{"-F", e.path("ssh_config")}, opts...)
		out, _ := e.cmd("", "ssh", append(args, host, remote)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if got := ssh("plain", "echo hi; ssh-add -L"); !strings.HasPrefix(got, "hi") || strings.Contains(got, "ssh-ed25519") {
		t.Errorf("plain host: %q", got)
	}
	if got := ssh("workbox", "ssh-add -L"); got != strings.TrimSpace(pub("work")) {
		t.Errorf("workbox sees %q", got)
	}
	if got := ssh("workbox", "echo hi; ssh-add -L", "-a"); !strings.HasPrefix(got, "hi") || strings.Contains(got, "ssh-ed25519") {
		t.Errorf("workbox with -a: %q", got)
	}
	if got := ssh("broken", "echo hi; ssh-add -L"); !strings.Contains(got, "missing.pub") || !strings.Contains(got, "\nhi") || strings.Contains(got, "ssh-ed25519") {
		t.Errorf("broken setup must forward nothing: %q", got)
	}
	if got := ssh("BROKEN", "echo hi; ssh-add -L"); !strings.Contains(got, "\nhi") || strings.Contains(got, "ssh-ed25519") {
		t.Errorf("broken setup in capitals must forward nothing: %q", got)
	}
	me := strings.TrimSpace(ssh("plain", "id -un"))
	hop := func(key string) string {
		os.WriteFile(e.path("hop-"+key+".pub"), []byte(pub(key)), 0o600)
		return ssh("workbox", fmt.Sprintf("ssh -F none -p %d -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -i %s 127.0.0.1 echo onward",
			port, e.path("known"), e.path("hop-"+key+".pub")))
	}
	if got := hop("work"); got != "onward" {
		t.Errorf("onward login with work: %q", got)
	}
	if b, _ := os.ReadFile(e.path(".ssh-sieve/workbox.log")); !strings.Contains(string(b), "from a1 to log in as "+me+"\n") {
		t.Errorf("the log does not say what the signature was for:\n%s", b)
	}
	if got := hop("home"); !strings.Contains(got, "Permission denied") {
		t.Errorf("onward login with home: %q", got)
	}

	// A key restricted with ssh-add -h must stay restricted through ssh-sieve:
	// allowed for login to this host, refused when forwarded beyond it.
	if out, err := e.cmd(up2, "ssh-add", "-D").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	e.add(up2, "-H", e.path("known"), "-h", fmt.Sprintf("[127.0.0.1]:%d", port), "work")
	direct := func(sock string) string {
		out, _ := e.cmd(sock, "ssh", "-F", "none", "-p", fmt.Sprint(port), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
			"-o", "UserKnownHostsFile="+e.path("known"), "-i", e.path("hop-work.pub"), "127.0.0.1", "echo in").CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if a, b := direct(up2), direct(e.sock("+all")); a != "in" || b != "in" {
		t.Errorf("restricted key, first hop: directly %q, through ssh-sieve %q", a, b)
	}
	if got := hop("work"); !strings.Contains(got, "Permission denied") {
		t.Errorf("restricted key worked beyond its host: %q", got)
	}
}

// fakeTouch stands in for osascript. It notes each prompt's text in the file
// asked, and its pid in pid, then runs script.
func (e *env) fakeTouch(script string) {
	e.write("bin/fake-osascript", "#!/bin/sh\nfor reason; do :; done\necho $$ >"+e.path("pid")+"\necho \"$reason\" >>"+e.path("asked")+"\n"+script+"\n")
	os.Chmod(e.path("bin/fake-osascript"), 0o700)
}

func (e *env) asked() []string {
	b, _ := os.ReadFile(e.path("asked"))
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func TestTouchID(t *testing.T) {
	e := newEnv(t)
	e.key("free", "guarded")
	e.fakeTouch("echo approved")
	e.config("touch-id "+e.path("guarded.pub"), e.agent("x", "free", "guarded"))
	e.mux("ensure", "--all")
	e.mux("ensure", "workbox", e.path("free.pub"), e.path("guarded.pub"))
	for _, s := range []string{"workbox", "+all"} {
		e.wantList(e.sock(s), "free guarded")
		e.wantSign(e.sock(s), "free", true)
	}
	if a := e.asked(); a[0] != "" {
		t.Fatalf("asked without need: %q", a)
	}
	for _, s := range []string{"workbox", "+all", "workbox"} { // every time
		e.wantSign(e.sock(s), "guarded", true)
	}
	a := e.asked()
	if len(a) != 3 || a[0] != "let workbox use the SSH key guarded.pub for t" || !strings.Contains(a[1], "--all socket") {
		t.Errorf("asked %q", a)
	}
	if out, err := e.try("status"); err != nil || strings.Count(out, "(touch-id)") != 1 {
		t.Errorf("status: %v\n%s", err, out)
	}
}

func TestTouchIDOnlySignsAfterAYes(t *testing.T) {
	for name, script := range map[string]string{
		"refused": "echo 'refused: approved'", "silent": "", "failed": "echo approved; exit 1", "killed": "echo approved; kill -9 $$",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.key("a")
			e.fakeTouch(script)
			var signed atomic.Int32
			e.config("touch-id "+e.path("a.pub"), e.fakeAgent("x", func(m []byte) []byte {
				if m[0] == msgListRequest {
					return listAnswer([]identity{{e.blob("a"), "a"}})
				}
				signed.Add(1)
				return appendString([]byte{msgSignResponse}, []byte("sig"))
			}))
			e.mux("ensure", "h", e.path("a.pub"))
			for range 2 { // the second is refused without asking
				if r := e.raw(e.sock("h"), signRequest(e.blob("a"))); r[0] != msgFailure {
					t.Errorf("got reply %d", r[0])
				}
			}
			if signed.Load() != 0 || len(e.asked()) != 1 {
				t.Errorf("agent asked %d times, user asked %q", signed.Load(), e.asked())
			}
		})
	}
}

func TestTouchIDPromptIsWithdrawn(t *testing.T) {
	for _, how := range []string{"client leaves", "server stops"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			e.key("a")
			e.fakeTouch("exec sleep 30")
			e.config("touch-id "+e.path("a.pub"), e.agent("x", "a"))
			e.mux("ensure", "h", e.path("a.pub"))
			c, err := net.Dial("unix", e.sock("h"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			writeMessage(c, signRequest(e.blob("a")))
			c.Write([]byte{0}) // the start of a next request must not hide that it left
			e.wait("the prompt", func() bool { return e.asked()[0] != "" })
			b, _ := os.ReadFile(e.path("pid"))
			pid := strings.TrimSpace(string(b))
			if how == "client leaves" {
				c.Close()
			} else {
				e.mux("stop", "h")
			}
			e.wait("the prompt to go", func() bool { return exec.Command("kill", "-0", pid).Run() != nil })
			if how == "client leaves" { // which is not a no
				e.fakeTouch("echo approved")
				e.wantSign(e.sock("h"), "a", true)
			}
		})
	}
}

// A request sent while the prompt is up must not be lost.
func TestTouchIDKeepsPipelinedRequests(t *testing.T) {
	e := newEnv(t)
	e.key("a")
	e.fakeTouch("sleep 0.3; echo approved")
	e.config("touch-id "+e.path("a.pub"), e.agent("x", "a"))
	e.mux("ensure", "h", e.path("a.pub"))
	c, err := net.Dial("unix", e.sock("h"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	writeMessage(c, signRequest(e.blob("a")))
	writeMessage(c, []byte{msgListRequest})
	writeMessage(c, signRequest(e.blob("a")))
	for _, want := range []byte{msgSignResponse, msgListAnswer, msgSignResponse} {
		if r, err := readMessage(c); err != nil || r[0] != want {
			t.Fatalf("got %v, %v, want type %d", r, err, want)
		}
	}
}

func TestTouchIDCoversCertificates(t *testing.T) {
	e := newEnv(t)
	e.key("ca")
	for _, typ := range []string{"ed25519", "rsa", "ecdsa"} {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", typ, "-N", "", "-f", e.path(typ)).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		if out, err := exec.Command("ssh-keygen", "-q", "-s", e.path("ca"), "-I", "me", e.path(typ+".pub")).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		if k, ok := plainKey(e.blob(typ + "-cert")); !ok || !bytes.Equal(k, e.blob(typ)) {
			t.Errorf("%s: wrong plain key", typ)
		}
	}
	for typ, fields := range map[string]int{"sk-ssh-ed25519": 2, "sk-ecdsa-sha2-nistp256": 3} {
		plain := appendString(nil, []byte(typ+"@openssh.com"))
		cert := appendString(appendString(nil, []byte(typ+"-cert-v01@openssh.com")), []byte("nonce"))
		for i := range fields {
			plain, cert = appendString(plain, []byte{byte(i)}), appendString(cert, []byte{byte(i)})
		}
		if k, ok := plainKey(append(cert, "rest"...)); !ok || !bytes.Equal(k, plain) {
			t.Errorf("%s: wrong plain key", typ)
		}
	}
	c := &config{touch: map[string]string{string(e.blob("ed25519")): "x"}}
	if _, needed := c.needsTouch(appendString(nil, []byte("new-cert-v01@openssh.com"))); !needed {
		t.Error("a certificate of an unknown kind needs no touch")
	}

	e.fakeTouch("echo approved")
	e.config("touch-id "+e.path("ed25519.pub"), e.agent("x", "ed25519"))
	e.mux("ensure", "h", e.path("ed25519-cert.pub"))
	if r := e.raw(e.sock("h"), signRequest(e.blob("ed25519-cert"))); r[0] != msgSignResponse || len(e.asked()) != 1 || e.asked()[0] == "" {
		t.Errorf("reply %d, asked %q", r[0], e.asked())
	}
}
