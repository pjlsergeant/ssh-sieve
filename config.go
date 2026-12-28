package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type upstream struct{ name, path string }

// envSock as an upstream's path means whichever agent SSH_AUTH_SOCK names. It
// is the only variable allowed.
const envSock = "${SSH_AUTH_SOCK}"

// A server cannot use its own environment for that: it may outlive the agent.
// So the short-lived commands record the value in this file for it.
const envSockFile = "SSH_AUTH_SOCK"

// recordEnvSock notes which agent SSH_AUTH_SOCK names, unless that is
// ssh-sieve itself, an agent forwarded from another machine, or gone.
func recordEnvSock(cfg *config, dir string) error {
	p := os.Getenv("SSH_AUTH_SOCK")
	if !slices.ContainsFunc(cfg.upstreams, func(u upstream) bool { return u.path == envSock }) ||
		!filepath.IsAbs(p) || os.Getenv("SSH_CONNECTION") != "" {
		return nil
	}
	in, err := os.Stat(filepath.Dir(p))
	own, err2 := os.Stat(dir)
	if err != nil || err2 != nil || os.SameFile(in, own) {
		return nil
	}
	c, err := net.DialTimeout("unix", p, time.Second)
	if err != nil {
		return nil
	}
	c.Close()
	f := filepath.Join(dir, envSockFile)
	if have, err := os.ReadFile(f); err == nil && string(have) == p {
		return nil
	}
	return writeAtomic(f, []byte(p))
}

// socket returns the path to connect to.
func (u upstream) socket(dir string) (string, error) {
	if u.path != envSock {
		return u.path, nil
	}
	p, err := os.ReadFile(filepath.Join(dir, envSockFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("agent not known yet: run ssh-sieve status in a local terminal where SSH_AUTH_SOCK is that agent, not ssh-sieve")
	}
	return string(p), err
}

type config struct {
	upstreams []upstream
	timeout   time.Duration     // listing keys and connecting; signing waits for a human
	touch     map[string]string // plain keys that need a touch-id prompt, and their file names
}

const exampleConfig = `  upstream default ~/.ssh/agent.sock
  upstream 1password ~/.1password/agent.sock`

func configPath() (string, error) {
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".config", "ssh-sieve", "config"), err
}

// loadConfig rejects anything it does not understand: a setting that is
// silently ignored is worse than an error.
func loadConfig() (*config, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no config file. Create %s listing your agents, for example:\n%s", path, exampleConfig)
	} else if err != nil {
		return nil, err
	}
	c := &config{timeout: 3 * time.Second, touch: map[string]string{}}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("%s:%d: %s", path, i+1, why) }
		if f[0] != "upstream" && f[0] != "touch-id" {
			if len(f) != 2 {
				return nil, bad("expected: SETTING VALUE")
			}
			if seen[f[0]] {
				return nil, bad(f[0] + " is set twice")
			}
			seen[f[0]] = true
		}
		switch f[0] {
		case "upstream":
			rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "upstream"))
			if len(f) < 3 {
				return nil, bad("expected: upstream NAME PATH")
			}
			// The path is the rest of the line, so it may contain spaces.
			p := strings.TrimSpace(strings.TrimPrefix(rest, f[1]))
			if p, err = expandHome(p); err != nil {
				return nil, bad(err.Error())
			}
			if strings.Contains(p, " #") || strings.Contains(p, "\t#") {
				return nil, bad("comments must be on their own line")
			}
			for _, u := range c.upstreams {
				if u.name == f[1] {
					return nil, bad("upstream " + f[1] + " is defined twice")
				}
			}
			c.upstreams = append(c.upstreams, upstream{f[1], p})
		case "touch-id":
			p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "touch-id"))
			if p == "" {
				return nil, bad("expected: touch-id KEY.pub")
			}
			if err := c.addTouch(p); err != nil {
				return nil, bad(err.Error())
			}
		case "timeout":
			if c.timeout, err = time.ParseDuration(f[1]); err != nil || c.timeout <= 0 {
				return nil, bad("timeout must be a duration such as 3s")
			}
		default:
			return nil, bad("unknown setting " + f[0])
		}
	}
	if len(c.upstreams) == 0 {
		return nil, fmt.Errorf("%s has no upstream lines, for example:\n%s", path, exampleConfig)
	}
	return c, nil
}

func (c *config) addTouch(path string) error {
	if _, err := exec.LookPath(osascript); err != nil {
		return fmt.Errorf("touch-id only works on macOS: %w", err)
	}
	path, err := expandHome(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	keys, err := parsePublicKeys(path, data)
	if err != nil {
		return err
	}
	for _, k := range keys {
		key, ok := plainKey(k.blob)
		if !ok {
			return fmt.Errorf("%s: cannot read this kind of certificate; name the plain key instead", path)
		}
		c.touch[string(key)] = filepath.Base(path)
	}
	return nil
}

func expandHome(p string) (string, error) {
	if p == envSock {
		return p, nil
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		home, err := os.UserHomeDir()
		return filepath.Join(home, rest), err
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path %q must start with / or ~/, or be exactly %s", p, envSock)
	}
	return p, nil
}

// allowlist is the set of exact public keys a socket may use.
type allowlist struct {
	all  bool
	keys map[string]bool // wire-format key blobs
}

func (a *allowlist) permits(blob []byte) bool { return a.all || a.keys[string(blob)] }

func readAllowlist(path string) (*allowlist, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys, err := parsePublicKeys(path, data)
	if err != nil {
		return nil, err
	}
	a := &allowlist{keys: map[string]bool{}}
	for _, k := range keys {
		a.keys[string(k.blob)] = true
	}
	return a, nil
}

func parsePublicKeys(path string, data []byte) ([]identity, error) {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return nil, fmt.Errorf("%s is a private key; name the .pub file instead", path)
	}
	var keys []identity
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return nil, fmt.Errorf("%s:%d: not a public key", path, i+1)
		}
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: not a public key", path, i+1)
		}
		if typ, _, err := takeString(blob); err != nil || string(typ) != f[0] {
			return nil, fmt.Errorf("%s:%d: not a public key", path, i+1)
		}
		keys = append(keys, identity{blob, strings.Join(f[2:], " ")})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s contains no public keys", path)
	}
	return keys, nil
}

func formatPublicKeys(keys []identity) []byte {
	var b bytes.Buffer
	for _, k := range keys {
		typ, _, _ := takeString(k.blob)
		fmt.Fprintf(&b, "%s %s %s\n", typ, base64.StdEncoding.EncodeToString(k.blob), k.comment)
	}
	return b.Bytes()
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
