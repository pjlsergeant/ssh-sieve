package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SSH agent protocol message numbers (draft-ietf-sshm-ssh-agent).
const (
	msgFailure      = 5
	msgSuccess      = 6
	msgListRequest  = 11
	msgListAnswer   = 12
	msgSignRequest  = 13
	msgSignResponse = 14
	msgExtension    = 27
	extSessionBind  = "session-bind@openssh.com"
	extPing         = "ping@ssh-sieve" // is this socket ours, and answering?
	maxMessage      = 256 * 1024       // same limit as OpenSSH
	maxKeys         = 2048             // in one list; same limit as OpenSSH
)

var errMalformed = errors.New("malformed agent message")

type identity struct {
	blob    []byte
	comment string
}

func readMessage(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > maxMessage {
		return nil, fmt.Errorf("%w: length %d", errMalformed, n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeMessage(w io.Writer, body []byte) error {
	_, err := w.Write(appendString(nil, body))
	return err
}

func appendString(dst, s []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func takeUint32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, errMalformed
	}
	return binary.BigEndian.Uint32(b), b[4:], nil
}

func takeString(b []byte) (s, rest []byte, err error) {
	n, b, err := takeUint32(b)
	if err != nil || uint64(n) > uint64(len(b)) {
		return nil, nil, errMalformed
	}
	return b[:n], b[n:], nil
}

// parseSignRequest returns the key a sign request names and what it is to sign.
// Anything that is not exactly key, data, flags is rejected.
func parseSignRequest(msg []byte) (blob, data []byte, err error) {
	blob, rest, err := takeString(msg[1:])
	if err != nil {
		return nil, nil, err
	}
	if data, rest, err = takeString(rest); err != nil {
		return nil, nil, err
	}
	if len(rest) != 4 || len(blob) == 0 {
		return nil, nil, errMalformed
	}
	return blob, data, nil
}

// purpose says what a signature over data would be good for. It is read from
// the very bytes to be signed, so a host cannot misstate it, only make it
// something we do not recognise. For that to hold, every byte must fit.
func purpose(blob, data []byte) string {
	if user, key, ok := login(data); ok {
		if !bytes.Equal(key, blob) {
			// A certificate and its plain key can stand in for each other.
			return "to log in as " + plain(user) + " with ANOTHER key or certificate than requested"
		}
		return "to log in as " + plain(user)
	}
	if ns, ok := signatureNamespace(data); ok {
		if ns == "git" {
			return "for git signing"
		}
		return "for " + plain(ns)
	}
	return "for UNRECOGNISED data"
}

// login parses an SSH login (RFC 4252 section 7, and OpenSSH's variant that adds
// the server's host key), and returns the user and key it names.
func login(data []byte) (user string, key []byte, ok bool) {
	session, b, err := takeString(data)
	if err != nil || len(session) == 0 || len(b) == 0 || b[0] != 50 {
		return "", nil, false
	}
	b = b[1:]
	var f [3][]byte // user, service, method
	for i := range f {
		if f[i], b, err = takeString(b); err != nil {
			return "", nil, false
		}
	}
	method := string(f[2])
	hostbound := method == "publickey-hostbound-v00@openssh.com"
	if string(f[1]) != "ssh-connection" || method != "publickey" && !hostbound || len(b) == 0 || b[0] != 1 {
		return "", nil, false
	}
	_, b, err = takeString(b[1:]) // algorithm
	if err != nil {
		return "", nil, false
	}
	if key, b, err = takeString(b); err != nil {
		return "", nil, false
	}
	if hostbound {
		if _, b, err = takeString(b); err != nil {
			return "", nil, false
		}
	}
	return string(f[0]), key, len(b) == 0
}

// signatureNamespace parses what "ssh-keygen -Y sign" signs, which is also how
// git signs with SSH keys (PROTOCOL.sshsig).
func signatureNamespace(data []byte) (string, bool) {
	b, ok := bytes.CutPrefix(data, []byte("SSHSIG"))
	if !ok {
		return "", false
	}
	var f [4][]byte // namespace, reserved, hash algorithm, hash
	var err error
	for i := range f {
		if f[i], b, err = takeString(b); err != nil {
			return "", false
		}
	}
	return string(f[0]), len(b) == 0 && len(f[0]) != 0
}

// plain quotes a name chosen by the client unless it is a simple word, so that
// it cannot pass for our own wording.
func plain(s string) string {
	if len(s) > 64 {
		return strconv.Quote(strings.ToValidUTF8(s[:64], "?")) + "..."
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.@", c)) {
			return strconv.Quote(s)
		}
	}
	if s == "" {
		return `""`
	}
	return s
}

func parseIdentities(msg []byte) ([]identity, error) {
	if msg[0] != msgListAnswer {
		return nil, fmt.Errorf("agent refused to list keys (message %d)", msg[0])
	}
	n, b, err := takeUint32(msg[1:])
	if err != nil || n > maxKeys {
		return nil, errMalformed
	}
	var ids []identity
	for ; n > 0; n-- {
		var blob, comment []byte
		if blob, b, err = takeString(b); err != nil {
			return nil, err
		}
		if comment, b, err = takeString(b); err != nil {
			return nil, err
		}
		ids = append(ids, identity{blob, string(comment)})
	}
	if len(b) != 0 {
		return nil, errMalformed
	}
	return ids, nil
}

// encodeIdentities leaves out keys that would not fit in one message, which
// clients would reject whole. It returns how many it included.
func encodeIdentities(ids []identity) ([]byte, int) {
	b, n := []byte{msgListAnswer, 0, 0, 0, 0}, 0
	for _, id := range ids {
		if n == maxKeys || len(b)+8+len(id.blob)+len(id.comment) > maxMessage {
			break
		}
		b = appendString(b, id.blob)
		b = appendString(b, []byte(id.comment))
		n++
	}
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b, n
}

func isExtension(msg []byte, name string) bool {
	if msg[0] != msgExtension {
		return false
	}
	got, _, err := takeString(msg[1:])
	return err == nil && string(got) == name
}
