package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/wzshiming/sshd/directstreamlocal"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/session"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	_ "github.com/wzshiming/sshd/tcpforward"
	"github.com/wzshiming/sshproxy"
	"golang.org/x/crypto/ssh"
)

// bulkSize is enough to fill the channel window many times over.
const bulkSize = 8 << 20

// The known issues of the server of sshproxy, which are those of the version
// of github.com/wzshiming/sshd it is on. Each goes with the version that has
// the fix of https://github.com/wzshiming/sshd/pull/10.
const (
	issueHalfClose      = "sshd ends a tunnel as one of its directions ends, and with it what the other still carried"
	issueForwardAddress = "sshd names 0.0.0.0 as the address of every forward, which a client that asked for another does not know"
	issueForwardEnd     = "sshd keeps listening for a forward after the connection that asked for it ended, or after it refused a channel"
	issueIPv6           = "sshd leaves the brackets off an IPv6 address that it dials or listens on"
	issueCommandEnd     = "sshd waits for the input of a command that has exited"
)

// knownIssue skips a test of behavior that is known to be broken, for the
// reason given. SSHPROXY_E2E_KNOWN_ISSUES=1 runs these tests all the same,
// to see whether they still fail.
func knownIssue(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("SSHPROXY_E2E_KNOWN_ISSUES") != "1" {
		t.Skip("known issue: " + reason)
	}
}

// serveEcho returns the address of a local TCP server that echoes each
// connection until the client stops writing.
func serveEcho(t *testing.T) string {
	t.Helper()
	return serveEchoOn(t, "tcp", "127.0.0.1:0")
}

// serveEchoOn is serveEcho for a network and an address to listen on.
func serveEchoOn(t *testing.T, network, address string) string {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go echoAll(ln)
	return ln.Addr().String()
}

// echoAll echoes each connection of ln until its client stops writing.
func echoAll(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			io.Copy(conn, conn)
		}()
	}
}

// hasIPv6 reports whether this machine has an IPv6 loopback to listen on.
func hasIPv6() bool {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// socketDir returns a directory for Unix sockets, whose paths must be short.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// limit bounds the time the caller spends on conn: by a deadline where conn
// has them, by closing it otherwise, as the connections of SSH channels have
// none. The returned function lifts the limit.
func limit(conn net.Conn, d time.Duration) (stop func()) {
	if err := conn.SetDeadline(time.Now().Add(d)); err == nil {
		return func() { conn.SetDeadline(time.Time{}) }
	}
	timer := time.AfterFunc(d, func() { conn.Close() })
	return func() { timer.Stop() }
}

// echo sends message over conn and expects it back.
func echo(conn net.Conn, message string) error {
	defer limit(conn, 30*time.Second)()
	if _, err := conn.Write([]byte(message)); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	reply := make([]byte, len(message))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if string(reply) != message {
		return fmt.Errorf("echo = %q, want %q", reply, message)
	}
	return nil
}

// assertEcho sends message over conn and expects it back.
func assertEcho(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	if err := echo(conn, message); err != nil {
		t.Fatal(err)
	}
}

// assertStreamEcho sends bulkSize random bytes over conn and expects exactly
// those bytes back, with both directions of conn left open.
func assertStreamEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	defer limit(conn, 2*time.Minute)()
	data := make([]byte, bulkSize)
	rand.Read(data)
	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		werr <- err
	}()
	got := make([]byte, len(data))
	if n, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read after %d bytes: %v", n, err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("the echo of %d bytes differs from them", len(data))
	}
}

// assertBulkEcho sends bulkSize random bytes over conn, stops writing, and
// expects exactly those bytes back.
func assertBulkEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	defer limit(conn, 2*time.Minute)()
	data := make([]byte, bulkSize)
	rand.Read(data)
	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		if err == nil {
			err = conn.(interface{ CloseWrite() error }).CloseWrite()
		}
		werr <- err
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read after %d bytes: %v", len(got), err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if len(got) != len(data) || sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("echo of %d bytes came back as %d bytes, equal = %v", len(data), len(got), bytes.Equal(got, data))
	}
}

// waitFor polls cond until it holds, and fails the test once that took more
// than 30 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// key is a key pair, in the forms that the URLs of sshproxy and the files of
// OpenSSH take.
type key struct {
	signer ssh.Signer
	// private is the PEM of an identity or of a host key.
	private []byte
	// authorized is the public key as a line of authorized_keys, which is
	// also how a known_hosts line ends.
	authorized []byte
}

func newKey(t *testing.T) key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return marshalKey(t, priv)
}

func newRSAKey(t *testing.T) key {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return marshalKey(t, priv)
}

func marshalKey(t *testing.T, priv any) key {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return key{
		signer:     signer,
		private:    pem.EncodeToMemory(block),
		authorized: ssh.MarshalAuthorizedKey(signer.PublicKey()),
	}
}

// data encodes content for a *_data parameter of a URL.
func data(content []byte) string {
	return base64.StdEncoding.EncodeToString(content)
}

// sshURL returns the URL of an sshproxy server or of a client of one: user
// may be nil, and query holds its parameters as names followed by a value.
func sshURL(user *url.Userinfo, host string, query ...string) string {
	values := url.Values{}
	for i := 0; i+1 < len(query); i += 2 {
		values.Add(query[i], query[i+1])
	}
	u := url.URL{Scheme: "ssh", User: user, Host: host, RawQuery: values.Encode()}
	return u.String()
}

// testLogger logs what a server reports with the test, while it runs.
type testLogger struct {
	t    *testing.T
	mu   sync.Mutex
	done bool
}

func (l *testLogger) Println(v ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.done {
		l.t.Log(append([]interface{}{"server:"}, v...)...)
	}
}

// countListener counts the connections it accepts.
type countListener struct {
	net.Listener
	accepted atomic.Int64
}

func (l *countListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// accepted returns the number of connections that clients made to a server
// of startServer.
func accepted(srv *sshproxy.SimpleServer) int64 {
	return srv.Listener.(*countListener).accepted.Load()
}

// startServer starts the sshproxy server of the URL addr.
func startServer(t *testing.T, addr string) *sshproxy.SimpleServer {
	t.Helper()
	srv, err := sshproxy.NewSimpleServer(addr)
	if err != nil {
		t.Fatal(err)
	}
	logger := &testLogger{t: t}
	srv.Logger = logger
	ln, err := net.Listen(srv.Network, srv.Address)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = &countListener{Listener: ln}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		logger.mu.Lock()
		logger.done = true
		logger.mu.Unlock()
	})
	return srv
}

// newDialer returns the sshproxy client of the URL addr.
func newDialer(t *testing.T, addr string) *sshproxy.Dialer {
	t.Helper()
	dial, err := sshproxy.NewDialer(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dial.Close() })
	return dial
}

// login connects and authenticates a client of the URL addr to its server.
func login(t *testing.T, addr string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := newDialer(t, addr).SSHClient(ctx)
	return err
}
