package sshproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
)

func startSimpleServer(t *testing.T, addr string) *SimpleServer {
	t.Helper()
	s, err := NewSimpleServer(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A client that connects and never authenticates is let go.
func TestSimpleServerHandshakeTimeout(t *testing.T) {
	s := startSimpleServer(t, "ssh://u:p@127.0.0.1:0?handshake_timeout=200ms")
	conn, err := net.Dial("tcp", s.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	// Its version line arrives, then the connection is closed.
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("the connection was not closed: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("closed after %v, want about 200ms", d)
	}
}

func TestSimpleServerDefaultHandshakeTimeout(t *testing.T) {
	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if s.HandshakeTimeout != defaultHandshakeTimeout {
		t.Fatalf("HandshakeTimeout = %v, want %v", s.HandshakeTimeout, defaultHandshakeTimeout)
	}
	s, err = NewSimpleServer("ssh://u:p@127.0.0.1:0?handshake_timeout=0")
	if err != nil {
		t.Fatal(err)
	}
	if s.HandshakeTimeout != 0 {
		t.Fatalf("HandshakeTimeout = %v, want none", s.HandshakeTimeout)
	}
}

// Close ends the connections served, not only the listener.
func TestSimpleServerCloseEndsConnections(t *testing.T) {
	s := startSimpleServer(t, "ssh://u:p@127.0.0.1:0")
	dial, err := NewDialer(s.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	defer dial.Close()
	cli, err := dial.SSHClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cli.Wait() }()

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection outlived Close")
	}
	if _, err := net.Dial("tcp", s.Address); err == nil {
		t.Fatal("the server still accepts connections")
	}
}

// Run returns once its context is done, having closed the server.
func TestSimpleServerRunEndsWithContext(t *testing.T) {
	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func() { ran <- s.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-ran:
		if !errors.Is(err, sshd.ErrServerClosed) {
			t.Fatalf("Run = %v, want %v", err, sshd.ErrServerClosed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return once its context was done")
	}
}

// A value that cannot be read is an error, not the default: an authenticate
// mistyped would otherwise leave the server open.
func TestSimpleServerInvalidQuery(t *testing.T) {
	for _, query := range []string{
		"authenticate=yes please",
		"handshake_timeout=soon",
		"handshake_timeout=-1s",
		"home_dir=/tmp&permissions_file_name=p.json&permissions_file_update_period=often",
	} {
		_, err := NewSimpleServer("ssh://:0?" + strings.ReplaceAll(query, " ", "%20"))
		if err == nil {
			t.Errorf("%s: no error", query)
		}
	}
}

func TestSimpleServerAuthenticate(t *testing.T) {
	for _, tt := range []struct {
		query string
		open  bool
	}{
		{"", true},
		{"authenticate=false", true},
		{"authenticate=true", false},
		{"authenticate=1", false},
	} {
		s, err := NewSimpleServer("ssh://:0?" + tt.query)
		if err != nil {
			t.Fatalf("%q: %v", tt.query, err)
		}
		if s.ServerConfig.NoClientAuth != tt.open {
			t.Errorf("%q: NoClientAuth = %v, want %v", tt.query, s.ServerConfig.NoClientAuth, tt.open)
		}
	}
}

// A wrong user or password is refused.
func TestSimpleServerPassword(t *testing.T) {
	s := startSimpleServer(t, "ssh://u:p@127.0.0.1:0")
	for _, tt := range []struct {
		userinfo string
		ok       bool
	}{
		{"u:p", true},
		{"u:q", false},
		{"v:p", false},
		{"u:", false},
		{"u:pp", false},
	} {
		dial, err := NewDialer("ssh://" + tt.userinfo + "@" + s.Address)
		if err != nil {
			t.Fatal(err)
		}
		_, err = dial.SSHClient(context.Background())
		dial.Close()
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok %v", tt.userinfo, err, tt.ok)
		}
	}
}
