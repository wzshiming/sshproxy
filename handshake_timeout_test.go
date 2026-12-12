package sshproxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// A client that connects and never authenticates is let go.
func TestSimpleServerHandshakeTimeout(t *testing.T) {
	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0?handshake_timeout=200ms")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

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

func TestSimpleServerInvalidHandshakeTimeout(t *testing.T) {
	for _, value := range []string{"soon", "-1s"} {
		if _, err := NewSimpleServer("ssh://:0?handshake_timeout=" + value); err == nil {
			t.Errorf("handshake_timeout=%s: no error", value)
		}
	}
}
