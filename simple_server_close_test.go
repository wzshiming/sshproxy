package sshproxy

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
)

// Close ends the connections served, not only the listener.
func TestSimpleServerCloseEndsConnections(t *testing.T) {
	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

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
