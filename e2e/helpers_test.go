package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshproxy"
	"github.com/wzshiming/tun/flow"
	"github.com/wzshiming/tun/stack"
	"github.com/wzshiming/tun/stack/icmp"

	_ "github.com/wzshiming/sshd/tun"
)

const (
	testMTU = 1400
	// bulkSize is enough to fill the channel window many times over.
	bulkSize = 8 << 20
)

// TEST-NET-1 and a documentation prefix: targets that exist nowhere, so an
// echo from them proves the flow went through the tunnel to the server.
var (
	target4 = netip.MustParseAddrPort("192.0.2.1:8080")
	target6 = netip.MustParseAddrPort("[2001:db8::1]:8080")
)

// serveEcho returns the address of a local TCP server that echoes each
// connection until the client stops writing.
func serveEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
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
	}()
	return ln.Addr().String()
}

// serverStack is the server's end of the tunnels: each tunnel a client opens
// is terminated in a network stack of its own, whose TCP flows to port 8080
// are relayed to echo, whose UDP flows are echoed and whose pings answered.
type serverStack struct {
	echo string

	mu      sync.Mutex
	tunnels int
	ended   chan struct{}
}

func newServerStack(t *testing.T) *serverStack {
	return &serverStack{echo: serveEcho(t), ended: make(chan struct{}, 16)}
}

// ProxyDial is the sshd.Server.ProxyDial of the stack: a tunnel gets a
// network stack, anything else is dialed from this machine.
func (s *serverStack) ProxyDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != sshproxy.TunNetwork {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	}
	s.mu.Lock()
	s.tunnels++
	s.mu.Unlock()
	tunnel, link := Pipe()
	go func() {
		// Serve returns once the tunnel is closed, which closes the link.
		stack.Serve(context.Background(), NewDevice(link, testMTU), flow.HandlerFunc(s.serveFlow), stack.Options{MTU: testMTU})
		s.ended <- struct{}{}
	}()
	return sshd.TunDeviceConn(tunnel, address), nil
}

func (s *serverStack) opened() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnels
}

func (s *serverStack) waitEnded(t *testing.T) {
	t.Helper()
	select {
	case <-s.ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the server's stack kept serving after its tunnel was closed")
	}
}

func (s *serverStack) serveFlow(ctx context.Context, f flow.Flow) {
	switch f.Network() {
	case "icmp":
		icmp.Echo{}.ServeFlow(ctx, f)
	case "udp":
		conn, err := f.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 65535)
		for {
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
		}
	case "tcp":
		if f.Target().Port() != 8080 {
			f.Reject()
			return
		}
		upstream, err := net.Dial("tcp", s.echo)
		if err != nil {
			f.Reject()
			return
		}
		defer upstream.Close()
		conn, err := f.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		done := make(chan struct{})
		go func() {
			io.Copy(upstream, conn)
			upstream.(*net.TCPConn).CloseWrite()
			close(done)
		}()
		io.Copy(conn, upstream)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		<-done
	}
}

// newTunnelServer starts an sshproxy server whose tunnels end in a
// serverStack, listening on address.
func newTunnelServer(t *testing.T, address string) (*sshproxy.SimpleServer, *serverStack) {
	t.Helper()
	srv, err := sshproxy.NewSimpleServer(address)
	if err != nil {
		t.Fatal(err)
	}
	st := newServerStack(t)
	srv.ProxyDial = st.ProxyDial
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv, st
}

// assertEcho sends message over conn and expects it back.
func assertEcho(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte(message)); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, len(message))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != message {
		t.Fatalf("echo = %q, want %q", reply, message)
	}
}

// assertBulkEcho sends bulkSize random bytes over conn, stops writing, and
// expects exactly those bytes back.
func assertBulkEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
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
