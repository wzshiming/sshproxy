package sshproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd/tun"
	"golang.org/x/crypto/ssh"
)

// memDevice is a tunnel device in memory: the test feeds the packets it
// sends and receives the packets written to it.
type memDevice struct {
	send   chan []byte
	recv   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemDevice() *memDevice {
	return &memDevice{send: make(chan []byte), recv: make(chan []byte, 1024), closed: make(chan struct{})}
}

func (d *memDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.send:
		return copy(p, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *memDevice) Write(p []byte) (int, error) {
	select {
	case d.recv <- bytes.Clone(p):
		return len(p), nil
	case <-d.closed:
		return 0, io.ErrClosedPipe
	}
}

func (d *memDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func (d *memDevice) receive(t *testing.T) []byte {
	t.Helper()
	select {
	case p := <-d.recv:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("the device received no packet")
		return nil
	}
}

func (d *memDevice) waitClosed(t *testing.T, which string) {
	t.Helper()
	select {
	case <-d.closed:
	case <-time.After(10 * time.Second):
		t.Fatalf("the %s device was not closed", which)
	}
}

func tunIPv4Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	for i := 20; i < size; i++ {
		p[i] = byte(i + size)
	}
	return p
}

func tunIPv6Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(size-40))
	for i := 40; i < size; i++ {
		p[i] = byte(i + size)
	}
	return p
}

// newTunDialer returns a Dialer of a server whose tunnels end in the device
// open returns for the unit asked for; a nil open leaves the server without
// a ProxyDial, and so without tunnels.
func newTunDialer(t *testing.T, open func(ctx context.Context, unit string) (io.ReadWriteCloser, error)) *Dialer {
	t.Helper()
	s, err := NewSimpleServer("ssh://u:p@:0")
	if err != nil {
		t.Fatal(err)
	}
	if open != nil {
		s.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != TunNetwork {
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, address)
			}
			dev, err := open(ctx, address)
			if err != nil {
				return nil, err
			}
			return tun.DeviceConn(dev, address), nil
		}
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	dial, err := NewDialer(s.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dial.Close() })
	return dial
}

func TestDialContextTun(t *testing.T) {
	remote := newMemDevice()
	units := make(chan string, 1)
	dial := newTunDialer(t, func(ctx context.Context, unit string) (io.ReadWriteCloser, error) {
		units <- unit
		return remote, nil
	})

	conn, err := dial.DialContext(context.Background(), TunNetwork, TunAddressAny)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-units; got != TunAddressAny {
		t.Fatalf("the server was asked for the unit %q, want any", got)
	}
	assertPoolLoads(t, dial, "with the tunnel open", 1)
	if got := conn.RemoteAddr(); got.Network() != "tun" || got.String() != "any" {
		t.Errorf("RemoteAddr = %s %s, want tun any", got.Network(), got)
	}
	if err := conn.SetDeadline(time.Now()); err == nil {
		t.Error("SetDeadline succeeded on a tunnel")
	}

	buf := make([]byte, TunMaxPacket)
	for name, pkt := range map[string][]byte{
		"ipv4":    tunIPv4Packet(1500),
		"ipv6":    tunIPv6Packet(1280),
		"largest": tunIPv4Packet(TunMaxPacket),
	} {
		t.Run(name, func(t *testing.T) {
			if n, err := conn.Write(pkt); err != nil || n != len(pkt) {
				t.Fatalf("Write = %d, %v", n, err)
			}
			if got := remote.receive(t); !bytes.Equal(got, pkt) {
				t.Fatalf("the remote device received %d bytes, want the %d byte packet", len(got), len(pkt))
			}
			remote.send <- pkt
			n, err := conn.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], pkt) {
				t.Fatalf("Read = %d bytes, %v, want the %d byte packet", n, err, len(pkt))
			}
		})
	}

	t.Run("many packets stay apart", func(t *testing.T) {
		var want [][]byte
		for i := range 500 {
			if i%2 == 0 {
				want = append(want, tunIPv4Packet(20+i*3))
			} else {
				want = append(want, tunIPv6Packet(40+i*3))
			}
		}
		// Sent before any is read, so that they queue up in the channel.
		for _, pkt := range want {
			remote.send <- pkt
		}
		for i, pkt := range want {
			n, err := conn.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], pkt) {
				t.Fatalf("packet %d: Read = %d bytes, %v, want %d bytes", i, n, err, len(pkt))
			}
		}
	})

	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	assertPoolLoads(t, dial, "with the tunnel closed", 0)
	remote.waitClosed(t, "remote")
}

func TestDialTun(t *testing.T) {
	remote := newMemDevice()
	units := make(chan string, 1)
	dial := newTunDialer(t, func(ctx context.Context, unit string) (io.ReadWriteCloser, error) {
		units <- unit
		return remote, nil
	})
	conn, err := dial.Dial(TunNetwork, "5")
	if err != nil {
		t.Fatal(err)
	}
	if got := <-units; got != "5" {
		t.Fatalf("the server was asked for the unit %q, want 5", got)
	}
	assertPoolLoads(t, dial, "with the tunnel open", 1)
	pkt := tunIPv4Packet(100)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	if got := remote.receive(t); !bytes.Equal(got, pkt) {
		t.Fatalf("the remote device received %d bytes, want the packet", len(got))
	}
	conn.Close()
	assertPoolLoads(t, dial, "with the tunnel closed", 0)
}

func TestDialContextTunRefused(t *testing.T) {
	t.Run("server without a device", func(t *testing.T) {
		dial := newTunDialer(t, nil)
		_, err := dial.DialContext(context.Background(), TunNetwork, TunAddressAny)
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("err = %v, want an OpenChannelError with reason Prohibited", err)
		}
		assertPoolLoads(t, dial, "after the refusal", 0)
	})
	t.Run("device fails to open", func(t *testing.T) {
		dial := newTunDialer(t, func(context.Context, string) (io.ReadWriteCloser, error) {
			return nil, errors.New("no device left")
		})
		_, err := dial.DialContext(context.Background(), TunNetwork, "3")
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.ConnectionFailed || openErr.Message != "no device left" {
			t.Fatalf("err = %v, want an OpenChannelError carrying the server's error", err)
		}
	})
	t.Run("ethernet", func(t *testing.T) {
		dial := newTunDialer(t, nil)
		_, err := dial.DialContext(context.Background(), "tap", TunAddressAny)
		if !errors.Is(err, ErrTunModeUnsupported) {
			t.Fatalf("DialContext: err = %v, want ErrTunModeUnsupported", err)
		}
		if _, err := dial.Dial("tap", TunAddressAny); !errors.Is(err, ErrTunModeUnsupported) {
			t.Fatalf("Dial: err = %v, want ErrTunModeUnsupported", err)
		}
		for _, unit := range []string{"", "tun0", "-1", "2147483647", "4294967296"} {
			var addrErr *net.AddrError
			if _, err := dial.DialContext(context.Background(), TunNetwork, unit); !errors.As(err, &addrErr) {
				t.Fatalf("unit %q: err = %v, want a net.AddrError", unit, err)
			}
		}
		if got := poolLoads(dial); len(got) != 0 {
			t.Fatalf("a tunnel that cannot be asked for dialed the server: pool = %v", got)
		}
	})
}

func TestDialContextTunCanceled(t *testing.T) {
	release := make(chan struct{})
	remote := newMemDevice()
	dial := newTunDialer(t, func(ctx context.Context, unit string) (io.ReadWriteCloser, error) {
		<-release
		return remote, nil
	})
	// Dial the client first, so that only the channel is left to wait for.
	if _, err := dial.SSHClient(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := dial.DialContext(ctx, TunNetwork, TunAddressAny)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
	// The channel that opens late is closed, which closes the device.
	close(release)
	remote.waitClosed(t, "remote")
	assertPoolLoads(t, dial, "after the canceled dial", 0)
}

func TestTun(t *testing.T) {
	remote := newMemDevice()
	dial := newTunDialer(t, func(context.Context, string) (io.ReadWriteCloser, error) {
		return remote, nil
	})
	local := newMemDevice()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- dial.Tun(ctx, TunAddressAny, local) }()

	out, back := tunIPv4Packet(1400), tunIPv6Packet(1400)
	local.send <- out
	if got := remote.receive(t); !bytes.Equal(got, out) {
		t.Fatalf("the remote device received %d bytes, want the packet the local one sent", len(got))
	}
	remote.send <- back
	if got := local.receive(t); !bytes.Equal(got, back) {
		t.Fatalf("the local device received %d bytes, want the packet the remote one sent", len(got))
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Tun = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Tun did not return as its context was canceled")
	}
	local.waitClosed(t, "local")
	remote.waitClosed(t, "remote")
	assertPoolLoads(t, dial, "after Tun returned", 0)
}

func TestTunRefusedClosesDevice(t *testing.T) {
	dial := newTunDialer(t, nil)
	local := newMemDevice()
	err := dial.Tun(context.Background(), TunAddressAny, local)
	var openErr *ssh.OpenChannelError
	if !errors.As(err, &openErr) {
		t.Fatalf("Tun = %v, want an OpenChannelError", err)
	}
	local.waitClosed(t, "local")
}
