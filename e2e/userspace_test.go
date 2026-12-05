package e2e

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/sshproxy"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// TestUserspace runs a network stack at each end of a tunnel between an
// sshproxy client and server, with no TUN device and no privileges:
//
//	netstack -> Dialer.Tun ==ssh==> SimpleServer.OpenTun -> stack.Serve -> echo
func TestUserspace(t *testing.T) {
	srv, st := newTunnelServer(t, "ssh://u:p@127.0.0.1:0")
	dial, err := sshproxy.NewDialer(srv.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	defer dial.Close()

	local4, local6 := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("fd00:6a77:7761::2")
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{local4, local6}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunDone := make(chan error, 1)
	go func() {
		tunDone <- dial.Tun(ctx, sshproxy.TunModePointToPoint, sshproxy.TunUnitAny, NewPacketConn(dev))
	}()

	for name, target := range map[string]netip.AddrPort{"tcp4": target4, "tcp6": target6} {
		t.Run(name+" echo", func(t *testing.T) {
			conn, err := tnet.DialContextTCPAddrPort(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertEcho(t, conn, "hello through the tunnel")
		})
		t.Run(name+" bulk", func(t *testing.T) {
			conn, err := tnet.DialContextTCPAddrPort(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertBulkEcho(t, conn)
		})
	}
	t.Run("tcp refused", func(t *testing.T) {
		dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
		defer dcancel()
		conn, err := tnet.DialContextTCPAddrPort(dctx, netip.AddrPortFrom(target4.Addr(), 9))
		if err == nil {
			conn.Close()
			t.Fatal("dialing a port the server rejects succeeded")
		}
		if dctx.Err() != nil {
			t.Fatalf("no reset came back through the tunnel: %v", err)
		}
	})
	t.Run("udp echo", func(t *testing.T) {
		conn, err := tnet.DialUDPAddrPort(netip.AddrPort{}, target4)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertEcho(t, conn, "a datagram")
	})
	for name, addrs := range map[string][2]netip.Addr{"ping4": {local4, target4.Addr()}, "ping6": {local6, target6.Addr()}} {
		t.Run(name, func(t *testing.T) {
			conn, err := tnet.DialPingAddr(addrs[0], addrs[1])
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			// An echo request, type 8 for IPv4 and 128 for IPv6, of sequence 1.
			request := []byte{8, 0, 0, 0, 0, 0, 0, 1, 'p', 'i', 'n', 'g'}
			if addrs[1].Is6() {
				request[0] = 128
			}
			if _, err := conn.Write(request); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 64)
			n, err := conn.Read(reply)
			if err != nil {
				t.Fatal(err)
			}
			if n != len(request) || string(reply[8:n]) != "ping" {
				t.Fatalf("reply = % x, want an echo of the request's payload", reply[:n])
			}
		})
	}

	if got := st.opened(); got != 1 {
		t.Errorf("the server opened %d tunnels, want 1", got)
	}
	cancel()
	select {
	case err := <-tunDone:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Tun = %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Tun did not return as its context was canceled")
	}
	st.waitEnded(t)
}
