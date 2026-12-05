//go:build linux || darwin

package e2e

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/wzshiming/sshproxy"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/routes"
)

// TestKernelTUN captures the traffic of this machine to the test targets in
// a kernel TUN device opened by github.com/wzshiming/tun and tunnels it to
// an sshproxy server:
//
//	net.Dial -> kernel TUN -> Dialer.Tun ==ssh==> SimpleServer.OpenTun -> stack.Serve -> echo
//
// It needs root, to create and configure the device; SSHPROXY_E2E_ROOT=1
// turns it on.
func TestKernelTUN(t *testing.T) {
	if os.Getenv("SSHPROXY_E2E_ROOT") != "1" {
		t.Skip("needs root; set SSHPROXY_E2E_ROOT=1 to run")
	}
	if os.Geteuid() != 0 {
		t.Fatal("SSHPROXY_E2E_ROOT=1 without running as root")
	}
	_, statErr := os.Stat("/proc/sys/net/ipv6")
	ipv6 := statErr == nil || os.IsPermission(statErr)

	srv, st := newTunnelServer(t, "ssh://u:p@127.0.0.1:0")
	dial, err := sshproxy.NewDialer(srv.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	defer dial.Close()

	// Everything but the test targets bypasses the device, so the traffic
	// of the machine, the connection to the server included, stays off it.
	cfg := tun.Config{
		Name:      "sshproxy",
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		MTU:       testMTU,
	}
	everything := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	targets := []netip.Prefix{netip.PrefixFrom(target4.Addr(), 32)}
	if ipv6 {
		cfg.Addresses = append(cfg.Addresses, netip.MustParsePrefix("fd00:6a77:7761::1/64"))
		everything = append(everything, netip.MustParsePrefix("::/0"))
		targets = append(targets, netip.PrefixFrom(target6.Addr(), 128))
	}
	cfg.Bypass = routes.Captured(everything, targets)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dev, err := tun.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("tun.Open: %v", err)
	}
	t.Logf("opened %s, warnings %q", dev.Interface, dev.Warnings)
	tunDone := make(chan error, 1)
	go func() {
		// Tun closes the device, which removes its interface and routes.
		tunDone <- dial.Tun(ctx, sshproxy.TunModePointToPoint, sshproxy.TunUnitAny, NewPacketConn(dev))
	}()

	var dialer net.Dialer
	for name, target := range map[string]netip.AddrPort{"tcp4": target4, "tcp6": target6} {
		t.Run(name+" echo", func(t *testing.T) {
			if target.Addr().Is6() && !ipv6 {
				t.Skip("the kernel has no IPv6")
			}
			conn, err := dialer.DialContext(ctx, "tcp", target.String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertEcho(t, conn, "hello through the tunnel")
		})
		t.Run(name+" bulk", func(t *testing.T) {
			if target.Addr().Is6() && !ipv6 {
				t.Skip("the kernel has no IPv6")
			}
			conn, err := dialer.DialContext(ctx, "tcp", target.String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertBulkEcho(t, conn)
		})
	}
	t.Run("udp echo", func(t *testing.T) {
		conn, err := dialer.DialContext(ctx, "udp", target4.String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertEcho(t, conn, "a datagram")
	})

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
	if _, err := net.InterfaceByName(dev.Interface); err == nil {
		t.Errorf("%s is still there after the tunnel ended", dev.Interface)
	}
}
