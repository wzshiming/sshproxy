package e2e

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshd/tun"
	"github.com/wzshiming/sshproxy"
	"golang.org/x/crypto/ssh"
)

// The tunnels of these tests carry packets made and checked here, byte by
// byte, so that no network stack is needed at either end: an ICMP echo for
// a point-to-point tunnel, and ARP and an ICMP echo in Ethernet frames for
// an Ethernet tunnel. Where a kernel is at the other end, its answers prove
// that the packets crossed the tunnel whole.

// checksum is the Internet checksum of b.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// echoRequest returns an IPv4 packet with an ICMP echo request from src to
// dst, of the identifier and sequence number seq, carrying payload.
func echoRequest(src, dst netip.Addr, seq uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64 // TTL
	p[9] = 1  // ICMP
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	icmp := p[20:]
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:], 0x5e2e)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	return p
}

// echoReply returns the IPv4 packet that answers the ICMP echo request p,
// and nil for any other packet.
func echoReply(p []byte) []byte {
	if len(p) < 28 || p[0] != 0x45 || p[9] != 1 || p[20] != 8 || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return nil
	}
	r := bytes.Clone(p)
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	r[10], r[11] = 0, 0
	binary.BigEndian.PutUint16(r[10:], checksum(r[:20]))
	icmp := r[20:]
	icmp[0], icmp[2], icmp[3] = 0, 0, 0
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	return r
}

// isEchoReply reports whether p is an IPv4 packet with an intact ICMP echo
// reply from src of the sequence number seq, carrying payload.
func isEchoReply(p []byte, src netip.Addr, seq uint16, payload []byte) bool {
	return len(p) == 28+len(payload) && p[0] == 0x45 && p[9] == 1 &&
		checksum(p[:20]) == 0 && bytes.Equal(p[12:16], src.AsSlice()) &&
		p[20] == 0 && checksum(p[20:]) == 0 &&
		binary.BigEndian.Uint16(p[26:]) == seq && bytes.Equal(p[28:], payload)
}

var broadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// frame returns an Ethernet frame from src to dst of the EtherType typ.
func frame(dst, src [6]byte, typ uint16, payload []byte) []byte {
	f := make([]byte, 14, 14+len(payload))
	copy(f, dst[:])
	copy(f[6:], src[:])
	binary.BigEndian.PutUint16(f[12:], typ)
	return append(f, payload...)
}

// arp returns an Ethernet frame with an ARP message for IPv4: a request,
// op 1, from sender for the hardware address of targetIP, or a reply, op 2,
// from sender to target.
func arp(op uint16, senderMAC [6]byte, senderIP netip.Addr, targetMAC [6]byte, targetIP netip.Addr) []byte {
	dst := targetMAC
	if op == 1 {
		dst, targetMAC = broadcast, [6]byte{}
	}
	m := []byte{0, 1, 0x08, 0, 6, 4, byte(op >> 8), byte(op)}
	m = append(m, senderMAC[:]...)
	m = append(m, senderIP.AsSlice()...)
	m = append(m, targetMAC[:]...)
	m = append(m, targetIP.AsSlice()...)
	return frame(dst, senderMAC, 0x0806, m)
}

// parseARP returns the ARP message of the frame f, and false for a frame
// without one.
func parseARP(f []byte) (op uint16, senderMAC [6]byte, senderIP netip.Addr, targetIP netip.Addr, ok bool) {
	if len(f) < 42 || binary.BigEndian.Uint16(f[12:]) != 0x0806 || binary.BigEndian.Uint16(f[16:]) != 0x0800 {
		return 0, senderMAC, senderIP, targetIP, false
	}
	return binary.BigEndian.Uint16(f[20:]), [6]byte(f[22:28]), netip.AddrFrom4([4]byte(f[28:32])), netip.AddrFrom4([4]byte(f[38:42])), true
}

// responder is a tunnel device that answers ICMP echo requests to any IPv4
// address and, as the device of an Ethernet tunnel with the hardware
// address mac, ARP requests for any address too.
type responder struct {
	ethernet bool
	mac      [6]byte

	out       chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newResponder(ethernet bool) *responder {
	return &responder{
		ethernet: ethernet,
		mac:      [6]byte{0x02, 0x5e, 0x2e, 0, 0, 1},
		out:      make(chan []byte, 1024),
		closed:   make(chan struct{}),
	}
}

func (r *responder) Read(p []byte) (int, error) {
	select {
	case b := <-r.out:
		if len(p) < len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, b), nil
	case <-r.closed:
		return 0, io.EOF
	}
}

func (r *responder) Write(p []byte) (int, error) {
	select {
	case <-r.closed:
		return 0, net.ErrClosed
	default:
	}
	if answer := r.answer(p); answer != nil {
		select {
		case r.out <- answer:
		default: // A device drops what it has no room for.
		}
	}
	return len(p), nil
}

func (r *responder) answer(p []byte) []byte {
	if !r.ethernet {
		return echoReply(p)
	}
	if op, senderMAC, senderIP, targetIP, ok := parseARP(p); ok {
		if op != 1 || senderIP == targetIP {
			return nil
		}
		return arp(2, r.mac, targetIP, senderMAC, senderIP)
	}
	if len(p) < 14 || binary.BigEndian.Uint16(p[12:]) != 0x0800 {
		return nil
	}
	reply := echoReply(p[14:])
	if reply == nil {
		return nil
	}
	return frame([6]byte(p[6:12]), r.mac, 0x0800, reply)
}

func (r *responder) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

// tunnelServer is a ProxyDial that opens a responder for each tunnel, and
// sends what it was asked for to asked.
type tunnelServer struct {
	asked chan string
}

func newTunnelServer() *tunnelServer {
	return &tunnelServer{asked: make(chan string, 16)}
}

func (s *tunnelServer) ProxyDial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != tun.NetworkPointToPoint && network != tun.NetworkEthernet {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	}
	s.asked <- network + " " + address
	return tun.DeviceConn(newResponder(network == tun.NetworkEthernet), network, address), nil
}

// wantAsked fails t unless the next tunnel the server was asked for is want.
func (s *tunnelServer) wantAsked(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-s.asked:
		if got != want {
			t.Fatalf("the server was asked for the device %q, want %q", got, want)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the server was not asked for the device %q", want)
	}
}

// await reads packets from conn until match accepts one, answering with
// what answer returns, if not nil, for each of the others.
func await(t *testing.T, conn io.ReadWriter, what string, match func([]byte) bool, answer func([]byte) []byte) []byte {
	t.Helper()
	type result struct {
		p   []byte
		err error
	}
	done := make(chan result, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, sshproxy.TunMaxFrame)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				done <- result{err: err}
				return
			}
			p := bytes.Clone(buf[:n])
			if match(p) {
				done <- result{p: p}
				return
			}
			if answer != nil {
				if a := answer(p); a != nil {
					conn.Write(a)
				}
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("waiting for %s: %v", what, r.err)
		}
		return r.p
	case <-time.After(30 * time.Second):
		t.Fatalf("no %s arrived", what)
		return nil
	}
}

// pingThrough sends an ICMP echo request from src to dst over the
// point-to-point tunnel conn and expects its reply.
func pingThrough(t *testing.T, conn io.ReadWriter, src, dst netip.Addr, seq uint16, payload []byte) {
	t.Helper()
	if _, err := conn.Write(echoRequest(src, dst, seq, payload)); err != nil {
		t.Fatal(err)
	}
	await(t, conn, "echo reply from "+dst.String(), func(p []byte) bool {
		return isEchoReply(p, dst, seq, payload)
	}, nil)
}

// loopbackTunnel opens tunnels from an sshproxy client to an sshproxy
// server whose devices answer what they are sent:
//
//	Dialer ==ssh==> SimpleServer -> responder
func loopbackTunnel(t *testing.T) {
	devices := newTunnelServer()
	srv := startServerWith(t, "ssh://u:p@127.0.0.1:0", func(srv *sshproxy.SimpleServer) {
		srv.ProxyDial = devices.ProxyDial
	})
	dial := newDialer(t, srv.ProxyURL())
	ctx := context.Background()
	local, remote := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("192.0.2.1")

	t.Run("point-to-point", func(t *testing.T) {
		conn, err := dial.DialContext(ctx, sshproxy.TunNetworkPointToPoint, sshproxy.TunAddressAny)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		devices.wantAsked(t, "tun any")
		pingThrough(t, conn, local, remote, 1, []byte("ping"))

		// Sent before any reply is read, the replies queue up in the
		// channel, and are still read one by one.
		const count = 300
		for seq := range uint16(count) {
			if _, err := conn.Write(echoRequest(local, remote, seq, bytes.Repeat([]byte{byte(seq)}, int(seq)*4))); err != nil {
				t.Fatal(err)
			}
		}
		buf := make([]byte, sshproxy.TunMaxPacket)
		for seq := range uint16(count) {
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if !isEchoReply(buf[:n], remote, seq, bytes.Repeat([]byte{byte(seq)}, int(seq)*4)) {
				t.Fatalf("reply %d is not the echo reply of request %d: % x", seq, seq, buf[:min(n, 64)])
			}
		}
	})

	t.Run("ethernet", func(t *testing.T) {
		conn, err := dial.DialContext(ctx, sshproxy.TunNetworkEthernet, "3")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		devices.wantAsked(t, "tap 3")
		mac := [6]byte{0x02, 0, 0, 0, 0, 2}
		var remoteMAC [6]byte
		if _, err := conn.Write(arp(1, mac, local, [6]byte{}, remote)); err != nil {
			t.Fatal(err)
		}
		await(t, conn, "ARP reply", func(f []byte) bool {
			op, sender, senderIP, _, ok := parseARP(f)
			remoteMAC = sender
			return ok && op == 2 && senderIP == remote
		}, nil)
		if _, err := conn.Write(frame(remoteMAC, mac, 0x0800, echoRequest(local, remote, 7, []byte("ping")))); err != nil {
			t.Fatal(err)
		}
		await(t, conn, "echo reply", func(f []byte) bool {
			return len(f) > 14 && [6]byte(f[0:6]) == mac && isEchoReply(f[14:], remote, 7, []byte("ping"))
		}, nil)
	})

	t.Run("refused", func(t *testing.T) {
		// A server without a ProxyDial has nothing to open a device with.
		plain := newDialer(t, startServer(t, "ssh://u:p@127.0.0.1:0").ProxyURL())
		for _, network := range []string{sshproxy.TunNetworkPointToPoint, sshproxy.TunNetworkEthernet} {
			_, err := plain.DialContext(ctx, network, sshproxy.TunAddressAny)
			var openErr *ssh.OpenChannelError
			if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
				t.Errorf("%s: err = %v, want the channel prohibited", network, err)
			}
		}
	})
}

// openSSHServerTunnel opens tunnels from an sshproxy client to OpenSSH's
// sshd, which attaches them to devices of its container, whose kernel
// answers:
//
//	Dialer ==ssh==> sshd -> tun5, tap7 -> the kernel of the container
func openSSHServerTunnel(t *testing.T, o *openSSH, dial *sshproxy.Dialer) {
	ctx := context.Background()
	local, remote := netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("10.99.0.1")

	t.Run("point-to-point", func(t *testing.T) {
		const unit = 5
		conn, err := dial.DialContext(ctx, sshproxy.TunNetworkPointToPoint, strconv.Itoa(unit))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		o.exec(t, fmt.Sprintf("ip addr add %s peer %s dev tun%d && ip link set tun%d up", remote, local, unit, unit))
		pingThrough(t, conn, local, remote, 1, []byte("ping"))
		pingThrough(t, conn, local, remote, 2, bytes.Repeat([]byte("large"), 1400/5))

		conn.Close()
		waitFor(t, fmt.Sprintf("tun%d to go as its tunnel is closed", unit), func() bool {
			_, err := o.try(fmt.Sprintf("ip link show tun%d", unit))
			return err != nil
		})
	})

	t.Run("ethernet", func(t *testing.T) {
		const unit = 7
		conn, err := dial.DialContext(ctx, sshproxy.TunNetworkEthernet, strconv.Itoa(unit))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		local, remote := netip.MustParseAddr("10.97.0.2"), netip.MustParseAddr("10.97.0.1")
		o.exec(t, fmt.Sprintf("ip addr add %s/24 dev tap%d && ip link set tap%d up", remote, unit, unit))
		mac := [6]byte{0x02, 0, 0, 0, 0, 2}
		// The kernel may ask for the address of this end too.
		answerARP := func(f []byte) []byte {
			if op, sender, senderIP, targetIP, ok := parseARP(f); ok && op == 1 && targetIP == local {
				return arp(2, mac, local, sender, senderIP)
			}
			return nil
		}

		if _, err := conn.Write(arp(1, mac, local, [6]byte{}, remote)); err != nil {
			t.Fatal(err)
		}
		var remoteMAC [6]byte
		await(t, conn, "ARP reply from the kernel", func(f []byte) bool {
			op, sender, senderIP, _, ok := parseARP(f)
			remoteMAC = sender
			return ok && op == 2 && senderIP == remote
		}, answerARP)
		if want := o.exec(t, fmt.Sprintf("cat /sys/class/net/tap%d/address", unit)); net.HardwareAddr(remoteMAC[:]).String() != want {
			t.Fatalf("the ARP reply names %s, want the address %s of tap%d", net.HardwareAddr(remoteMAC[:]), want, unit)
		}
		if _, err := conn.Write(frame(remoteMAC, mac, 0x0800, echoRequest(local, remote, 1, []byte("ping")))); err != nil {
			t.Fatal(err)
		}
		await(t, conn, "echo reply from the kernel", func(f []byte) bool {
			return len(f) > 14 && [6]byte(f[0:6]) == mac && isEchoReply(f[14:], remote, 1, []byte("ping"))
		}, answerARP)
	})
}

// openSSHClientTunnel runs OpenSSH's ssh -w in the container against an
// sshproxy server, whose devices answer the pings of the container:
//
//	ping -> tun6, tap8 -> ssh -w ==ssh==> SimpleServer -> responder
func openSSHClientTunnel(t *testing.T, o *openSSH, authorized []byte) {
	devices := newTunnelServer()
	srv := startServerWith(t, sshURL(nil, "0.0.0.0:0", "authorized_data", data(authorized)), func(srv *sshproxy.SimpleServer) {
		srv.ProxyDial = devices.ProxyDial
	})

	for _, test := range []struct {
		name, network, options, setup string
		unit                          int
	}{
		{"point-to-point", "tun", "", "ip addr add 10.98.0.2 peer 10.98.0.9 dev tun6", 6},
		{"ethernet", "tap", "-o Tunnel=ethernet", "ip addr add 10.96.0.2/24 dev tap8", 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			o.serve(t, "sh", "-c", o.ssh(srv, fmt.Sprintf("-N -o ExitOnForwardFailure=yes %s -w %d:any", test.options, test.unit)))
			t.Cleanup(func() { o.try(fmt.Sprintf("pkill -f -- '-w %d:any'", test.unit)) })
			devices.wantAsked(t, test.network+" any")
			waitFor(t, fmt.Sprintf("%s%d in the container", test.network, test.unit), func() bool {
				_, err := o.try(fmt.Sprintf("ip link show %s%d", test.network, test.unit))
				return err == nil
			})
			o.exec(t, fmt.Sprintf("%s && ip link set %s%d up", test.setup, test.network, test.unit))
			peer := "10.98.0.9"
			if test.network == "tap" {
				peer = "10.96.0.9"
			}
			if out, err := o.try("ping -c 3 -W 10 " + peer); err != nil {
				t.Fatalf("ping through the tunnel: %v\n%s", err, out)
			}
		})
	}
}
