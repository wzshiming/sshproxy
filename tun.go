package sshproxy

import (
	"context"
	"io"
	"net"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

// TunNetwork is the network DialContext opens a tunnel for: the
// "tun@openssh.com" channel, the layer 3 tunnel forwarding of "ssh -w".
//
// The address is the unit of the tunnel device the remote host attaches the
// tunnel to, "5" for tun5, or TunAddressAny for one of its choosing.
//
// Each Read of the connection returns one IP packet the remote device sent
// and each Write takes one for it to receive, of at most TunMaxPacket bytes.
// Read returns io.ErrShortBuffer, dropping the packet, when the buffer is
// smaller than the packet. Deadlines are not supported. No local device is
// opened: the caller copies the packets to and from one of its own, or uses
// Tun.
//
// The remote host refusing the tunnel is reported as an *ssh.OpenChannelError.
//
// A server is asked for the same network and address: its ProxyDial opens
// the device the tunnel forwards to, see sshd.TunDeviceConn.
const TunNetwork = sshd.TunNetwork

// TunAddressAny is the address that lets the remote host choose the unit of
// its tunnel device.
const TunAddressAny = sshd.TunAddressAny

// TunMaxPacket is the largest packet a tunnel carries.
const TunMaxPacket = sshd.TunMaxPacket

// ErrTunModeUnsupported reports the network "tap", the layer 2 tunnel of
// "ssh -o Tunnel=ethernet", which is not supported.
var ErrTunModeUnsupported = sshd.ErrTunModeUnsupported

// isTunNetwork reports whether network asks for a tunnel rather than for a
// connection the remote host dials.
func isTunNetwork(network string) bool {
	return network == TunNetwork || network == "tap"
}

// tunUnit returns the unit a tunnel network and address ask for.
func tunUnit(network, address string) (uint32, error) {
	if network != TunNetwork {
		return 0, ErrTunModeUnsupported
	}
	return sshd.ParseTunAddress(address)
}

// dialTun opens a tunnel to the unit through cli, see TunNetwork.
func (d *Dialer) dialTun(ctx context.Context, cli *ssh.Client, unit uint32) (net.Conn, error) {
	type opened struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	done := make(chan opened, 1)
	go func() {
		msg := sshd.TunChannelOpenMsg{Mode: sshd.TunModePointToPoint, Unit: unit}
		ch, reqs, err := cli.OpenChannel(sshd.TunChannelType, ssh.Marshal(&msg))
		done <- opened{ch, reqs, err}
	}()
	var o opened
	select {
	case <-ctx.Done():
		// The channel may still open, with nobody left to use it.
		go func() {
			if o := <-done; o.err == nil {
				go ssh.DiscardRequests(o.reqs)
				o.ch.Close()
			}
		}()
		return nil, ctx.Err()
	case o = <-done:
	}
	if o.err != nil {
		return nil, o.err
	}
	go ssh.DiscardRequests(o.reqs)

	conn, err := sshd.NewTunConn(o.ch, sshd.TunModePointToPoint, sshd.FormatTunAddress(unit))
	if err != nil {
		o.ch.Close()
		return nil, err
	}
	return conn, nil
}

// Tun opens a tunnel as DialContext does for TunNetwork and address, and
// copies packets between it and dev until either ends or ctx is done, then
// closes both. dev is closed as well when the tunnel cannot be opened.
//
// Each Read of dev must return one IP packet and each Write take one, as a
// TUN device opened without packet information does.
func (d *Dialer) Tun(ctx context.Context, address string, dev io.ReadWriteCloser) error {
	conn, err := d.DialContext(ctx, TunNetwork, address)
	if err != nil {
		dev.Close()
		return err
	}
	return sshd.Tunnel(ctx, conn, dev, make([]byte, TunMaxPacket), make([]byte, TunMaxPacket))
}
