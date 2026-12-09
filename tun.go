package sshproxy

import (
	"context"
	"net"

	"github.com/wzshiming/sshd/tun"
	"golang.org/x/crypto/ssh"
)

// TunNetworkPointToPoint and TunNetworkEthernet are the networks
// DialContext opens a tunnel for: the "tun@openssh.com" channel, the tunnel
// forwarding of "ssh -w". TunNetworkPointToPoint is its point-to-point
// tunnel of IP packets, TunNetworkEthernet the Ethernet tunnel of
// "ssh -o Tunnel=ethernet". They are tun.NetworkPointToPoint and
// tun.NetworkEthernet of sshd, as are the other Tun names here those of
// that package.
//
// The address is the unit of the tunnel device the remote host attaches the
// tunnel to, "5" for tun5 or tap5, or TunAddressAny for one of its choosing.
//
// Each Read of the connection returns one IP packet, or one Ethernet frame,
// the remote device sent, and each Write takes one for it to receive, of at
// most TunMaxPacket or TunMaxFrame bytes. Read returns io.ErrShortBuffer,
// dropping the packet, when the buffer is smaller than the packet.
// Deadlines are not supported. No local device is opened: the caller copies
// the packets to and from one of its own.
//
// The remote host refusing the tunnel is reported as an
// *ssh.OpenChannelError. An Ethernet tunnel fails with ErrTunModeUnsupported
// where the tun package of sshd cannot tell the messages of a channel apart,
// which depends on the version of golang.org/x/crypto: see that package.
//
// A server is asked for the same network and address: its ProxyDial opens
// the device the tunnel forwards to, see tun.DeviceConn.
const (
	TunNetworkPointToPoint = tun.NetworkPointToPoint
	TunNetworkEthernet     = tun.NetworkEthernet
)

// TunAddressAny is the address that lets the remote host choose the unit of
// its tunnel device.
const TunAddressAny = tun.AddressAny

// TunMaxPacket is the largest IP packet a tunnel carries, and TunMaxFrame
// the largest Ethernet frame.
const (
	TunMaxPacket = tun.MaxPacket
	TunMaxFrame  = tun.MaxFrame
)

// ErrTunModeUnsupported reports an Ethernet tunnel that cannot be carried,
// see TunNetworkEthernet.
var ErrTunModeUnsupported = tun.ErrModeUnsupported

// tunMode returns the mode of the tunnel a network asks for, and false for
// a network that is a connection the remote host dials.
func tunMode(network string) (mode uint32, ok bool) {
	switch network {
	case TunNetworkPointToPoint:
		return tun.ModePointToPoint, true
	case TunNetworkEthernet:
		return tun.ModeEthernet, true
	}
	return 0, false
}

// dialTun opens a tunnel of mode to the unit through cli, see TunNetworkPointToPoint.
func (d *Dialer) dialTun(ctx context.Context, cli *ssh.Client, mode, unit uint32) (net.Conn, error) {
	type opened struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	done := make(chan opened, 1)
	go func() {
		msg := tun.ChannelOpenMsg{Mode: mode, Unit: unit}
		ch, reqs, err := cli.OpenChannel(tun.ChannelType, ssh.Marshal(&msg))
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

	conn, err := tun.NewConn(o.ch, mode, tun.FormatAddress(unit))
	if err != nil {
		o.ch.Close()
		return nil, err
	}
	return conn, nil
}
