package sshproxy

import (
	"context"
	"io"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

const (
	// TunModePointToPoint forwards layer 3 packets, as "ssh -w" does.
	TunModePointToPoint = sshd.TunModePointToPoint
	// TunUnitAny lets the remote host choose the unit of its tunnel device.
	TunUnitAny = sshd.TunUnitAny
	// TunMaxPacket is the largest packet a tunnel carries.
	TunMaxPacket = sshd.TunMaxPacket
)

// ErrTunModeUnsupported reports a tunnel mode other than TunModePointToPoint.
var ErrTunModeUnsupported = sshd.ErrTunModeUnsupported

// TunDialContext opens a "tun@openssh.com" channel, the tunnel forwarding of
// "ssh -w": the remote host attaches the channel to tunnel device unit, or to
// one of its choosing for TunUnitAny. mode must be TunModePointToPoint.
//
// Each Read of the returned connection returns one IP packet the remote
// device sent and each Write takes one for it to receive, of at most
// TunMaxPacket bytes. Read returns io.ErrShortBuffer, dropping the packet,
// when the buffer is smaller than the packet. No local device is opened: the
// caller copies the packets to and from one of its own, or uses Tun.
//
// The remote host refusing the tunnel is reported as an *ssh.OpenChannelError.
func (d *Dialer) TunDialContext(ctx context.Context, mode, unit uint32) (io.ReadWriteCloser, error) {
	if mode != TunModePointToPoint {
		return nil, ErrTunModeUnsupported
	}
	cli, err := d.SSHClient(ctx)
	if err != nil {
		return nil, err
	}

	type opened struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	done := make(chan opened, 1)
	go func() {
		ch, reqs, err := cli.OpenChannel(sshd.TunChannelType, ssh.Marshal(&sshd.TunChannelOpenMsg{Mode: mode, Unit: unit}))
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

	conn, err := sshd.NewTunConn(o.ch, mode)
	if err != nil {
		o.ch.Close()
		return nil, err
	}
	return &tunRelease{ReadWriteCloser: conn, release: d.acquire(cli)}, nil
}

// tunRelease runs release as the tunnel is closed.
type tunRelease struct {
	io.ReadWriteCloser
	release func()
}

func (w *tunRelease) Close() error {
	w.release()
	return w.ReadWriteCloser.Close()
}

// Tun opens a tunnel as TunDialContext does and copies packets between it and
// dev until either ends or ctx is done, then closes both. dev is closed as
// well when the tunnel cannot be opened.
//
// Each Read of dev must return one IP packet and each Write take one, as a
// TUN device opened without packet information does.
func (d *Dialer) Tun(ctx context.Context, mode, unit uint32, dev io.ReadWriteCloser) error {
	conn, err := d.TunDialContext(ctx, mode, unit)
	if err != nil {
		dev.Close()
		return err
	}
	return sshd.Tunnel(ctx, conn, dev, make([]byte, TunMaxPacket), make([]byte, TunMaxPacket))
}
