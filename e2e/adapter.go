// Package e2e tests the tunnel forwarding of sshproxy against network
// stacks, kernel TUN devices and OpenSSH.
//
// The adapters of this file join the two shapes a TUN device comes in: the
// io.ReadWriteCloser of one IP packet per call that sshproxy and sshd take,
// and the batching Device of golang.zx2c4.com/wireguard/tun that
// github.com/wzshiming/tun opens and serves.
package e2e

import (
	"errors"
	"io"
	"os"
	"sync"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// headroom is kept in front of each packet handed to a Device, enough for
// the virtio-net header of Linux TUN offloads.
const headroom = 16

// NewPacketConn returns dev as a connection of one IP packet per Read and
// Write, the device sshproxy.Dialer.Tun and sshd.Server.OpenTun take.
func NewPacketConn(dev wgtun.Device) io.ReadWriteCloser {
	c := &packetConn{dev: dev, bufs: make([][]byte, dev.BatchSize())}
	for i := range c.bufs {
		c.bufs[i] = make([]byte, headroom+65535)
	}
	c.sizes = make([]int, len(c.bufs))
	return c
}

type packetConn struct {
	dev wgtun.Device

	rmu   sync.Mutex
	bufs  [][]byte
	sizes []int
	// The packets of the last batch read are bufs[next:read].
	next, read int

	wmu  sync.Mutex
	wbuf []byte
}

func (c *packetConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for c.next == c.read {
		n, err := c.dev.Read(c.bufs, c.sizes, headroom)
		// ErrTooManySegments comes with the segments that fit.
		if err != nil && !(n > 0 && errors.Is(err, wgtun.ErrTooManySegments)) {
			return 0, err
		}
		c.next, c.read = 0, n
	}
	pkt := c.bufs[c.next][headroom : headroom+c.sizes[c.next]]
	c.next++
	if len(p) < len(pkt) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, pkt), nil
}

func (c *packetConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wbuf == nil {
		c.wbuf = make([]byte, headroom, headroom+65535)
	}
	c.wbuf = append(c.wbuf[:headroom], p...)
	if _, err := c.dev.Write([][]byte{c.wbuf}, headroom); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) Close() error { return c.dev.Close() }

// NewDevice returns a connection of one IP packet per Read and Write, such
// as the tunnel sshproxy.Dialer.TunDialContext opens, as a Device of the
// given MTU for stack.Serve or any other user of a wireguard TUN.
func NewDevice(conn io.ReadWriteCloser, mtu int) wgtun.Device {
	d := &device{conn: conn, mtu: mtu, events: make(chan wgtun.Event, 1)}
	d.events <- wgtun.EventUp
	return d
}

type device struct {
	conn   io.ReadWriteCloser
	mtu    int
	events chan wgtun.Event
	once   sync.Once
}

func (d *device) File() *os.File { return nil }

func (d *device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.conn.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (d *device) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		if _, err := d.conn.Write(buf[offset:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (d *device) MTU() (int, error)          { return d.mtu, nil }
func (d *device) Name() (string, error)      { return "ssh", nil }
func (d *device) Events() <-chan wgtun.Event { return d.events }
func (d *device) BatchSize() int             { return 1 }

func (d *device) Close() error {
	d.once.Do(func() { close(d.events) })
	return d.conn.Close()
}

// Pipe returns the two ends of a link in memory: a packet written to one is
// read from the other. Closing either end ends both.
func Pipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	closed := make(chan struct{})
	var once sync.Once
	end := func() { once.Do(func() { close(closed) }) }
	return &pipeEnd{in: ba, out: ab, closed: closed, end: end}, &pipeEnd{in: ab, out: ba, closed: closed, end: end}
}

type pipeEnd struct {
	in     <-chan []byte
	out    chan<- []byte
	closed chan struct{}
	end    func()
}

func (p *pipeEnd) Read(b []byte) (int, error) {
	select {
	case pkt := <-p.in:
		if len(b) < len(pkt) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, pkt), nil
	case <-p.closed:
		return 0, io.EOF
	}
}

func (p *pipeEnd) Write(b []byte) (int, error) {
	pkt := append([]byte(nil), b...)
	select {
	case p.out <- pkt:
		return len(b), nil
	case <-p.closed:
		return 0, io.ErrClosedPipe
	}
}

func (p *pipeEnd) Close() error {
	p.end()
	return nil
}
