package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshproxy"
	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// The tests of this file need docker, and containers that may create TUN
// devices; SSHPROXY_E2E_DOCKER=1 turns them on. They build the image of
// ./openssh unless SSHPROXY_E2E_OPENSSH_IMAGE names one to use instead.

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := dockerRun(args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func dockerRun(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// openSSH is a container running OpenSSH's sshd, with its client at hand.
type openSSH struct {
	id string
	// addr is where the host reaches the container's sshd.
	addr   string
	signer ssh.Signer
	// ipv6 reports whether the kernel the container runs on has IPv6.
	ipv6 bool
}

// exec runs a shell command in the container.
func (o *openSSH) exec(t *testing.T, command string) string {
	t.Helper()
	return docker(t, "exec", o.id, "sh", "-c", command)
}

func (o *openSSH) clientConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(o.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         30 * time.Second,
	}
}

func startOpenSSH(t *testing.T) *openSSH {
	t.Helper()
	if os.Getenv("SSHPROXY_E2E_DOCKER") != "1" {
		t.Skip("needs docker; set SSHPROXY_E2E_DOCKER=1 to run")
	}
	image := os.Getenv("SSHPROXY_E2E_OPENSSH_IMAGE")
	if image == "" {
		image = "sshproxy-e2e-openssh"
		docker(t, "build", "-q", "-t", image, "openssh")
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	o := &openSSH{signer: signer}
	args := []string{"run", "-d",
		"--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
		"--add-host", "host.docker.internal:host-gateway",
		"-p", "127.0.0.1::22",
		"-e", "AUTHORIZED_KEY=" + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		// Docker turns IPv6 off in a container whose network has none.
		o.ipv6 = true
		args = append(args, "--sysctl", "net.ipv6.conf.all.disable_ipv6=0")
	}
	o.id = docker(t, append(args, image)...)
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := dockerRun("logs", o.id)
			t.Logf("sshd of the container:\n%s", logs)
		}
		dockerRun("rm", "-f", o.id)
	})
	o.addr = docker(t, "port", o.id, "22/tcp")

	// sshd takes a moment to generate its host keys and listen.
	deadline := time.Now().Add(time.Minute)
	for {
		cli, err := ssh.Dial("tcp", o.addr, o.clientConfig())
		if err == nil {
			cli.Close()
			return o
		}
		if time.Now().After(deadline) {
			t.Fatalf("the container's sshd at %s did not come up: %v", o.addr, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestOpenSSHServer tunnels from an sshproxy client to OpenSSH's sshd, which
// attaches the tunnel to a kernel TUN device of its container:
//
//	netstack -> Dialer.DialContext ==ssh==> sshd -> tun5 -> the container
func TestOpenSSHServer(t *testing.T) {
	o := startOpenSSH(t)
	dial, err := sshproxy.NewDialerWithConfig(o.addr, o.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer dial.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const unit = 5
	tunnel, err := dial.DialContext(ctx, sshproxy.TunNetwork, strconv.Itoa(unit))
	if err != nil {
		t.Fatal(err)
	}
	remote4, remote6 := netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("fd00:6a77:99::1")
	local4, local6 := netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("fd00:6a77:99::2")
	o.exec(t, fmt.Sprintf("ip addr add %s peer %s dev tun%d && ip link set tun%d mtu %d up", remote4, local4, unit, unit, testMTU))
	if o.ipv6 {
		o.exec(t, fmt.Sprintf("ip -6 addr add %s/64 dev tun%d nodad", remote6, unit))
	}
	skipWithoutIPv6 := func(t *testing.T, addr netip.Addr) {
		if addr.Is6() && !o.ipv6 {
			t.Skip("the kernel has no IPv6")
		}
	}

	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{local4, local6}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	go sshd.Tunnel(ctx, tunnel, NewPacketConn(dev), make([]byte, sshproxy.TunMaxPacket), make([]byte, sshproxy.TunMaxPacket))

	// The container's own sshd is the service reached through the tunnel.
	for name, addr := range map[string]netip.Addr{"ipv4": remote4, "ipv6": remote6} {
		t.Run(name+" banner", func(t *testing.T) {
			skipWithoutIPv6(t, addr)
			conn, err := tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr, 22))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			banner, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil || !strings.HasPrefix(banner, "SSH-2.0-OpenSSH") {
				t.Fatalf("banner = %q, %v, want one of OpenSSH", banner, err)
			}
		})
		t.Run(name+" bulk", func(t *testing.T) {
			skipWithoutIPv6(t, addr)
			conn, err := tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr, 22))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Minute))
			// An SSH session inside the tunnel, whose cat echoes the data.
			c, chans, reqs, err := ssh.NewClientConn(conn, addr.String(), o.clientConfig())
			if err != nil {
				t.Fatal(err)
			}
			inner := ssh.NewClient(c, chans, reqs)
			defer inner.Close()
			sess, err := inner.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, bulkSize)
			rand.Read(data)
			sess.Stdin = bytes.NewReader(data)
			got, err := sess.Output("cat")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("cat of %d bytes through the tunnel returned %d bytes that differ", len(data), len(got))
			}
		})
	}
	for name, addrs := range map[string][2]netip.Addr{"ping4": {local4, remote4}, "ping6": {local6, remote6}} {
		t.Run(name, func(t *testing.T) {
			skipWithoutIPv6(t, addrs[1])
			conn, err := tnet.DialPingAddr(addrs[0], addrs[1])
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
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

	t.Run("closing the tunnel removes the device", func(t *testing.T) {
		tunnel.Close()
		deadline := time.Now().Add(30 * time.Second)
		for {
			if _, err := dockerRun("exec", o.id, "ip", "link", "show", fmt.Sprintf("tun%d", unit)); err != nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("tun%d is still there", unit)
			}
			time.Sleep(200 * time.Millisecond)
		}
	})

	t.Run("ethernet is refused before dialing", func(t *testing.T) {
		if _, err := dial.DialContext(ctx, "tap", strconv.Itoa(unit)); !errors.Is(err, sshproxy.ErrTunModeUnsupported) {
			t.Fatalf("err = %v, want ErrTunModeUnsupported", err)
		}
	})
}

// TestOpenSSHClient tunnels from OpenSSH's "ssh -w" in a container to an
// sshproxy server on the host, which ends the tunnel in a network stack:
//
//	the container -> tun6 -> ssh -w ==ssh==> SimpleServer.ProxyDial -> stack.Serve -> echo
func TestOpenSSHClient(t *testing.T) {
	o := startOpenSSH(t)
	o.exec(t, "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519")
	authorized := o.exec(t, "cat /root/.ssh/id_ed25519.pub")

	// Listening on every address, for the container to reach the host.
	srv, st := newTunnelServer(t, "ssh://0.0.0.0:0?authorized_data="+url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(authorized))))
	_, port, err := net.SplitHostPort(srv.Address)
	if err != nil {
		t.Fatal(err)
	}
	ssh := "ssh -i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" +
		" -o ExitOnForwardFailure=yes -o ConnectTimeout=30 -p " + port

	t.Run("point-to-point", func(t *testing.T) {
		const unit = 6
		docker(t, "exec", "-d", o.id, "sh", "-c", fmt.Sprintf("%s -E /tmp/ssh.log -N -w %d:any u@host.docker.internal", ssh, unit))
		t.Cleanup(func() {
			if t.Failed() {
				log, _ := dockerRun("exec", o.id, "cat", "/tmp/ssh.log")
				t.Logf("ssh of the container:\n%s", log)
			}
		})
		deadline := time.Now().Add(time.Minute)
		for st.opened() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the server saw no tunnel from ssh -w")
			}
			time.Sleep(200 * time.Millisecond)
		}
		o.exec(t, fmt.Sprintf("ip addr add 10.98.0.2/30 dev tun%d && ip link set tun%d mtu %d up && ip route add %s/32 dev tun%d",
			unit, unit, testMTU, target4.Addr(), unit))

		if got := o.exec(t, fmt.Sprintf("echo hello | nc -N -w 30 %s %d", target4.Addr(), target4.Port())); got != "hello" {
			t.Fatalf("echo through the tunnel = %q, want hello", got)
		}
		sums := strings.Fields(o.exec(t, fmt.Sprintf(
			"head -c %d /dev/urandom > /tmp/blob && sha256sum < /tmp/blob && nc -N -w 120 %s %d < /tmp/blob | sha256sum",
			bulkSize, target4.Addr(), target4.Port())))
		if len(sums) != 4 || sums[0] != sums[2] {
			t.Fatalf("checksums of %d bytes sent and echoed differ: %q", bulkSize, sums)
		}
		o.exec(t, fmt.Sprintf("ping -c 3 -W 10 %s", target4.Addr()))

		o.exec(t, "pkill -x ssh")
		st.waitEnded(t)
	})

	t.Run("ethernet is refused", func(t *testing.T) {
		before := st.opened()
		out, err := dockerRun("exec", o.id, "sh", "-c", ssh+" -N -o Tunnel=ethernet -w 7:any u@host.docker.internal")
		if err == nil {
			t.Fatalf("ssh with an ethernet tunnel succeeded:\n%s", out)
		}
		if !strings.Contains(out, "tunnel mode not supported") {
			t.Fatalf("ssh failed for another reason than the tunnel mode:\n%s", out)
		}
		if got := st.opened(); got != before {
			t.Fatalf("the server opened a device for an ethernet tunnel")
		}
	})
}
