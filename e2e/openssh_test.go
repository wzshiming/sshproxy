package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/sshproxy"
	"github.com/wzshiming/sshproxy/permissions"
	"golang.org/x/crypto/ssh"
)

// The tests of this file need docker; SSHPROXY_E2E_DOCKER=1 turns them on.
// They build the image of ./openssh unless SSHPROXY_E2E_OPENSSH_IMAGE names
// one to use instead.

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
	addr string
	// root logs in with the key user, or with password.
	user     key
	password string
	// ipv6 reports whether the kernel the container runs on has IPv6.
	ipv6 bool
}

// exec runs a shell command in the container.
func (o *openSSH) exec(t *testing.T, command string) string {
	t.Helper()
	return docker(t, "exec", o.id, "sh", "-c", command)
}

// try is exec for a command that may fail.
func (o *openSSH) try(command string) (string, error) {
	return dockerRun("exec", o.id, "sh", "-c", command)
}

// serve leaves a command running in the container.
func (o *openSSH) serve(t *testing.T, args ...string) {
	t.Helper()
	docker(t, append([]string{"exec", "-d", o.id}, args...)...)
}

func (o *openSSH) clientConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(o.user.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         30 * time.Second,
	}
}

// url returns the URL of an sshproxy client of the container's sshd, that
// logs in with the key and has the parameters of query besides.
func (o *openSSH) url(query ...string) string {
	return sshURL(url.User("root"), o.addr, append([]string{"identity_data", data(o.user.private)}, query...)...)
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

	password := make([]byte, 8)
	rand.Read(password)
	o := &openSSH{user: newKey(t), password: hex.EncodeToString(password)}
	args := []string{"run", "-d",
		"--add-host", "host.docker.internal:host-gateway",
		"-p", "127.0.0.1::22",
		"-e", "AUTHORIZED_KEY=" + strings.TrimSpace(string(o.user.authorized)),
		"-e", "PASSWORD=" + o.password,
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

// echoPort is the port of the echo server of the container.
const echoPort = "7000"

// echoSocket is the socket of the echo server of the container.
const echoSocket = "/tmp/echo.sock"

// serveEcho starts the echo servers of the container: at echoPort of every
// address, and at echoSocket.
func (o *openSSH) serveEcho(t *testing.T) {
	t.Helper()
	listen := "TCP4-LISTEN:"
	if o.ipv6 {
		// Of both families.
		listen = "TCP6-LISTEN:"
	}
	// socat waits that long for the echo of a client that stopped writing.
	o.serve(t, "socat", "-t", "60", listen+echoPort+",fork,reuseaddr", "EXEC:cat")
	o.serve(t, "socat", "-t", "60", "UNIX-LISTEN:"+echoSocket+",fork", "EXEC:cat")
	waitFor(t, "the echo servers of the container", func() bool {
		_, err := o.try("nc -z 127.0.0.1 " + echoPort + " && test -S " + echoSocket)
		return err == nil
	})
}

// assertEcho sends a line from the container to an echo server and expects it
// back. address is how socat reaches the server.
func (o *openSSH) assertEcho(t *testing.T, address string) {
	t.Helper()
	// The line is read from the standard error of socat, for nothing else
	// to be in its place.
	got, err := o.try("timeout 30 socat -t 5 " + address + " SYSTEM:'echo hello; head -n 1 >&2'")
	if err != nil || got != "hello" {
		t.Fatalf("echo = %q, %v, want hello", got, err)
	}
}

// assertStreamEcho sends bulkSize random bytes from the container to an echo
// server and expects exactly those bytes back, with both directions left
// open. address is how socat reaches the server.
func (o *openSSH) assertStreamEcho(t *testing.T, address string) {
	t.Helper()
	sums := strings.Fields(o.exec(t, fmt.Sprintf(
		"head -c %d /dev/urandom > /tmp/blob && sha256sum < /tmp/blob && "+
			"timeout 120 socat -t 5 %s SYSTEM:'cat /tmp/blob & head -c %d | sha256sum >&2; wait'",
		bulkSize, address, bulkSize)))
	if len(sums) != 4 || sums[0] != sums[2] {
		t.Fatalf("checksums of %d bytes sent and echoed differ: %q", bulkSize, sums)
	}
}

// assertBulkEcho sends bulkSize random bytes from the container to an echo
// server, stops writing, and expects exactly those bytes back. command
// carries its standard input to the server and writes what comes back.
func (o *openSSH) assertBulkEcho(t *testing.T, command string) {
	t.Helper()
	sums := strings.Fields(o.exec(t, fmt.Sprintf(
		"head -c %d /dev/urandom > /tmp/blob && sha256sum < /tmp/blob && timeout 120 %s < /tmp/blob | sha256sum",
		bulkSize, command)))
	if len(sums) != 4 || sums[0] != sums[2] {
		t.Fatalf("checksums of %d bytes sent and echoed differ: %q", bulkSize, sums)
	}
}

// TestOpenSSHServer runs an sshproxy client against OpenSSH's sshd, with the
// echo servers in its container:
//
//	Dialer ==ssh==> sshd -> echo
func TestOpenSSHServer(t *testing.T) {
	o := startOpenSSH(t)
	o.serveEcho(t)
	dial := newDialer(t, o.url())
	ctx := context.Background()

	t.Run("auth", func(t *testing.T) {
		other := newKey(t)
		for _, test := range []struct {
			name string
			addr string
			ok   bool
		}{
			{"identity_data", o.url(), true},
			{"identity_file", sshURL(url.User("root"), o.addr, "identity_file", writeFile(t, filepath.Join(t.TempDir(), "id"), o.user.private)), true},
			{"another key", sshURL(url.User("root"), o.addr, "identity_data", data(other.private)), false},
			{"another key, then the key", sshURL(url.User("root"), o.addr, "identity_data", data(other.private), "identity_data", data(o.user.private)), true},
			{"password", sshURL(url.UserPassword("root", o.password), o.addr), true},
			{"another password", sshURL(url.UserPassword("root", "not "+o.password), o.addr), false},
			{"another password and the key", sshURL(url.UserPassword("root", "not "+o.password), o.addr, "identity_data", data(o.user.private)), true},
			{"nothing", sshURL(url.User("root"), o.addr), false},
		} {
			t.Run(test.name, func(t *testing.T) {
				err := login(t, test.addr)
				if test.ok && err != nil {
					t.Fatalf("login failed: %v", err)
				}
				if !test.ok && err == nil {
					t.Fatal("login succeeded")
				}
			})
		}
	})

	t.Run("host key", func(t *testing.T) {
		// sshd has a key of each type, and presents one of them.
		keys := strings.Split(o.exec(t, "cat /etc/ssh/ssh_host_*_key.pub"), "\n")
		if len(keys) < 2 {
			t.Fatalf("the host keys of the container are %q, want several", keys)
		}
		for _, line := range keys {
			t.Run(strings.Fields(line)[0], func(t *testing.T) {
				if err := login(t, o.url("hostkey_data", data([]byte(line)))); err != nil {
					t.Fatalf("a key of the server was refused: %v", err)
				}
			})
		}
		t.Run("every key", func(t *testing.T) {
			if err := login(t, o.url("hostkey_data", data([]byte(strings.Join(keys, "\n"))))); err != nil {
				t.Fatalf("the keys of the server were refused: %v", err)
			}
		})
		t.Run("another key", func(t *testing.T) {
			if err := login(t, o.url("hostkey_data", data(newKey(t).authorized))); err == nil {
				t.Fatal("a server with another key was accepted")
			}
		})
	})

	t.Run("dial", func(t *testing.T) {
		t.Run("tcp4", func(t *testing.T) { dialTests(t, dial, "tcp", "127.0.0.1:"+echoPort, "") })
		t.Run("tcp6", func(t *testing.T) {
			if !o.ipv6 {
				t.Skip("the kernel has no IPv6")
			}
			dialTests(t, dial, "tcp", "[::1]:"+echoPort, "")
		})
		t.Run("host name", func(t *testing.T) { dialTests(t, dial, "tcp", "localhost:"+echoPort, "") })
		t.Run("unix", func(t *testing.T) { dialTests(t, dial, "unix", echoSocket, "") })
		t.Run("without a context", func(t *testing.T) {
			conn, err := dial.Dial("tcp", "127.0.0.1:"+echoPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertEcho(t, conn, "hello without a context")
		})
		t.Run("refused", func(t *testing.T) {
			before, err := dial.SSHClient(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if conn, err := dial.DialContext(ctx, "tcp", "127.0.0.1:9"); err == nil {
				conn.Close()
				t.Fatal("dialing a port without a listener succeeded")
			}
			if conn, err := dial.DialContext(ctx, "unix", "/tmp/none.sock"); err == nil {
				conn.Close()
				t.Fatal("dialing a socket that does not exist succeeded")
			}
			if after, err := dial.SSHClient(ctx); err != nil || before != after {
				t.Errorf("a refused dial replaced the connection to the server: %v", err)
			}
		})
	})

	t.Run("listen", func(t *testing.T) {
		// A forward listens in the container, where this client reaches it
		// through the server again, and so does the nc of the container.
		addresses := []string{":0", "0.0.0.0:0", "127.0.0.1:0", "localhost:0", "127.0.0.1:7100"}
		if o.ipv6 {
			addresses = append(addresses, "[::1]:0")
		}
		for _, address := range addresses {
			t.Run("tcp "+address, func(t *testing.T) {
				ln, err := dial.Listen(ctx, "tcp", address)
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				_, port, err := net.SplitHostPort(ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				if port == "0" {
					t.Fatalf("the listener is at %s, without the port the server chose", ln.Addr())
				}
				host, nc := "127.0.0.1", "nc -N -w 30 127.0.0.1 "+port
				if strings.HasPrefix(address, "[") {
					host, nc = "::1", "nc -N -w 30 ::1 "+port
				}
				listenTests(t, ln, func() (net.Conn, error) {
					dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					return dial.DialContext(dctx, "tcp", net.JoinHostPort(host, port))
				}, "")
				// listenTests closed the listener.
				again, err := dial.Listen(ctx, "tcp", net.JoinHostPort(host, port))
				if err != nil {
					t.Fatalf("listening on the port of a closed listener: %v", err)
				}
				defer again.Close()
				go echoAll(again)
				if got := o.exec(t, "echo hello | "+nc); got != "hello" {
					t.Fatalf("echo to the nc of the container = %q, want hello", got)
				}
				o.assertBulkEcho(t, strings.Replace(nc, "-w 30", "-w 120", 1))
			})
		}
		t.Run("unix", func(t *testing.T) {
			const path = "/tmp/forward.sock"
			ln, err := dial.Listen(ctx, "unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			listenTests(t, ln, func() (net.Conn, error) {
				dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				return dial.DialContext(dctx, "unix", path)
			}, "")
			again, err := dial.Listen(ctx, "unix", path)
			if err != nil {
				t.Fatalf("listening on the path of a closed listener: %v", err)
			}
			defer again.Close()
			go echoAll(again)
			if got := o.exec(t, "echo hello | nc -N -w 30 -U "+path); got != "hello" {
				t.Fatalf("echo to the nc of the container = %q, want hello", got)
			}
			o.assertBulkEcho(t, "nc -N -w 120 -U "+path)
		})
		t.Run("after its client is gone", func(t *testing.T) {
			gone := newDialer(t, o.url())
			if _, err := gone.Listen(ctx, "tcp", "127.0.0.1:7200"); err != nil {
				t.Fatal(err)
			}
			gone.Close()
			waitFor(t, "the port of the listener to be free", func() bool {
				ln, err := dial.Listen(ctx, "tcp", "127.0.0.1:7200")
				if err != nil {
					return false
				}
				ln.Close()
				return true
			})
		})
	})

	t.Run("command", func(t *testing.T) {
		commandTests(t, newDialer(t, o.url()), func(commandLine string) bool {
			// pgrep does not find itself.
			_, err := dockerRun("exec", o.id, "pgrep", "-f", commandLine)
			return err == nil
		}, "")
	})

	t.Run("pool", func(t *testing.T) {
		dial := newDialer(t, o.url("connections", "3"))
		var dialed atomic.Int64
		dial.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
			dialed.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}
		for i := range 9 {
			conn, err := dial.DialContext(ctx, "tcp", "127.0.0.1:"+echoPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertEcho(t, conn, fmt.Sprintf("hello %d", i))
		}
		if got := dialed.Load(); got != 3 {
			t.Fatalf("the client made %d connections to the server, want 3", got)
		}
	})

	t.Run("proxy dial", func(t *testing.T) {
		// The sshd of the container once more, reached from itself.
		inner := newDialer(t, sshURL(url.UserPassword("root", o.password), "127.0.0.1:22"))
		inner.ProxyDial = dial.DialContext
		dialTests(t, inner, "tcp", "127.0.0.1:"+echoPort, "")
	})

	// Last, as it stops the container for a while.
	t.Run("keepalive", func(t *testing.T) {
		dial := newDialer(t, o.url("keepalive", "500ms"))
		before, err := dial.SSHClient(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Keepalives are answered while nothing else is sent.
		time.Sleep(3 * time.Second)
		if after, err := dial.SSHClient(ctx); err != nil || before != after {
			t.Fatalf("the connection to the server was replaced while it was idle: %v", err)
		}

		// A server that answers no more is given up on.
		docker(t, "pause", o.id)
		paused := true
		defer func() {
			if paused {
				dockerRun("unpause", o.id)
			}
		}()
		ended := make(chan struct{})
		go func() {
			before.Wait()
			close(ended)
		}()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Fatal("the connection to a server that stopped answering was kept")
		}
		docker(t, "unpause", o.id)
		paused = false

		conn, err := dial.DialContext(ctx, "tcp", "127.0.0.1:"+echoPort)
		if err != nil {
			t.Fatalf("dialing once the server answers again: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello again")
	})
}

// sshOptions come after those of a test, that they are the defaults of: the
// first value of an option is the one ssh takes.
const sshOptions = " -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" +
	" -o ConnectTimeout=30 -o LogLevel=ERROR -o User=u host.docker.internal"

// ssh returns the command line of the ssh of the container for the server
// srv on the host, with the options and arguments args.
func (o *openSSH) ssh(srv *sshproxy.SimpleServer, args string) string {
	_, port, _ := net.SplitHostPort(srv.Address)
	return "ssh -F none -p " + port + " " + args + sshOptions
}

// TestOpenSSHClient runs OpenSSH's ssh, in a container, against an sshproxy
// server on the host. What ssh forwards to the server ends at echo servers
// of the host, what the server forwards to ssh at those of the container:
//
//	the container -> ssh ==ssh==> SimpleServer -> echo
//	echo of the container <- ssh <==ssh== SimpleServer <- the host
func TestOpenSSHClient(t *testing.T) {
	o := startOpenSSH(t)
	o.serveEcho(t)
	// The key that the ssh of the container logs in with by default, and
	// another one.
	o.exec(t, "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/other")
	authorized := []byte(o.exec(t, "cat /root/.ssh/id_ed25519.pub"))

	hostEcho := serveEcho(t)
	_, hostEchoPort, err := net.SplitHostPort(hostEcho)
	if err != nil {
		t.Fatal(err)
	}
	sockets := socketDir(t)
	hostEchoSocket := serveEchoOn(t, "unix", filepath.Join(sockets, "echo.sock"))

	// login logs in to srv and opens a connection through it, which ends
	// at once.
	login := func(srv *sshproxy.SimpleServer, args string) (string, error) {
		return o.try(o.ssh(srv, args+" -W "+hostEcho))
	}
	expect := func(t *testing.T, srv *sshproxy.SimpleServer, args string, ok bool) {
		t.Helper()
		out, err := login(srv, args)
		if ok && err != nil {
			t.Fatalf("login failed: %v\n%s", err, out)
		}
		if !ok && err == nil {
			t.Fatal("login succeeded")
		}
	}

	t.Run("auth", func(t *testing.T) {
		// Listening on every address, for the container to reach the host.
		t.Run("authorized_data", func(t *testing.T) {
			srv := startServer(t, sshURL(nil, "0.0.0.0:0", "authorized_data", data(authorized)))
			t.Run("the key", func(t *testing.T) { expect(t, srv, "", true) })
			t.Run("another key", func(t *testing.T) { expect(t, srv, "-i /root/.ssh/other", false) })
			t.Run("a password", func(t *testing.T) {
				expect(t, srv, "-o PubkeyAuthentication=no -o BatchMode=yes", false)
			})
		})
		t.Run("password", func(t *testing.T) {
			srv := startServer(t, "ssh://u:p@0.0.0.0:0")
			password := func(password, args string) (string, error) {
				return o.try("sshpass -p " + password + " " + o.ssh(srv,
					args+" -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -W "+hostEcho))
			}
			if out, err := password("p", ""); err != nil {
				t.Errorf("login with the password failed: %v\n%s", err, out)
			}
			if _, err := password("x", ""); err == nil {
				t.Error("login with another password succeeded")
			}
			if _, err := password("p", "-l v"); err == nil {
				t.Error("login of another user succeeded")
			}
			t.Run("a key", func(t *testing.T) { expect(t, srv, "-o BatchMode=yes", false) })
		})
		t.Run("home_dir", func(t *testing.T) {
			home := t.TempDir()
			writeFile(t, filepath.Join(home, "u", ".ssh", "authorized_keys"), authorized)
			srv := startServer(t, sshURL(nil, "0.0.0.0:0", "home_dir", home))
			t.Run("the user", func(t *testing.T) { expect(t, srv, "", true) })
			t.Run("another user", func(t *testing.T) { expect(t, srv, "-l v", false) })
		})
		t.Run("none", func(t *testing.T) {
			srv := startServer(t, "ssh://0.0.0.0:0")
			expect(t, srv, "-o PubkeyAuthentication=no -o BatchMode=yes", true)
		})
	})

	t.Run("host key", func(t *testing.T) {
		host, rsaHost, other := newKey(t), newRSAKey(t), newKey(t)
		srv := startServer(t, sshURL(nil, "0.0.0.0:0", "authorized_data", data(authorized),
			"hostkey_data", data(host.private), "hostkey_data", data(rsaHost.private)))
		_, port, _ := net.SplitHostPort(srv.Address)
		for _, test := range []struct {
			name  string
			known []key
			ok    bool
		}{
			{"its ed25519 key", []key{host}, true},
			{"its rsa key", []key{rsaHost}, true},
			{"both of its keys", []key{host, rsaHost}, true},
			{"another key", []key{other}, false},
		} {
			t.Run(test.name, func(t *testing.T) {
				var lines []string
				for _, k := range test.known {
					lines = append(lines, "[host.docker.internal]:"+port+" "+strings.TrimSpace(string(k.authorized)))
				}
				o.exec(t, "printf '%s\\n' '"+strings.Join(lines, "' '")+"' > /tmp/known_hosts")
				expect(t, srv, "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/known_hosts", test.ok)
			})
		}
	})

	t.Run("forward", func(t *testing.T) {
		srv := startServer(t, sshURL(nil, "0.0.0.0:0", "authorized_data", data(authorized)))
		// One connection that the others ask for their forwards.
		const control = "-S /tmp/control "
		o.exec(t, o.ssh(srv, control+"-f -N -M -E /tmp/ssh.log -o ExitOnForwardFailure=yes"))
		t.Cleanup(func() {
			if t.Failed() {
				log, _ := o.try("cat /tmp/ssh.log")
				t.Logf("ssh of the container:\n%s", log)
			}
			o.try(o.ssh(srv, control+"-O exit"))
		})
		forward := func(t *testing.T, spec string) string {
			t.Helper()
			return o.exec(t, o.ssh(srv, control+"-O forward "+spec))
		}
		// cancel takes a forward as it was asked for, a port for the server
		// to choose included. ssh exits with success whatever comes of it,
		// and has something to say only when it failed.
		cancel := func(t *testing.T, spec string) {
			t.Helper()
			if out := o.exec(t, o.ssh(srv, control+"-O cancel "+spec)); out != "" {
				t.Fatalf("ssh -O cancel %s: %s", spec, out)
			}
		}
		// tests runs the tests of a path from the container to an echo
		// server of the host: address is how socat takes it, command what
		// carries its standard input along it.
		tests := func(t *testing.T, address, command string) {
			t.Helper()
			t.Run("echo", func(t *testing.T) { o.assertEcho(t, address) })
			t.Run("bulk", func(t *testing.T) { o.assertStreamEcho(t, address) })
			t.Run("half-close", func(t *testing.T) {
				knownIssue(t, issueHalfClose)
				o.assertBulkEcho(t, command)
			})
		}

		t.Run("stdio", func(t *testing.T) {
			command := o.ssh(srv, "-W "+hostEcho)
			tests(t, `'EXEC:"`+command+`"'`, command)
		})
		t.Run("local to an address", func(t *testing.T) {
			forward(t, "-L 127.0.0.1:7001:"+hostEcho)
			tests(t, "TCP:127.0.0.1:7001", "nc -N -w 120 127.0.0.1 7001")
		})
		t.Run("local to a host name", func(t *testing.T) {
			forward(t, "-L 127.0.0.1:7002:localhost:"+hostEchoPort)
			tests(t, "TCP:127.0.0.1:7002", "nc -N -w 120 127.0.0.1 7002")
		})
		t.Run("local to an IPv6 address", func(t *testing.T) {
			if !hasIPv6() {
				t.Skip("this machine has no IPv6")
			}
			knownIssue(t, issueIPv6)
			forward(t, "-L 127.0.0.1:7003:"+serveEchoOn(t, "tcp", "[::1]:0"))
			tests(t, "TCP:127.0.0.1:7003", "nc -N -w 120 127.0.0.1 7003")
		})
		t.Run("local to a socket", func(t *testing.T) {
			forward(t, "-L 127.0.0.1:7004:"+hostEchoSocket)
			tests(t, "TCP:127.0.0.1:7004", "nc -N -w 120 127.0.0.1 7004")
		})
		t.Run("local socket to a socket", func(t *testing.T) {
			forward(t, "-L /tmp/local.sock:"+hostEchoSocket)
			tests(t, "UNIX-CONNECT:/tmp/local.sock", "nc -N -w 120 -U /tmp/local.sock")
		})
		t.Run("local, canceled", func(t *testing.T) {
			forward(t, "-L 127.0.0.1:7005:"+hostEcho)
			o.assertEcho(t, "TCP:127.0.0.1:7005")
			cancel(t, "-L 127.0.0.1:7005:"+hostEcho)
			if _, err := o.try("nc -z 127.0.0.1 7005"); err == nil {
				t.Fatal("the canceled forward still listens")
			}
		})
		t.Run("dynamic", func(t *testing.T) {
			forward(t, "-D 127.0.0.1:1080")
			t.Run("socks5", func(t *testing.T) {
				tests(t, "SOCKS5-CONNECT:127.0.0.1:1080:127.0.0.1:"+hostEchoPort, "nc -N -w 120 -X 5 -x 127.0.0.1:1080 127.0.0.1 "+hostEchoPort)
			})
			t.Run("socks4a to a host name", func(t *testing.T) {
				tests(t, "SOCKS4A:127.0.0.1:localhost:"+hostEchoPort+",socksport=1080", "nc -N -w 120 -X 4 -x 127.0.0.1:1080 127.0.0.1 "+hostEchoPort)
			})
		})
		t.Run("refused", func(t *testing.T) {
			// A port that was just closed has no listener.
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			closed := ln.Addr().String()
			ln.Close()
			if out, err := o.try(o.ssh(srv, "-W "+closed)); err == nil {
				t.Fatalf("a connection to a port without a listener was opened: %s", out)
			}
			// The connection that asks for the forwards is still there.
			o.exec(t, o.ssh(srv, control+"-O check"))
		})

		// A remote forward listens on the host, and ends at the echo server
		// of the container. bind is the address ssh asks the server for.
		for _, bind := range []struct {
			name, address string
			issue         string
		}{
			{"remote on the default address", "", issueForwardAddress},
			{"remote on localhost", "localhost:", issueForwardAddress},
			{"remote on 127.0.0.1", "127.0.0.1:", issueForwardAddress},
			{"remote on 0.0.0.0", "0.0.0.0:", ""},
			{"remote on every address", "'*':", issueForwardAddress},
		} {
			t.Run(bind.name, func(t *testing.T) {
				if bind.issue != "" {
					knownIssue(t, bind.issue)
				}
				// ssh prints the port that the server chose.
				spec := "-R " + bind.address + "0:127.0.0.1:" + echoPort
				port, err := strconv.Atoi(forward(t, spec))
				if err != nil || port == 0 {
					t.Fatalf("the port of the forward: %v", err)
				}
				address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
				connect := func() (net.Conn, error) { return net.DialTimeout("tcp", address, 10*time.Second) }
				connTests(t, connect, issueHalfClose)
				t.Run("canceled", func(t *testing.T) {
					cancel(t, spec)
					waitFor(t, "the server to stop listening", func() bool {
						conn, err := connect()
						if err == nil {
							conn.Close()
						}
						return err != nil
					})
				})
			})
		}
		t.Run("remote socket", func(t *testing.T) {
			path := filepath.Join(sockets, "remote.sock")
			forward(t, "-R "+path+":127.0.0.1:"+echoPort)
			connect := func() (net.Conn, error) { return net.DialTimeout("unix", path, 10*time.Second) }
			connTests(t, connect, issueHalfClose)
			t.Run("canceled", func(t *testing.T) {
				cancel(t, "-R "+path+":127.0.0.1:"+echoPort)
				waitFor(t, "the server to stop listening", func() bool {
					conn, err := connect()
					if err == nil {
						conn.Close()
					}
					return err != nil
				})
			})
		})
		t.Run("remote to a port without a listener", func(t *testing.T) {
			knownIssue(t, issueForwardEnd)
			port, err := strconv.Atoi(forward(t, "-R 0.0.0.0:0:127.0.0.1:9"))
			if err != nil || port == 0 {
				t.Fatalf("the port of the forward: %v", err)
			}
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			// ssh refuses each connection, and the server goes on listening.
			for i := range 3 {
				conn, err := net.DialTimeout("tcp", address, 10*time.Second)
				if err != nil {
					t.Fatalf("connection %d: the server stopped listening: %v", i+1, err)
				}
				conn.SetDeadline(time.Now().Add(30 * time.Second))
				if _, err := conn.Read(make([]byte, 1)); err == nil {
					t.Fatal("a connection to a port without a listener carried data")
				}
				conn.Close()
			}
		})
		t.Run("remote after its client is gone", func(t *testing.T) {
			knownIssue(t, issueForwardEnd)
			free, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(free.Addr().String())
			free.Close()
			// A second connection, that forwards from the start and leaves.
			const second = "-S /tmp/second "
			spec := "-R 0.0.0.0:" + port + ":127.0.0.1:" + echoPort
			o.exec(t, o.ssh(srv, second+"-f -N -M -o ExitOnForwardFailure=yes "+spec))
			o.exec(t, o.ssh(srv, second+"-O exit"))
			// The port is free again, though nobody connected to it meanwhile.
			waitFor(t, "the port of the forward to be free", func() bool {
				if _, err := o.try(o.ssh(srv, second+"-f -N -M -o ExitOnForwardFailure=yes "+spec)); err != nil {
					return false
				}
				o.try(o.ssh(srv, second+"-O exit"))
				return true
			})
		})
	})

	t.Run("permissions", func(t *testing.T) {
		home := t.TempDir()
		writeFile(t, filepath.Join(home, "u", ".ssh", "authorized_keys"), authorized)
		blocked := serveEcho(t)
		content, err := json.Marshal(permissions.Permissions{"direct-tcpip": {Allows: []string{hostEcho}}})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(home, "u", ".ssh", "permissions.json"), content)
		srv := startServer(t, sshURL(nil, "0.0.0.0:0", "home_dir", home, "permissions_file_name", "permissions.json"))

		o.assertEcho(t, `'EXEC:"`+o.ssh(srv, "-W "+hostEcho)+`"'`)
		// ssh tells why a channel was not opened to who asks it to.
		if out, err := o.try(o.ssh(srv, "-o LogLevel=INFO -W "+blocked)); err == nil || !strings.Contains(out, "prohibited") {
			t.Errorf("a connection to an address that is not allowed: %v, %q, want it prohibited", err, out)
		}
		if out, err := o.try(o.ssh(srv, "-N -o ExitOnForwardFailure=yes -R 0.0.0.0:0:127.0.0.1:"+echoPort)); err == nil {
			t.Errorf("a forward that is not allowed was set up: %q", out)
		}
	})
}
