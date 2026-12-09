package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sshproxy"
	"github.com/wzshiming/sshproxy/permissions"
)

// TestLoopback runs an sshproxy client against an sshproxy server in this
// process, with no container and no privileges:
//
//	Dialer ==ssh==> SimpleServer -> echo
func TestLoopback(t *testing.T) {
	t.Run("auth", loopbackAuth)
	t.Run("host key", loopbackHostKey)
	t.Run("dial", loopbackDial)
	t.Run("listen", loopbackListen)
	t.Run("command", loopbackCommand)
	t.Run("permissions", loopbackPermissions)
	t.Run("pool", loopbackPool)
	t.Run("keepalive", loopbackKeepAlive)
	t.Run("proxy dial", loopbackProxyDial)
}

// writeFile writes a file of the test, that only this user may read, and
// returns its path.
func writeFile(t *testing.T, path string, content []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loopbackAuth(t *testing.T) {
	user, other := newKey(t), newKey(t)
	dir := t.TempDir()
	authorizedFile := writeFile(t, filepath.Join(dir, "authorized_keys"), user.authorized)
	identityFile := writeFile(t, filepath.Join(dir, "id_ed25519"), user.private)
	// alice has the usual files, bob those that the names in the URL select.
	home := filepath.Join(dir, "home")
	writeFile(t, filepath.Join(home, "alice", ".ssh", "authorized_keys"), user.authorized)
	writeFile(t, filepath.Join(home, "bob", "keys", "allowed"), user.authorized)

	identity := []string{"identity_data", data(user.private)}
	otherIdentity := []string{"identity_data", data(other.private)}
	password := url.UserPassword("u", "p")

	type client struct {
		name  string
		user  *url.Userinfo
		query []string
		ok    bool
	}
	for _, server := range []struct {
		name    string
		user    *url.Userinfo
		query   []string
		clients []client
	}{
		{"password", password, nil, []client{
			{"the password", password, nil, true},
			{"another password", url.UserPassword("u", "x"), nil, false},
			{"another user", url.UserPassword("v", "p"), nil, false},
			{"a key", url.User("u"), identity, false},
			{"nothing", nil, nil, false},
		}},
		{"authorized_data", nil, []string{"authorized_data", data(user.authorized)}, []client{
			{"identity_data", url.User("anyone"), identity, true},
			{"identity_file", url.User("anyone"), []string{"identity_file", identityFile}, true},
			{"another key", url.User("anyone"), otherIdentity, false},
			{"another key, then the key", url.User("anyone"), append(append([]string{}, otherIdentity...), identity...), true},
			{"nothing", nil, nil, false},
		}},
		{"authorized_file", nil, []string{"authorized_file", authorizedFile}, []client{
			{"the key", url.User("anyone"), identity, true},
			{"another key", url.User("anyone"), otherIdentity, false},
		}},
		{"password and authorized_data", password, []string{"authorized_data", data(user.authorized)}, []client{
			{"the password", password, nil, true},
			{"the key", url.User("u"), identity, true},
			{"another password and the key", url.UserPassword("u", "x"), identity, true},
			{"another password and another key", url.UserPassword("u", "x"), otherIdentity, false},
		}},
		{"home_dir", nil, []string{"home_dir", home}, []client{
			{"alice", url.User("alice"), identity, true},
			{"alice with another key", url.User("alice"), otherIdentity, false},
			{"bob, whose files have other names", url.User("bob"), identity, false},
			{"a user without a home", url.User("carol"), identity, false},
		}},
		{"home_dir with the names of its files", nil, []string{"home_dir", home, "ssh_dir_name", "keys", "authorized_file_name", "allowed"}, []client{
			{"bob", url.User("bob"), identity, true},
			{"alice, whose files have other names", url.User("alice"), identity, false},
		}},
		{"none", nil, nil, []client{
			{"nothing", nil, nil, true},
			{"a user", url.User("anyone"), nil, true},
		}},
		{"authenticate without a method", nil, []string{"authenticate", "true"}, []client{
			{"nothing", nil, nil, false},
		}},
	} {
		t.Run(server.name, func(t *testing.T) {
			srv := startServer(t, sshURL(server.user, "127.0.0.1:0", server.query...))
			for _, client := range server.clients {
				t.Run(client.name, func(t *testing.T) {
					err := login(t, sshURL(client.user, srv.Address, client.query...))
					if client.ok && err != nil {
						t.Fatalf("login failed: %v", err)
					}
					if !client.ok && err == nil {
						t.Fatal("login succeeded")
					}
				})
			}
		})
	}
}

func loopbackHostKey(t *testing.T) {
	host, rsaHost, other := newKey(t), newRSAKey(t), newKey(t)
	dir := t.TempDir()

	for _, server := range []struct {
		name  string
		query []string
		// keys are those of the server, others are not.
		keys, others []key
	}{
		{"hostkey_data", []string{"hostkey_data", data(host.private)}, []key{host}, []key{rsaHost, other}},
		{"hostkey_file", []string{"hostkey_file", writeFile(t, filepath.Join(dir, "host_key"), host.private)}, []key{host}, []key{rsaHost, other}},
		{"two keys", []string{"hostkey_data", data(host.private), "hostkey_data", data(rsaHost.private)}, []key{host, rsaHost}, []key{other}},
	} {
		t.Run(server.name, func(t *testing.T) {
			srv := startServer(t, sshURL(nil, "127.0.0.1:0", server.query...))
			for i, k := range server.keys {
				t.Run(fmt.Sprintf("its key %d as hostkey_data", i+1), func(t *testing.T) {
					if err := login(t, sshURL(nil, srv.Address, "hostkey_data", data(k.authorized))); err != nil {
						t.Fatalf("the key of the server was refused: %v", err)
					}
				})
				t.Run(fmt.Sprintf("its key %d as hostkey_file", i+1), func(t *testing.T) {
					file := writeFile(t, filepath.Join(t.TempDir(), "known"), k.authorized)
					if err := login(t, sshURL(nil, srv.Address, "hostkey_file", file)); err != nil {
						t.Fatalf("the key of the server was refused: %v", err)
					}
				})
			}
			for i, k := range server.others {
				t.Run(fmt.Sprintf("another key %d", i+1), func(t *testing.T) {
					if err := login(t, sshURL(nil, srv.Address, "hostkey_data", data(k.authorized))); err == nil {
						t.Fatal("a server with another key was accepted")
					}
				})
			}
			t.Run("its key among others", func(t *testing.T) {
				known := append(append([]byte{}, other.authorized...), server.keys[0].authorized...)
				if err := login(t, sshURL(nil, srv.Address, "hostkey_data", data(known))); err != nil {
					t.Fatalf("the key of the server was refused: %v", err)
				}
			})
			t.Run("no key", func(t *testing.T) {
				if err := login(t, sshURL(nil, srv.Address)); err != nil {
					t.Fatalf("a client that verifies no key was refused: %v", err)
				}
			})
		})
	}
}

// connTests runs the tests of the connections that connect makes, through a
// server, to an echo server. halfCloseIssue is the known issue that keeps a
// connection of that server from being half-closed, if there is one.
func connTests(t *testing.T, connect func() (net.Conn, error), halfCloseIssue string) {
	for _, test := range []struct {
		name   string
		assert func(*testing.T, net.Conn)
	}{
		{"echo", func(t *testing.T, conn net.Conn) { assertEcho(t, conn, "hello through the server") }},
		{"bulk", assertStreamEcho},
		{"half-close", assertBulkEcho},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "half-close" && halfCloseIssue != "" {
				knownIssue(t, halfCloseIssue)
			}
			conn, err := connect()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			test.assert(t, conn)
		})
	}
}

// dialTests runs the tests of the connections that dial opens to an echo
// server, which its server reaches at address of network.
func dialTests(t *testing.T, dial *sshproxy.Dialer, network, address, halfCloseIssue string) {
	connTests(t, func() (net.Conn, error) {
		return dial.DialContext(context.Background(), network, address)
	}, halfCloseIssue)
}

func loopbackDial(t *testing.T) {
	srv := startServer(t, "ssh://u:p@127.0.0.1:0")
	dial := newDialer(t, srv.ProxyURL())
	ctx := context.Background()

	echo4 := serveEcho(t)
	_, port, err := net.SplitHostPort(echo4)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("tcp4", func(t *testing.T) { dialTests(t, dial, "tcp", echo4, issueHalfClose) })
	t.Run("tcp6", func(t *testing.T) {
		if !hasIPv6() {
			t.Skip("this machine has no IPv6")
		}
		knownIssue(t, issueIPv6)
		dialTests(t, dial, "tcp", serveEchoOn(t, "tcp", "[::1]:0"), issueHalfClose)
	})
	t.Run("host name", func(t *testing.T) {
		dialTests(t, dial, "tcp", net.JoinHostPort("localhost", port), issueHalfClose)
	})
	t.Run("unix", func(t *testing.T) {
		dialTests(t, dial, "unix", serveEchoOn(t, "unix", filepath.Join(socketDir(t), "echo.sock")), issueHalfClose)
	})

	t.Run("without a context", func(t *testing.T) {
		conn, err := dial.Dial("tcp", echo4)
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
		// A port that was just closed has no listener.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := ln.Addr().String()
		ln.Close()
		if conn, err := dial.DialContext(ctx, "tcp", closed); err == nil {
			conn.Close()
			t.Fatal("dialing a port without a listener succeeded")
		}
		if conn, err := dial.DialContext(ctx, "unix", filepath.Join(socketDir(t), "none.sock")); err == nil {
			conn.Close()
			t.Fatal("dialing a socket that does not exist succeeded")
		}
		after, err := dial.SSHClient(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Error("a refused dial replaced the connection to the server")
		}
		conn, err := dial.DialContext(ctx, "tcp", echo4)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello after a refusal")
	})

	t.Run("concurrent", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := dial.DialContext(ctx, "tcp", echo4)
				if err != nil {
					t.Errorf("dial %d: %v", i, err)
					return
				}
				defer conn.Close()
				for j := range 8 {
					if err := echo(conn, fmt.Sprintf("message %d of connection %d", j, i)); err != nil {
						t.Errorf("connection %d: %v", i, err)
						return
					}
				}
			}()
		}
		wg.Wait()
	})

	if got := accepted(srv); got > 1 {
		t.Errorf("the client made %d connections to the server, want 1", got)
	}
}

// listenTests runs the tests of ln, a listener of a server that forwards its
// connections to this process, and which connect reaches.
func listenTests(t *testing.T, ln net.Listener, connect func() (net.Conn, error), halfCloseIssue string) {
	go echoAll(ln)
	connTests(t, connect, halfCloseIssue)
	t.Run("close", func(t *testing.T) {
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the server to stop listening", func() bool {
			conn, err := connect()
			if err == nil {
				conn.Close()
			}
			return err != nil
		})
	})
}

func loopbackListen(t *testing.T) {
	srv := startServer(t, "ssh://u:p@127.0.0.1:0")
	dial := newDialer(t, srv.ProxyURL())
	ctx := context.Background()

	for _, address := range []string{":0", "0.0.0.0:0", "127.0.0.1:0", "localhost:0", "[::1]:0"} {
		t.Run("tcp "+address, func(t *testing.T) {
			host := "127.0.0.1"
			switch {
			case strings.HasPrefix(address, "["):
				if !hasIPv6() {
					t.Skip("this machine has no IPv6")
				}
				knownIssue(t, issueIPv6)
				host = "::1"
			case !strings.HasSuffix(address, "0.0.0.0:0") && address != ":0":
				knownIssue(t, issueForwardAddress)
			}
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
			listenTests(t, ln, func() (net.Conn, error) {
				return net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
			}, issueHalfClose)
		})
	}

	// freePort returns an address of this machine that nothing listens on.
	freePort := func(t *testing.T) string {
		t.Helper()
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer free.Close()
		return free.Addr().String()
	}

	t.Run("tcp on a given port", func(t *testing.T) {
		knownIssue(t, issueForwardAddress)
		address := freePort(t)
		ln, err := dial.Listen(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if got := ln.Addr().String(); got != address {
			t.Fatalf("the listener is at %s, want %s", got, address)
		}
		listenTests(t, ln, func() (net.Conn, error) { return net.DialTimeout("tcp", address, 10*time.Second) }, issueHalfClose)
	})

	t.Run("tcp after its client is gone", func(t *testing.T) {
		knownIssue(t, issueForwardEnd)
		address := freePort(t)
		gone := newDialer(t, srv.ProxyURL())
		if _, err := gone.Listen(ctx, "tcp", address); err != nil {
			t.Fatal(err)
		}
		gone.Close()
		// The port is free again, though nobody connected to it meanwhile.
		waitFor(t, "the port of the listener to be free", func() bool {
			ln, err := dial.Listen(ctx, "tcp", address)
			if err != nil {
				return false
			}
			ln.Close()
			return true
		})
	})

	t.Run("unix", func(t *testing.T) {
		path := filepath.Join(socketDir(t), "forward.sock")
		ln, err := dial.Listen(ctx, "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		listenTests(t, ln, func() (net.Conn, error) { return net.DialTimeout("unix", path, 10*time.Second) }, issueHalfClose)

		t.Run("again", func(t *testing.T) {
			ln, err := dial.Listen(ctx, "unix", path)
			if err != nil {
				t.Fatalf("listening on the path of a closed listener: %v", err)
			}
			defer ln.Close()
			go echoAll(ln)
			conn, err := net.DialTimeout("unix", path, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			assertEcho(t, conn, "hello again")
		})
	})

	t.Run("two listeners", func(t *testing.T) {
		first, err := dial.Listen(ctx, "tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		second, err := dial.Listen(ctx, "tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		go echoAll(second)
		// Closing one leaves the other.
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}
		_, port, err := net.SplitHostPort(second.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello through the second listener")
	})
}

// syncBuffer is a buffer that may be written and read at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// commandTests runs the tests of the commands that dial runs on its server.
// running reports whether a process whose command line is given runs there,
// and endIssue is the known issue that keeps that server from telling the
// end of a command, if there is one.
func commandTests(t *testing.T, dial *sshproxy.Dialer, running func(commandLine string) bool, endIssue string) {
	ctx := context.Background()
	stderr := &syncBuffer{}
	dial.Stderr = stderr

	t.Run("input to output", func(t *testing.T) {
		conn, err := dial.CommandDialContext(ctx, "cat")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello through cat")
		assertStreamEcho(t, conn)
	})

	t.Run("arguments", func(t *testing.T) {
		if endIssue != "" {
			knownIssue(t, endIssue)
		}
		// Each argument arrives as it is, whatever a shell would make of it.
		args := []string{"a b", `c'd"e`, "$HOME", "*", `\n`, ""}
		conn, err := dial.CommandDialContext(ctx, "printf", append([]string{"%s|"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer limit(conn, 30*time.Second)()
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read after %q: %v", got, err)
		}
		if want := strings.Join(args, "|") + "|"; string(got) != want {
			t.Fatalf("output = %q, want %q", got, want)
		}
	})

	t.Run("standard error", func(t *testing.T) {
		if endIssue != "" {
			knownIssue(t, endIssue)
		}
		conn, err := dial.CommandDialContext(ctx, "sh", "-c", "echo to stderr >&2; echo to stdout")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer limit(conn, 30*time.Second)()
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read after %q: %v", got, err)
		}
		if string(got) != "to stdout\n" {
			t.Fatalf("output = %q, want the standard output only", got)
		}
		waitFor(t, "the standard error of the command", func() bool { return stderr.String() == "to stderr\n" })
	})

	for name, end := range map[string]func(conn net.Conn, cancel func()){
		"canceled": func(conn net.Conn, cancel func()) { cancel() },
		"closed":   func(conn net.Conn, cancel func()) { conn.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			// A duration of its own tells the process from any other.
			seconds := fmt.Sprint(31536 + len(name))
			conn, err := dial.CommandDialContext(ctx, "sleep", seconds)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			waitFor(t, "the command to run", func() bool { return running("sleep " + seconds) })
			end(conn, cancel)
			waitFor(t, "the command to be killed", func() bool { return !running("sleep " + seconds) })
			defer limit(conn, 30*time.Second)()
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("the connection of a killed command is still open")
			}
		})
	}
}

func loopbackCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs the commands of a Unix system")
	}
	srv := startServer(t, "ssh://u:p@127.0.0.1:0")
	dial := newDialer(t, srv.ProxyURL())
	commandTests(t, dial, func(commandLine string) bool {
		// pgrep does not find itself.
		return exec.Command("pgrep", "-f", commandLine).Run() == nil
	}, issueCommandEnd)
}

func loopbackPermissions(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(home, "u", ".ssh", "permissions.json")
	write := func(p permissions.Permissions) {
		t.Helper()
		content, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		// Renamed into place, for the server never to read half of it.
		writeFile(t, file+".new", content)
		if err := os.Rename(file+".new", file); err != nil {
			t.Fatal(err)
		}
	}

	allowed, blocked := serveEcho(t), serveEcho(t)
	sockets := socketDir(t)
	allowedSocket := serveEchoOn(t, "unix", filepath.Join(sockets, "allowed.sock"))
	blockedSocket := serveEchoOn(t, "unix", filepath.Join(sockets, "blocked.sock"))
	forward := filepath.Join(sockets, "forward.sock")
	write(permissions.Permissions{
		"direct-tcpip":       {Allows: []string{allowed}},
		"direct-streamlocal": {Allows: []string{filepath.Join(sockets, "allow*.sock")}},
	})

	srv := startServer(t, sshURL(url.UserPassword("u", "p"), "127.0.0.1:0",
		"home_dir", home, "permissions_file_name", "permissions.json", "permissions_file_update_period", "1s"))
	dial := newDialer(t, srv.ProxyURL())
	ctx := context.Background()

	dials := func(network, address string) error {
		conn, err := dial.DialContext(ctx, network, address)
		if err != nil {
			return err
		}
		defer conn.Close()
		return echo(conn, "hello, if permitted")
	}
	listens := func(network, address string) error {
		ln, err := dial.Listen(ctx, network, address)
		if err != nil {
			return err
		}
		return ln.Close()
	}
	expect := func(t *testing.T, what string, err error, permitted bool) {
		t.Helper()
		if permitted && err != nil {
			t.Errorf("%s was refused: %v", what, err)
		}
		if !permitted && err == nil {
			t.Errorf("%s was permitted", what)
		}
	}

	t.Run("allows", func(t *testing.T) {
		expect(t, "dialing the allowed address", dials("tcp", allowed), true)
		expect(t, "dialing another address", dials("tcp", blocked), false)
		expect(t, "dialing the allowed socket", dials("unix", allowedSocket), true)
		expect(t, "dialing another socket", dials("unix", blockedSocket), false)
		expect(t, "listening on a port", listens("tcp", "127.0.0.1:0"), false)
		expect(t, "listening on a socket", listens("unix", forward), false)
		conn, err := dial.CommandDialContext(ctx, "true")
		if err == nil {
			conn.Close()
		}
		expect(t, "running a command", err, false)
	})

	t.Run("updated", func(t *testing.T) {
		write(permissions.Permissions{
			"direct-tcpip":        {Blocks: []string{blocked}},
			"direct-streamlocal":  {Default: true},
			"tcpip-forward":       {Default: true},
			"streamlocal-forward": {Allows: []string{forward}},
		})
		waitFor(t, "the server to read the permissions again", func() bool { return listens("tcp", "127.0.0.1:0") == nil })
		expect(t, "dialing an address that is not blocked", dials("tcp", allowed), true)
		expect(t, "dialing the blocked address", dials("tcp", blocked), false)
		expect(t, "dialing a socket", dials("unix", blockedSocket), true)
		expect(t, "listening on the allowed socket", listens("unix", forward), true)
		expect(t, "listening on another socket", listens("unix", filepath.Join(sockets, "other.sock")), false)
	})

	t.Run("a user without permissions", func(t *testing.T) {
		srv := startServer(t, sshURL(url.UserPassword("v", "p"), "127.0.0.1:0",
			"home_dir", home, "permissions_file_name", "permissions.json"))
		conn, err := newDialer(t, srv.ProxyURL()).DialContext(ctx, "tcp", allowed)
		if err == nil {
			conn.Close()
			t.Fatal("a user without a permissions file may dial")
		}
	})
}

func loopbackPool(t *testing.T) {
	echoAddr := serveEcho(t)
	ctx := context.Background()
	for _, test := range []struct {
		name  string
		query string
		want  int64
	}{
		{"one connection by default", "", 1},
		{"connections", "?connections=3", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := startServer(t, "ssh://u:p@127.0.0.1:0")
			dial := newDialer(t, srv.ProxyURL()+test.query)
			for i := range 9 {
				conn, err := dial.DialContext(ctx, "tcp", echoAddr)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				assertEcho(t, conn, fmt.Sprintf("hello %d", i))
			}
			if got := accepted(srv); got != test.want {
				t.Fatalf("the client made %d connections to the server, want %d", got, test.want)
			}
		})
	}
}

func loopbackKeepAlive(t *testing.T) {
	srv := startServer(t, "ssh://u:p@127.0.0.1:0")
	dial := newDialer(t, srv.ProxyURL()+"?keepalive=100ms")
	ctx := context.Background()
	before, err := dial.SSHClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Many keepalives are answered while nothing else is sent.
	time.Sleep(time.Second)
	after, err := dial.SSHClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before != after || accepted(srv) != 1 {
		t.Fatal("the connection to the server was replaced while it was idle")
	}
	conn, err := dial.DialContext(ctx, "tcp", serveEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn, "hello after keepalives")
}

func loopbackProxyDial(t *testing.T) {
	user := newKey(t)
	first := startServer(t, "ssh://u:p@127.0.0.1:0")
	second := startServer(t, sshURL(nil, "127.0.0.1:0", "authorized_data", data(user.authorized)))
	hop := newDialer(t, first.ProxyURL())
	dial := newDialer(t, sshURL(url.User("u"), second.Address, "identity_data", data(user.private)))
	// The second server is reached from the first, as a jump host.
	dial.ProxyDial = hop.DialContext

	conn, err := dial.DialContext(context.Background(), "tcp", serveEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn, "hello through two servers")
	assertStreamEcho(t, conn)
	if accepted(first) != 1 || accepted(second) != 1 {
		t.Fatalf("the servers accepted %d and %d connections, want one each", accepted(first), accepted(second))
	}

	// Without the first server there is no way to the second.
	hop.Close()
	defer limit(conn, 30*time.Second)()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection outlived the server it went through")
	}
}
