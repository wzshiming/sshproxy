package e2e

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestBinary runs an sshproxy client against the command of sshproxy:
//
//	Dialer ==ssh==> cmd/sshproxy -> echo
func TestBinary(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command to build cmd/sshproxy")
	}
	bin := filepath.Join(t.TempDir(), "sshproxy")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/wzshiming/sshproxy/cmd/sshproxy").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// start runs the command with args on an address of its own, and
	// returns that address once the command listens on it.
	start := func(t *testing.T, args ...string) string {
		t.Helper()
		// A port that was just closed is free to listen on.
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := free.Addr().String()
		free.Close()

		stderr := &syncBuffer{}
		cmd := exec.Command(bin, append([]string{"-a", address}, args...)...)
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Logf("sshproxy %s:\n%s", strings.Join(args, " "), stderr.String())
			}
		})
		waitFor(t, "sshproxy to listen", func() bool {
			conn, err := net.DialTimeout("tcp", address, time.Second)
			if err != nil {
				return false
			}
			conn.Close()
			return true
		})
		return address
	}
	// expect logs in a client of the URL addr and, where it is ok, runs the
	// tests of what its server forwards.
	expect := func(t *testing.T, addr string, ok bool) {
		t.Helper()
		err := login(t, addr)
		if ok && err != nil {
			t.Fatalf("login failed: %v", err)
		}
		if !ok && err == nil {
			t.Fatal("login succeeded")
		}
	}

	t.Run("without authentication", func(t *testing.T) {
		address := start(t)
		dial := newDialer(t, sshURL(nil, address))
		ctx := context.Background()
		t.Run("dial tcp", func(t *testing.T) { dialTests(t, dial, "tcp", serveEcho(t), issueHalfClose) })
		t.Run("dial unix", func(t *testing.T) {
			dialTests(t, dial, "unix", serveEchoOn(t, "unix", filepath.Join(socketDir(t), "echo.sock")), issueHalfClose)
		})
		t.Run("listen tcp", func(t *testing.T) {
			ln, err := dial.Listen(ctx, "tcp", ":0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			_, port, err := net.SplitHostPort(ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			listenTests(t, ln, func() (net.Conn, error) {
				return net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 10*time.Second)
			}, issueHalfClose)
		})
		t.Run("listen unix", func(t *testing.T) {
			path := filepath.Join(socketDir(t), "forward.sock")
			ln, err := dial.Listen(ctx, "unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			listenTests(t, ln, func() (net.Conn, error) { return net.DialTimeout("unix", path, 10*time.Second) }, issueHalfClose)
		})
		t.Run("no command", func(t *testing.T) {
			// The command forwards, and runs nothing.
			if conn, err := dial.CommandDialContext(ctx, "true"); err == nil {
				conn.Close()
				t.Fatal("the server ran a command")
			}
		})
	})

	t.Run("password", func(t *testing.T) {
		address := start(t, "-u", "u", "-p", "p")
		expect(t, sshURL(url.UserPassword("u", "p"), address), true)
		expect(t, sshURL(url.UserPassword("u", "x"), address), false)
		expect(t, sshURL(url.UserPassword("v", "p"), address), false)
		expect(t, sshURL(nil, address), false)
	})

	t.Run("authorized keys and host key", func(t *testing.T) {
		user, other, host := newKey(t), newKey(t), newRSAKey(t)
		dir := t.TempDir()
		// The second of the keys in the file is the one of the user.
		authorized := writeFile(t, filepath.Join(dir, "authorized_keys"), append(append([]byte{}, other.authorized...), user.authorized...))
		address := start(t, "-f", authorized, "-h", writeFile(t, filepath.Join(dir, "host_key"), host.private))
		identity := []string{"identity_data", data(user.private)}
		expect(t, sshURL(url.User("u"), address, identity...), true)
		expect(t, sshURL(url.User("u"), address, "identity_data", data(newKey(t).private)), false)
		expect(t, sshURL(url.User("u"), address, append(identity, "hostkey_data", data(host.authorized))...), true)
		expect(t, sshURL(url.User("u"), address, append(identity, "hostkey_data", data(other.authorized))...), false)
	})

	t.Run("a user without a password", func(t *testing.T) {
		out, err := exec.Command(bin, "-a", "127.0.0.1:0", "-u", "u").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Fatalf("sshproxy -u u = %v, want it to exit with status 2\n%s", err, out)
		}
	})
}
