# sshproxy

SSH Proxy server and client

[![Test](https://github.com/wzshiming/sshproxy/actions/workflows/test.yml/badge.svg)](https://github.com/wzshiming/sshproxy/actions/workflows/test.yml)
[![Build](https://github.com/wzshiming/sshproxy/actions/workflows/go-cross-build.yml/badge.svg)](https://github.com/wzshiming/sshproxy/actions/workflows/go-cross-build.yml)
[![GoDoc](https://pkg.go.dev/badge/github.com/wzshiming/sshproxy)](https://pkg.go.dev/github.com/wzshiming/sshproxy)
[![GitHub license](https://img.shields.io/github/license/wzshiming/sshproxy.svg)](https://github.com/wzshiming/sshproxy/blob/master/LICENSE)

This project is to add protocol support for the [Bridge](https://github.com/wzshiming/bridge), or it can be used alone

## Usage

[API Documentation](https://godoc.org/github.com/wzshiming/sshproxy)

[Example](https://github.com/wzshiming/sshproxy/blob/master/cmd/sshproxy/main.go)

### Tunnel

`tun@openssh.com`, the tunnel forwarding of `ssh -w`, carries IP packets between a TUN device at each end. Neither end opens a device here: the caller passes one in, as an `io.ReadWriteCloser` whose every `Read` returns one IP packet and whose every `Write` takes one, without a packet information header.

Client, to this server or to OpenSSH's sshd with `PermitTunnel yes`:

```go
dial, err := sshproxy.NewDialer("ssh://user:password@host:22")

// Copies packets between dev and the remote device until either ends or ctx is done.
err = dial.Tun(ctx, sshproxy.TunModePointToPoint, sshproxy.TunUnitAny, dev)

// Or take the tunnel itself and move the packets yourself.
tunnel, err := dial.TunDialContext(ctx, sshproxy.TunModePointToPoint, sshproxy.TunUnitAny)
```

Server, for this client or for `ssh -w`:

```go
import _ "github.com/wzshiming/sshd/tun"

srv, err := sshproxy.NewSimpleServer("ssh://user:password@:22")
srv.OpenTun = func(ctx context.Context, mode, unit uint32) (io.ReadWriteCloser, error) {
	return openMyDevice(unit)
}
```

Addresses and routes of the devices are up to the caller, as they are with `ssh -w`. A packet may be up to `sshproxy.TunMaxPacket` bytes. Only point-to-point tunnels are supported; Ethernet ones (`ssh -o Tunnel=ethernet`) are refused.

[e2e](https://github.com/wzshiming/sshproxy/tree/master/e2e) holds adapters to and from the devices of [wireguard-go](https://pkg.go.dev/golang.zx2c4.com/wireguard/tun) and [wzshiming/tun](https://github.com/wzshiming/tun), and tests that run the tunnel between two network stacks, from a kernel TUN device, and against OpenSSH in both directions. It is a module of its own, so that those dependencies stay out of this one.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sshproxy/blob/master/LICENSE) for the full license text.
