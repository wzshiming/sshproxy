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

`tun@openssh.com`, the tunnel forwarding of `ssh -w`, carries IP packets between a TUN device at each end. Neither end opens a device here. A tunnel is dialed like any other connection, with the network `tun` and the unit of the remote device as the address: `any`, or `5` for tun5.

Client, to this server or to OpenSSH's sshd with `PermitTunnel yes`:

```go
dial, err := sshproxy.NewDialer("ssh://user:password@host:22")

// Each Read returns one IP packet from the remote device, each Write sends it one.
tunnel, err := dial.DialContext(ctx, sshproxy.TunNetwork, sshproxy.TunAddressAny)

// Or let Tun copy the packets to and from a device of yours.
err = dial.Tun(ctx, sshproxy.TunAddressAny, dev)
```

Server, for this client or for `ssh -w`: `ProxyDial` is asked for the same network and address, and returns the device.

```go
import _ "github.com/wzshiming/sshd/tun"

srv, err := sshproxy.NewSimpleServer("ssh://user:password@:22")
srv.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
	if network == sshproxy.TunNetwork {
		dev, err := openMyDevice(address)
		if err != nil {
			return nil, err
		}
		return sshd.TunDeviceConn(dev, address), nil
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}
```

A device is an `io.ReadWriteCloser` whose every `Read` returns one IP packet and whose every `Write` takes one, without a packet information header. Its addresses and routes are up to the caller, as they are with `ssh -w`. A packet may be up to `sshproxy.TunMaxPacket` bytes. Only point-to-point tunnels are supported; Ethernet ones (the network `tap`, `ssh -o Tunnel=ethernet`) are refused.

[e2e](https://github.com/wzshiming/sshproxy/tree/master/e2e) holds adapters to and from the devices of [wireguard-go](https://pkg.go.dev/golang.zx2c4.com/wireguard/tun) and [wzshiming/tun](https://github.com/wzshiming/tun), and tests that run the tunnel between two network stacks, from a kernel TUN device, and against OpenSSH in both directions. It is a module of its own, so that those dependencies stay out of this one.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sshproxy/blob/master/LICENSE) for the full license text.
