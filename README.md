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

## End-to-end tests

The [e2e](e2e) module runs sshproxy against itself, against its command
and against OpenSSH, in both directions:

``` bash
cd e2e
go test -v .
```

The tests with OpenSSH need docker, and run with `SSHPROXY_E2E_DOCKER=1`;
they build the image of [e2e/openssh](e2e/openssh) unless
`SSHPROXY_E2E_OPENSSH_IMAGE` names one. Tests of known issues of the server
are skipped unless `SSHPROXY_E2E_KNOWN_ISSUES=1`.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sshproxy/blob/master/LICENSE) for the full license text.
