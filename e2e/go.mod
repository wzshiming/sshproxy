module github.com/wzshiming/sshproxy/e2e

go 1.25.0

require (
	github.com/wzshiming/sshd v0.3.1-0.20261209070440-d9ba4936dfbe
	github.com/wzshiming/sshproxy v0.0.0
	golang.org/x/crypto v0.52.0
)

require (
	github.com/google/shlex v0.0.0-20191202100458-e7afc7fbc510 // indirect
	golang.org/x/sys v0.45.0 // indirect
)

replace github.com/wzshiming/sshproxy => ../
