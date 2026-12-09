module github.com/wzshiming/sshproxy/e2e

go 1.25.0

require (
	github.com/wzshiming/sshd v0.4.1
	github.com/wzshiming/sshproxy v0.0.0
	golang.org/x/crypto v0.53.0
)

require (
	github.com/google/shlex v0.0.0-20191202100458-e7afc7fbc510 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace github.com/wzshiming/sshproxy => ../
