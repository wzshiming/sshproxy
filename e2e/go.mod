module github.com/wzshiming/sshproxy/e2e

go 1.27.3

require (
	github.com/wzshiming/sshd v0.3.1-0.20261205185018-b5ea5ebcba45
	github.com/wzshiming/sshproxy v0.0.0
	github.com/wzshiming/tun v0.0.0-20261202045139-16efe3a66349
	golang.org/x/crypto v0.59.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/wzshiming/elevate v0.0.0-20261106133939-3adb24e4f001 // indirect
	github.com/wzshiming/wintun v0.0.0-20261106175824-f7950ee936b8 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	golang.zx2c4.com/wireguard/windows v1.1.1 // indirect
	gvisor.dev/gvisor v0.0.0-20261029062900-94fcb330700e // indirect
)

replace github.com/wzshiming/sshproxy => ../
