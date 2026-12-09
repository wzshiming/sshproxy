// Package e2e tests sshproxy end to end: its client against its server,
// its command, and each of them against OpenSSH.
//
// It is a module of its own, so that what the tests depend on stays out of
// the module of sshproxy. The tests against OpenSSH need docker and are
// turned on with SSHPROXY_E2E_DOCKER=1.
package e2e
