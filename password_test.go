package sshproxy

import (
	"context"
	"testing"
)

// A wrong user or password is refused.
func TestSimpleServerPassword(t *testing.T) {
	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, tt := range []struct {
		userinfo string
		ok       bool
	}{
		{"u:p", true},
		{"u:q", false},
		{"v:p", false},
		{"u:", false},
		{"u:pp", false},
	} {
		dial, err := NewDialer("ssh://" + tt.userinfo + "@" + s.Address)
		if err != nil {
			t.Fatal(err)
		}
		_, err = dial.SSHClient(context.Background())
		dial.Close()
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok %v", tt.userinfo, err, tt.ok)
		}
	}
}
