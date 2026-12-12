package sshproxy

import (
	"strings"
	"testing"
)

// A value that cannot be read is an error, not the default: an authenticate
// mistyped would otherwise leave the server open.
func TestSimpleServerInvalidQuery(t *testing.T) {
	for _, query := range []string{
		"authenticate=yes please",
		"home_dir=/tmp&permissions_file_name=p.json&permissions_file_update_period=often",
		"home_dir=/tmp&permissions_file_name=p.json&permissions_file_update_period=-1s",
	} {
		_, err := NewSimpleServer("ssh://:0?" + strings.ReplaceAll(query, " ", "%20"))
		if err == nil {
			t.Errorf("%s: no error", query)
		}
	}
}

func TestSimpleServerAuthenticate(t *testing.T) {
	for _, tt := range []struct {
		query string
		open  bool
	}{
		{"", true},
		{"authenticate=false", true},
		{"authenticate=true", false},
		{"authenticate=1", false},
	} {
		s, err := NewSimpleServer("ssh://:0?" + tt.query)
		if err != nil {
			t.Fatalf("%q: %v", tt.query, err)
		}
		if s.ServerConfig.NoClientAuth != tt.open {
			t.Errorf("%q: NoClientAuth = %v, want %v", tt.query, s.ServerConfig.NoClientAuth, tt.open)
		}
	}
}
