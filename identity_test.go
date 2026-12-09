package sshproxy

import (
	"context"
	"testing"
)

// A client with several identities must offer every one of them, as the
// server may know any of them only.
func TestIdentityAnyKeyOfClient(t *testing.T) {
	priv, pub := genHostKey(t)
	rsaPriv, rsaPub := genRSAHostKey(t)
	otherPriv, _ := genHostKey(t)

	for name, test := range map[string]struct {
		authorized string
		query      string
		ok         bool
	}{
		"the key":                {pub, "?identity_data=" + priv, true},
		"first of the keys":      {pub, "?identity_data=" + priv + "&identity_data=" + otherPriv, true},
		"last of the keys":       {pub, "?identity_data=" + otherPriv + "&identity_data=" + rsaPriv + "&identity_data=" + priv, true},
		"key of another type":    {rsaPub, "?identity_data=" + priv + "&identity_data=" + rsaPriv, true},
		"keys the server knows":  {pub + "&authorized_data=" + rsaPub, "?identity_data=" + rsaPriv + "&identity_data=" + priv, true},
		"unknown key":            {pub, "?identity_data=" + otherPriv, false},
		"unknown keys":           {pub, "?identity_data=" + otherPriv + "&identity_data=" + rsaPriv, false},
		"password, then the key": {pub, "?identity_data=" + otherPriv + "&identity_data=" + priv, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := NewSimpleServer("ssh://127.0.0.1:0?authorized_data=" + test.authorized)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer s.Close()

			user := "user@"
			if name == "password, then the key" {
				user = "user:wrong@"
			}
			dial, err := NewDialer("ssh://" + user + s.Address + test.query)
			if err != nil {
				t.Fatal(err)
			}
			defer dial.Close()
			_, err = dial.SSHClient(context.Background())
			if test.ok && err != nil {
				t.Fatalf("login failed: %v", err)
			}
			if !test.ok && err == nil {
				t.Fatal("login succeeded")
			}
		})
	}
}
