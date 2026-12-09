package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

// genRSAHostKey is genHostKey for an RSA key.
func genRSAHostKey(t *testing.T) (privData, pubData string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privData = base64.URLEncoding.EncodeToString(pem.EncodeToMemory(pemBlock))
	pubData = base64.URLEncoding.EncodeToString(ssh.MarshalAuthorizedKey(sshPub))
	return privData, pubData
}

// A server with several host keys presents one of them only. A client that
// knows any of them must get to see that one, whichever the client would
// prefer by default.
func TestHostKeyVerifyAnyKeyOfServer(t *testing.T) {
	edPriv, edPub := genHostKey(t)
	rsaPriv, rsaPub := genRSAHostKey(t)
	_, otherPub := genHostKey(t)

	s, err := NewSimpleServer("ssh://u:p@127.0.0.1:0?hostkey_data=" + edPriv + "&hostkey_data=" + rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for name, test := range map[string]struct {
		query string
		ok    bool
	}{
		"ed25519 key":            {"?hostkey_data=" + edPub, true},
		"rsa key":                {"?hostkey_data=" + rsaPub, true},
		"both keys":              {"?hostkey_data=" + rsaPub + "&hostkey_data=" + edPub, true},
		"key among unknown ones": {"?hostkey_data=" + otherPub + "&hostkey_data=" + edPub, true},
		"unknown key":            {"?hostkey_data=" + otherPub, false},
	} {
		t.Run(name, func(t *testing.T) {
			dial, err := NewDialer(s.ProxyURL() + test.query)
			if err != nil {
				t.Fatal(err)
			}
			defer dial.Close()
			_, err = dial.SSHClient(context.Background())
			if test.ok && err != nil {
				t.Fatalf("a key of the server was refused: %v", err)
			}
			if !test.ok && err == nil {
				t.Fatal("a server without the known key was accepted")
			}
		})
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	ed, rsaKey := edSigner.PublicKey(), rsaSigner.PublicKey()

	got := hostKeyAlgorithms([]ssh.PublicKey{rsaKey, ed, rsaKey})
	want := []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA, ssh.KeyAlgoED25519}
	if !slices.Equal(got, want) {
		t.Fatalf("algorithms = %q, want %q", got, want)
	}
}
