package main

import (
	"crypto/subtle"
	"flag"
	"fmt"
	"log"
	"os"

	_ "github.com/wzshiming/sshd/directstreamlocal"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/streamlocalforward"
	_ "github.com/wzshiming/sshd/tcpforward"

	"github.com/wzshiming/sshd"
	"golang.org/x/crypto/ssh"
)

var address string
var username string
var password string
var authorized string
var hostkey string

func init() {
	flag.StringVar(&address, "a", ":22", "listen on the address")
	flag.StringVar(&username, "u", "", "username")
	flag.StringVar(&password, "p", "", "password")
	flag.StringVar(&authorized, "f", "", "authorized file")
	flag.StringVar(&hostkey, "h", "", "hostkey file")
	flag.Parse()
}

func main() {
	logger := log.New(os.Stderr, "[ssh proxy] ", log.LstdFlags)
	if (username == "") != (password == "") {
		// One without the other would leave the server open or unusable.
		logger.Println("username (-u) and password (-p) must be set together")
		os.Exit(2)
	}
	svc := sshd.NewServer()
	svc.Logger = logger
	if hostkey != "" {
		key, err := sshd.GetHostkey(hostkey)
		if err != nil {
			logger.Println(err)
			return
		}
		svc.ServerConfig.AddHostKey(key)
	} else {
		key, err := sshd.RandomHostkey()
		if err != nil {
			logger.Println(err)
			return
		}
		svc.ServerConfig.AddHostKey(key)
	}
	if username != "" && password != "" {
		svc.ServerConfig.PasswordCallback = func(conn ssh.ConnMetadata, pwd []byte) (*ssh.Permissions, error) {
			// Both are compared, whatever the first gives.
			userOK := subtle.ConstantTimeCompare([]byte(conn.User()), []byte(username)) == 1
			pwdOK := subtle.ConstantTimeCompare(pwd, []byte(password)) == 1
			if userOK && pwdOK {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
	}
	if authorized != "" {
		keys, err := sshd.GetAuthorizedFile(authorized)
		if err != nil {
			logger.Println(err)
			return
		}
		svc.ServerConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ok, _ := keys.Allow(key)
			if ok {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
	}
	if svc.ServerConfig.PasswordCallback == nil && svc.ServerConfig.PublicKeyCallback == nil {
		svc.ServerConfig.NoClientAuth = true
	}
	err := svc.ListenAndServe("tcp", address)
	if err != nil {
		logger.Println(err)
	}
}
