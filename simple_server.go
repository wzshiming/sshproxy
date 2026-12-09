package sshproxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wzshiming/sshd"
	"github.com/wzshiming/sshproxy/permissions"
	"golang.org/x/crypto/ssh"
)

// SimpleServer is a simplified server, which can be configured as easily as client.
type SimpleServer struct {
	Server
	Listener net.Listener
	Username string
	Password string
	Network  string
	Address  string
}

// NewSimpleServer creates a new NewSimpleServer
func NewSimpleServer(addr string) (*SimpleServer, error) {
	user, pwd, host, config, userPermissions, err := serverConfig(addr)
	if err != nil {
		return nil, err
	}
	handshakeTimeout, err := serverHandshakeTimeout(addr)
	if err != nil {
		return nil, err
	}

	s := &SimpleServer{
		Server: Server{
			ServerConfig:     *config,
			UserPermissions:  userPermissions,
			HandshakeTimeout: handshakeTimeout,
		},
		Network:  "tcp",
		Address:  host,
		Username: user,
		Password: pwd,
	}
	return s, nil
}

// defaultHandshakeTimeout is the time a client has to authenticate, as
// sshd.NewServer gives it: a connection that has not by then is closed.
const defaultHandshakeTimeout = 10 * time.Second

// serverHandshakeTimeout returns the handshake_timeout of addr, "0" for none.
func serverHandshakeTimeout(addr string) (time.Duration, error) {
	ur, err := url.Parse(addr)
	if err != nil {
		return 0, err
	}
	str := ur.Query().Get("handshake_timeout")
	if str == "" {
		return defaultHandshakeTimeout, nil
	}
	timeout, err := time.ParseDuration(str)
	if err != nil || timeout < 0 {
		return 0, fmt.Errorf("invalid handshake_timeout: %q", str)
	}
	return timeout, nil
}

// equal reports whether a and b are equal, in a time that does not tell
// how much of them is.
func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func serverConfig(addr string) (user, pwd, host string, config *ssh.ServerConfig, userPermissions func(user string) sshd.Permissions, err error) {
	ur, err := url.Parse(addr)
	if err != nil {
		return "", "", "", nil, nil, err
	}

	isPwd := false
	if ur.User != nil {
		user = ur.User.Username()
		pwd, isPwd = ur.User.Password()
	}

	config = &ssh.ServerConfig{}

	if isPwd {
		user := user
		pwd := pwd
		config.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			// Both are compared, whatever the first gives.
			userOK := equal(conn.User(), user)
			pwdOK := equal(string(password), pwd)
			if userOK && pwdOK {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		}
	} else {
		user = ""
		pwd = ""
	}

	hostkeyDatas, err := getQuery(ur.Query()["hostkey_data"], ur.Query()["hostkey_file"])
	if err != nil {
		return "", "", "", nil, nil, err
	}
	if len(hostkeyDatas) == 0 {
		key, err := sshd.RandomHostkey()
		if err != nil {
			return "", "", "", nil, nil, err
		}
		config.AddHostKey(key)
	} else {
		for _, data := range hostkeyDatas {
			key, err := sshd.ParseHostkey(data)
			if err != nil {
				return "", "", "", nil, nil, err
			}
			config.AddHostKey(key)
		}
	}

	pks := []func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error){}
	authorizedDatas, err := getQuery(ur.Query()["authorized_data"], ur.Query()["authorized_file"])
	if err != nil {
		return "", "", "", nil, nil, err
	}
	if len(authorizedDatas) != 0 {
		keys, err := sshd.ParseAuthorized(bytes.NewBuffer(bytes.Join(authorizedDatas, []byte{'\n'})))
		if err != nil {
			return "", "", "", nil, nil, err
		}
		if len(keys.Data) != 0 {
			pks = append(pks, func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				ok, _ := keys.Allow(key)
				if ok {
					return nil, nil
				}
				return nil, fmt.Errorf("denied")
			})
		}
	}

	homeDirs := ur.Query()["home_dir"]
	if len(homeDirs) != 0 && homeDirs[0] != "" {
		homeDir := homeDirs[0]
		sshDirName := ".ssh"
		sshDirNames := ur.Query()["ssh_dir_name"]
		if len(sshDirNames) != 0 {
			sshDirName = sshDirNames[0]
		}
		authorizedFileName := "authorized_keys"
		authorizedFileNames := ur.Query()["authorized_file_name"]
		if len(authorizedFileNames) != 0 {
			authorizedFileName = authorizedFileNames[0]
		}
		pks = append(pks, func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			file, ok := userFile(homeDir, conn.User(), sshDirName, authorizedFileName)
			if !ok {
				return nil, fmt.Errorf("denied")
			}
			keys, err := sshd.GetAuthorizedFile(file)
			if err != nil {
				return nil, fmt.Errorf("denied")
			}
			ok, _ = keys.Allow(key)
			if ok {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		})

		// Other sshd implementations do not have such fine-grained permissions control,
		// and this is a fine-grained set of permissions control files defined by the project itself
		permissionsFileName := ""
		permissionsFileNames := ur.Query()["permissions_file_name"]
		if len(permissionsFileNames) != 0 {
			permissionsFileName = permissionsFileNames[0]
		}
		if permissionsFileName != "" {
			permissionsFileUpdatePeriod := time.Duration(0)
			permissionsFileUpdatePeriods := ur.Query()["permissions_file_update_period"]
			if len(permissionsFileUpdatePeriods) != 0 {
				permissionsFileUpdatePeriod, err = time.ParseDuration(permissionsFileUpdatePeriods[0])
				if err != nil || permissionsFileUpdatePeriod < 0 {
					return "", "", "", nil, nil, fmt.Errorf("invalid permissions_file_update_period: %q", permissionsFileUpdatePeriods[0])
				}
			}
			userPermissions = func(user string) sshd.Permissions {
				file, ok := userFile(homeDir, user, sshDirName, permissionsFileName)
				if !ok {
					return permissions.Permissions{}
				}
				return permissions.NewPermissionsFromFile(file, permissionsFileUpdatePeriod)
			}
		}
	}

	if len(pks) != 0 {
		if len(pks) == 1 {
			config.PublicKeyCallback = pks[0]
		} else {
			config.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (p *ssh.Permissions, err error) {
				for _, pk := range pks {
					p, err = pk(conn, key)
					if err == nil {
						break
					}
				}
				return
			}
		}
	}

	// must have be authenticated or not, default is false. A value that is
	// not a boolean is an error, not false: it would leave the server open.
	authenticate := false
	if authenticateStr := ur.Query().Get("authenticate"); authenticateStr != "" {
		authenticate, err = strconv.ParseBool(authenticateStr)
		if err != nil {
			return "", "", "", nil, nil, fmt.Errorf("invalid authenticate: %q", authenticateStr)
		}
	}
	if !authenticate && config.PasswordCallback == nil && config.PublicKeyCallback == nil && config.KeyboardInteractiveCallback == nil {
		config.NoClientAuth = true
	}

	host = ur.Hostname()
	port := ur.Port()
	if port == "" {
		port = "22"
	}
	host = net.JoinHostPort(host, port)
	return user, pwd, host, config, userPermissions, nil
}

// userFile returns the path of the named file in the ssh directory of user
// under homeDir. It reports false for a user name that is not a single path
// element, which would otherwise select a directory outside homeDir.
func userFile(homeDir, user, sshDirName, name string) (string, bool) {
	if user == "" || user == "." || user == ".." || strings.ContainsAny(user, "/\\\x00") {
		return "", false
	}
	return filepath.Join(homeDir, user, sshDirName, name), true
}

// Run the server until it is closed, or until ctx is done, which closes it.
// It returns sshd.ErrServerClosed then.
func (s *SimpleServer) Run(ctx context.Context) error {
	var listenConfig net.ListenConfig
	if s.Listener == nil {
		listener, err := listenConfig.Listen(ctx, s.Network, s.Address)
		if err != nil {
			return err
		}
		s.Listener = listener
	}
	s.Address = s.Listener.Addr().String()
	stop := context.AfterFunc(ctx, func() { s.Server.Close() })
	defer stop()
	return s.Serve(s.Listener)
}

// Start the server
func (s *SimpleServer) Start(ctx context.Context) error {
	var listenConfig net.ListenConfig
	if s.Listener == nil {
		listener, err := listenConfig.Listen(ctx, s.Network, s.Address)
		if err != nil {
			return err
		}
		s.Listener = listener
	}
	s.Address = s.Listener.Addr().String()
	go s.Serve(s.Listener)
	return nil
}

// Close closes the listener and every connection the server serves, as
// Server.Close does; see Server.Shutdown to let them end first.
func (s *SimpleServer) Close() error {
	err := s.Server.Close()
	if s.Listener != nil {
		// Also when it is not served yet.
		if lerr := s.Listener.Close(); lerr != nil && !sshd.IsClosedConnError(lerr) && err == nil {
			err = lerr
		}
	}
	return err
}

// ProxyURL returns the URL of the proxy
func (s *SimpleServer) ProxyURL() string {
	u := url.URL{
		Scheme: "ssh",
		Host:   s.Address,
	}
	if s.Username != "" {
		u.User = url.UserPassword(s.Username, s.Password)
	}
	return u.String()
}
