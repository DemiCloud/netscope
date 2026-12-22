// Package sensor runs a long-lived net-scope sensor daemon and the pieces
// that reach it: the unix-socket listener (Serve), the stdio bridge used over
// SSH (Attach) and the SSH client (DialSSH).
package sensor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"

	demibase "github.com/DemiCloud/DemiBase"
	"github.com/demicloud/net-scope/internal/scan"
)

// Config is the daemon configuration file (sensor serve --config).
type Config struct {
	// SocketGroup, when set, gives that group access to the socket (unix only).
	SocketGroup string `toml:"socket_group"`
	// AllowHostChanges permits ARP/DNS/route/hosts modification by clients.
	AllowHostChanges bool `toml:"allow_host_changes"`
	// Passive keeps broadcast, ARP and DHCP capture running while no client
	// is attached. Default true.
	Passive *bool `toml:"passive"`
	// Listen is reserved for the TLS listener; it is not supported yet.
	Listen string `toml:"listen"`
}

// LoadConfig reads path (empty means defaults). A configured network listener
// is refused rather than silently ignored.
func LoadConfig(path string) (Config, error) {
	var c Config
	if path != "" {
		if err := demibase.LoadTOML(path, &c); err != nil {
			return c, err
		}
	}
	if c.Listen != "" {
		return c, errors.New("config: listen is not supported yet (only the local unix socket is served)")
	}
	return c, nil
}

func (c Config) passive() bool { return c.Passive == nil || *c.Passive }

// DefaultSocket is the unix socket path used when --socket is not given:
// /var/run/net-scope/sensor.sock for root, a per-user runtime or cache
// directory otherwise.
func DefaultSocket() string {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		return "/var/run/net-scope/sensor.sock"
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "net-scope", "sensor.sock")
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "net-scope", "sensor.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("net-scope-%d", os.Getuid()), "sensor.sock")
}

// ServeOptions configures Serve.
type ServeOptions struct {
	Socket     string
	Config     Config
	AppVersion string
	Logf       func(format string, args ...any)
}

// Serve listens on the unix socket and serves one client at a time until ctx
// is cancelled. Access control is the socket's file permissions: the parent
// directory is 0700 (0750 with a group), the socket 0600 (0660 with a group).
func Serve(ctx context.Context, o ServeOptions) error {
	if o.Socket == "" {
		o.Socket = DefaultSocket()
	}
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	grouped := o.Config.SocketGroup != ""
	dirMode, sockMode := os.FileMode(0o700), os.FileMode(0o600)
	if grouped {
		dirMode, sockMode = 0o750, 0o660
	}
	dir := filepath.Dir(o.Socket)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	if err := removeStale(o.Socket); err != nil {
		return err
	}
	ln, err := net.Listen("unix", o.Socket)
	if err != nil {
		return err
	}
	defer os.Remove(o.Socket)
	if err := os.Chmod(o.Socket, sockMode); err != nil {
		ln.Close()
		return err
	}
	if grouped {
		if err := applyGroup(dir, o.Socket, o.Config.SocketGroup); err != nil {
			ln.Close()
			return err
		}
	}

	hub := scan.NewHub(scan.EngineOptions{
		HostChangesAllowed: o.Config.AllowHostChanges,
		AppVersion:         o.AppVersion,
	}, o.Config.passive())
	hub.Logf = logf
	defer hub.Close()
	logf("sensor listening on %s (host changes allowed: %v, passive: %v)",
		o.Socket, o.Config.AllowHostChanges, o.Config.passive())

	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() { _ = hub.Attach(conn) }()
	}
}

// removeStale deletes a leftover socket file from a crashed daemon, refusing
// to touch anything that is not a socket or that still answers.
func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !isSocket(fi) {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return fmt.Errorf("a sensor is already running on %s", path)
	}
	return os.Remove(path)
}
