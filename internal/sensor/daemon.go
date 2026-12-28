// Package sensor runs a long-lived netscope sensor daemon and the pieces
// that reach it: the unix-socket listener (Serve), the stdio bridge used over
// SSH (Attach) and the SSH client (DialSSH).
package sensor

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	demibase "github.com/DemiCloud/DemiBase"
	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/scan"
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
	// Listen is the host:port of the mutual-TLS listener. When unset, it is
	// DefaultPort on all interfaces if AuthorizedClients is not empty, else no
	// network listener is opened.
	Listen string `toml:"listen"`
	// AuthorizedClients lists client pins trusted without pairing, like
	// authorized_keys. Remove an entry to revoke it.
	AuthorizedClients []AuthorizedClient `toml:"authorized_clients"`
	// StateDir holds the daemon identity key, paired clients, pairing tokens
	// and, when set, downloaded data. Default: state/sensor beside a portable
	// binary, else /var/db/netscope (/var/lib/netscope on Linux) for root and
	// the per-user state directory otherwise.
	StateDir string `toml:"state_dir"`
	// Database keeps the host table and the change-event history on disk so
	// they survive restarts. Default false: history lives in memory only.
	Database bool `toml:"database"`
	// DatabaseDir is where the database lives. Default: <state_dir>/db.
	DatabaseDir string `toml:"database_dir"`
	// RetentionDays is how long events are kept. Default 90.
	RetentionDays int `toml:"retention_days"`
}

// historyDir returns the database directory, or "" when the database is off.
func (c Config) historyDir() string {
	if !c.Database {
		return ""
	}
	if c.DatabaseDir != "" {
		return c.DatabaseDir
	}
	return filepath.Join(c.StateDirOrDefault(), "db")
}

func (c Config) retention() time.Duration {
	if c.RetentionDays <= 0 {
		return 0 // engine default
	}
	return time.Duration(c.RetentionDays) * 24 * time.Hour
}

// SystemConfigPath is where the sensor looks for its config when none is
// named: /etc/netscope on Linux, /usr/local/etc/netscope on BSD and macOS,
// %ProgramData%\netscope on Windows.
func SystemConfigPath() string {
	switch runtime.GOOS {
	case "linux":
		return "/etc/netscope/config.toml"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "netscope", "config.toml")
	}
	return "/usr/local/etc/netscope/config.toml"
}

// PortableConfigFile is the daemon config beside a portable binary. It is not
// config.toml, which the GUI rewrites with its own keys.
const PortableConfigFile = "sensor.toml"

// portableDir is the binary's folder in portable mode, else "". A variable so
// tests can fake it.
var portableDir = func() string {
	if d := config.Dirs(); d.Portable {
		return d.Config
	}
	return ""
}

// systemInstall reports whether the daemon owns system-wide state: root, and
// not running from a portable folder.
func systemInstall() bool {
	return runtime.GOOS != "windows" && os.Geteuid() == 0 && portableDir() == ""
}

// ResolveConfigPath picks the config file: an explicit path, else
// $NETSCOPE_CONFIG, else sensor.toml beside a portable binary or the system
// path otherwise, if that file exists, else "" (defaults).
func ResolveConfigPath(path string) string {
	if path != "" {
		return path
	}
	if p := os.Getenv("NETSCOPE_CONFIG"); p != "" {
		return p
	}
	p := SystemConfigPath()
	if dir := portableDir(); dir != "" {
		p = filepath.Join(dir, PortableConfigFile)
	}
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// LoadConfig reads path, resolved by ResolveConfigPath (empty everywhere means
// defaults). A listen address must be an
// explicit host:port.
func LoadConfig(path string) (Config, error) {
	var c Config
	path = ResolveConfigPath(path)
	if path != "" {
		if err := demibase.LoadTOML(path, &c); err != nil {
			return c, err
		}
	}
	if c.Listen != "" {
		_, port, err := net.SplitHostPort(c.Listen)
		if err != nil || port == "" || port == "0" {
			return c, fmt.Errorf("config: listen %q must be host:port with a fixed port", c.Listen)
		}
	}
	seen := map[string]bool{}
	for i, a := range c.AuthorizedClients {
		a.Pin = NormalizePin(a.Pin)
		c.AuthorizedClients[i].Pin = a.Pin
		if !ValidPin(a.Pin) {
			return c, fmt.Errorf("config: authorized_clients[%d]: fingerprint is missing or malformed", i)
		}
		if seen[a.Pin] {
			return c, fmt.Errorf("config: authorized_clients[%d]: duplicate fingerprint", i)
		}
		seen[a.Pin] = true
	}
	// Trusting a remote client is the request to be reachable by it.
	if c.Listen == "" && len(c.AuthorizedClients) > 0 {
		c.Listen = ":" + DefaultPort
	}
	return c, nil
}

// AuthorizedClient is a client trusted by its SPKI pin from the config file.
type AuthorizedClient struct {
	Name string `toml:"name"`
	Pin  string `toml:"fingerprint"`
}

// NewStore returns the pairing store for the config, including its
// authorized clients.
func (c Config) NewStore() *Store {
	st := &Store{Dir: c.StateDirOrDefault()}
	for _, a := range c.AuthorizedClients {
		st.Authorized = append(st.Authorized, Client{Name: cleanName(a.Name, a.Pin), Pin: a.Pin})
	}
	return st
}

// StateDirOrDefault returns the configured state directory or the default.
func (c Config) StateDirOrDefault() string {
	if c.StateDir != "" {
		return c.StateDir
	}
	if dir := portableDir(); dir != "" {
		return filepath.Join(dir, "state", "sensor")
	}
	if systemInstall() {
		if runtime.GOOS == "linux" {
			return "/var/lib/netscope"
		}
		return "/var/db/netscope"
	}
	return filepath.Join(config.StateDir(), "sensor")
}

// DataDirOrDefault is where the daemon keeps downloaded data (the OUI
// database): the state directory when it is configured or system-wide, else
// the data folder the front-ends use (beside a portable binary, or per user).
func (c Config) DataDirOrDefault() string {
	if c.StateDir == "" && !systemInstall() {
		if d := config.DataDir(); d != "" {
			return d
		}
	}
	return c.StateDirOrDefault()
}

// OpenStore opens the pairing store and the daemon identity key, creating the
// key on first use.
func (c Config) OpenStore() (*Store, *ecdsa.PrivateKey, error) {
	st := c.NewStore()
	key, err := LoadOrCreateKey(st.KeyPath())
	if err != nil {
		return nil, nil, err
	}
	return st, key, nil
}

func (c Config) passive() bool { return c.Passive == nil || *c.Passive }

// systemSocket is the root or service daemon's socket.
var systemSocket = "/var/run/netscope/sensor.sock"

// DefaultSocket is the unix socket path used when --socket is not given:
// /var/run/netscope/sensor.sock for root, the service manager's runtime
// directory when it provides one (systemd RuntimeDirectory=), a per-user
// runtime or cache directory otherwise.
func DefaultSocket() string {
	if runtime.GOOS != "windows" {
		if os.Geteuid() == 0 {
			return systemSocket
		}
		if d, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":"); d != "" {
			return filepath.Join(d, "sensor.sock")
		}
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "netscope", "sensor.sock")
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "netscope", "sensor.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("netscope-%d", os.Getuid()), "sensor.sock")
}

// clientSocket is where attach and status connect by default: DefaultSocket,
// or the system sensor's socket when only that one exists.
func clientSocket() string {
	own := DefaultSocket()
	if runtime.GOOS == "windows" {
		return own
	}
	if _, err := os.Stat(own); err == nil {
		return own
	}
	// A permission error still selects it, so the dial reports the real cause.
	if _, err := os.Stat(systemSocket); !errors.Is(err, fs.ErrNotExist) {
		return systemSocket
	}
	return own
}

// ServeOptions configures Serve.
type ServeOptions struct {
	Socket     string
	Config     Config
	ConfigPath string // as given to LoadConfig; only named in messages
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
	logf("starting NetScope %s sensor", o.AppVersion)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	grouped := o.Config.SocketGroup != ""
	dirMode, sockMode := os.FileMode(0o700), os.FileMode(0o600)
	if grouped {
		dirMode, sockMode = 0o750, 0o660
	}
	dir := filepath.Dir(o.Socket)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	lock, err := lockSocket(o.Socket)
	if err != nil {
		return err
	}
	defer lock.Close()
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

	data := o.Config.DataDirOrDefault()
	if _, err := os.Stat(filepath.Join(data, scan.OUIFileName)); err == nil {
		scan.ReloadVendorDB(data) // an earlier "oui-update" saved it there
	}
	hub := scan.NewHub(scan.EngineOptions{
		DataDir:            data,
		HostChangesAllowed: o.Config.AllowHostChanges,
		AppVersion:         o.AppVersion,
		HistoryDir:         o.Config.historyDir(),
		HistoryRetention:   o.Config.retention(),
		Logf:               logf,
	}, o.Config.passive())
	hub.Logf = logf
	if !grouped { // a group-shared sensor is not stoppable by one member
		hub.OnStop = cancel
	}
	defer hub.Close()
	go serveStatus(ctx, StatusSocket(o.Socket), sockMode, hub, logf)
	logf("sensor listening on %s (host changes allowed: %v, passive: %v)",
		o.Socket, o.Config.AllowHostChanges, o.Config.passive())

	st, key, err := o.Config.OpenStore()
	if o.Config.Listen == "" {
		if err == nil { // the identity is only needed once a listener is on
			pin, _ := SPKIPin(&key.PublicKey)
			announce(logf, pin, o.ConfigPath, nil, st)
		}
	} else {
		if err != nil {
			ln.Close()
			return err
		}
		tln, err := net.Listen("tcp", o.Config.Listen)
		if err != nil {
			ln.Close()
			return err
		}
		pin, _ := SPKIPin(&key.PublicKey)
		logf("mutual TLS enabled (state %s)", st.Dir)
		announce(logf, pin, o.ConfigPath, tln.Addr(), st)
		go func() {
			if err := ServeTLS(ctx, tln, key, st, hub, logf); err != nil {
				logf("tls listener stopped: %v", err)
			}
		}()
	}

	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() { _ = hub.AttachLocal(conn) }()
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
