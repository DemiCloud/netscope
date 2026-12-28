// Package config loads and persists NetScope settings from a TOML file.
//
// Locations come from DemiBase (see Dirs). The config file is config.toml in
// Dirs().Config; a config.toml beside the executable selects portable mode,
// where state and data live beside the executable as well.
//
// If no file is found, built-in defaults are used and nothing is written.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/DemiCloud/DemiBase"
	"github.com/demicloud/netscope/internal/scan"
	"github.com/pelletier/go-toml/v2"
)

// AppID names the per-user folders.
const AppID = "netscope"

// File is the config filename looked for in each search location.
const File = "config.toml"

// Config is the top-level structure that maps to the TOML file.
type Config struct {
	Scan ScanConfig `toml:"scan"`

	// Update controls the GUI's release check.
	Update UpdateConfig `toml:"update"`

	// Notify controls desktop notifications raised by the GUI.
	Notify NotifyConfig `toml:"notify"`

	// DefaultMode controls which UI is launched when netscope is run with no
	// subcommand.  Valid values: "scan", "tui", "gui", "" (empty = platform
	// default: GUI on Windows, CLI elsewhere).
	DefaultMode string `toml:"default_mode"`

	// CloseSensorOnExit stops the local sensor daemon when the GUI closes, as
	// a traditional desktop application would. When false the daemon keeps
	// running and the next launch reattaches to it. Default true.
	CloseSensorOnExit bool `toml:"close_sensor_on_exit"`

	// CloseSensor is the retired keep/stop/ask form of CloseSensorOnExit. It
	// is read once to carry an old choice over and never written back.
	CloseSensor string `toml:"close_sensor,omitempty"`

	// Sensors are the saved remote sensors shown in the GUI sensor picker.
	// They hold no secrets: SSH authentication is left to the system ssh client
	// and a TLS sensor is identified by its public-key pin; the client private
	// key lives in its own 0600 file.
	Sensors []SensorConfig `toml:"sensors"`

	// Profiles are named scan-behaviour presets (see profiles.go). When none
	// are defined the built-in ones are offered; nothing is written for them.
	Profiles []Profile `toml:"profiles"`
}

// UpdateConfig holds the update-check settings.
type UpdateConfig struct {
	// Check looks for a newer release on GitHub when the GUI starts and
	// only reports it; nothing is downloaded. Default true.
	Check bool `toml:"check"`
}

// NotifyConfig holds the desktop-notification settings. Everything is off
// unless enabled here.
type NotifyConfig struct {
	// NewDevice raises an OS notification when the sensor reports a device
	// it has not seen before (after its start-up settle window). Default false.
	NewDevice bool `toml:"new_device"`

	// Settle is how many seconds after the GUI starts before new-device
	// notifications may show, so devices found during start-up are not
	// announced as arrivals. 0 disables the wait. Default 120.
	Settle int `toml:"settle"`
}

// DefaultNotifySettle is the default Notify.Settle in seconds.
const DefaultNotifySettle = 120

// SensorConfig describes one remote sensor, reached over SSH or direct
// mutual TLS (exactly one of SSH and TLS is set).
type SensorConfig struct {
	Name string `toml:"name"`
	// SSH is "host", "user@host" or "ssh://user@host:port".
	SSH string `toml:"ssh"`
	// RemoteCommand is the netscope binary on the sensor (default "netscope").
	RemoteCommand string `toml:"remote_command,omitempty"`
	// RemoteSocket overrides the sensor's daemon socket path.
	RemoteSocket string `toml:"remote_socket,omitempty"`
	// TLS is the host:port of the sensor's mutual-TLS listener.
	TLS string `toml:"tls,omitempty"`
	// Pin is the sensor's SPKI SHA-256 (hex), set when pairing.
	Pin string `toml:"fingerprint,omitempty"`
	// Socks is an optional SOCKS5 proxy (host:port) to reach a TLS sensor.
	Socks string `toml:"socks,omitempty"`
}

// ScanConfig holds all tunable scan parameters.
type ScanConfig struct {
	// Timeout is a Go duration string, e.g. "1s", "500ms".
	Timeout string `toml:"timeout"`

	Concurrency int `toml:"concurrency"`

	// Ports scanned via TCP connect on every alive host.
	Ports []int `toml:"ports"`

	// PingFirst skips TCP scan on hosts that don't respond to ICMP.
	PingFirst bool `toml:"ping_first"`

	// BroadcastListen is how long to listen for mDNS/SSDP traffic.
	// Set to "0s" to disable broadcast discovery entirely.
	BroadcastListen string `toml:"broadcast_listen"`

	// SNMPCommunity is the SNMP v2c community string.
	// Leave empty to disable SNMP probing.
	SNMPCommunity string `toml:"snmp_community"`

	// Interface name to use for ARP scanning, e.g. "eth0".
	// Leave empty to auto-detect from routing table.
	Interface string `toml:"interface"`

	// BannerGrab enables lightweight HTTP/SSH/FTP banner grabbing from open ports.
	BannerGrab bool `toml:"banner_grab"`

	// NetBIOS enables NetBIOS Name Service queries (UDP 137) for Windows host names.
	NetBIOS bool `toml:"netbios"`

	// SOCKSProxy routes all TCP scan traffic through a SOCKS5 proxy.
	// Format: "host:port" e.g. "127.0.0.1:1080".
	// When set, ARP, ICMP, mDNS, SSDP, WSD, NetBIOS, and SNMP are disabled.
	SOCKSProxy string `toml:"socks_proxy"`

	// DefaultTarget is pre-filled in the GUI target box on startup.
	// Example: "192.168.1.0/24"
	DefaultTarget string `toml:"default_target"`

	// ServiceMinConfidence is the minimum confidence score (0–100) a service
	// identification must exceed to appear in the Services tab and the View All
	// Services dialog. Services with Confidence <= this value are hidden.
	// Default: 60.
	ServiceMinConfidence int `toml:"service_min_confidence"`

	// ProtocolHandlers maps protocol names to custom launch commands.
	// Supported keys: "http", "https", "ssh", "rdp", "ftp", "telnet", "smb".
	// Each value is a command template where %s is replaced by the host IP.
	// An empty or missing key falls back to the OS default handler.
	// Example: {"ssh": "putty.exe -ssh %s", "rdp": "mstsc.exe /v:%s"}
	ProtocolHandlers map[string]string `toml:"protocol_handlers"`

	// ThrottlePreset controls how aggressively the scanner probes the network.
	// Valid values: "aggressive", "balanced" (default), "polite".
	// "polite" caps concurrency, rate-limits probes, adds jitter, and avoids
	// raw-socket operations — suitable for environments with IDS/firewalls.
	ThrottlePreset string `toml:"throttle_preset"`

	// AllPorts overrides the Ports list and scans all TCP ports 1–65535.
	// Enabling this significantly increases scan time; use with Balanced or Polite
	// throttle preset to avoid fd exhaustion.
	AllPorts bool `toml:"all_ports"`
}

// Default returns the built-in defaults. Used when no config file exists
// and as a baseline before merging a loaded file.
func Default() Config {
	return Config{
		CloseSensorOnExit: true,
		Update:            UpdateConfig{Check: true},
		Notify:            NotifyConfig{Settle: DefaultNotifySettle},
		Scan: ScanConfig{
			Timeout:     "1s",
			Concurrency: 256,
			Ports: []int{
				21,   // FTP
				22,   // SSH
				23,   // Telnet
				25,   // SMTP
				80,   // HTTP
				443,  // HTTPS
				445,  // SMB
				3389, // RDP
				8080, // HTTP-alt
				8443, // HTTPS-alt
			},
			PingFirst:            true,
			BroadcastListen:      "3s",
			SNMPCommunity:        "public",
			BannerGrab:           true,
			NetBIOS:              true,
			ServiceMinConfidence: 60,
			ThrottlePreset:       scan.ThrottleBalanced,
		},
	}
}

// Load reads config.toml from the config folder and returns the merged result
// with its path. Missing files are not an error: defaults are returned with an
// empty path, and nothing is written to disk.
func Load() (Config, string, error) {
	p := ConfigPath()
	if p == "" {
		return Default(), "", nil
	}
	cfg, err := loadFile(p)
	if err == nil {
		return cfg, p, nil
	}
	if !os.IsNotExist(err) {
		return Default(), "", fmt.Errorf("config: parse error in %s: %w", p, err)
	}
	return Default(), "", nil
}

// ToScanConfig converts the TOML config into a scan.Config.
func (c Config) ToScanConfig() scan.Config {
	timeout := parseDurationOr(c.Scan.Timeout, time.Second)
	bl := parseDurationOr(c.Scan.BroadcastListen, 3*time.Second)

	return scan.Config{
		Timeout:         timeout,
		Concurrency:     c.Scan.Concurrency,
		Ports:           c.Scan.Ports,
		PingFirst:       c.Scan.PingFirst,
		BroadcastListen: bl,
		SNMPCommunity:   c.Scan.SNMPCommunity,
		Interface:       c.Scan.Interface,
		BannerGrab:      c.Scan.BannerGrab,
		NetBIOS:         c.Scan.NetBIOS,
		SOCKSProxy:      c.Scan.SOCKSProxy,
		ThrottlePreset:  c.Scan.ThrottlePreset,
		AllPorts:        c.Scan.AllPorts,
	}
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

var (
	dirsOnce sync.Once
	dirs     demibase.Dirs
)

// Dirs returns the resolved per-user folders. It creates nothing on disk.
// On failure every folder is "".
func Dirs() demibase.Dirs {
	dirsOnce.Do(func() { dirs, _ = demibase.Find(AppID, File) })
	return dirs
}

// DataDir returns the directory for per-user data files (e.g. oui.json), or ""
// if it cannot be determined.
func DataDir() string { return Dirs().Data }

// StateDir returns the directory for UI state, or "" if it cannot be determined.
func StateDir() string { return Dirs().State }

func loadFile(path string) (Config, error) {
	if _, err := os.Stat(path); err != nil {
		return Default(), err
	}
	cfg := Default()
	err := demibase.LoadTOML(path, &cfg)
	switch cfg.CloseSensor {
	case "keep":
		cfg.CloseSensorOnExit = false
	case "stop":
		cfg.CloseSensorOnExit = true
	}
	cfg.CloseSensor = ""
	return cfg, err
}

// SaveTo writes cfg to an explicit path as TOML, atomically and with mode
// 0600. It leaves no backup file beside the config.
func SaveTo(cfg Config, path string) error {
	data, err := toml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return demibase.WriteFile(path, data, 0o600)
}

// ConfigPath returns the config file path in the config folder. The file may
// not exist yet. Returns "" if the folder cannot be determined.
func ConfigPath() string {
	d := Dirs().Config
	if d == "" {
		return ""
	}
	return filepath.Join(d, File)
}

// ExeLocalPath returns the path to config.toml in the same directory as the
// running executable. Creating a file there selects portable mode.
func ExeLocalPath() string {
	exe, err := os.Executable()
	if err != nil {
		return File
	}
	return filepath.Join(filepath.Dir(exe), File)
}

// ParseTimeout parses the Timeout string, returning 1s on error.
func (s ScanConfig) ParseTimeout() time.Duration {
	return parseDurationOr(s.Timeout, time.Second)
}

func parseDurationOr(s string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	return fallback
}
