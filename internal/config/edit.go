package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

// ScanForm is the text and checkbox form of the editable scan settings, as a
// settings dialog holds them. It carries no other config (sensors, protocol
// handlers, default mode), which Apply leaves untouched.
type ScanForm struct {
	Timeout, Concurrency, Ports, SNMPCommunity, Interface string
	BroadcastListen, DefaultTarget, SOCKSProxy            string
	ServiceMinConfidence                                  string
	ThrottlePreset                                        string
	PingFirst, BannerGrab, NetBIOS, AllPorts              bool
	CloseSensorOnExit                                     bool
	CheckUpdates, NotifyNewDevice                         bool
	NotifySettle                                          string // seconds
}

// NewScanForm returns the form values for c.
func NewScanForm(c Config) ScanForm {
	s := c.Scan
	conf := s.ServiceMinConfidence
	if conf <= 0 {
		conf = 60
	}
	return ScanForm{
		Timeout: s.Timeout, Concurrency: strconv.Itoa(s.Concurrency), Ports: JoinPorts(s.Ports),
		SNMPCommunity: s.SNMPCommunity, Interface: s.Interface, BroadcastListen: s.BroadcastListen,
		DefaultTarget: s.DefaultTarget, SOCKSProxy: s.SOCKSProxy,
		ServiceMinConfidence: strconv.Itoa(conf), ThrottlePreset: s.ThrottlePreset,
		PingFirst: s.PingFirst, BannerGrab: s.BannerGrab, NetBIOS: s.NetBIOS, AllPorts: s.AllPorts,
		CloseSensorOnExit: c.CloseSensorOnExit,
		CheckUpdates:      c.Update.Check, NotifyNewDevice: c.Notify.NewDevice,
		NotifySettle: strconv.Itoa(c.Notify.Settle),
	}
}

// Apply validates f and returns c with its scan settings replaced. Everything
// outside the form is kept. The error text is suitable for showing to a user.
func (c Config) Apply(f ScanForm) (Config, error) {
	timeout := strings.TrimSpace(f.Timeout)
	if _, err := time.ParseDuration(timeout); err != nil {
		return c, errors.New(`Timeout must be a duration such as "1s" or "500ms"`)
	}
	concur, err := strconv.Atoi(strings.TrimSpace(f.Concurrency))
	if err != nil || concur < 1 {
		return c, errors.New("Concurrency must be a positive integer")
	}
	ports, err := ParsePorts(f.Ports)
	if err != nil {
		return c, err
	}
	bcast := strings.TrimSpace(f.BroadcastListen)
	if bcast != "" {
		if _, err := time.ParseDuration(bcast); err != nil {
			return c, errors.New(`Broadcast listen must be a duration such as "3s"`)
		}
	}
	proxy := strings.TrimSpace(f.SOCKSProxy)
	if proxy != "" {
		if _, _, err := net.SplitHostPort(proxy); err != nil {
			return c, errors.New("SOCKS5 proxy must be host:port")
		}
		if _, err := scan.MakeDialFunc(proxy); err != nil {
			return c, fmt.Errorf("SOCKS5 proxy address is invalid: %v", err)
		}
	}
	conf := 60
	if t := strings.TrimSpace(f.ServiceMinConfidence); t != "" {
		v, err := strconv.Atoi(t)
		if err != nil || v < 0 || v > 99 {
			return c, errors.New("Service confidence must be an integer from 0 to 99")
		}
		conf = v
	}
	settle := DefaultNotifySettle
	if t := strings.TrimSpace(f.NotifySettle); t != "" {
		v, err := strconv.Atoi(t)
		if err != nil || v < 0 || v > 3600 {
			return c, errors.New("Notification settle must be a number of seconds from 0 to 3600")
		}
		settle = v
	}
	c.CloseSensorOnExit = f.CloseSensorOnExit
	c.Update.Check = f.CheckUpdates
	c.Notify.NewDevice, c.Notify.Settle = f.NotifyNewDevice, settle
	s := c.Scan
	s.Timeout, s.Concurrency, s.Ports = timeout, concur, ports
	s.SNMPCommunity = strings.TrimSpace(f.SNMPCommunity)
	s.Interface = strings.TrimSpace(f.Interface)
	s.BroadcastListen = bcast
	s.DefaultTarget = strings.TrimSpace(f.DefaultTarget)
	s.SOCKSProxy = proxy
	s.ServiceMinConfidence = conf
	if f.ThrottlePreset != "" {
		s.ThrottlePreset = f.ThrottlePreset
	}
	s.PingFirst, s.BannerGrab, s.NetBIOS, s.AllPorts = f.PingFirst, f.BannerGrab, f.NetBIOS, f.AllPorts
	c.Scan = s
	return c, nil
}

// ParsePorts parses a comma-separated port list; blank entries are skipped.
func ParsePorts(s string) ([]int, error) {
	var ports []int
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		p, err := strconv.Atoi(t)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("Ports must be comma-separated integers from 1 to 65535")
		}
		ports = append(ports, p)
	}
	return ports, nil
}

// JoinPorts formats ports as "80, 443".
func JoinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

// WithProtocolHandlers returns c with the non-empty entries of h as its
// protocol handlers; blank values are dropped and an empty set becomes nil.
func (c Config) WithProtocolHandlers(h map[string]string) Config {
	var out map[string]string
	for k, v := range h {
		if v = strings.TrimSpace(v); v != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	c.Scan.ProtocolHandlers = out
	return c
}

// ExistingPath returns the config file already on disk, checking the config
// folder and then the executable's folder, or "" when there is none.
func ExistingPath() string {
	for _, p := range []string{ConfigPath(), ExeLocalPath()} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
