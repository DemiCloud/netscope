package config

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
)

// Profile is a named set of scan-behaviour settings, stored in config.toml as
// one [[profiles]] table. It covers how a scan probes, not where it goes or
// which sensor runs it.
type Profile struct {
	Name            string `toml:"name"`
	Timeout         string `toml:"timeout"`
	Concurrency     int    `toml:"concurrency"`
	Ports           []int  `toml:"ports"`
	AllPorts        bool   `toml:"all_ports"`
	PingFirst       bool   `toml:"ping_first"`
	BroadcastListen string `toml:"broadcast_listen"`
	// SNMPCommunity is empty to disable SNMP probing.
	SNMPCommunity string `toml:"snmp_community"`
	BannerGrab    bool   `toml:"banner_grab"`
	NetBIOS       bool   `toml:"netbios"`
	// ThrottlePreset is "aggressive", "balanced" or "polite".
	ThrottlePreset string `toml:"throttle_preset"`
	// UseProxy turns Proxy Mode on (the SOCKS5 proxy itself is a Setting).
	UseProxy bool `toml:"use_proxy"`
	// PassiveOnly means no active probing: scans are refused and only the
	// passive listeners run.
	PassiveOnly bool `toml:"passive_only"`
}

// BuiltinProfiles returns the profiles offered when config.toml defines none.
func BuiltinProfiles() []Profile {
	d := Default().Scan
	base := Profile{
		Timeout: d.Timeout, Concurrency: d.Concurrency, Ports: d.Ports,
		PingFirst: true, BroadcastListen: d.BroadcastListen, SNMPCommunity: d.SNMPCommunity,
		BannerGrab: true, NetBIOS: true, ThrottlePreset: scan.ThrottleBalanced,
	}
	with := func(name string, f func(*Profile)) Profile {
		p := base
		p.Ports = append([]int(nil), base.Ports...)
		p.Name = name
		f(&p)
		return p
	}
	return []Profile{
		with("Passive-only", func(p *Profile) {
			p.PassiveOnly, p.BannerGrab, p.NetBIOS, p.SNMPCommunity = true, false, false, ""
			p.PingFirst, p.ThrottlePreset = false, scan.ThrottlePolite
		}),
		with("Fast sweep", func(p *Profile) {
			p.Timeout, p.Concurrency, p.Ports = "500ms", 512, []int{22, 80, 443}
			p.BannerGrab, p.NetBIOS, p.SNMPCommunity = false, false, ""
			p.BroadcastListen, p.ThrottlePreset = "0s", scan.ThrottleAggressive
		}),
		with("Privileged deep scan", func(p *Profile) {
			p.Timeout, p.Concurrency, p.AllPorts = "3s", 256, true
			p.BroadcastListen, p.ThrottlePreset = "10s", scan.ThrottleBalanced
		}),
		with("SOCKS-safe remote scan", func(p *Profile) {
			p.Timeout, p.Concurrency, p.UseProxy = "5s", 32, true
			p.PingFirst, p.NetBIOS, p.SNMPCommunity = false, false, ""
			p.BroadcastListen, p.ThrottlePreset = "0s", scan.ThrottlePolite
		}),
		with("Production-safe", func(p *Profile) {
			p.Timeout, p.Concurrency = "2s", 16
			p.Ports = []int{22, 80, 443}
			p.NetBIOS, p.SNMPCommunity, p.ThrottlePreset = false, "", scan.ThrottlePolite
		}),
	}
}

// EffectiveProfiles returns the configured profiles, or the built-in ones
// when none are configured.
func (c Config) EffectiveProfiles() []Profile {
	if len(c.Profiles) > 0 {
		return c.Profiles
	}
	return BuiltinProfiles()
}

// FindProfile returns the effective profile called name (case-insensitive).
func (c Config) FindProfile(name string) (Profile, bool) {
	for _, p := range c.EffectiveProfiles() {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Profile{}, false
}

// Validate reports the first problem with p. The text suits a dialog.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("Profile name is required")
	}
	if _, err := time.ParseDuration(p.Timeout); err != nil {
		return errors.New(`Timeout must be a duration such as "1s" or "500ms"`)
	}
	if p.Concurrency < 1 {
		return errors.New("Concurrency must be a positive integer")
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			return errors.New("Ports must be integers from 1 to 65535")
		}
	}
	if p.BroadcastListen != "" {
		if _, err := time.ParseDuration(p.BroadcastListen); err != nil {
			return errors.New(`Broadcast listen must be a duration such as "3s"`)
		}
	}
	switch p.ThrottlePreset {
	case scan.ThrottleAggressive, scan.ThrottleBalanced, scan.ThrottlePolite:
	default:
		return errors.New("Throttle preset must be aggressive, balanced or polite")
	}
	return nil
}

// ValidateProfiles checks every profile and that names are unique
// (case-insensitive).
func ValidateProfiles(list []Profile) error {
	seen := map[string]bool{}
	for _, p := range list {
		if err := p.Validate(); err != nil {
			return errors.New(p.Name + ": " + err.Error())
		}
		k := strings.ToLower(strings.TrimSpace(p.Name))
		if seen[k] {
			return errors.New("Profile name already in use: " + p.Name)
		}
		seen[k] = true
	}
	return nil
}

// ApplyProfile returns c with the profile's scan behaviour overlaid on c.Scan.
// Default target, interface, SOCKS proxy address, handlers and the rest are
// kept.
func (c Config) ApplyProfile(p Profile) Config {
	s := c.Scan
	s.Timeout, s.Concurrency = p.Timeout, p.Concurrency
	s.Ports, s.AllPorts = append([]int(nil), p.Ports...), p.AllPorts
	s.PingFirst, s.BroadcastListen, s.SNMPCommunity = p.PingFirst, p.BroadcastListen, p.SNMPCommunity
	s.BannerGrab, s.NetBIOS, s.ThrottlePreset = p.BannerGrab, p.NetBIOS, p.ThrottlePreset
	c.Scan = s
	return c
}

// ProfileForm is the text and checkbox form of a Profile, as a dialog holds it.
type ProfileForm struct {
	Name, Timeout, Concurrency, Ports, BroadcastListen, SNMPCommunity, ThrottlePreset string
	AllPorts, PingFirst, BannerGrab, NetBIOS, UseProxy, PassiveOnly                   bool
}

// NewProfileForm returns the form values for p.
func NewProfileForm(p Profile) ProfileForm {
	return ProfileForm{
		Name: p.Name, Timeout: p.Timeout, Concurrency: strconv.Itoa(p.Concurrency), Ports: JoinPorts(p.Ports),
		BroadcastListen: p.BroadcastListen, SNMPCommunity: p.SNMPCommunity, ThrottlePreset: p.ThrottlePreset,
		AllPorts: p.AllPorts, PingFirst: p.PingFirst, BannerGrab: p.BannerGrab, NetBIOS: p.NetBIOS,
		UseProxy: p.UseProxy, PassiveOnly: p.PassiveOnly,
	}
}

// Parse validates f and returns the Profile it describes.
func (f ProfileForm) Parse() (Profile, error) {
	concur, err := strconv.Atoi(strings.TrimSpace(f.Concurrency))
	if err != nil {
		return Profile{}, errors.New("Concurrency must be a positive integer")
	}
	ports, err := ParsePorts(f.Ports)
	if err != nil {
		return Profile{}, err
	}
	preset := f.ThrottlePreset
	if preset == "" {
		preset = scan.ThrottleBalanced
	}
	p := Profile{
		Name: strings.TrimSpace(f.Name), Timeout: strings.TrimSpace(f.Timeout), Concurrency: concur,
		Ports: ports, AllPorts: f.AllPorts, PingFirst: f.PingFirst,
		BroadcastListen: strings.TrimSpace(f.BroadcastListen), SNMPCommunity: strings.TrimSpace(f.SNMPCommunity),
		BannerGrab: f.BannerGrab, NetBIOS: f.NetBIOS, ThrottlePreset: preset,
		UseProxy: f.UseProxy, PassiveOnly: f.PassiveOnly,
	}
	return p, p.Validate()
}
