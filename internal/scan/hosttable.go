package scan

import (
	"net"
	"sort"
	"sync"
	"time"
)

// HostRecord is the sensor's merged record of one host: everything it knows
// from any source. Front-ends only display these; they never assemble the host
// list themselves.
type HostRecord struct {
	IP        string    `json:"ip"`
	MAC       string    `json:"mac,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Alive     bool      `json:"alive,omitempty"` // answered a scan probe
	Sources   []string  `json:"sources"`         // scan, arp, dhcp, mdns, ssdp, wsd, service
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// hostTable is the Engine's host database. It persists across scans and
// sessions. An address that was only probed and never answered is not in it.
type hostTable struct {
	mu    sync.Mutex
	hosts map[string]*HostRecord
}

// unicastHost reports whether s is a usable unicast host address.
func unicastHost(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() &&
		!ip.Equal(net.IPv4bcast)
}

// hostFact is one piece of evidence about a host.
type hostFact struct {
	ip, source, mac, vendor, hostname string
	alive                             bool
}

func factsOf(m *ServiceMsg) []hostFact {
	var f []hostFact
	if r := m.Result; r != nil && r.Alive {
		f = append(f, hostFact{ip: r.IP.String(), source: "scan", mac: r.MAC.String(),
			vendor: r.Vendor, hostname: r.Hostname, alive: true})
	}
	if a := m.ARPEntry; a != nil {
		f = append(f, hostFact{ip: a.IP, source: "arp", mac: a.MAC})
	}
	if s := m.BcastSvc; s != nil {
		f = append(f, hostFact{ip: m.BcastIP, source: s.Source})
	}
	if s := m.SvcUpdate; s != nil {
		f = append(f, hostFact{ip: s.IP, source: "service"})
	}
	if d := m.DHCP; d != nil {
		for _, ip := range []string{d.ClientIP, d.OfferedIP} {
			f = append(f, hostFact{ip: ip, source: "dhcp", mac: d.ClientMAC, hostname: d.Hostname})
		}
	}
	return f
}

// observe folds the evidence in m into the table and returns a copy of each
// record that changed.
func (t *hostTable) observe(m *ServiceMsg, now time.Time) []HostRecord {
	var out []HostRecord
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range factsOf(m) {
		if !unicastHost(f.ip) {
			continue
		}
		if t.hosts == nil {
			t.hosts = map[string]*HostRecord{}
		}
		r, ok := t.hosts[f.ip]
		changed := !ok
		if !ok {
			r = &HostRecord{IP: f.ip, FirstSeen: now}
			t.hosts[f.ip] = r
		}
		set := func(dst *string, v string) {
			if v != "" && v != "<nil>" && *dst != v {
				*dst, changed = v, true
			}
		}
		set(&r.MAC, f.mac)
		set(&r.Vendor, f.vendor)
		set(&r.Hostname, f.hostname)
		if f.alive && !r.Alive {
			r.Alive, changed = true, true
		}
		if f.source != "" && !containsStr(r.Sources, f.source) {
			r.Sources = append(r.Sources, f.source)
			sort.Strings(r.Sources)
			changed = true
		}
		if changed {
			r.LastSeen = now
			c := *r
			c.Sources = append([]string(nil), r.Sources...)
			out = append(out, c)
		}
	}
	return out
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
