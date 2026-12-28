package scan

import (
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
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
	// ID is the stable identity of the device: shared by every record (address)
	// of one device, and kept when its IP or MAC changes. See identity.go.
	ID        string   `json:"id,omitempty"`
	Idents    []string `json:"idents,omitempty"`     // identifiers seen at this address
	MaybeSame string   `json:"maybe_same,omitempty"` // ID of a device that may be the same
	// Via lists the identifiers (or "manual") that linked this address to its device.
	Via []string `json:"via,omitempty"`
	// OS is the best guess from everything heard about the host, scanned or not.
	OS           OSHint `json:"os,omitempty"`
	OSConfidence uint8  `json:"os_confidence,omitempty"`
	// What the entity is and offers, from every source that spoke about it.
	// Addrs and MACs list every address and MAC of the device; IP is the lowest address.
	Addrs         []string       `json:"addrs,omitempty"`
	MACs          []string       `json:"macs,omitempty"`
	Class         string         `json:"class,omitempty"`
	ClassInferred bool           `json:"class_inferred,omitempty"`
	Gateway       bool           `json:"gateway,omitempty"`
	Ports         []int          `json:"ports,omitempty"`   // open TCP ports seen by a scan or probe
	Banners       map[int]string `json:"banners,omitempty"` // latest probe banner per port
	// Services are what the host announced (mDNS, SSDP, WSD) or a scan found.
	Services []ServiceInfo `json:"services,omitempty"`
	// Manual marks an address the user placed on its device; the matcher never moves it.
	// Apart lists the addresses the user separated it from (see hostoverride.go).
	Manual bool     `json:"manual,omitempty"`
	Apart  []string `json:"apart,omitempty"`
	// Iface is the local interface that reaches this address, Subnet its
	// network and VLAN the 802.1Q ID when the interface name carries one. They
	// are inferred from the local subnets (no switch credentials), so an
	// off-link host has none. Ifaces lists every interface of the entity.
	Iface  string   `json:"iface,omitempty"`
	Subnet string   `json:"subnet,omitempty"`
	VLAN   int      `json:"vlan,omitempty"`
	Ifaces []string `json:"ifaces,omitempty"`
}

// hostTable is the Engine's host database. It persists across scans and
// sessions. An address that was only probed and never answered is not in it.
type hostTable struct {
	mu    sync.Mutex
	hosts map[string]*HostRecord
	state map[string]*hostState // per-host change-detection state, by IP
	// macIPs lists the addresses each MAC has been seen at.
	macIPs map[string]map[string]bool
	// learnUntil suppresses new-device events while the table is first being
	// filled (see learnWindow).
	learnUntil time.Time
	recent     map[string]time.Time // dedupe for mac-changed events
	// Identity index (identity.go): the devices holding each identifier, and
	// the identifiers of each device.
	byIdent    map[string]map[string]bool
	hostIdents map[string]map[string]bool
	// segment maps an address to the local segment that reaches it; nil
	// leaves records without one.
	segment func(ip string) (netinfo.Segment, bool)
}

// hostState is what change detection remembers about a host beyond its
// HostRecord.
type hostState struct {
	ports      map[int]string // open TCP port -> service name
	portsKnown bool           // a completed scan has set ports
	heard      time.Time      // last evidence other than the OS ARP cache
	missed     int            // consecutive failed liveness checks
	gone       bool
}

// learnWindow is how long after an empty start new devices are recorded
// without an event: the first scan of a network finds everything "new".
var learnWindow = 2 * time.Minute

func (t *hostTable) init(now time.Time) {
	if t.hosts == nil {
		t.hosts = map[string]*HostRecord{}
		t.state = map[string]*hostState{}
		t.macIPs = map[string]map[string]bool{}
		t.recent = map[string]time.Time{}
	}
}

func (t *hostTable) noteMAC(mac, ip string) {
	if mac == "" {
		return
	}
	if t.macIPs[mac] == nil {
		t.macIPs[mac] = map[string]bool{}
	}
	t.macIPs[mac][ip] = true
}

// groupMAC reports whether mac is a broadcast or multicast address.
func groupMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) > 0 && hw[0]&0x01 != 0
}

// linkDualStack joins r to any record of the other IP family seen with the
// same MAC: an IPv4 and an IPv6 address answering from one hardware address
// are one interface, even when the MAC is randomised (which never links two
// addresses of the same family, where a duplicated MAC is plausible). A MAC
// that several devices share (VRRP) never links. It reports whether r's
// device changed.
func (t *hostTable) linkDualStack(r *HostRecord, mac string) bool {
	if mac == "" || sharedMAC(mac) || r.Manual {
		return false
	}
	v4 := isIPv4(r.IP)
	changed := false
	for ip := range t.macIPs[mac] {
		o := t.hosts[ip]
		if o == nil || o == r || o.Manual || isIPv4(ip) == v4 || o.ID == r.ID {
			continue
		}
		if r.ID == "" || o.ID == "" {
			continue
		}
		t.mergeHosts(r.ID, o.ID)
		changed = true
	}
	return changed
}

// unicastHost reports whether s is a usable unicast host address.
func unicastHost(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() &&
		!ip.Equal(net.IPv4bcast)
}

// hostFact is one piece of evidence about a host.
type hostFact struct {
	ip, source, mac, vendor, hostname, uuid string
	mdns                                    string // lower-cased "type|instance" of an mDNS announcement
	alive                                   bool
	os                                      OSHint // OS guess this evidence supports
	osConf                                  uint8
	class                                   IdentField
	gateway                                 bool
	ports                                   []int
	banners                                 map[int]string
	svcs                                    []ServiceInfo
}

func factsOf(m *ServiceMsg) []hostFact {
	var f []hostFact
	if r := m.Result; r != nil && r.Alive {
		f = append(f, hostFact{ip: r.IP.String(), source: "scan", mac: r.MAC.String(),
			vendor: r.Vendor, hostname: r.Hostname, alive: true, os: r.OS, osConf: r.OSConfidence,
			class: r.Device.Class, gateway: r.IsGateway, ports: r.OpenPorts, svcs: r.Services})
	}
	if p := m.ProbeResult; p != nil && p.IP != "" {
		hf := hostFact{ip: p.IP, source: "probe"}
		switch p.Result {
		case "", "timeout", "refused":
		default:
			hf.ports = []int{p.Port}
			if p.Result != "open" {
				hf.banners = map[int]string{p.Port: p.Result}
			}
		}
		f = append(f, hf)
	}
	if a := m.ARPEntry; a != nil {
		f = append(f, hostFact{ip: a.IP, source: "arp", mac: a.MAC})
	}
	if s := m.BcastSvc; s != nil {
		hf := hostFact{ip: m.BcastIP, source: s.Source}
		hf.os, hf.osConf = passiveOSGuess("", "", []ServiceInfo{*s})
		hf.svcs = []ServiceInfo{*s}
		if s.Source == "mdns" && s.Name != "" && s.Type != "" {
			hf.mdns = strings.ToLower(s.Type + "|" + s.Name)
		}
		if v := m.WSDView; v != nil && v.EndpointUUID != "" && v.EndpointUUID != "—" {
			hf.uuid = v.EndpointUUID
		}
		f = append(f, hf)
	}
	if s := m.SvcUpdate; s != nil {
		f = append(f, hostFact{ip: s.IP, source: "service"})
	}
	if e := m.NDP; e != nil {
		// IPv6 addresses bound to a MAC join that MAC's entity like an ARP entry.
		v6 := netinfo.NewV6Table()
		v6.Observe(*e, time.Now())
		for _, a := range v6.Entries() {
			if a.Scope != "ipv4" {
				f = append(f, hostFact{ip: a.IP, source: "ndp", mac: a.MAC})
			}
		}
	}
	if d := m.DHCP; d != nil {
		// An offer is only a proposal and a release gives the address up; see
		// lease.go for how a requested address is confirmed.
		var ips []string
		if d.Type != netinfo.DHCPRelease {
			ips = append(ips, d.ClientIP)
		}
		if d.Type == netinfo.DHCPAck {
			ips = append(ips, d.OfferedIP)
		}
		for _, ip := range ips {
			hf := hostFact{ip: ip, source: "dhcp", mac: d.ClientMAC, hostname: d.Hostname}
			if d.VendorClass != "" {
				hf.os, hf.osConf = passiveOSGuess("", d.VendorClass, nil)
			}
			f = append(f, hf)
		}
	}
	return f
}

// observe folds the evidence in m into the table and returns a copy of each
// record that changed.
func (t *hostTable) observe(m *ServiceMsg, now time.Time) []HostRecord {
	recs, _ := t.observeEv(m, now, nil)
	return recs
}

// observeEv is observe plus the change events the evidence caused. cover
// reports whether the scan that produced m probed a port (nil = all ports);
// a port that was not probed cannot be reported closed.
func (t *hostTable) observeEv(m *ServiceMsg, now time.Time, cover func(int) bool) ([]HostRecord, []HostEvent) {
	var changedRecs []*HostRecord
	var evs []HostEvent
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range factsOf(m) {
		if !unicastHost(f.ip) {
			continue
		}
		t.init(now)
		if t.learnUntil.IsZero() {
			t.learnUntil = now.Add(learnWindow)
		}
		mac := normMAC(f.mac)
		if groupMAC(mac) {
			continue // a broadcast or multicast address is a group, not a host
		}
		r, ok := t.hosts[f.ip]
		changed := !ok
		if !ok {
			r = &HostRecord{IP: f.ip, FirstSeen: now}
			t.hosts[f.ip] = r
			t.state[f.ip] = &hostState{heard: now}
			t.bindIdents(r, factIdents(f))
			if now.After(t.learnUntil) && !t.knownElsewhere(mac, f.ip) && !t.hasSibling(r) {
				evs = append(evs, HostEvent{Time: now, Kind: EventNewDevice, IP: f.ip,
					MAC: mac, Vendor: f.vendor, Hostname: f.hostname})
			}
		}
		if ok && t.bindIdents(r, factIdents(f)) {
			changed = true
		}
		st := t.state[f.ip]
		if st == nil {
			st = &hostState{heard: now}
			t.state[f.ip] = st
		}
		if f.source != "arp" { // the OS keeps stale ARP entries long after a host left
			st.heard, st.missed = now, 0
			if st.gone {
				st.gone = false
				evs = append(evs, HostEvent{Time: now, Kind: EventDeviceBack, IP: f.ip,
					MAC: normMAC(r.MAC), Hostname: r.Hostname, Vendor: r.Vendor})
			}
		}
		if ok && mac != "" && normMAC(r.MAC) != "" && normMAC(r.MAC) != mac {
			key := f.ip + "|" + normMAC(r.MAC) + "|" + mac
			if last, seen := t.recent[key]; !seen || now.Sub(last) > time.Hour {
				t.recent[key] = now
				evs = append(evs, HostEvent{Time: now, Kind: EventMACChanged, IP: f.ip,
					Old: normMAC(r.MAC), New: mac, Hostname: r.Hostname, Vendor: r.Vendor})
			}
		}
		t.noteMAC(mac, f.ip)
		if t.linkDualStack(r, mac) {
			changed = true
		}
		set := func(dst *string, v string) {
			if v != "" && v != "<nil>" && *dst != v {
				*dst, changed = v, true
			}
		}
		set(&r.MAC, f.mac)
		set(&r.Vendor, f.vendor)
		set(&r.Hostname, f.hostname)
		if t.segment != nil {
			if sg, ok := t.segment(f.ip); ok && (r.Iface != sg.Iface || r.Subnet != sg.Subnet || r.VLAN != sg.VLAN) {
				r.Iface, r.Subnet, r.VLAN, changed = sg.Iface, sg.Subnet, sg.VLAN, true
			}
		}
		if f.os == OSUnknown && f.vendor != "" && r.OS == OSUnknown {
			f.os, f.osConf = passiveOSGuess(f.vendor, "", nil)
		}
		// A scan's guess uses the most evidence, so it replaces; others only improve.
		if f.os != OSUnknown && (f.source == "scan" || f.osConf > r.OSConfidence) && (r.OS != f.os || r.OSConfidence != f.osConf) {
			r.OS, r.OSConfidence, changed = f.os, f.osConf, true
		}
		if f.class.Value != "" && (r.Class == "" || f.source == "scan" || (r.ClassInferred && f.class.Provenance != Inferred)) &&
			(r.Class != f.class.Value || r.ClassInferred != (f.class.Provenance == Inferred)) {
			r.Class, r.ClassInferred, changed = f.class.Value, f.class.Provenance == Inferred, true
		}
		if f.gateway && !r.Gateway {
			r.Gateway, changed = true, true
		}
		if f.source == "scan" && len(f.ports) > 0 || f.source == "probe" {
			for _, p := range f.ports {
				if !slices.Contains(r.Ports, p) {
					r.Ports = append(r.Ports, p)
					sort.Ints(r.Ports)
					changed = true
				}
			}
		}
		if t.addServices(r, f.svcs) {
			changed = true
		}
		for p, b := range f.banners {
			if r.Banners[p] != b {
				if r.Banners == nil {
					r.Banners = map[int]string{}
				}
				r.Banners[p], changed = b, true
			}
		}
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
			changedRecs = append(changedRecs, r)
		}
	}
	if res := m.Result; res != nil && res.Alive && !res.Partial && unicastHost(res.IP.String()) {
		evs = append(evs, t.diffPorts(res, now, cover)...)
	}
	return t.entitiesLocked(changedRecs), evs
}

const maxHostServices = 100

// addServices files announced services on r, newest kept, and lets what they
// say about the device class refine it. It reports whether r changed.
func (t *hostTable) addServices(r *HostRecord, svcs []ServiceInfo) bool {
	changed := false
	for _, s := range svcs {
		dup := false
		for i, o := range r.Services {
			if o.Source == s.Source && o.Name == s.Name && o.Type == s.Type && o.Port == s.Port {
				if !slices.Equal(o.Details, s.Details) {
					r.Services[i], changed = s, true
				}
				dup = true
				break
			}
		}
		if !dup {
			r.Services = append(r.Services, s)
			changed = true
		}
	}
	if len(r.Services) > maxHostServices {
		r.Services = append([]ServiceInfo(nil), r.Services[len(r.Services)-maxHostServices:]...)
	}
	if changed {
		var class, mfr, model identPick
		for _, s := range r.Services {
			identFromService(s, &class, &mfr, &model)
		}
		if c := class.field(); c.Value != "" && (r.Class == "" || (r.ClassInferred && c.Provenance != Inferred)) &&
			(r.Class != c.Value || r.ClassInferred != (c.Provenance == Inferred)) {
			r.Class, r.ClassInferred = c.Value, c.Provenance == Inferred
		}
	}
	return changed
}

// knownElsewhere reports whether mac is already known at another address, so
// a new address (of either family) is a move or a new stack, not a new device.
func (t *hostTable) knownElsewhere(mac, ip string) bool {
	for other := range t.macIPs[mac] {
		if other != ip {
			return true
		}
	}
	return false
}

// diffPorts compares the open ports of a completed scan result with those
// remembered for the host. The first completed scan only sets the baseline.
func (t *hostTable) diffPorts(res *Result, now time.Time, cover func(int) bool) []HostEvent {
	ip := res.IP.String()
	r, st := t.hosts[ip], t.state[ip]
	if r == nil || st == nil {
		return nil
	}
	cur := map[int]string{}
	names := map[int]string{}
	for _, ps := range res.PortServices {
		if ps.Proto == "" {
			names[ps.Port] = ps.Name
		}
	}
	for _, p := range res.OpenPorts {
		cur[p] = names[p]
	}
	var evs []HostEvent
	if st.portsKnown {
		base := HostEvent{Time: now, IP: ip, MAC: normMAC(r.MAC), Hostname: r.Hostname, Vendor: r.Vendor}
		for _, p := range sortedPorts(cur) {
			if _, had := st.ports[p]; !had {
				e := base
				e.Kind, e.Port, e.Service = EventServiceUp, p, cur[p]
				evs = append(evs, e)
			}
		}
		for _, p := range sortedPorts(st.ports) {
			if _, still := cur[p]; !still && (cover == nil || cover(p)) {
				e := base
				e.Kind, e.Port, e.Service = EventServiceDown, p, st.ports[p]
				evs = append(evs, e)
			} else if !still { // not probed this time: keep it
				cur[p] = st.ports[p]
			}
		}
	}
	st.ports, st.portsKnown = cur, true
	return evs
}

func sortedPorts(m map[int]string) []int {
	out := make([]int, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// goneAfter is how long a host may be silent before it is probed, and
// goneMisses how many failed probes in a row declare it gone.
var (
	goneAfter  = 10 * time.Minute
	goneMisses = 2
)

// quiet returns the IPv4 hosts that have given no evidence for goneAfter and
// are not already gone.
func (t *hostTable) quiet(now time.Time) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for ip, st := range t.state {
		if !st.gone && isIPv4(ip) && now.Sub(st.heard) > goneAfter {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

// retireAfter is how long an IPv6 address of a multi-address device may stay
// silent before the sensor drops it: RFC 8981 TEMP_VALID_LIFETIME (2 days), after
// which a rotated privacy address is never used again. IPv4 addresses are never
// retired, they are probed and marked gone instead.
var retireAfter = 48 * time.Hour

// retireStale drops the IPv6 addresses silent for retireAfter from devices that
// have another address, keeping each device's most recently heard one. Manual
// addresses stay. It returns the dropped addresses and the entity of each
// device that lost one.
func (t *hostTable) retireStale(now time.Time) ([]string, []HostRecord) {
	t.mu.Lock()
	defer t.mu.Unlock()
	heard := func(ip string) time.Time {
		if st := t.state[ip]; st != nil && !st.heard.IsZero() {
			return st.heard
		}
		return t.hosts[ip].LastSeen
	}
	byID := map[string][]string{}
	for ip, r := range t.hosts {
		if r.ID != "" {
			byID[r.ID] = append(byID[r.ID], ip)
		}
	}
	cutoff := now.Add(-retireAfter)
	var retired, ids []string
	for id, ips := range byID {
		if len(ips) < 2 {
			continue
		}
		keep := ips[0]
		for _, ip := range ips[1:] {
			if h, k := heard(ip), heard(keep); h.After(k) || (h.Equal(k) && ipBefore(ip, keep)) {
				keep = ip
			}
		}
		dropped := false
		for _, ip := range ips {
			if ip != keep && !isIPv4(ip) && !t.hosts[ip].Manual && heard(ip).Before(cutoff) {
				delete(t.hosts, ip)
				delete(t.state, ip)
				retired = append(retired, ip)
				dropped = true
			}
		}
		if dropped {
			ids = append(ids, id)
		}
	}
	sort.Strings(retired)
	sort.Strings(ids)
	return retired, t.entitiesLocked(nil, ids...)
}

// probed records the outcome of a liveness check on ip and returns the event
// it caused, if any.
func (t *hostTable) probed(ip string, alive bool, now time.Time) []HostEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, r := t.state[ip], t.hosts[ip]
	if st == nil || r == nil || st.gone {
		return nil
	}
	if alive {
		st.heard, st.missed = now, 0
		return nil
	}
	if st.missed++; st.missed < goneMisses {
		return nil
	}
	st.gone = true
	mac := normMAC(r.MAC)
	e := HostEvent{Time: now, Kind: EventDeviceGone, IP: ip, MAC: mac, Hostname: r.Hostname,
		Vendor: r.Vendor, Detail: "last heard " + st.heard.Format(time.RFC3339)}
	for other := range t.macIPs[mac] { // same MAC alive elsewhere: it moved
		if o := t.state[other]; mac != "" && other != ip && isIPv4(other) && o != nil &&
			!o.gone && now.Sub(o.heard) <= goneAfter && normMAC(t.hosts[other].MAC) == mac {
			e.Kind, e.Old, e.New, e.Detail = EventIPChanged, ip, other, ""
			e.IP = other
			break
		}
	}
	if e.Kind == EventDeviceGone { // same device, new address
		if other := t.successor(r, st.heard, now); other != "" {
			e.Kind, e.Old, e.New, e.Detail = EventIPChanged, ip, other, ""
			e.IP = other
		}
	}
	return []HostEvent{e}
}

// snapshot returns copies of every record, for replay to a client.
func (t *hostTable) snapshot() []HostRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	all := make([]*HostRecord, 0, len(t.hosts))
	for _, r := range t.hosts {
		all = append(all, r)
	}
	return t.entitiesLocked(all)
}

// export captures the table for persistence.
func (t *hostTable) export() []persistedHost {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]persistedHost, 0, len(t.hosts))
	for ip, r := range t.hosts {
		ph := persistedHost{HostRecord: *r, OpenPorts: r.Ports}
		if st := t.state[ip]; st != nil {
			ph.Heard, ph.Gone, ph.Known = st.heard, st.gone, st.portsKnown
			ph.Ports = st.ports
		}
		out = append(out, ph)
	}
	return out
}

// load fills an empty table from a persisted snapshot. A table that starts
// with history is not in its learning window: new devices are events at once.
func (t *hostTable) load(hs []persistedHost, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init(now)
	for _, ph := range hs {
		r := ph.HostRecord
		r.Ports = ph.OpenPorts // HostRecord.Ports is shadowed by the port-state map in the file
		t.hosts[r.IP] = &r
		st := &hostState{heard: ph.Heard, gone: ph.Gone, portsKnown: ph.Known, ports: ph.Ports}
		if st.ports == nil {
			st.ports = map[int]string{}
		}
		if st.heard.IsZero() {
			st.heard = r.LastSeen
		}
		t.state[r.IP] = st
		t.noteMAC(normMAC(r.MAC), r.IP)
	}
	t.initIdent()
	ips := make([]string, 0, len(t.hosts))
	for ip := range t.hosts {
		ips = append(ips, ip)
	}
	sort.Strings(ips) // deterministic IDs for records saved before identities existed
	for _, ip := range ips {
		r := t.hosts[ip]
		if r.ID == "" {
			t.bindIdents(r, factIdents(hostFact{mac: r.MAC}))
		}
	}
	for _, r := range t.hosts {
		for _, id := range r.Idents {
			t.index(r.ID, id)
		}
	}
	if len(hs) > 0 {
		t.learnUntil = now
	}
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
