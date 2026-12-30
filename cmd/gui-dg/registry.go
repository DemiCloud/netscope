package guidg

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// hostEntry is everything the session knows about one IP: the latest scan
// result plus passive and on-demand observations. It outlives rescans.
type hostEntry struct {
	IP            string
	FirstSeen     time.Time
	LastSeen      time.Time
	Result        scan.Result
	HasResult     bool
	DHCPEvents    []netinfo.DHCPEvent
	Neighbors     []netinfo.L2DiscEvent // latest LLDP/CDP advertisement per protocol and port
	V6            []netinfo.V6Addr      // IPv6 addresses correlated to this host by MAC
	ExtraServices []scan.ServiceInfo
	ProbeResults  []scan.ProbeResult
}

// registry is the per-IP session store behind Tools > Hosts and the host
// detail dialog. All access is on the UI thread.
type registry struct {
	hosts map[string]*hostEntry
	svcs  []scan.Service             // every service the sensor reported, port 0 included
	svcAt map[string]int             // service ID to index in svcs
	v6    *netinfo.V6Table           // MAC-keyed IPv6 and mDNS address evidence
	db    map[string]scan.HostRecord // the sensor's host database, when it keeps one
	l2    []l2Seen                   // latest LLDP/CDP advertisement per protocol and sender
}

func newRegistry() *registry {
	return &registry{hosts: map[string]*hostEntry{}, svcAt: map[string]int{}, v6: netinfo.NewV6Table()}
}

func (g *registry) reset() { *g = *newRegistry() }

// setRecord stores a host record from the sensor's database. The GUI only
// displays that database; it never decides which hosts exist.
func (g *registry) setRecord(r scan.HostRecord, now time.Time) {
	if g.db == nil {
		g.db = map[string]scan.HostRecord{}
	}
	for _, a := range r.Addrs { // the entity stands for its other addresses
		if a != r.IP {
			delete(g.db, a)
		}
	}
	g.db[r.IP] = r
	g.ensure(r.IP, now)
}

// ensure returns the entry for ip, creating it first seen at now.
func (g *registry) ensure(ip string, now time.Time) *hostEntry {
	if e, ok := g.hosts[ip]; ok {
		return e
	}
	e := &hostEntry{IP: ip, FirstSeen: now, LastSeen: now}
	g.hosts[ip] = e
	return e
}

// setResult stores a scan result.
func (g *registry) setResult(r scan.Result, now time.Time) {
	e := g.ensure(r.IP.String(), now)
	e.Result, e.HasResult, e.LastSeen = r, true, now
	if r.MAC != nil {
		e.V6 = g.v6.AddrsForMAC(r.MAC.String())
	}
}

// setHostname records a resolved name, keeping the rest of the entry.
func (g *registry) setHostname(ip, name string, now time.Time) {
	e := g.ensure(ip, now)
	e.Result.Hostname = name
	if e.Result.IP == nil {
		e.Result.IP = net.ParseIP(ip)
	}
}

// addDHCP files an event under the address it offers, else the client's.
func (g *registry) addDHCP(ev netinfo.DHCPEvent, now time.Time) {
	ip := ev.OfferedIP
	if ip == "" || ip == "0.0.0.0" {
		ip = ev.ClientIP
	}
	if ip == "" || ip == "0.0.0.0" {
		return
	}
	e := g.ensure(ip, now)
	e.DHCPEvents = append(e.DHCPEvents, ev)
	e.LastSeen = now
}

// addL2Disc files an LLDP/CDP advertisement under each management address
// it carries, keeping only the latest per protocol and port.
func (g *registry) addL2Disc(ev netinfo.L2DiscEvent, now time.Time) {
	i := slices.IndexFunc(g.l2, func(n l2Seen) bool {
		return n.ev.Protocol == ev.Protocol && n.ev.SrcMAC == ev.SrcMAC
	})
	if i < 0 {
		g.l2 = append(g.l2, l2Seen{ev, now})
	} else {
		g.l2[i] = l2Seen{ev, now}
	}
	for _, a := range ev.Addresses {
		if net.ParseIP(a) == nil {
			continue
		}
		e := g.ensure(a, now)
		e.LastSeen = now
		replaced := false
		for i, n := range e.Neighbors {
			if n.Protocol == ev.Protocol && n.PortID == ev.PortID {
				e.Neighbors[i], replaced = ev, true
			}
		}
		if !replaced {
			e.Neighbors = append(e.Neighbors, ev)
		}
	}
}

// addService files a passively announced service under ip.
func (g *registry) addService(ip string, s scan.ServiceInfo, now time.Time) {
	if ip == "" {
		return
	}
	e := g.ensure(ip, now)
	e.ExtraServices = append(e.ExtraServices, s)
	e.LastSeen = now
}

// addProbe files an on-demand probe result under ip.
func (g *registry) addProbe(ip string, p scan.ProbeResult, now time.Time) {
	if ip == "" {
		return
	}
	e := g.ensure(ip, now)
	e.ProbeResults = append(e.ProbeResults, p)
	e.LastSeen = now
}

// forget drops hosts, their services and their entries.
func (g *registry) forget(ips ...string) {
	drop := map[string]bool{}
	for _, ip := range ips {
		delete(g.hosts, ip)
		delete(g.db, ip)
		drop[ip] = true
	}
	keep := g.svcs[:0]
	for _, s := range g.svcs {
		if !drop[s.IP] {
			keep = append(keep, s)
		}
	}
	g.svcs = keep
	g.svcAt = make(map[string]int, len(keep))
	for i, s := range keep {
		g.svcAt[s.ID] = i
	}
}

// putService stores or replaces a service by ID.
func (g *registry) putService(s scan.Service) {
	if i, ok := g.svcAt[s.ID]; ok {
		g.svcs[i] = s
		return
	}
	g.svcAt[s.ID] = len(g.svcs)
	g.svcs = append(g.svcs, s)
}

// ips lists the known addresses in numeric order.
func (g *registry) ips() []string {
	if g == nil {
		return nil
	}
	out := make([]string, 0, len(g.hosts))
	if g.db != nil {
		for ip := range g.db {
			out = append(out, ip)
		}
		sort.Slice(out, func(i, j int) bool { return ipLess(out[i], out[j]) })
		return out
	}
	for ip, e := range g.hosts {
		if e.known() {
			out = append(out, ip)
		}
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i], out[j]) })
	return out
}

// deviceIPs lists the addresses of the device ip belongs to, as the sensor
// reported them, lowest first. The first is the device's primary address.
func (g *registry) deviceIPs(ip string) []string {
	if r, ok := g.db[ip]; ok && len(r.Addrs) > 0 {
		return r.Addrs
	}
	for _, r := range g.db {
		if slices.Contains(r.Addrs, ip) {
			return r.Addrs
		}
	}
	return []string{ip}
}

// allHosts is every device the sensor knows as one scan.Result each, whether
// or not a scan reached it: a scan is one source of detail, not the host list.
// Addresses of one device collapse into one entry at its primary address. A
// host the sensor has a record for counts as alive, since it was heard from.
func (g *registry) allHosts() []scan.Result {
	if g == nil {
		return nil
	}
	ips := g.ips()
	out := make([]scan.Result, 0, len(ips))
	for _, ip := range ips {
		var r scan.Result
		if e := g.hosts[ip]; e != nil && e.HasResult {
			r = e.merged()
		} else {
			r.IP = net.ParseIP(ip)
		}
		if rec, ok := g.db[ip]; ok {
			r.Alive = true
			if r.MAC == nil && rec.MAC != "" {
				r.MAC, _ = net.ParseMAC(rec.MAC)
			}
			r.Vendor = cmpOr(r.Vendor, rec.Vendor)
			r.Hostname = cmpOr(r.Hostname, rec.Hostname)
			if r.OS == "" || rec.OSConfidence > r.OSConfidence {
				r.OS, r.OSConfidence = rec.OS, rec.OSConfidence
			}
			if r.Device.Class.Value == "" && rec.Class != "" {
				r.Device.Class = scan.IdentField{Value: rec.Class, Provenance: scan.Confirmed}
				if rec.ClassInferred {
					r.Device.Class.Provenance = scan.Inferred
				}
			}
			r.IsGateway = r.IsGateway || rec.Gateway
			if len(r.OpenPorts) == 0 {
				r.OpenPorts = rec.Ports
			}
			if len(r.Services) == 0 {
				r.Services = rec.Services
			}
		}
		if r.IP != nil {
			out = append(out, r)
		}
	}
	return out
}

// hostName is the best display name of an entry, or "".
func (e *hostEntry) hostName() string {
	if e.Result.Hostname != "" {
		return e.Result.Hostname
	}
	return e.Result.NetBIOS
}

// merged is the scan result with the passively announced services folded in.
func (e *hostEntry) merged() scan.Result {
	r := e.Result
	if r.IP == nil {
		r.IP = net.ParseIP(e.IP)
	}
	seen := map[string]bool{}
	for _, s := range r.Services {
		seen[s.Source+"|"+s.Name] = true
	}
	r.Services = append([]scan.ServiceInfo{}, r.Services...)
	for _, s := range e.ExtraServices {
		if k := s.Source + "|" + s.Name; !seen[k] {
			seen[k] = true
			r.Services = append(r.Services, s)
		}
	}
	return r
}

// nameOf is the best display name of ip: the sensor's record first.
func (g *registry) nameOf(ip string) string {
	if r, ok := g.db[ip]; ok && r.Hostname != "" {
		return r.Hostname
	}
	if e := g.hosts[ip]; e != nil {
		return e.hostName()
	}
	return ""
}

// filterIPs keeps the IPs whose address or name contains q, ignoring case.
func (g *registry) filterIPs(q string) []string {
	q = strings.ToLower(strings.TrimSpace(q))
	var out []string
	for _, ip := range g.ips() {
		if q == "" || strings.Contains(ip, q) ||
			strings.Contains(strings.ToLower(g.nameOf(ip)), q) ||
			strings.Contains(strings.ToLower(g.hosts[ip].Result.NetBIOS), q) {
			out = append(out, ip)
		}
	}
	return out
}

// hasFP reports whether the host has enough data for an OS fingerprint.
func hasFP(r scan.Result) bool {
	b := r.Banner
	return string(r.OS) != "" || r.SYNProbe.WindowSize > 0 || b.SSH != "" || b.HTTP != "" ||
		b.HTTPS != "" || b.TLSCert != "" || r.SNMP != nil
}

// unescapeDNSLabel removes DNS-SD backslash escapes ("TCL\ C149X" -> "TCL C149X").
func unescapeDNSLabel(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	skip := false
	for _, r := range s {
		if !skip && r == '\\' {
			skip = true
			continue
		}
		skip = false
		b.WriteRune(r)
	}
	return b.String()
}

// svcDetailRows orders a PortService.Details map as label/value pairs: the
// known keys first, the rest by key.
func svcDetailRows(d map[string]string) [][2]string {
	known := []string{"smb_dialect", "smb1", "dns_recursion", "dns_server", "ldap_domain", "ldap_version", "mqtt_anon",
		"ntp_version", "ntp_stratum", "ntp_refid", "tftp_error", "tftp_open"}
	var rows [][2]string
	seen := map[string]bool{}
	for _, k := range known {
		if v := d[k]; v != "" {
			rows = append(rows, [2]string{obsKeyLabel(k), v})
		}
		seen[k] = true
	}
	var rest []string
	for k := range d {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		if v := d[k]; v != "" {
			rows = append(rows, [2]string{k, v})
		}
	}
	return rows
}

// obsKeyLabel is the display label of an observation key.
func obsKeyLabel(key string) string {
	labels := map[string]string{
		"name": "Name", "version": "Version", "banner": "Banner", "tls_cert": "TLS Certificate",
		"alpn": "ALPN Protocol", "http_server": "HTTP Server Header", "confidence": "Confidence",
		"type": "Type", "instance": "Instance", "smb_dialect": "SMB Dialect", "smb1": "SMBv1",
		"dns_recursion": "DNS Recursion", "dns_server": "DNS Server", "ldap_domain": "LDAP Domain",
		"ldap_version": "LDAP Version", "mqtt_anon": "MQTT Anon",
		"ntp_version": "NTP Version", "ntp_stratum": "NTP Stratum", "ntp_refid": "NTP Reference ID",
		"tftp_error": "TFTP Error", "tftp_open": "TFTP Unauthenticated",
	}
	if l, ok := labels[key]; ok {
		return l
	}
	return key
}

// observation is one row of the host detail Observations table.
type observation struct{ Type, Target, Source, Result string }

func (o observation) cells() []string { return []string{o.Type, o.Target, o.Source, o.Result} }

// text is the fixed-width line used when copying observations.
func (o observation) text() string {
	return fmt.Sprintf("%-14s %-10s %-10s %s", o.Type, o.Target, o.Source, o.Result)
}

// observations lists everything known about e, in display order.
func (e *hostEntry) observations() []observation {
	var out []observation
	add := func(t, target, src, res string) { out = append(out, observation{t, target, src, res}) }
	r := e.Result
	for _, p := range r.OpenPorts {
		add("Port", strconv.Itoa(p), "Scan", "Open")
	}
	for _, b := range []struct{ svc, val string }{
		{"SSH", r.Banner.SSH}, {"HTTP", r.Banner.HTTP}, {"HTTPS", r.Banner.HTTPS},
		{"FTP", r.Banner.FTP}, {"SMTP", r.Banner.SMTP}, {"Telnet", r.Banner.Telnet},
	} {
		if b.val != "" {
			add("Banner", b.svc, "Scan", b.val)
		}
	}
	if r.Banner.TLSCert != "" {
		add("TLS Cert", "443", "Scan", r.Banner.TLSCert)
	}
	for _, ps := range r.PortServices {
		for _, kv := range svcDetailRows(ps.Details) {
			target := strconv.Itoa(ps.Port)
			if ps.Proto == "udp" {
				target += "/udp"
			}
			add(kv[0], target, "Probe", kv[1])
		}
	}
	if string(r.OS) != "" {
		label := string(r.OS)
		if r.OSConfidence > 0 {
			label = fmt.Sprintf("%s  (%d%% confidence)", r.OS, r.OSConfidence)
		}
		add("OS Guess", emDash, "Inference", label)
	}
	for _, f := range []struct {
		name string
		v    scan.IdentField
	}{{"Device Type", r.Device.Class}, {"Manufacturer", r.Device.Manufacturer}, {"Model", r.Device.Model}} {
		if f.v.Value != "" {
			add(f.name, emDash, provenanceLabel(f.v.Provenance), f.v.Value+evidenceSuffix(f.v))
		}
	}
	if r.SYNProbe.WindowSize > 0 {
		add("TCP Fingerprint", emDash, "Scan", stackSummary(r.SYNProbe))
	}
	if r.SNMP != nil && r.SNMP.SysDescr != "" {
		add("SNMP", emDash, "SNMP", r.SNMP.SysDescr)
	}
	seen := map[string]bool{}
	for _, s := range append(append([]scan.ServiceInfo{}, r.Services...), e.ExtraServices...) {
		k := s.Source + ":" + s.Name + ":" + s.Type
		if seen[k] {
			continue
		}
		seen[k] = true
		name := unescapeDNSLabel(s.Name)
		if name == "" {
			name = s.Type
		}
		src := "Passive"
		if s.Source != "" {
			src = strings.ToUpper(s.Source[:1]) + s.Source[1:]
		}
		add("Service", s.Type, src, name)
	}
	for _, ev := range e.DHCPEvents {
		d := ev.Type.String()
		if ev.Hostname != "" {
			d += "  host=" + ev.Hostname
		}
		if ev.OfferedIP != "" && ev.OfferedIP != "0.0.0.0" {
			d += "  offered=" + ev.OfferedIP
		}
		if ev.Relay != "" {
			d += "  relay=" + ev.Relay
		}
		add("DHCP", ev.OfferedIP, "DHCP", d)
	}
	for _, n := range e.Neighbors {
		src, d := n.Protocol, n.Device
		if n.Protocol == "CDP" {
			src = "CDP (Cisco)"
		}
		if n.Platform != "" {
			d += "  platform=" + n.Platform
		}
		add("Neighbor", n.PortID, src, d)
	}
	for _, a := range e.V6 {
		add("IPv6", a.IP, "NDP", a.Scope)
	}
	for _, p := range e.ProbeResults {
		res := p.Result
		if res == "" {
			res = "no response"
		}
		add(p.Type, strconv.Itoa(p.Port), "Probe", res)
	}
	return out
}

// statusLine is the one-line summary above the observations.
func (e *hostEntry) statusLine(now time.Time) string {
	var parts []string
	if len(e.Result.OpenPorts) > 0 || e.Result.PortServices != nil {
		parts = append(parts, "Port-scanned")
	} else {
		parts = append(parts, "Passive only")
	}
	var src []string
	seen := map[string]bool{}
	for _, s := range append(append([]scan.ServiceInfo{}, e.Result.Services...), e.ExtraServices...) {
		if s.Source != "" && !seen[s.Source] {
			seen[s.Source] = true
			src = append(src, strings.ToUpper(s.Source))
		}
	}
	if len(e.DHCPEvents) > 0 {
		src = append(src, "DHCP")
	}
	for _, n := range e.Neighbors {
		src = append(src, n.Protocol)
		break
	}
	if len(e.V6) > 0 {
		src = append(src, "NDP")
	}
	if len(src) > 0 {
		parts = append(parts, "Sources: "+strings.Join(src, " \u00b7 "))
	}
	parts = append(parts, "last seen "+fmtAge(e.LastSeen, now))
	return strings.Join(parts, "   \u00b7   ")
}

// summary is the identity block of the report and the Export Data file.
func (e *hostEntry) summary() string {
	r := e.merged()
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-10s%s\n", k+":", v) }
	line("IP", e.IP)
	if r.Hostname != "" {
		line("Hostname", r.Hostname)
	}
	if r.NetBIOS != "" && r.NetBIOS != r.Hostname {
		line("NetBIOS", r.NetBIOS)
	}
	if r.MAC != nil {
		line("MAC", r.MAC.String())
	}
	if r.Vendor != "" {
		line("Vendor", r.Vendor)
	}
	if len(e.V6) > 0 {
		line("IPv6", v6Text(e.V6))
	}
	if r.SNMP != nil && r.SNMP.SysName != "" {
		line("SNMP name", r.SNMP.SysName)
	}
	os := string(r.OS)
	if os == "" {
		os = "Unknown"
	} else if r.OSConfidence > 0 {
		os += fmt.Sprintf(" (%d%% confidence)", r.OSConfidence)
	}
	line("OS", os)
	if r.Latency > 0 {
		l := r.Latency.Round(time.Millisecond).String()
		if r.TTL > 0 {
			l += fmt.Sprintf("  TTL %d", r.TTL)
		}
		line("Latency", l)
	}
	const ts = "2006-01-02 15:04:05"
	line("First seen", e.FirstSeen.Format(ts))
	line("Last seen", e.LastSeen.Format(ts))
	return b.String()
}

// report is the Copy Report text: the summary and the observations.
func (e *hostEntry) report() string { return e.reportWith(e.observations()) }

// reportWith is report over the given observations.
func (e *hostEntry) reportWith(obs []observation) string {
	var b strings.Builder
	b.WriteString(e.summary())
	if len(obs) > 0 {
		b.WriteString("\nObservations\n")
		for _, o := range obs {
			b.WriteString(o.text() + "\n")
		}
	}
	return b.String()
}

// fpJSON is the OS Fingerprint JSON of r.
func fpJSON(r scan.Result) string {
	type jSYN struct {
		WindowSize uint16 `json:"window_size"`
		Options    string `json:"options"`
		Tier       string `json:"tier,omitempty"`
		TTL        uint8  `json:"ttl,omitempty"`
		DF         bool   `json:"df,omitempty"`
		Samples    uint8  `json:"samples,omitempty"`
		IPID       string `json:"ip_id,omitempty"`
		ISN        string `json:"isn,omitempty"`
		TSHz       uint16 `json:"ts_hz,omitempty"`
	}
	type jBanner struct {
		SSH     string `json:"ssh,omitempty"`
		HTTP    string `json:"http,omitempty"`
		HTTPS   string `json:"https,omitempty"`
		TLSCert string `json:"tls_cert,omitempty"`
		FTP     string `json:"ftp,omitempty"`
		SMTP    string `json:"smtp,omitempty"`
		Telnet  string `json:"telnet,omitempty"`
	}
	type jSNMP struct {
		SysDescr    string `json:"sys_descr,omitempty"`
		SysName     string `json:"sys_name,omitempty"`
		SysLocation string `json:"sys_location,omitempty"`
		SysContact  string `json:"sys_contact,omitempty"`
	}
	type jService struct {
		Source  string   `json:"source"`
		Name    string   `json:"name,omitempty"`
		Type    string   `json:"type,omitempty"`
		Details []string `json:"details,omitempty"`
	}
	out := struct {
		IP           string     `json:"ip"`
		Alive        bool       `json:"alive"`
		MAC          string     `json:"mac,omitempty"`
		Vendor       string     `json:"vendor,omitempty"`
		Hostname     string     `json:"hostname,omitempty"`
		NetBIOS      string     `json:"netbios,omitempty"`
		LatencyMs    *int64     `json:"latency_ms"`
		OpenPorts    []int      `json:"open_ports,omitempty"`
		OS           string     `json:"os"`
		OSConfidence uint8      `json:"os_confidence"`
		ICMPTTL      *uint8     `json:"icmp_ttl"`
		SYN          *jSYN      `json:"syn_probe"`
		Banner       *jBanner   `json:"banner"`
		SNMP         *jSNMP     `json:"snmp"`
		Services     []jService `json:"services,omitempty"`
	}{IP: r.IP.String(), Alive: r.Alive, Vendor: r.Vendor, Hostname: r.Hostname, NetBIOS: r.NetBIOS,
		OpenPorts: r.OpenPorts, OS: string(r.OS), OSConfidence: r.OSConfidence}
	if r.MAC != nil {
		out.MAC = r.MAC.String()
	}
	if r.TTL != 0 {
		ttl := r.TTL
		out.ICMPTTL = &ttl
	}
	if r.Latency != 0 {
		ms := r.Latency.Milliseconds()
		out.LatencyMs = &ms
	}
	if r.SYNProbe.WindowSize > 0 {
		sp := r.SYNProbe
		out.SYN = &jSYN{sp.WindowSize, sp.Options, sp.Tier, sp.TTL, sp.DF, sp.Samples, sp.IPID, sp.ISN, sp.TSHz}
	}
	if b := r.Banner; b != (scan.BannerInfo{}) {
		out.Banner = &jBanner{b.SSH, b.HTTP, b.HTTPS, b.TLSCert, b.FTP, b.SMTP, b.Telnet}
	}
	if s := r.SNMP; s != nil {
		out.SNMP = &jSNMP{s.SysDescr, s.SysName, s.SysLocation, s.SysContact}
	}
	for _, s := range r.Services {
		out.Services = append(out.Services, jService{s.Source, s.Name, s.Type, s.Details})
	}
	buf, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return `{"error": "marshal failed"}`
	}
	return string(buf)
}

// --- services ---

// svcDisplayName is a service's name without host context.
func svcDisplayName(s scan.Service) string {
	switch {
	case s.Name != "":
		return s.Name
	case s.Port > 0:
		return "port/" + strconv.Itoa(s.Port)
	}
	return emDash
}

// svcFirstSource is the source of the first observation, or "".
func svcFirstSource(s scan.Service) string {
	for _, o := range s.Obs {
		return o.Source
	}
	return ""
}

// svcSource is the Port column text: the port, else the upper-case source.
func svcSource(s scan.Service) string {
	if s.Port > 0 {
		if s.Proto == "udp" {
			return strconv.Itoa(s.Port) + "/udp"
		}
		return strconv.Itoa(s.Port)
	}
	if src := svcFirstSource(s); src != "" {
		return strings.ToUpper(src)
	}
	return emDash
}

// svcHostname is the registry's name for the service's host.
func (g *registry) svcHostname(s scan.Service) string {
	e, ok := g.hosts[s.IP]
	if !ok {
		return ""
	}
	if e.Result.Hostname != "" {
		return e.Result.Hostname
	}
	if e.Result.NetBIOS != "" {
		return e.Result.NetBIOS + " (NetBIOS)"
	}
	return ""
}

// svcCells are the All Services columns: Name, IP, Hostname, Source, Version.
func (g *registry) svcCells(s scan.Service) []string {
	v := s.Version
	if v == "" {
		v = emDash
	}
	return []string{svcDisplayName(s), s.IP, g.svcHostname(s), svcSource(s), v}
}

// svcDetailProps lists a service's attributes for the detail dialog.
func (g *registry) svcDetailProps(s scan.Service) [][2]string {
	rows := [][2]string{{"Name", svcDisplayName(s)}, {"IP", s.IP}, {"Hostname", g.svcHostname(s)}}
	if s.Port > 0 {
		src := "Port scan"
		if s.Confidence > 0 {
			src += fmt.Sprintf(" (%d%% confidence)", s.Confidence)
		}
		rows = append(rows, [2]string{"Port", strconv.Itoa(s.Port)}, [2]string{"Source", src})
	} else if src := svcFirstSource(s); src != "" {
		rows = append(rows, [2]string{"Source", strings.ToUpper(src)})
	}
	for _, o := range s.Obs {
		v := o.Value
		if o.Key == "confidence" {
			v += "%"
		}
		rows = append(rows, [2]string{obsKeyLabel(o.Key), v})
	}
	claims := func(prefix string, m map[string]scan.DerivedClaim) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rows = append(rows, [2]string{prefix + k, fmt.Sprintf("%d%% confidence", m[k].Confidence)})
		}
	}
	claims("Capability: ", s.Capabilities)
	claims("Identity: ", s.Fingerprints)
	if s.ID != "" {
		rows = append(rows, [2]string{"Service ID", s.ID})
	}
	out := rows[:0]
	for _, kv := range rows {
		if kv[1] != "" {
			out = append(out, kv)
		}
	}
	return out
}

// svcFingerprint is the Service Fingerprint JSON.
func svcFingerprint(s scan.Service) string {
	b, err := json.MarshalIndent(s, "", "    ")
	if err != nil {
		return ""
	}
	return string(b)
}

// addNDP folds an NDP or IPv6 mDNS event into the address table and refreshes
// the IPv6 list of every host whose MAC the event gives evidence for. It
// returns those MACs so the caller can update the NDP tab.
func (g *registry) addNDP(ev netinfo.NDPEvent, now time.Time) []string {
	g.v6.Observe(ev, now)
	macs := ndpMACs(ev)
	for _, m := range macs {
		g.refreshV6(m, now)
	}
	return macs
}

// refreshV6 sets the IPv6 list of each entry known by mac: scanned hosts with
// that MAC and IPv4 addresses mDNS announced from it.
func (g *registry) refreshV6(mac string, now time.Time) {
	as := g.v6.AddrsForMAC(mac)
	for _, ip := range g.v6.IPv4ForMAC(mac) {
		if len(as) > 0 {
			e := g.ensure(ip, now)
			e.LastSeen = now
			e.V6 = as
		}
	}
	for _, e := range g.hosts {
		if e.HasResult && e.Result.MAC != nil && e.Result.MAC.String() == mac {
			e.V6 = as
		}
	}
}

// known reports whether there is evidence the host exists: a scan reply, or
// anything heard from it (DHCP, LLDP/CDP, announcements, services, probes). An
// address the scan merely probed without an answer is not a host.
func (e *hostEntry) known() bool {
	heard := len(e.DHCPEvents)+len(e.Neighbors)+len(e.ExtraServices)+len(e.ProbeResults) > 0
	return !e.HasResult || e.Result.Alive || heard
}

// stackSummary is the one-line TCP Fingerprint description.
func stackSummary(s scan.SYNProbeInfo) string {
	if s.WindowSize == 0 {
		return ""
	}
	out := fmt.Sprintf("window=%d", s.WindowSize)
	if s.Options != "" {
		out += "  opts=" + s.Options
	} else if s.Tier == "tcpinfo" {
		out += fmt.Sprintf("  mss=%d wscale=%d sack=%t ts=%t", s.MSS, s.WScale, s.SACK, s.TS)
	}
	if s.TTL > 0 {
		out += fmt.Sprintf("  ttl=%d", s.TTL)
	}
	if s.IPID != "" {
		out += "  ipid=" + s.IPID
	}
	if s.ISN != "" {
		out += "  isn=" + s.ISN
	}
	if s.TSHz > 0 {
		out += fmt.Sprintf("  tsHz=%d", s.TSHz)
	}
	if s.Tier != "" {
		out += "  [" + s.Tier + "]"
	}
	return out
}

func provenanceLabel(p scan.Provenance) string {
	if p == scan.Confirmed {
		return "Confirmed"
	}
	return "Inference"
}

func evidenceSuffix(f scan.IdentField) string {
	if f.Evidence == "" {
		return ""
	}
	return "  (" + f.Evidence + ")"
}

// allDevice is the device identity of the entity at ip: a scan's, else the
// class any source recorded for it.
func (g *registry) allDevice(ip string) scan.DeviceIdentity {
	if e := g.hosts[ip]; e != nil && e.HasResult && e.Result.Device.Class.Value != "" {
		return e.Result.Device
	}
	if rec := g.db[ip]; rec.Class != "" {
		p := scan.Confirmed
		if rec.ClassInferred {
			p = scan.Inferred
		}
		return scan.DeviceIdentity{Class: scan.IdentField{Value: rec.Class, Provenance: p}}
	}
	return scan.DeviceIdentity{}
}
