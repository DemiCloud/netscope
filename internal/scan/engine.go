package scan

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// ProtocolVersion is the wire protocol major version announced in the Ready
// message. Bump it on any incompatible change to ServiceCmd/ServiceMsg; a client
// and sensor with different majors refuse to talk.
const ProtocolVersion = 1

// ProtocolMinor is the protocol minor version. Bump it for additive changes
// (new commands, messages or fields); every new feature is also gated by a
// capability, so peers on the same major interoperate and the older side simply
// lacks the feature. A sensor that sends no minor counts as 0.
const ProtocolMinor = 0

// ProtocolMin is the oldest protocol major this build still speaks, advertised
// in the hello. Peers currently require an equal major: negotiating a lower one
// needs a reply naming the major the client picked, which does not exist yet.
const ProtocolMin = 1

// MaxMessageSize is the largest accepted client message (one JSON line).
// A larger message closes the session.
const MaxMessageSize = 1 << 20

// EngineOptions configures an Engine.
type EngineOptions struct {
	// Daemon marks a long-lived sensor serving remote clients. In daemon mode
	// client-supplied filesystem paths (ServiceCmd.DataDir) are ignored.
	Daemon bool
	// HostChangesAllowed permits the host-changing commands (see
	// hostChangeCmds). The local child spawned by the GUI sets this; a daemon
	// leaves it false unless its own configuration allows it.
	HostChangesAllowed bool
	// DataDir is the server-side directory for downloaded data (OUI database)
	// in daemon mode. Empty selects a per-user cache directory.
	DataDir string
	// AppVersion is reported in the Ready message.
	AppVersion string
	// SensorID is a stable identifier reported in the Ready message. Empty
	// generates a random one per Engine.
	SensorID string
	// HistoryDir enables the persistent store: the change log and the host
	// table are kept there across restarts. Empty keeps history in memory
	// for the life of the process. HistoryRetention bounds how long events are
	// kept (zero = DefaultRetention).
	HistoryDir       string
	HistoryRetention time.Duration
	// Logf receives store diagnostics. May be nil.
	Logf func(format string, args ...any)
}

// Engine holds the state shared by every session of one sensor: the unified
// service registry and the per-IP resolved discovery views. Sessions
// (session.go) own the per-connection transport and worker goroutines.
type Engine struct {
	opts EngineOptions

	// Service registry: unified Service objects that accumulate evidence from
	// all port scans and broadcast discoveries. It persists across scans; it is
	// NOT reset on "scan" commands.
	svcReg   map[svcRegKey]*Service
	svcRegMu sync.Mutex

	// Per-IP resolved views for SSDP/WSD broadcast discovery (see discovery.go)
	// accumulate evidence across repeated announcements. mDNS needs no registry:
	// BuildMDNSView is a pure function of the latest record.
	ssdpViews        map[string]*SSDPView
	wsdViews         map[string]*WSDView
	discoveryViewsMu sync.Mutex

	hosts  hostTable
	leases leaseChecker

	// events is the change log; netBase is the interface baseline that
	// configuration changes are measured against.
	events  *eventLog
	netMu   sync.Mutex
	netBase map[string]ifState
}

type svcRegKey struct {
	ip    string
	port  int    // 0 for discovery-only services
	proto string // "" = TCP, "udp"
	sub   string // service-type key for port-0 discovery services; source-agnostic
}

// NewEngine returns an Engine with empty state.
func NewEngine(opts EngineOptions) *Engine {
	if opts.SensorID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		opts.SensorID = hex.EncodeToString(b[:])
	}
	e := &Engine{
		opts:      opts,
		svcReg:    map[svcRegKey]*Service{},
		ssdpViews: map[string]*SSDPView{},
		wsdViews:  map[string]*WSDView{},
	}
	e.hosts.segment = cachedSegments(netinfo.ReadInterfaces, 30*time.Second)
	e.openHistory()
	return e
}

// cachedSegments returns a hostTable.segment lookup over read(), which is
// called at most once per ttl: observations arrive far faster than interfaces
// change.
func cachedSegments(read func() []netinfo.InterfaceEntry, ttl time.Duration) func(string) (netinfo.Segment, bool) {
	var (
		mu   sync.Mutex
		at   time.Time
		list []netinfo.InterfaceEntry
	)
	return func(ip string) (netinfo.Segment, bool) {
		mu.Lock()
		if at.IsZero() || time.Since(at) > ttl {
			list, at = read(), time.Now()
		}
		l := list
		mu.Unlock()
		return netinfo.SegmentFor(ip, l)
	}
}

// hostChangeCmds are the commands that modify the host; they pass the policy
// check only when EngineOptions.HostChangesAllowed is set.
var hostChangeCmds = map[string]bool{
	"arp-delete":   true,
	"arp-clear":    true,
	"dns-delete":   true,
	"dns-clear":    true,
	"route-add":    true,
	"route-delete": true,
	"hosts-add":    true,
	"hosts-delete": true,
}

// knownCmds lists every command the dispatcher handles. Anything else is denied.
var knownCmds = map[string]bool{
	"scan": true, "stop": true, "port-scan": true, "port-scan-stop": true, "probe": true,
	"dhcp-start": true, "dhcp-stop": true, "dhcp-test": true, "l2disc-start": true, "l2disc-stop": true, "ndp-start": true, "ndp-stop": true, "bcast-start": true, "bcast-stop": true,
	"arp-start": true, "arp-stop": true, "arp-snapshot": true, "arp-ping": true,
	"dns-snapshot": true, "route-snapshot": true, "socket-snapshot": true,
	"hosts-snapshot": true, "if-snapshot": true, "eventlog-snapshot": true, "hardening-snapshot": true,
	"wake": true, "netbios": true, "proxy-test": true, "oui-update": true,
	"resolve": true, "shutdown": true, "traceroute": true, "traceroute-stop": true,
	"host-merge": true, "host-move": true, "host-clear-override": true,
	"history": true, "snapshot-save": true, "snapshot-list": true, "snapshot-delete": true, "snapshot-diff": true,
}

// authorize is the single policy check applied at command dispatch. It
// returns an error message when cmd is denied, or "" when it may run.
func (e *Engine) authorize(cmd string) string {
	switch {
	case hostChangeCmds[cmd]:
		if !e.opts.HostChangesAllowed {
			return cmd + ": denied: host changes are not allowed on this sensor"
		}
	case !knownCmds[cmd]:
		return "unknown command: " + cmd
	}
	return ""
}

// ouiDir returns the directory "oui-update" may write to. In daemon mode the
// client-supplied path is ignored and a server-side directory is used.
func (e *Engine) ouiDir(clientDir string) string {
	if !e.opts.Daemon {
		return clientDir
	}
	if e.opts.DataDir != "" {
		return e.opts.DataDir
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "netscope")
	}
	return filepath.Join(os.TempDir(), "netscope")
}

// capabilities lists the features this sensor build offers on this OS.
func capabilities() []string {
	caps := []string{
		"scan", "port-scan", "traceroute", "probe", "bcast", "arp", "arp-ping", "dns-snapshot",
		"route-snapshot", "socket-snapshot", "hosts-snapshot", "if-snapshot",
		"wake", "netbios", "proxy-test", "oui-update", "resolve", "hosts-db", "history", "host-identity", "snapshots", "hardening",
	}
	if runtime.GOOS == "windows" {
		caps = append(caps, "dhcp", "dhcp-test", "eventlog-snapshot")
	}
	return platformCaps(caps)
}

// readyMsg builds the extended Ready handshake message.
func (e *Engine) readyMsg() ServiceMsg {
	host, _ := os.Hostname()
	return ServiceMsg{
		Ready:              true,
		Elevated:           netinfo.IsElevated(),
		ProtoVersion:       ProtocolVersion,
		ProtoMinor:         ProtocolMinor,
		ProtoMin:           ProtocolMin,
		AppVersion:         e.opts.AppVersion,
		SensorID:           e.opts.SensorID,
		Hostname:           host,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Capabilities:       capabilities(),
		HostChangesAllowed: e.opts.HostChangesAllowed,
	}
}

// ---------------------------------------------------------------------------
// Service registry
// ---------------------------------------------------------------------------

// normalizeIP canonicalises the IP string so that IPv4 addresses compare
// equal regardless of whether they arrived from a 4-byte or 16-byte net.IP.
func normalizeIP(ip string) string {
	if p := net.ParseIP(ip); p != nil {
		if p4 := p.To4(); p4 != nil {
			return p4.String()
		}
		return p.String()
	}
	return ip
}

// mergeConf accumulates confidence from a new evidence source. The higher
// value is used as the base; the lower contributes a quarter of its value
// as a corroboration bonus. Result is capped at 100.
func mergeConf(current, add uint8) uint8 {
	if add > current {
		current, add = add, current
	}
	sum := uint16(current) + uint16(add)/4
	if sum > 100 {
		return 100
	}
	return uint8(sum)
}

// upsertObs inserts or replaces a single observation by source+key.
func upsertObs(obs []Observation, src, key, val string) []Observation {
	if val == "" {
		return obs
	}
	for i := range obs {
		if obs[i].Source == src && obs[i].Key == key {
			obs[i].Value = val
			return obs
		}
	}
	return append(obs, Observation{Source: src, Key: key, Value: val})
}

// upsertPortSvc merges a PortService into the registry and returns a copy of
// the updated Service for the caller to emit as SvcUpdate.
func (e *Engine) upsertPortSvc(ip string, ps PortService) Service {
	ip = normalizeIP(ip)
	key := svcRegKey{ip: ip, port: ps.Port, proto: ps.Proto}
	now := time.Now()
	e.svcRegMu.Lock()
	defer e.svcRegMu.Unlock()
	s, exists := e.svcReg[key]
	if !exists {
		s = &Service{ID: ps.ID, IP: ip, Port: ps.Port, Proto: ps.Proto, FirstSeen: now}
		e.svcReg[key] = s
	}
	s.LastSeen = now
	if ps.Name != "" {
		s.Name = ps.Name
	} else if s.Name == "" {
		s.Name = "port/" + strconv.Itoa(ps.Port)
	}
	if ps.Version != "" {
		s.Version = ps.Version
	}
	s.Confidence = mergeConf(s.Confidence, ps.Confidence)
	s.Obs = upsertObs(s.Obs, "banner", "name", ps.Name)
	s.Obs = upsertObs(s.Obs, "banner", "version", ps.Version)
	s.Obs = upsertObs(s.Obs, "banner", "banner", ps.Banner)
	s.Obs = upsertObs(s.Obs, "banner", "tls_cert", ps.TLSCert)
	s.Obs = upsertObs(s.Obs, "banner", "alpn", ps.ALPN)
	if ps.Confidence > 0 {
		s.Obs = upsertObs(s.Obs, "banner", "confidence", strconv.Itoa(int(ps.Confidence))+"%")
	}
	for k, v := range ps.Details {
		s.Obs = upsertObs(s.Obs, "banner", k, v)
	}
	e.markCertReuse(s)
	ApplySignatures(s)
	return cloneService(s)
}

// markCertReuse notes on every service presenting the same certificate (same
// SHA-256) from a different address which addresses share it: load balancers,
// cloned appliances or a copied key. Callers hold svcRegMu.
func (e *Engine) markCertReuse(s *Service) {
	fp := obsValue(s.Obs, "banner", "tls_sha256")
	if fp == "" {
		return
	}
	var peers []*Service
	for _, o := range e.svcReg {
		if o != s && o.IP != s.IP && obsValue(o.Obs, "banner", "tls_sha256") == fp {
			peers = append(peers, o)
		}
	}
	if len(peers) == 0 {
		return
	}
	group := append(peers, s)
	for _, m := range group {
		var others []string
		for _, o := range group {
			if o.IP != m.IP && !slices.Contains(others, o.IP) {
				others = append(others, o.IP)
			}
		}
		sort.Strings(others)
		m.Obs = upsertObs(m.Obs, "banner", "tls_shared_with", strings.Join(others, ", "))
	}
}

func obsValue(obs []Observation, src, key string) string {
	for _, o := range obs {
		if o.Source == src && o.Key == key {
			return o.Value
		}
	}
	return ""
}

// upsertDiscoverySvc merges a ServiceInfo into the registry and returns a copy
// of the updated Service for the caller to emit as SvcUpdate.
func (e *Engine) upsertDiscoverySvc(ip string, svc ServiceInfo) Service {
	ip = normalizeIP(ip)
	key := svcRegKey{ip: ip}
	if svc.Port > 0 {
		key.port = svc.Port
	} else {
		// Port-0 discovery: the SRV record was not yet resolved (mDNS race)
		// or the announcement genuinely has no listening port (e.g. Apple's
		// _device-info._tcp). For service types that have a single well-known
		// port, use that port as the key so the entry merges with any existing
		// banner-scanned entry on the same host rather than creating a duplicate.
		if wkp := SvcTypeWellKnownPort(svc.Type); wkp > 0 {
			key.port = wkp
		} else {
			// Unknown type or metadata-only advertisement (no real listener,
			// no reliable port). Key by type so all sources that emit the same
			// type for the same IP agree on a single entry.
			key.sub = svc.Type
		}
	}
	now := time.Now()
	friendlyName := ServiceFriendlyName(svc.Type)
	// Confidence: 80 when we know the protocol (it's in our friendly-name
	// table), 50 when we could only guess from the raw type string. A 50
	// is below the default display threshold so unknown UPnP service types
	// are suppressed in the main Services tab but visible in View All.
	conf := uint8(80)
	if friendlyName == svc.Type {
		conf = 50
	}
	e.svcRegMu.Lock()
	defer e.svcRegMu.Unlock()
	s, exists := e.svcReg[key]
	if !exists {
		s = &Service{
			ID:         newPortServiceID(),
			IP:         ip,
			Port:       key.port, // use resolved key port (may differ from svc.Port when port=0 + well-known fallback)
			Confidence: conf,
			FirstSeen:  now,
		}
		e.svcReg[key] = s
	} else {
		s.Confidence = mergeConf(s.Confidence, conf)
	}
	s.LastSeen = now
	// Prefer the friendly protocol/type name; never overwrite a name
	// that was derived from a banner probe.
	hasBannerName := false
	for _, o := range s.Obs {
		if o.Source == "banner" && o.Key == "name" && o.Value != "" {
			hasBannerName = true
			break
		}
	}
	if !hasBannerName {
		if friendlyName != "" && friendlyName != svc.Type {
			s.Name = friendlyName
		} else if s.Name == "" && svc.Name != "" {
			s.Name = cleanDNSLabel(svc.Name)
		}
	}
	src := strings.ToLower(svc.Source)
	if svc.Name != "" {
		// Strip DNS label backslash escapes before storing the instance name
		// so the raw value is already clean for display.
		s.Obs = upsertObs(s.Obs, src, "instance", cleanDNSLabel(svc.Name))
	}
	if svc.Type != "" {
		s.Obs = upsertObs(s.Obs, src, "type", svc.Type)
	}
	for _, d := range svc.Details {
		if colon := strings.Index(d, ":"); colon > 0 {
			s.Obs = upsertObs(s.Obs, src, d[:colon], d[colon+1:])
		} else if d != "" {
			s.Obs = upsertObs(s.Obs, src, "detail", d)
		}
	}
	ApplySignatures(s)
	return cloneService(s)
}

// mergeProbeObs merges deep-probe observations for ip:port into the registry
// and returns a copy of the updated Service. svcName is the probe's static
// display name (DeepProbe.ServiceName).
func (e *Engine) mergeProbeObs(ip string, port int, svcName string, obs []Observation) Service {
	now := time.Now()
	key := svcRegKey{ip: ip, port: port}
	e.svcRegMu.Lock()
	defer e.svcRegMu.Unlock()
	s, exists := e.svcReg[key]
	if !exists {
		s = &Service{ID: newPortServiceID(), IP: ip, Port: port, FirstSeen: now}
		e.svcReg[key] = s
	}
	s.LastSeen = now
	// A probe may emit obs("probe", "service_name", ...) to supply a
	// dynamic display name (e.g. Steam reads the game title from the
	// A2S response). These observations are consumed here and not
	// stored in s.Obs — they are a naming side-channel only.
	dynSvcName := ""
	var filteredObs []Observation
	for _, o := range obs {
		if o.Source == "probe" && o.Key == "service_name" {
			dynSvcName = o.Value
		} else {
			filteredObs = append(filteredObs, o)
		}
	}
	// Priority: dynamic (probe-computed) > static (svcName) > existing name.
	if dynSvcName != "" {
		s.Name = dynSvcName
	} else if s.Name == "" && svcName != "" {
		s.Name = svcName
	}
	for _, o := range filteredObs {
		s.Obs = upsertObs(s.Obs, o.Source, o.Key, o.Value)
	}
	ApplySignatures(s)
	return cloneService(s)
}

// ssdpView folds an SSDP announcement into the per-IP view and returns a copy.
func (e *Engine) ssdpView(ip string, svc ServiceInfo) SSDPView {
	e.discoveryViewsMu.Lock()
	defer e.discoveryViewsMu.Unlock()
	v, ok := e.ssdpViews[ip]
	if !ok {
		v = &SSDPView{}
		e.ssdpViews[ip] = v
	}
	v.Update(ip, svc)
	return *v
}

// wsdView folds a WSD announcement into the per-IP view and returns a copy.
func (e *Engine) wsdView(ip string, svc ServiceInfo) WSDView {
	e.discoveryViewsMu.Lock()
	defer e.discoveryViewsMu.Unlock()
	v, ok := e.wsdViews[ip]
	if !ok {
		v = &WSDView{}
		e.wsdViews[ip] = v
	}
	v.Update(ip, svc)
	return *v
}
