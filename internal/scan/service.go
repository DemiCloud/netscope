package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// ---------------------------------------------------------------------------
// Wire types — GUI ↔ service (newline-delimited JSON over TLS localhost)
// ---------------------------------------------------------------------------

// PortScanSpec describes a targeted single-host port scan issued via "port-scan".
type PortScanSpec struct {
	// Mode is one of "default" (DefaultConfig().Ports), "specific" (the Ports
	// list below), or "all" (all TCP ports 1–65535).
	Mode string `json:"mode"`
	// Ports is the explicit port list for "specific" mode.
	Ports []int `json:"ports,omitempty"`
	// RunID is a client-assigned token echoed in every PortScanEntry so the
	// dialog can discard stale results from a superseded run.
	RunID string `json:"run_id"`
	// ThrottlePreset controls scan aggressiveness for the port scan.
	// One of ThrottleAggressive, ThrottleBalanced (default), or ThrottlePolite.
	ThrottlePreset string `json:"throttle_preset,omitempty"`
}

// PortScanProgress carries a periodic progress snapshot from a "port-scan" stream.
type PortScanProgress struct {
	RunID   string `json:"run_id"`
	Scanned int    `json:"scanned"`
	Total   int    `json:"total"`
}

// PortScanEntry carries the result of a single open port from a "port-scan"
// stream. The final message has Total set and no Port value.
type PortScanEntry struct {
	RunID string `json:"run_id"`
	Port  int    `json:"port,omitempty"`
	Open  bool   `json:"open,omitempty"`
	// Total is the total number of ports that were checked; set only on the
	// final (done) message bundled with PortScanDone=true.
	Total int `json:"total,omitempty"`
}

// ServiceCmd is sent by the GUI to the service.
type ServiceCmd struct {
	// Cmd is one of: "scan", "stop", "probe", "port-scan", "port-scan-stop",
	// "dhcp-start", "dhcp-stop", "dhcp-test", "l2disc-start", "l2disc-stop", "ndp-start", "ndp-stop",
	// "bcast-start", "bcast-stop", "arp-start", "arp-stop",
	// "arp-snapshot", "arp-delete", "arp-clear", "arp-ping",
	// "dns-snapshot", "dns-delete", "dns-clear",
	// "route-snapshot", "route-add", "route-delete",
	// "socket-snapshot",
	// "hosts-snapshot", "hosts-add", "hosts-delete",
	// "history",
	// "snapshot-save", "snapshot-list", "snapshot-delete", "snapshot-diff",
	// "host-merge", "host-move", "host-clear-override",
	// "if-snapshot",
	// "eventlog-snapshot",
	// "wake",
	// "traceroute", "traceroute-stop",
	// "netbios", "proxy-test", "oui-update", "shutdown"
	Cmd    string  `json:"cmd"`
	Target string  `json:"target,omitempty"`
	Config *Config `json:"config,omitempty"`
	// ScanID is echoed back in every Result and Done message for this scan.
	// The GUI uses it to discard results from superseded scans.
	ScanID uint64 `json:"scan_id,omitempty"`
	// Probe is set for the "probe" command.
	Probe *ProbeSpec `json:"probe,omitempty"`
	// PortScan is set for the "port-scan" command.
	PortScan *PortScanSpec `json:"port_scan,omitempty"`
	// Trace is set for the "traceroute" command (Target is the IPv4 address).
	Trace *TraceSpec `json:"trace,omitempty"`
	// SOCKSProxy is the SOCKS5 address to use for the probe (empty = direct).
	// Also used for "proxy-test".
	SOCKSProxy string `json:"socks_proxy,omitempty"`
	// BcastListen is the Go duration string for the broadcast window ("bcast-start").
	BcastListen string `json:"bcast_listen,omitempty"`
	// DataDir is the filesystem path for outputs that need it ("oui-update").
	DataDir string `json:"data_dir,omitempty"`
	// HostsAdd carries parameters for the "hosts-add" command.
	HostsAdd *HostsAddParams `json:"hosts_add,omitempty"`
	// WolMAC is the target MAC for the "wake" command (e.g. "aa:bb:cc:dd:ee:ff").
	WolMAC string `json:"wol_mac,omitempty"`
	// WolBroadcast is the UDP broadcast address for the "wake" command.
	// Defaults to "255.255.255.255" when empty.
	WolBroadcast string `json:"wol_broadcast,omitempty"`
	// Since, HistoryIP and HistoryMAC filter the "history" command: events
	// at or after Since (Unix nanoseconds, 0 = all) for one IP and/or MAC.
	Since      int64  `json:"since,omitempty"`
	HistoryIP  string `json:"history_ip,omitempty"`
	HistoryMAC string `json:"history_mac,omitempty"`
	// HostIP and HostTo address the "host-merge", "host-move" and
	// "host-clear-override" commands: HostIP is the address acted on, HostTo
	// an address of the device to join (empty for "host-move" = a new device).
	HostIP string `json:"host_ip,omitempty"`
	HostTo string `json:"host_to,omitempty"`
	// Snapshot names the snapshot of "snapshot-save", "snapshot-delete" and
	// "snapshot-diff"; SnapshotTo is the one a diff compares it with (empty =
	// the live database).
	Snapshot   string `json:"snapshot,omitempty"`
	SnapshotTo string `json:"snapshot_to,omitempty"`
}

// Hello is the frozen core of the Ready message. A client decodes it before the
// full ServiceMsg, so a sensor on another major (whose other fields may have
// changed type) can still be named. Fields here never change type or meaning.
type Hello struct {
	Ready        bool   `json:"ready"`
	ProtoVersion int    `json:"proto_version"`
	ProtoMinor   int    `json:"proto_minor"`
	ProtoMin     int    `json:"proto_min"`
	AppVersion   string `json:"app_version"`
}

// ServiceMsg is sent by the service to the GUI.
type ServiceMsg struct {
	// Ready is the hello: the first line a sensor sends, on every protocol
	// version. Ready, ProtoVersion, ProtoMinor and AppVersion are frozen: never
	// removed or changed in meaning, so any client can name an incompatible sensor.
	// Elevated reports whether the service process is running as admin.
	Ready    bool `json:"ready,omitempty"`
	Elevated bool `json:"elevated,omitempty"`
	// ProtoVersion, AppVersion, SensorID, Hostname, OS, Arch, Capabilities and
	// HostChangesAllowed extend the Ready message (see ProtocolVersion).
	ProtoVersion       int      `json:"proto_version,omitempty"`
	ProtoMinor         int      `json:"proto_minor,omitempty"` // additive revisions within ProtoVersion
	ProtoMin           int      `json:"proto_min,omitempty"`   // oldest major the sensor speaks; 0 means only ProtoVersion
	AppVersion         string   `json:"app_version,omitempty"`
	SensorID           string   `json:"sensor_id,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	OS                 string   `json:"os,omitempty"`
	Arch               string   `json:"arch,omitempty"`
	Capabilities       []string `json:"capabilities,omitempty"`
	HostChangesAllowed bool     `json:"host_changes_allowed,omitempty"`
	// SyncBegin / SyncEnd bracket the retained-state replay a daemon sends on
	// attach; live messages follow SyncEnd. A client clears its replayed
	// tables on SyncBegin.
	SyncBegin bool `json:"sync_begin,omitempty"`
	SyncEnd   bool `json:"sync_end,omitempty"`
	// Ping is a daemon keepalive; the client answers with a "pong" command.
	Ping bool `json:"ping,omitempty"`
	// Detached tells the client why the daemon is ending its attachment
	// (for example another client took over). The client must not reconnect
	// automatically.
	Detached string `json:"detached,omitempty"`
	// Result carries a single scanned host; ScanID identifies the scan.
	Result *Result `json:"result,omitempty"`
	// Done marks end of a scan; Stats is populated; ScanID identifies the scan.
	Done  bool       `json:"done,omitempty"`
	Stats *ScanStats `json:"stats,omitempty"`
	// ScanID is the value from the matching ServiceCmd.ScanID.
	ScanID uint64 `json:"scan_id,omitempty"`
	// DHCP carries a single passively-observed DHCP packet.
	DHCP *netinfo.DHCPEvent `json:"dhcp,omitempty"`
	// L2Disc carries a passively-observed LLDP or CDP advertisement.
	L2Disc *netinfo.L2DiscEvent `json:"l2disc,omitempty"`
	// NDP carries a passively-observed IPv6 Neighbor Solicitation or
	// Advertisement, or an mDNS response over IPv6, with its link-layer source.
	NDP *netinfo.NDPEvent `json:"ndp,omitempty"`
	// ProbeResult carries the result of a single on-demand host probe (simple path).
	ProbeResult *ProbeResult `json:"probe_result,omitempty"`
	// ProbeEvent carries one streaming line from a deep probe run (ExtProbeID path).
	// The dialog receives N ProbeEvent messages, the last of which has Done=true.
	ProbeEvent *ProbeEvent `json:"probe_event,omitempty"`
	// HostRec is the sensor's merged record of one host, sent whenever it
	// changes and retained for replay on attach ("hosts-db" capability).
	HostRec *HostRecord `json:"host_rec,omitempty"`
	// HostRetired lists addresses the sensor dropped from its host database
	// because they went silent (see retireAfter). The device's remaining
	// addresses follow as a HostRec; a client forgets the listed ones.
	HostRetired []string `json:"host_retired,omitempty"`
	// Event is one change event ("history" capability). It is sent live when
	// the change is detected, and as the reply to a "history" command with
	// EventsReplay set, followed by EventsDone. Event.ID is unique and
	// increasing, so a client can drop duplicates between the two.
	// Snapshots lists the saved snapshots, the reply to every "snapshot-*"
	// command but "snapshot-diff", whose reply is SnapshotDiff ("snapshots" capability).
	Snapshots    *SnapshotList `json:"snapshots,omitempty"`
	SnapshotDiff *SnapshotDiff `json:"snapshot_diff,omitempty"`
	Event        *HostEvent    `json:"event,omitempty"`
	EventsReplay bool          `json:"events_replay,omitempty"`
	EventsDone   bool          `json:"events_done,omitempty"`
	// Err carries a human-readable error string.
	Err string `json:"err,omitempty"`

	// BcastReady is sent once when the broadcast listener starts (BcastErr
	// is empty on success, non-empty if multicast binding failed).
	BcastReady bool   `json:"bcast_ready,omitempty"`
	BcastErr   string `json:"bcast_err,omitempty"`
	// BcastSvc carries a single passive-discovery event (mDNS / SSDP / WSD),
	// unresolved — used for the raw Network-tab event log and counters.
	BcastSvc *ServiceInfo `json:"bcast_svc,omitempty"`
	BcastIP  string       `json:"bcast_ip,omitempty"`

	// MDNSView/SSDPView/WSDView carry the resolved, display-ready view of a
	// broadcast-discovery event — name cleanup, TXT decoding, and (for
	// SSDP/WSD) per-IP aggregation already applied server-side (see
	// discovery.go), sent alongside BcastSvc for the same event.
	MDNSView *MDNSView `json:"mdns_view,omitempty"`
	SSDPView *SSDPView `json:"ssdp_view,omitempty"`
	WSDView  *WSDView  `json:"wsd_view,omitempty"`

	// ARPEntry carries a single ARP table entry.
	// When ARPSnapshot is true the entry came from an "arp-snapshot" one-shot
	// command; without it the entry came from the continuous "arp-start" poll.
	ARPEntry    *netinfo.ARPResult `json:"arp_entry,omitempty"`
	ARPSnapshot bool               `json:"arp_snapshot,omitempty"`
	// ARPSnapDone signals the end of an "arp-snapshot" stream.
	ARPSnapDone bool `json:"arp_snap_done,omitempty"`
	// DNSEntry carries a single DNS resolver cache entry ("dns-snapshot" stream).
	DNSEntry *netinfo.DNSCacheEntry `json:"dns_entry,omitempty"`
	// DNSSnapDone signals the end of a "dns-snapshot" stream.
	DNSSnapDone bool `json:"dns_snap_done,omitempty"`
	// CacheOp carries the result of an "arp-delete", "arp-clear", "dns-delete",
	// "dns-clear", "route-add", or "route-delete" command.
	CacheOp *CacheOpResult `json:"cache_op,omitempty"`
	// RouteEntry carries a single routing-table entry ("route-snapshot" stream).
	RouteEntry *netinfo.RouteEntry `json:"route_entry,omitempty"`
	// RouteSnapDone signals the end of a "route-snapshot" stream.
	RouteSnapDone bool `json:"route_snap_done,omitempty"`
	// SocketEntry carries a single socket from a "socket-snapshot" stream.
	SocketEntry *netinfo.SocketEntry `json:"socket_entry,omitempty"`
	// SocketSnapDone signals the end of a "socket-snapshot" stream.
	SocketSnapDone bool `json:"socket_snap_done,omitempty"`
	// HostsEntry carries a single hosts-file entry from a "hosts-snapshot" stream.
	HostsEntry *netinfo.HostsEntry `json:"hosts_entry,omitempty"`
	// HostsSnapDone signals the end of a "hosts-snapshot" stream.
	HostsSnapDone bool `json:"hosts_snap_done,omitempty"`
	// IfEntry carries a single local network interface from an "if-snapshot" stream.
	IfEntry *netinfo.InterfaceEntry `json:"if_entry,omitempty"`
	// IfSnapDone signals the end of an "if-snapshot" stream.
	IfSnapDone bool `json:"if_snap_done,omitempty"`
	// DHCPServer is one server's offer from a "dhcp-test" stream.
	DHCPServer *netinfo.DHCPEvent `json:"dhcp_server,omitempty"`
	// DHCPTestDone signals the end of a "dhcp-test" stream.
	DHCPTestDone bool `json:"dhcp_test_done,omitempty"`
	// HardeningEntry carries one local security check from a "hardening-snapshot" stream.
	HardeningEntry *netinfo.HardeningCheck `json:"hardening_entry,omitempty"`
	// HardeningSnapDone signals the end of a "hardening-snapshot" stream.
	HardeningSnapDone bool `json:"hardening_snap_done,omitempty"`
	// EventLogEntry carries a single Windows Event Log entry from an "eventlog-snapshot" stream.
	EventLogEntry *netinfo.EventLogEntry `json:"eventlog_entry,omitempty"`
	// EventLogSnapDone signals the end of an "eventlog-snapshot" stream.
	EventLogSnapDone bool `json:"eventlog_snap_done,omitempty"`
	// Netbios carries the result of a NetBIOS name query.
	Netbios *NetBIOSMsg `json:"netbios,omitempty"`

	// ProxyOK / ProxyErr carry the result of a "proxy-test" command.
	ProxyOK  bool   `json:"proxy_ok,omitempty"`
	ProxyErr string `json:"proxy_err,omitempty"`

	// OUIComplete / OUIErr carry the result of an "oui-update" command.
	OUIComplete bool   `json:"oui_complete,omitempty"`
	OUIErr      string `json:"oui_err,omitempty"`

	// PTRUpdate carries a background reverse-DNS enrichment for a previously-scanned IP.
	PTRUpdate *PTRResult `json:"ptr_update,omitempty"`
	// ProbeHost announces that a manual deep probe succeeded; the GUI should
	// ensure this IP appears in the Hosts tab. PTR enrichment arrives separately.
	ProbeHost *ProbeHostResult `json:"probe_host,omitempty"`
	// ResolveResult carries the result of a "resolve" command (forward DNS).
	ResolveResult *ResolveResult `json:"resolve_result,omitempty"`
	// SvcUpdate carries a unified Service with updated evidence. Emitted after
	// every port-probe or broadcast-discovery upsert into the session registry.
	SvcUpdate *Service `json:"svc_update,omitempty"`
	// WorkUpdate carries a host probe state transition (queued → running → done/dead).
	// Emitted by the service throughout a scan so the GUI can display a live queue.
	WorkUpdate *WorkItem `json:"work_update,omitempty"`
	// WorkerStatus carries a named background goroutine state change (started / stopped).
	// Emitted when any long-running service worker (broadcast listener, DHCP capture,
	// ARP poll, PTR resolver, port scanner) starts or stops.
	WorkerStatus *WorkerStatus `json:"worker_status,omitempty"`
	// WolResult carries the outcome of a "wake" command.
	WolResult *WolResult `json:"wol_result,omitempty"`
	// PortScanEntry carries one open-port result from a "port-scan" stream.
	// The final message has PortScanDone=true and Total populated.
	PortScanEntry *PortScanEntry `json:"port_scan_entry,omitempty"`
	// PortScanDone signals the end of a "port-scan" stream; always bundled
	// with a PortScanEntry carrying the total port count.
	PortScanDone bool `json:"port_scan_done,omitempty"`
	// PortScanProgress carries a periodic progress snapshot during a port scan.
	PortScanProgress *PortScanProgress `json:"port_scan_progress,omitempty"`
	// TraceHop carries one hop of a "traceroute" stream ("traceroute"
	// capability); the last message has Done set and may carry Err.
	TraceHop *TraceHop `json:"trace_hop,omitempty"`
}

// CacheOpResult carries the result of a cache-manipulation command:
// "arp-delete", "arp-clear", "dns-delete", "dns-clear", "route-add", or "route-delete".
type CacheOpResult struct {
	Op  string `json:"op"`
	OK  bool   `json:"ok"`
	Err string `json:"err,omitempty"`
}

// HostsAddParams carries the parameters for a "hosts-add" command.
type HostsAddParams struct {
	IP        string   `json:"ip"`
	Hostnames []string `json:"hostnames"`
}

// NetBIOSMsg carries the result of a NetBIOS name query.
type NetBIOSMsg struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
}

// PTRResult carries a background reverse-DNS enrichment result.
type PTRResult struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// ProbeHostResult announces that a successful manual deep probe reached an IP.
// The GUI adds this IP to the Hosts tab; PTR enrichment arrives via PTRUpdate.
type ProbeHostResult struct {
	IP       string `json:"ip"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"` // human-readable probe name, e.g. "SMTP"
}

// WolResult carries the outcome of a "wake" (Wake-on-LAN) command.
type WolResult struct {
	MAC string `json:"mac"`
	Err string `json:"err,omitempty"` // empty on success
}

// ResolveResult carries the result of a forward DNS lookup ("resolve" command).
type ResolveResult struct {
	Hostname string            `json:"hostname"`
	IPs      []string          `json:"ips,omitempty"`
	PTRNames map[string]string `json:"ptr_names,omitempty"` // IP → PTR hostname (may be absent for some IPs)
	Err      string            `json:"err,omitempty"`
}

// ---------------------------------------------------------------------------
// Service IPC transport helpers
// ---------------------------------------------------------------------------

// NewServiceTLS generates an ephemeral ECDSA P-256 self-signed TLS certificate
// for use as the service listener. It returns:
//   - tcpLn: the underlying TCP listener (caller may call SetDeadline on it)
//   - tlsCfg: a *tls.Config with the cert set (wrap tcpLn with tls.NewListener)
//   - fingerprint: the hex-encoded SHA-256 hash of the cert's raw DER bytes
//
// Security model: The private key never leaves the parent process. The
// fingerprint is passed to the subprocess via argv; even if a local process
// reads /proc/<pid>/cmdline (Linux) or the process command line (Windows),
// knowing only the fingerprint cannot impersonate the TLS server — that
// requires the private key. All session traffic is encrypted (TLS 1.3).
func NewServiceTLS() (tcpLn *net.TCPListener, tlsCfg *tls.Config, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("service TLS key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "netscope-service"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, "", fmt.Errorf("service TLS cert: %w", err)
	}
	sum := sha256.Sum256(certDER)
	fingerprint = hex.EncodeToString(sum[:])

	tlsCfg = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  key,
		}},
		MinVersion: tls.VersionTLS13,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, "", fmt.Errorf("service listener: %w", err)
	}
	tcpLn = ln.(*net.TCPListener)
	return tcpLn, tlsCfg, fingerprint, nil
}

// DialService connects to a service subprocess at addr over TLS, verifying the
// server certificate against the expected hex-encoded SHA-256 fingerprint.
// Returns a net.Conn ready for use with RunServiceConn.
func DialService(addr, fingerprint string) (net.Conn, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		// InsecureSkipVerify bypasses the system CA chain because the cert is
		// self-signed. Authenticity is established by VerifyConnection below,
		// which pins the exact cert fingerprint received from the parent process.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("service: no server certificate presented")
			}
			actual := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(actual[:]) != fingerprint {
				return errors.New("service: TLS certificate fingerprint mismatch — possible connection hijack")
			}
			return nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("service dial: %w", err)
	}
	return conn, nil
}

// ---------------------------------------------------------------------------
// Service — runs inside the elevated (or user-level) subprocess
// ---------------------------------------------------------------------------

// cloneService returns a deep copy of s with independent Obs, Capabilities,
// and Fingerprints slices so it is safe to send over the wire without holding
// the registry lock.
func cloneService(s *Service) Service {
	clone := *s
	clone.Obs = make([]Observation, len(s.Obs))
	copy(clone.Obs, s.Obs)
	clone.Capabilities = copyClaimMap(s.Capabilities)
	clone.Fingerprints = copyClaimMap(s.Fingerprints)
	return clone
}

// streamSnapshot sends one ServiceMsg per item via send (as built by wrap),
// then a final done message, matching the shape shared by every "*-snapshot"
// wire command: read a full table once, stream it entry by entry, signal
// completion. A failed entry send aborts the stream and returns the error
// (the caller typically ends the connection on this); a failed done send is
// reported to the caller as a nil error, since by that point every entry
// already went out and there is nothing left to abort.
func streamSnapshot[T any](send func(ServiceMsg) error, items []T, wrap func(T) ServiceMsg, done ServiceMsg) error {
	for _, it := range items {
		if err := send(wrap(it)); err != nil {
			return err
		}
	}
	_ = send(done)
	return nil
}

// RunServiceConn serves one connection with a fresh Engine that allows host
// changes (the local child spawned by the GUI). See Engine.RunSession for the
// daemon-capable form. The connection must already be authenticated.
func RunServiceConn(conn net.Conn) error {
	return NewEngine(EngineOptions{HostChangesAllowed: true}).RunSession(conn)
}
