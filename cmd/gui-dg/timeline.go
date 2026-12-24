package guidg

import (
	"fmt"
	"strings"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// Timeline event types, the second column of the Timeline tab.
const (
	tlHost      = "Host seen"
	tlService   = "Service"
	tlDHCP      = "DHCP"
	tlDHCPChurn = "DHCP churn"
	tlMDNS      = "mDNS"
	tlSSDP      = "SSDP"
	tlWSD       = "WSD"
	tlNeighbor  = "Neighbor"
	tlNDP       = "NDP"
	tlChange    = "Change"

	// Sensor change events ("history" capability).
	tlNewDevice  = "New device"
	tlDeviceGone = "Device gone"
	tlDeviceBack = "Device back"
	tlIPChanged  = "IP changed"
	tlMACChanged = "MAC changed"
	tlServiceUp  = "Service up"
	tlServiceDwn = "Service down"
	tlConfig     = "Config change"
	tlHostMerged = "Devices merged"
	tlHostSplit  = "Device split"
)

const (
	timelineCap = 5000 // oldest events are dropped past this

	// A MAC that starts, releases, declines or is refused a lease
	// churnCycles times within churnWindow is flagged as churning.
	churnCycles = 3
	churnWindow = 2 * time.Minute
)

// timelineEvent is one row of the Timeline tab.
type timelineEvent struct {
	Time   time.Time
	Type   string
	Host   string
	Detail string
}

// timeline is the session's capped, time-ordered event log. Passive
// announcements are logged once per identity, not once per packet. All access
// is on the UI thread.
type timeline struct {
	events []timelineEvent
	seen   map[string]bool        // identities already logged
	cycles map[string][]time.Time // lease-cycle events per MAC inside the churn window
	flagAt map[string]time.Time   // last churn flag per MAC
	dirty  bool

	evSeen map[uint64]bool             // sensor event IDs already logged
	byIP   map[string][]scan.HostEvent // sensor events per host, oldest first
}

func newTimeline() *timeline {
	return &timeline{seen: map[string]bool{}, cycles: map[string][]time.Time{}, flagAt: map[string]time.Time{}}
}

func (t *timeline) reset() { *t = *newTimeline(); t.dirty = true }

func (t *timeline) add(at time.Time, typ, host, detail string) {
	t.events = append(t.events, timelineEvent{at, typ, host, detail})
	if over := len(t.events) - timelineCap; over > 0 {
		t.events = append(t.events[:0], t.events[over:]...)
	}
	t.dirty = true
}

// once logs the event only the first time key is seen.
func (t *timeline) once(key string, at time.Time, typ, host, detail string) {
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	t.add(at, typ, host, detail)
}

// hostSeen logs the first sighting of a responding host.
func (t *timeline) hostSeen(r scan.Result, at time.Time) {
	if !r.Alive {
		return
	}
	ip := r.IP.String()
	detail := "Host appeared"
	if r.Hostname != "" {
		detail += " (" + r.Hostname + ")"
	}
	t.once("host|"+ip, at, tlHost, ip, detail)
}

// service logs the first observation of a service with a port.
func (t *timeline) service(s scan.Service, at time.Time) {
	if s.Port == 0 {
		return
	}
	proto := "tcp"
	if s.Proto != "" {
		proto = s.Proto
	}
	d := fmt.Sprintf("%s on %d/%s", s.Name, s.Port, proto)
	if s.Version != "" {
		d += " " + s.Version
	}
	t.once("svc|"+s.ID, at, tlService, s.IP, d)
}

func (t *timeline) mdns(v *scan.MDNSView, at time.Time) {
	t.once("mdns|"+v.Key, at, tlMDNS, v.IP, strings.TrimSpace(v.Name+" "+v.ServiceType))
}

func (t *timeline) ssdp(v *scan.SSDPView, at time.Time) {
	t.once("ssdp|"+v.IP, at, tlSSDP, v.IP, strings.TrimSpace(v.Type+" "+v.Server))
}

func (t *timeline) wsd(v *scan.WSDView, at time.Time) {
	t.once("wsd|"+v.IP, at, tlWSD, v.IP, v.Types)
}

// neighbor logs an LLDP/CDP neighbor, once per protocol, MAC and port.
func (t *timeline) neighbor(e *netinfo.L2DiscEvent, at time.Time) {
	host := e.SrcMAC
	if len(e.Addresses) > 0 {
		host = e.Addresses[0]
	}
	d := e.Protocol + " " + e.Device
	if e.PortID != "" {
		d += " port " + e.PortID
	}
	t.once("l2|"+neighborID(e), at, tlNeighbor, host, strings.TrimSpace(d))
}

// ndp logs an IPv6 neighbor, once per address and MAC.
func (t *timeline) ndp(e netinfo.NDPEvent, at time.Time) {
	ip := e.Target
	if ip == "" {
		ip = e.SrcIP
	}
	mac := e.Link
	if mac == "" {
		mac = e.SrcMAC
	}
	if ip == "" || ip == "::" {
		return
	}
	t.once("ndp|"+ip+"|"+mac, at, tlNDP, ip, e.Kind+" from "+mac)
}

// changes logs the differences of a completed scan against the previous one.
func (t *timeline) changes(cs []scan.Change, at time.Time) {
	for _, row := range changeRows(cs) {
		t.add(at, tlChange, row[1], row[0]+": "+row[2])
	}
}

// isCycleEvent reports whether a DHCP message starts, ends or fails a lease.
func isCycleEvent(m netinfo.DHCPMsgType) bool {
	switch m {
	case netinfo.DHCPDiscover, netinfo.DHCPRelease, netinfo.DHCPDecline, netinfo.DHCPNak:
		return true
	}
	return false
}

// dhcp logs a DHCP message and, when the same MAC has gone through
// churnCycles lease cycles inside churnWindow, one distinct churn event.
func (t *timeline) dhcp(e *netinfo.DHCPEvent, at time.Time) {
	host := e.ClientIP
	if host == "" || host == "0.0.0.0" {
		host = e.OfferedIP
	}
	if host == "" {
		host = e.ClientMAC
	}
	d := e.Type.String() + " " + e.ClientMAC
	if e.Hostname != "" {
		d += " (" + e.Hostname + ")"
	}
	t.add(at, tlDHCP, host, d)

	if e.ClientMAC == "" || !isCycleEvent(e.Type) {
		return
	}
	keep := t.cycles[e.ClientMAC][:0]
	for _, c := range t.cycles[e.ClientMAC] {
		if at.Sub(c) <= churnWindow {
			keep = append(keep, c)
		}
	}
	keep = append(keep, at)
	t.cycles[e.ClientMAC] = keep
	if len(keep) < churnCycles {
		return
	}
	if last, ok := t.flagAt[e.ClientMAC]; ok && at.Sub(last) <= churnWindow {
		return // already flagged for this burst
	}
	t.flagAt[e.ClientMAC] = at
	t.add(at, tlDHCPChurn, host, fmt.Sprintf("%s: %d lease cycles in %s (unstable client or rogue DHCP)",
		e.ClientMAC, len(keep), churnWindow))
}

// rows is the Timeline tab content: Timestamp | Event type | Host / IP | Detail.
func (t *timeline) rows() [][]string {
	out := make([][]string, len(t.events))
	now := time.Now()
	for i, e := range t.events {
		out[i] = []string{stamp(e.Time, now), e.Type, e.Host, e.Detail}
	}
	return out
}

func timelinePlaceholder() string { return "No events yet this session." }

// stamp formats a timeline time: the clock for today, the date too before.
func stamp(at, now time.Time) string {
	if at.Year() == now.Year() && at.YearDay() == now.YearDay() {
		return at.Format("15:04:05")
	}
	return at.Format("Jan 2 15:04:05")
}
