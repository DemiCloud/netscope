package scan

import (
	"context"
	"net"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// A DHCP message is only a claim: it can be forged, a REQUEST can be refused,
// and the server's ACK is usually unicast to the client, where the sensor never
// sees it. So before the host database follows a client to a new address, the
// sensor asks by ARP who holds it.

// leaseChecks are the waits before each attempt to confirm a leased address: a
// client may probe its new address before using it (RFC 5227), for up to 7 s.
var leaseChecks = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}

// maxLeaseChecks bounds the confirmations in flight, so a flood of forged
// messages cannot pile up ARP sockets.
const maxLeaseChecks = 16

type leaseChecker struct {
	mu   sync.Mutex
	busy map[string]bool
	// probe returns the MAC answering for ip on iface; nil means arpOwner.
	probe func(iface string, ip net.IP) net.HardwareAddr
}

// claim reserves key, and reports false if it is already being checked or too
// many checks are running.
func (c *leaseChecker) claim(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[key] || len(c.busy) >= maxLeaseChecks {
		return false
	}
	if c.busy == nil {
		c.busy = map[string]bool{}
	}
	c.busy[key] = true
	return true
}

func (c *leaseChecker) release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.busy, key)
}

func (c *leaseChecker) holds(iface, ip, mac string) bool {
	probe := c.probe
	if probe == nil {
		probe = arpOwner
	}
	got := probe(iface, net.ParseIP(ip))
	return got != nil && normMAC(got.String()) == mac
}

// leaseTarget is the address a DHCP message says its client holds or is taking.
func leaseTarget(d *netinfo.DHCPEvent) string {
	switch d.Type {
	case netinfo.DHCPRequest, netinfo.DHCPAck, netinfo.DHCPInform:
	default:
		return ""
	}
	for _, ip := range []string{d.OfferedIP, d.RequestedIP, d.ClientIP} {
		if unicastHost(ip) && isIPv4(ip) {
			return ip
		}
	}
	return ""
}

// confirmLease waits for the client of d to answer for its leased address and
// then records it there. An earlier address of the same MAC on that subnet that
// no longer answers is folded into the new one and retired. An address off the
// local segments cannot be checked, and is left alone. It blocks: run it in a
// goroutine.
func (e *Engine) confirmLease(ctx context.Context, d netinfo.DHCPEvent,
	observe func(*ServiceMsg), emit func(HostEvent), retire func([]string, []HostRecord)) {
	mac, ip := normMAC(d.ClientMAC), leaseTarget(&d)
	if mac == "" || ip == "" || groupMAC(mac) || sharedMAC(mac) || e.hosts.segment == nil {
		return
	}
	sg, ok := e.hosts.segment(ip)
	if !ok {
		return
	}
	key := mac + "|" + ip
	if !e.leases.claim(key) {
		return
	}
	defer e.leases.release(key)

	confirmed := false
	for _, wait := range leaseChecks {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if confirmed = e.leases.holds(sg.Iface, ip, mac); confirmed {
			break
		}
	}
	if !confirmed {
		return
	}
	observe(&ServiceMsg{DHCP: &netinfo.DHCPEvent{Time: d.Time, Type: netinfo.DHCPAck,
		ClientMAC: d.ClientMAC, OfferedIP: ip, Hostname: d.Hostname, VendorClass: d.VendorClass}})

	for _, old := range e.hosts.otherAddrs(mac, ip) {
		// Asked twice: one lost reply must not drop an address.
		if e.leases.holds(sg.Iface, old, mac) || e.leases.holds(sg.Iface, old, mac) || ctx.Err() != nil {
			continue
		}
		ev, recs, moved := e.hosts.leaseMove(old, ip, time.Now())
		if !moved {
			continue
		}
		retire([]string{old}, recs)
		emit(ev)
	}
}

// otherAddrs lists the other IPv4 addresses recorded for mac on ip's subnet.
func (t *hostTable) otherAddrs(mac, ip string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	sg, ok := t.segment(ip)
	if !ok {
		return nil
	}
	var out []string
	for other := range t.macIPs[mac] {
		r := t.hosts[other]
		if r == nil || other == ip || r.Manual || !isIPv4(other) || normMAC(r.MAC) != mac {
			continue
		}
		if s, ok := t.segment(other); ok && s.Subnet == sg.Subnet {
			out = append(out, other)
		}
	}
	sort.Strings(out)
	return out
}

// leaseMove folds what is known about the device at old into its record at ip and
// drops old. It does nothing where the user placed or separated either address.
// It returns the ip-changed event and the device's updated record.
func (t *hostTable) leaseMove(old, ip string, now time.Time) (HostEvent, []HostRecord, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, n := t.hosts[old], t.hosts[ip]
	if o == nil || n == nil || o.Manual || n.Manual ||
		slices.Contains(o.Apart, ip) || slices.Contains(n.Apart, old) {
		return HostEvent{}, nil, false
	}
	if o.ID != n.ID {
		t.mergeHosts(n.ID, o.ID)
	}
	if o.FirstSeen.Before(n.FirstSeen) {
		n.FirstSeen = o.FirstSeen
	}
	fill := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	fill(&n.Vendor, o.Vendor)
	fill(&n.Hostname, o.Hostname)
	if o.OSConfidence > n.OSConfidence {
		n.OS, n.OSConfidence = o.OS, o.OSConfidence
	}
	if n.Class == "" {
		n.Class, n.ClassInferred = o.Class, o.ClassInferred
	}
	for _, p := range o.Ports {
		if !slices.Contains(n.Ports, p) {
			n.Ports = append(n.Ports, p)
		}
	}
	sort.Ints(n.Ports)
	for p, b := range o.Banners {
		if _, ok := n.Banners[p]; !ok {
			if n.Banners == nil {
				n.Banners = map[int]string{}
			}
			n.Banners[p] = b
		}
	}
	t.addServices(n, o.Services)
	for _, s := range o.Sources {
		if !containsStr(n.Sources, s) {
			n.Sources = append(n.Sources, s)
		}
	}
	sort.Strings(n.Sources)
	for _, id := range o.Idents {
		if !containsStr(n.Idents, id) {
			n.Idents = append(n.Idents, id)
			t.index(n.ID, id)
		}
	}
	sort.Strings(n.Idents)
	if was, is := t.state[old], t.state[ip]; was != nil && is != nil && !is.portsKnown {
		is.ports, is.portsKnown = was.ports, was.portsKnown
	}
	mac := normMAC(n.MAC)
	delete(t.hosts, old)
	delete(t.state, old)
	delete(t.macIPs[mac], old)
	ev := HostEvent{Time: now, Kind: EventIPChanged, IP: ip, Old: old, New: ip,
		MAC: mac, Hostname: n.Hostname, Vendor: n.Vendor}
	return ev, t.entitiesLocked(nil, n.ID), true
}
