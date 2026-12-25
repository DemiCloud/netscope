package netinfo

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
)

// Segment is the local network a host address sits on: the interface that
// reaches it and that interface's subnet.
type Segment struct {
	Iface  string // interface name
	Subnet string // network CIDR, e.g. "192.0.2.0/24"
	VLAN   int    // 802.1Q ID when the interface name carries one, else 0
}

var vlanName = regexp.MustCompile(`(?i)(?:\.|vlan)(\d{1,4})$`)

// VLANFromName extracts an 802.1Q ID from a VLAN sub-interface name such as
// "eth0.10" or "vlan20". It returns 0 when the name carries none.
func VLANFromName(name string) int {
	m := vlanName.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	id, _ := strconv.Atoi(m[1])
	if id < 1 || id > 4094 {
		return 0
	}
	return id
}

// SegmentFor returns the segment of ip: the up, non-loopback interface whose
// subnet contains it, preferring the longest prefix. ok is false when no
// local subnet holds ip (an off-link or public address).
func SegmentFor(ip string, entries []InterfaceEntry) (Segment, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Segment{}, false
	}
	a = a.Unmap()
	best, bestBits, found := Segment{}, -1, false
	for _, e := range entries {
		if e.State != "up" || e.Type == "loopback" {
			continue
		}
		addrs := e.Addrs4
		if a.Is6() {
			addrs = e.Addrs6
		}
		for _, c := range addrs {
			_, n, err := net.ParseCIDR(c)
			if err != nil {
				continue
			}
			p, err := netip.ParsePrefix(n.String())
			if err != nil || !p.Contains(a) {
				continue
			}
			if p.Bits() > bestBits {
				best, bestBits, found = Segment{Iface: e.Name, Subnet: p.String(), VLAN: VLANFromName(e.Name)}, p.Bits(), true
			}
		}
	}
	return best, found
}
