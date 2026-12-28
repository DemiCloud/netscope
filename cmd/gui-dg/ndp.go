package guidg

import (
	"net"
	"net/netip"
	"strings"

	"github.com/demicloud/netscope/internal/netinfo"
)

// ndpRow is one NDP tab row: an IPv6 address bound to a MAC.
type ndpRow struct {
	ID    string
	Cells []string
}

// ndpMACs lists the hardware addresses an NDP event gives evidence for.
func ndpMACs(ev netinfo.NDPEvent) []string {
	out := []string{}
	for _, m := range []string{ev.SrcMAC, ev.Link} {
		if m == "" {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o == m
		}
		if !dup {
			out = append(out, m)
		}
	}
	return out
}

// ndpRows is the NDP tab rows for mac, without the trailing Last Seen cell
// the decaying grid adds. Host lists the IPv4 addresses mDNS tied to the MAC.
func ndpRows(t *netinfo.V6Table, mac string) []ndpRow {
	host := strings.Join(t.IPv4ForMAC(mac), ", ")
	var out []ndpRow
	for _, a := range t.AddrsForMAC(mac) {
		scope := a.Scope
		if isEUI64(a.IP, mac) {
			scope += " (from MAC)"
		}
		out = append(out, ndpRow{ID: a.IP, Cells: []string{a.IP, scope, mac, host}})
	}
	return out
}

// isEUI64 reports whether the interface ID of ip is the modified EUI-64 form of
// mac (RFC 4291 appendix A): the MAC with ff:fe in the middle and the
// universal/local bit flipped. Such an address exposes the hardware address; a
// random interface ID (RFC 7217/4941) does not.
func isEUI64(ip, mac string) bool {
	a, err := netip.ParseAddr(ip)
	hw, err2 := net.ParseMAC(mac)
	if err != nil || err2 != nil || !a.Is6() || len(hw) != 6 {
		return false
	}
	b := a.As16()
	return b[8] == hw[0]^0x02 && b[9] == hw[1] && b[10] == hw[2] &&
		b[11] == 0xff && b[12] == 0xfe && b[13] == hw[3] && b[14] == hw[4] && b[15] == hw[5]
}

// ndpPlaceholder is the NDP tab's empty text; has is whether the active
// sensor offers NDP capture.
func ndpPlaceholder(has, elevated bool) string {
	if has {
		return captureEmpty("No IPv6 neighbor discovery seen yet", elevated)
	}
	return "NDP capture is not available on this sensor."
}

// v6Text lists addresses as "addr (scope)" for the host detail.
func v6Text(as []netinfo.V6Addr) string {
	parts := make([]string, len(as))
	for i, a := range as {
		parts[i] = a.IP + " (" + a.Scope + ")"
	}
	return strings.Join(parts, ", ")
}
