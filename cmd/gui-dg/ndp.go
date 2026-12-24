package guidg

import (
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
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
		out = append(out, ndpRow{ID: a.IP, Cells: []string{a.IP, a.Scope, mac, host}})
	}
	return out
}

// ndpPlaceholder is the NDP tab's empty text; has is whether the active
// sensor offers NDP capture.
func ndpPlaceholder(has bool) string {
	if has {
		return "No IPv6 neighbor discovery seen yet (needs administrator rights)."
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
