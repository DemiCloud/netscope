//go:build freebsd

package scan

import "github.com/demicloud/netscope/internal/netinfo"

// platformCaps adjusts the capability list for FreeBSD: no DNS resolver
// cache to read, socket listing needs sockstat(1), DHCP and LLDP/CDP capture use BPF.
func platformCaps(caps []string) []string {
	out := make([]string, 0, len(caps)+4)
	for _, c := range caps {
		switch {
		case c == "dns-snapshot":
		case c == "socket-snapshot" && !netinfo.SocketsSupported():
		default:
			out = append(out, c)
		}
	}
	return append(out, "dhcp", "dhcp-test", "l2disc", "ndp", "route-add")
}
