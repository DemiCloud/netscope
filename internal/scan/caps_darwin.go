//go:build darwin

package scan

import "github.com/demicloud/netscope/internal/netinfo"

// platformCaps adjusts the capability list for macOS: the resolver cache can
// be flushed but not listed, sockets need lsof(8), DHCP and LLDP/CDP capture use BPF.
func platformCaps(caps []string) []string {
	out := make([]string, 0, len(caps)+3)
	for _, c := range caps {
		switch {
		case c == "dns-snapshot":
		case c == "socket-snapshot" && !netinfo.SocketsSupported():
		default:
			out = append(out, c)
		}
	}
	return append(out, "dhcp", "dhcp-test", "l2disc", "ndp", "dns-flush", "route-add")
}
