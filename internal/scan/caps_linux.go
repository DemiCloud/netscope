//go:build linux

package scan

import "github.com/demicloud/netscope/internal/netinfo"

// platformCaps adjusts the capability list for Linux. systemd-resolved has no
// per-entry cache listing, so "dns-snapshot" is dropped and "dns-flush"
// advertised when resolvectl exists. DHCP and LLDP/CDP capture use AF_PACKET (needs
// CAP_NET_RAW); the event log reads the systemd journal.
func platformCaps(caps []string) []string {
	out := make([]string, 0, len(caps)+3)
	for _, c := range caps {
		if c != "dns-snapshot" {
			out = append(out, c)
		}
	}
	out = append(out, "dhcp", "dhcp-test", "l2disc", "ndp", "route-add")
	if netinfo.DNSCacheSupported() {
		out = append(out, "dns-flush")
	}
	if netinfo.EventLogSupported() {
		out = append(out, "eventlog-snapshot")
	}
	return out
}
