//go:build windows

package scan

import "github.com/demicloud/net-scope/internal/netinfo"

// platformCaps adds LLDP/CDP and NDP capture only when Npcap (or WinPcap) is
// installed; wpcap.dll is loaded at run time, so it stays optional.
func platformCaps(caps []string) []string {
	if netinfo.PcapAvailable() {
		caps = append(caps, "l2disc", "ndp")
	}
	return caps
}
