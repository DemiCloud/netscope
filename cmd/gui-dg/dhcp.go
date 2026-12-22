package guidg

import "github.com/demicloud/net-scope/internal/netinfo"

// dhcpCells is one DHCP tab row: Windows (ETW), Linux/BSD (AF_PACKET) and
// macOS (BPF) sensors all emit the same netinfo.DHCPEvent.
func dhcpCells(e *netinfo.DHCPEvent) []string {
	return []string{e.Time.Format("15:04:05"), e.Type.String(), e.ClientMAC, e.Hostname,
		e.ClientIP, e.RequestedIP, e.OfferedIP, e.ServerIP}
}
