package guidg

import (
	"strings"

	"github.com/demicloud/netscope/internal/netinfo"
)

// neighborID is the Neighbors row identity: one row per advertising port.
func neighborID(e *netinfo.L2DiscEvent) string {
	return e.Protocol + "|" + e.SrcMAC + "|" + e.PortID
}

// neighborCells is one Neighbors tab row, without the trailing Last Seen cell
// the decaying grid adds. CDP is Cisco-proprietary and marked as such.
func neighborCells(e *netinfo.L2DiscEvent) []string {
	proto := e.Protocol
	if proto == "CDP" {
		proto = "CDP (Cisco)"
	}
	info := e.Platform
	if info == "" {
		info = e.Description
	}
	if info == "" {
		info = strings.Join(e.Capabilities, ", ")
	}
	addr := strings.Join(e.Addresses, ", ")
	if addr == "" {
		addr = e.SrcMAC
	}
	return []string{proto, e.Device, e.PortID, info, addr}
}

// neighborsPlaceholder is the Neighbors tab's empty text; has is whether the
// active sensor offers LLDP/CDP capture.
func neighborsPlaceholder(has, elevated bool) string {
	if has {
		return captureEmpty("No LLDP or CDP advertisements seen yet", elevated)
	}
	return "LLDP/CDP capture is not available on this sensor."
}
