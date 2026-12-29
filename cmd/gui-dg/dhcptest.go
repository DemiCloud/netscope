package guidg

import (
	"fmt"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// dhcpServerCells is one row of the Test DHCP dialog.
func dhcpServerCells(e netinfo.DHCPEvent) []string {
	return []string{e.ServerIP, e.OfferedIP, e.SubnetMask, strings.Join(e.Routers, ", "),
		strings.Join(e.DNS, ", "), dhcpLease(e.LeaseSecs), e.Relay, e.Iface}
}

// dhcpLease formats a lease time; all ones means for ever (RFC 2131 3.3).
func dhcpLease(secs uint32) string {
	switch secs {
	case 0:
		return ""
	case 0xffffffff:
		return "infinite"
	}
	s := (time.Duration(secs) * time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// dhcpTestNote counts the servers when more than one answered.
func dhcpTestNote(rows []netinfo.DHCPEvent) string {
	servers := map[string]bool{}
	for _, r := range rows {
		servers[r.ServerIP] = true
	}
	if len(servers) < 2 {
		return ""
	}
	return fmt.Sprintf("%d servers answered", len(servers))
}

func (w *window) openDHCPTest(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.DHCPEvent]{
		Key: "dhcptest", Title: "Test DHCP", Size: ui.Size{W: 1040, H: 300},
		Cols: []ui.Column{{Title: "Server", Width: 130}, {Title: "Offered", Width: 130},
			{Title: "Mask", Width: 120}, {Title: "Router", Width: 130}, {Title: "DNS", Width: 200},
			{Title: "Lease", Width: 80}, {Title: "Relay", Width: 120}, {Title: "Interface", Width: 100}},
		Cells:   dhcpServerCells,
		Empty:   "No DHCP server answered. One running on the sensor's own machine cannot be seen.",
		Request: func(s *Service) bool { return s.Send(scan.ServiceCmd{Cmd: "dhcp-test"}) },
		Entry: func(m *scan.ServiceMsg) (netinfo.DHCPEvent, bool) {
			if m.DHCPServer != nil {
				return *m.DHCPServer, true
			}
			return netinfo.DHCPEvent{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.DHCPTestDone },
		Note: dhcpTestNote,
	})
}
