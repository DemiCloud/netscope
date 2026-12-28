package guidg

import (
	"fmt"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// --- pure formatting (unit-tested) ---

func ifCells(e netinfo.InterfaceEntry) []string {
	return []string{e.Name, e.Type, e.State, e.MAC, strings.Join(e.Addrs4, ", "), fmt.Sprint(e.Flaps)}
}

// ifProps lists every non-empty property of an interface as Attribute/Value
// pairs; repeated values are numbered.
func ifProps(e netinfo.InterfaceEntry) [][2]string {
	var out [][2]string
	add := func(k, v string) {
		if v != "" && v != "0" {
			out = append(out, [2]string{k, v})
		}
	}
	list := func(k string, vs []string) {
		for i, v := range vs {
			label := k
			if len(vs) > 1 {
				label = fmt.Sprintf("%s [%d]", k, i+1)
			}
			add(label, v)
		}
	}
	yes := func(k string, b bool) {
		if b {
			add(k, "yes")
		}
	}
	add("Interface", e.Name)
	add("Description", e.Description)
	add("Index", fmt.Sprint(e.Index))
	add("Type", e.Type)
	add("State", e.State)
	add("Oper State", e.OperState)
	add("MAC", e.MAC)
	yes("Broadcast", e.Broadcast)
	yes("Multicast", e.Multicast)
	yes("Point-to-Point", e.PointToPoint)
	list("IPv4", e.Addrs4)
	list("IPv6", e.Addrs6)
	add("Gateway (IPv4)", e.Gateway4)
	if e.Flaps > 0 {
		add("Flaps", fmt.Sprint(e.Flaps))
	}
	if e.MTU > 0 {
		add("MTU", fmt.Sprintf("%d bytes", e.MTU))
	}
	if e.Speed > 0 {
		add("Speed", fmtIfSpeed(e.Speed))
	}
	add("Duplex", e.Duplex)
	list("DNS Server", e.DNSServers)
	add("DNS Suffix", e.DNSSuffix)
	if e.DHCPEnabled {
		add("DHCP", "enabled")
	}
	add("DHCP Server", e.DHCPServer)
	add("DHCP Lease Expiry", e.DHCPLeaseExpiry)
	if e.RXBytes > 0 || e.TXBytes > 0 {
		add("Received (bytes)", fmtBytes(e.RXBytes))
		add("Received (packets)", fmtCount(e.RXPackets))
		add("Received (errors)", fmtCount(e.RXErrors))
		add("Received (dropped)", fmtCount(e.RXDropped))
		add("Sent (bytes)", fmtBytes(e.TXBytes))
		add("Sent (packets)", fmtCount(e.TXPackets))
		add("Sent (errors)", fmtCount(e.TXErrors))
		add("Sent (dropped)", fmtCount(e.TXDropped))
	}
	return out
}

func fmtIfSpeed(mbps int64) string {
	if mbps >= 1000 && mbps%1000 == 0 {
		return fmt.Sprintf("%d Gbps", mbps/1000)
	}
	return fmt.Sprintf("%d Mbps", mbps)
}

func fmtBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB (%d)", float64(n)/float64(1<<30), n)
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MB (%d)", float64(n)/float64(1<<20), n)
	case n >= 1<<10:
		return fmt.Sprintf("%.2f KB (%d)", float64(n)/float64(1<<10), n)
	}
	return fmt.Sprint(n)
}

// fmtCount groups digits in threes: 1234567 -> "1,234,567".
func fmtCount(n uint64) string {
	s := fmt.Sprint(n)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// --- dialogs ---

func (w *window) openInterfaces(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.InterfaceEntry]{
		Key: "interfaces", Title: "Local Interfaces", Size: ui.Size{W: 860, H: 460},
		Cols: []ui.Column{{Title: "Interface", Width: 200}, {Title: "Type", Width: 80},
			{Title: "State", Width: 70}, {Title: "MAC", Width: 150}, {Title: "IPv4", Width: 300},
			{Title: "Flaps", Width: 60}},
		Cells: ifCells, Empty: "No interfaces.",
		Request: func(s *Service) bool { return s.Send(scan.ServiceCmd{Cmd: "if-snapshot"}) },
		Entry: func(m *scan.ServiceMsg) (netinfo.InterfaceEntry, bool) {
			if m.IfEntry != nil {
				return *m.IfEntry, true
			}
			return netinfo.InterfaceEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.IfSnapDone },
		Open: func(d *SnapshotDialog[netinfo.InterfaceEntry], e netinfo.InterfaceEntry) { ifPropsDialog(d.Win(), e) },
		Menu: func(d *SnapshotDialog[netinfo.InterfaceEntry], sel []netinfo.InterfaceEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{{Label: "Properties...", Do: func() { ifPropsDialog(d.Win(), e) }}}
		},
	})
}

// tableBody hosts a ui.Table as a modal body.
type tableBody struct{ t *ui.Table }

func (b *tableBody) Draw(c *ui.Canvas, r ui.Rect) { b.t.Draw(c, r) }
func (b *tableBody) Event(e ui.Event) bool        { return b.t.Event(e) }

// kvTable is a read-only Attribute/Value table with Copy Value and Copy Row.
func kvTable(win *ui.App, rows [][2]string) *ui.Table {
	t := &ui.Table{Columns: []ui.Column{{Title: "Attribute", Width: 170}, {Title: "Value", Width: 380}}}
	t.Len = func() int { return len(rows) }
	t.Cell = func(r, c int) string { return rows[r][c] }
	t.OnMenu = func(row int) []ui.MenuItem {
		if row < 0 || row >= len(rows) {
			return nil
		}
		return copyCellItems(t, []string{"Attribute", "Value"}, rows[row][:], win.SetClipboard)
	}
	return t
}

func ifPropsDialog(win *ui.App, e netinfo.InterfaceEntry) {
	rows := ifProps(e)
	dlg := &ui.Dialog{Title: "Interface " + e.Name, Body: &tableBody{kvTable(win, rows)},
		BodySize: ui.Size{W: 560, H: 400},
		Left: []ui.DialogButton{{Label: "Copy All", Keep: true, Do: func() {
			var b strings.Builder
			for _, r := range rows {
				b.WriteString(r[0] + "\t" + r[1] + "\n")
			}
			win.SetClipboard(b.String())
		}}},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}
	dlg.Open(win)
}
