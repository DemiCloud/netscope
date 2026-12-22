package guidg

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

const emDash = "\u2014"

// --- pure row formatting (unit-tested) ---

func ifStr(i uint32) string {
	if i == 0 {
		return emDash
	}
	return strconv.FormatUint(uint64(i), 10)
}

func arpCells(e netinfo.ARPResult) []string {
	vendor := emDash
	if hw, err := net.ParseMAC(e.MAC); err == nil {
		if v := scan.LookupVendor(hw); v != "" {
			vendor = v
		}
	}
	return []string{e.IP, e.MAC, vendor, e.Type, ifStr(e.IfIndex)}
}

func dnsCells(e netinfo.DNSCacheEntry) []string { return []string{e.Name, e.Type} }

// routeDestCIDR formats Dest/Mask as CIDR, or Dest when the mask is not IPv4.
func routeDestCIDR(e netinfo.RouteEntry) string {
	mask := net.ParseIP(e.Mask).To4()
	if mask == nil {
		return e.Dest
	}
	ones, _ := net.IPMask(mask).Size()
	return fmt.Sprintf("%s/%d", e.Dest, ones)
}

func routeCells(e netinfo.RouteEntry) []string {
	return []string{
		routeDestCIDR(e), e.Gateway,
		strconv.FormatUint(uint64(e.IfIndex), 10), strconv.FormatUint(uint64(e.Metric), 10),
		e.Protocol, e.Type,
	}
}

// connAddrStr formats addr:port, bracketing IPv6; a emDash when not applicable.
func connAddrStr(addr string, port uint16) string {
	if addr == "" || port == 0 {
		return emDash
	}
	if strings.ContainsRune(addr, ':') {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

func connCells(e netinfo.SocketEntry) []string {
	pid := ""
	if e.PID != 0 {
		pid = strconv.FormatUint(uint64(e.PID), 10)
	}
	return []string{
		e.Proto, connAddrStr(e.LocalAddr, e.LocalPort), connAddrStr(e.RemoteAddr, e.RemotePort),
		e.State, pid, e.Process,
	}
}

func hostsCells(e netinfo.HostsEntry) []string {
	return []string{e.IP, strings.Join(e.Hostnames, " "), e.Comment}
}

// eventTime shortens an RFC 3339 timestamp to "2006-01-02 15:04:05".
func eventTime(ts string) string {
	if len(ts) >= 19 {
		return ts[:10] + " " + ts[11:19]
	}
	return ts
}

func eventCells(e netinfo.EventLogEntry) []string {
	return []string{eventTime(e.Time), e.Source, strconv.FormatUint(uint64(e.EventID), 10), e.Level, e.Summary}
}

// parseHostsAdd validates the add-entry form: an IP and at least one name.
func parseHostsAdd(ip, names string) (string, []string, error) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return "", nil, fmt.Errorf("enter a valid IP address")
	}
	n := strings.Fields(names)
	if len(n) == 0 {
		return "", nil, fmt.Errorf("enter at least one hostname")
	}
	return ip, n, nil
}

// --- window registry glue ---

// routeDialogs hands a message from sensor inst to the open dialogs bound to it.
func (w *window) routeDialogs(inst *Service, m *scan.ServiceMsg) {
	for _, d := range w.dlgs {
		if d.service() == inst {
			d.route(m)
		}
	}
}

func (w *window) closeDialogs() {
	for _, d := range w.dlgs {
		d.close()
	}
}

func copyItem[T any](d *SnapshotDialog[T], label string, f func(T) string, v T) ui.MenuItem {
	return ui.MenuItem{Label: label, Do: func() { d.Copy(f(v)) }}
}

func rowItem[T any](d *SnapshotDialog[T], v T) ui.MenuItem {
	return ui.MenuItem{Label: "Copy Row", Do: func() { d.Copy(d.CopyRow(v)) }}
}

// --- the six dialogs ---

func (w *window) openARP(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.ARPResult]{
		Key: "arp", Title: "ARP Cache", Size: ui.Size{W: 720, H: 460},
		Cols: []ui.Column{{Title: "IP Address", Width: 140}, {Title: "MAC Address", Width: 150},
			{Title: "Vendor", Width: 200}, {Title: "Type", Width: 80}, {Title: "Interface", Width: 80}},
		Cells: arpCells, Empty: "The ARP cache is empty.",
		Request: (*Service).ARPSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.ARPResult, bool) {
			if m.ARPEntry != nil && m.ARPSnapshot {
				return *m.ARPEntry, true
			}
			return netinfo.ARPResult{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.ARPSnapDone },
		Ops:  []string{"arp-delete", "arp-clear"},
		Menu: func(d *SnapshotDialog[netinfo.ARPResult], sel []netinfo.ARPResult) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy IP", func(e netinfo.ARPResult) string { return e.IP }, e),
				copyItem(d, "Copy MAC", func(e netinfo.ARPResult) string { return e.MAC }, e),
				rowItem(d, e),
				{Separator: true},
				{Label: "Delete Entry", Do: func() {
					if d.NeedHostChange(true) {
						d.Send(cmdARPDelete(e.IP))
					}
				}},
			}
		},
		Footer: func(d *SnapshotDialog[netinfo.ARPResult]) []FooterButton {
			return []FooterButton{{Label: "Clear All", Do: func() {
				if !d.NeedHostChange(true) {
					return
				}
				d.Confirm("Clear ARP cache", "Clear all dynamic ARP entries? Static entries are kept.", "Clear All", true,
					func() { d.Send(cmdARPClear()) })
			}}}
		},
	})
}

func (w *window) openDNS(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.DNSCacheEntry]{
		Key: "dns", Title: "DNS Cache", Size: ui.Size{W: 620, H: 460},
		Cols:  []ui.Column{{Title: "Record Name", Width: 420}, {Title: "Type", Width: 80}},
		Cells: dnsCells, Empty: "The DNS cache is empty.",
		Request: (*Service).DNSSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.DNSCacheEntry, bool) {
			if m.DNSEntry != nil {
				return *m.DNSEntry, true
			}
			return netinfo.DNSCacheEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.DNSSnapDone },
		Ops:  []string{"dns-delete", "dns-clear"},
		Menu: func(d *SnapshotDialog[netinfo.DNSCacheEntry], sel []netinfo.DNSCacheEntry) []ui.MenuItem {
			clear := ui.MenuItem{Label: "Clear All Cache", Do: func() { dnsClear(d) }}
			if len(sel) != 1 {
				return []ui.MenuItem{clear}
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy Name", func(e netinfo.DNSCacheEntry) string { return e.Name }, e),
				copyItem(d, "Copy Type", func(e netinfo.DNSCacheEntry) string { return e.Type }, e),
				rowItem(d, e),
				{Separator: true},
				{Label: "Delete Entry", Do: func() {
					if d.NeedHostChange(false) {
						d.Send(cmdDNSDelete(e.Name))
					}
				}},
				clear,
			}
		},
		Footer: func(d *SnapshotDialog[netinfo.DNSCacheEntry]) []FooterButton {
			return []FooterButton{{Label: "Clear All", Do: func() { dnsClear(d) }}}
		},
	})
}

func dnsClear(d *SnapshotDialog[netinfo.DNSCacheEntry]) {
	if !d.NeedHostChange(false) {
		return
	}
	d.Confirm("Clear DNS cache", "Flush the entire DNS resolver cache?", "Clear All", true,
		func() { d.Send(cmdDNSClear()) })
}

func (w *window) openRoutes(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.RouteEntry]{
		Key: "routes", Title: "Route Table", Size: ui.Size{W: 820, H: 460},
		Cols: []ui.Column{{Title: "Destination", Width: 160}, {Title: "Gateway", Width: 140},
			{Title: "Interface", Width: 80, Align: ui.AlignRight}, {Title: "Metric", Width: 80, Align: ui.AlignRight},
			{Title: "Protocol", Width: 100}, {Title: "Type", Width: 100}},
		Cells: routeCells, Empty: "The route table is empty.",
		Request: (*Service).RouteSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.RouteEntry, bool) {
			if m.RouteEntry != nil {
				return *m.RouteEntry, true
			}
			return netinfo.RouteEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.RouteSnapDone },
		Ops:  []string{"route-delete"},
		Menu: func(d *SnapshotDialog[netinfo.RouteEntry], sel []netinfo.RouteEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy Destination", routeDestCIDR, e),
				copyItem(d, "Copy Gateway", func(e netinfo.RouteEntry) string { return e.Gateway }, e),
				rowItem(d, e),
				{Separator: true},
				{Label: "Delete Route", Do: func() {
					if !d.NeedHostChange(true) {
						return
					}
					d.Confirm("Delete route", "Delete the route to "+routeDestCIDR(e)+" via "+e.Gateway+"?", "Delete", true,
						func() { d.Send(cmdRouteDelete(e)) })
				}},
			}
		},
	})
}

func (w *window) openConnections(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.SocketEntry]{
		Key: "connections", Title: "Active Connections", Size: ui.Size{W: 900, H: 500},
		Cols: []ui.Column{{Title: "Proto", Width: 60}, {Title: "Local", Width: 200}, {Title: "Remote", Width: 200},
			{Title: "State", Width: 110}, {Title: "PID", Width: 70, Align: ui.AlignRight}, {Title: "Process", Width: 200}},
		Cells: connCells, Empty: "No connections.",
		Request: (*Service).SocketSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.SocketEntry, bool) {
			if m.SocketEntry != nil {
				return *m.SocketEntry, true
			}
			return netinfo.SocketEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.SocketSnapDone },
		Menu: func(d *SnapshotDialog[netinfo.SocketEntry], sel []netinfo.SocketEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy Local", func(e netinfo.SocketEntry) string { return connAddrStr(e.LocalAddr, e.LocalPort) }, e),
				copyItem(d, "Copy Remote", func(e netinfo.SocketEntry) string { return connAddrStr(e.RemoteAddr, e.RemotePort) }, e),
				copyItem(d, "Copy Process", func(e netinfo.SocketEntry) string { return e.Process }, e),
				rowItem(d, e),
			}
		},
	})
}

func (w *window) openHostsFile(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.HostsEntry]{
		Key: "hostsfile", Title: "Hosts File", Size: ui.Size{W: 760, H: 460},
		Cols:  []ui.Column{{Title: "IP Address", Width: 160}, {Title: "Hostnames", Width: 320}, {Title: "Comment", Width: 220}},
		Cells: hostsCells, Empty: "The hosts file has no entries.",
		Request: (*Service).HostsSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.HostsEntry, bool) {
			if m.HostsEntry != nil {
				return *m.HostsEntry, true
			}
			return netinfo.HostsEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.HostsSnapDone },
		Ops:  []string{"hosts-add", "hosts-delete"},
		Menu: func(d *SnapshotDialog[netinfo.HostsEntry], sel []netinfo.HostsEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy IP", func(e netinfo.HostsEntry) string { return e.IP }, e),
				copyItem(d, "Copy Hostnames", func(e netinfo.HostsEntry) string { return strings.Join(e.Hostnames, " ") }, e),
				rowItem(d, e),
				{Separator: true},
				{Label: "Delete Entry", Do: func() {
					if !d.NeedHostChange(false) {
						return
					}
					d.Confirm("Delete hosts entry", "Delete "+e.IP+" "+strings.Join(e.Hostnames, " ")+" from the hosts file?",
						"Delete", true, func() { d.Send(cmdHostsDelete(e)) })
				}},
			}
		},
		Footer: func(d *SnapshotDialog[netinfo.HostsEntry]) []FooterButton {
			return []FooterButton{{Label: "Add Entry...", Do: func() { hostsAddDialog(d) }}}
		},
	})
}

// hostsAddBody is the two-field form of the Add Entry modal.
type hostsAddBody struct {
	ip, names ui.Field
	err       string
	focused   bool
}

func (b *hostsAddBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.Focus(&b.ip)
		b.focused = true
	}
	y := r.Y
	c.Text("IP address", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	c.Field(&b.ip, r.X, y, r.W)
	y += c.Px(36)
	c.Text("Hostnames (space separated)", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	c.Field(&b.names, r.X, y, r.W)
	if b.err != "" {
		c.Text(b.err, r.X, y+c.Px(36), 13, false, th.Error)
	}
}
func (b *hostsAddBody) Event(ui.Event) bool { return false }

func hostsAddDialog(d *SnapshotDialog[netinfo.HostsEntry]) {
	if !d.NeedHostChange(false) {
		return
	}
	body := &hostsAddBody{}
	dlg := &ui.Dialog{Title: "Add hosts entry", Body: body, BodySize: ui.Size{W: 420, H: 150}}
	submit := func() {
		ip, names, err := parseHostsAdd(body.ip.Text, body.names.Text)
		if err != nil {
			body.err = err.Error()
			return
		}
		d.Send(cmdHostsAdd(ip, names))
		dlg.Close()
	}
	body.ip.OnEnter, body.names.OnEnter = submit, submit
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Add", Default: true, Keep: true, Do: submit},
	}
	dlg.Open(d.Win())
}

func (w *window) openEventLog(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.EventLogEntry]{
		Key: "eventlog", Title: "Network Event Log", Size: ui.Size{W: 980, H: 500},
		Cols: []ui.Column{{Title: "Time", Width: 150}, {Title: "Source", Width: 180}, {Title: "Event ID", Width: 80, Align: ui.AlignRight},
			{Title: "Level", Width: 90}, {Title: "Summary", Width: 440}},
		Cells: eventCells, Empty: "No network events found in the last 24 hours.",
		Request: (*Service).EventLogSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.EventLogEntry, bool) {
			if m.EventLogEntry != nil {
				return *m.EventLogEntry, true
			}
			return netinfo.EventLogEntry{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.EventLogSnapDone },
		Menu: func(d *SnapshotDialog[netinfo.EventLogEntry], sel []netinfo.EventLogEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
				copyItem(d, "Copy Time", func(e netinfo.EventLogEntry) string { return eventTime(e.Time) }, e),
				copyItem(d, "Copy Source", func(e netinfo.EventLogEntry) string { return e.Source }, e),
				copyItem(d, "Copy Event ID", func(e netinfo.EventLogEntry) string { return strconv.FormatUint(uint64(e.EventID), 10) }, e),
				copyItem(d, "Copy Summary", func(e netinfo.EventLogEntry) string { return e.Summary }, e),
				rowItem(d, e),
			}
		},
	})
}
