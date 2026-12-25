package guidg

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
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
	ifc := e.Interface
	if ifc == "" {
		ifc = ifStr(e.IfIndex)
	}
	return []string{e.IP, e.MAC, vendor, e.Type, ifc}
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
	ifc := e.Interface
	if ifc == "" {
		ifc = strconv.FormatUint(uint64(e.IfIndex), 10)
	}
	return []string{
		routeDestCIDR(e), e.Gateway,
		ifc, strconv.FormatUint(uint64(e.Metric), 10),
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

func emptyDash(s string) string {
	if s == "" {
		return emDash
	}
	return s
}

func connCells(e netinfo.SocketEntry) []string {
	pid := ""
	if e.PID != 0 {
		pid = strconv.FormatUint(uint64(e.PID), 10)
	}
	return []string{
		e.Proto, connAddrStr(e.LocalAddr, e.LocalPort), emptyDash(e.Scope), connAddrStr(e.RemoteAddr, e.RemotePort),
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

// parseRouteAdd turns the Add Route form into a route-add target
// "dest|mask|gateway[|metric]". dest is CIDR (192.0.2.0/24) or "default".
func parseRouteAdd(dest, gw, metric string) (string, error) {
	dest = strings.TrimSpace(dest)
	if strings.EqualFold(dest, "default") {
		dest = "0.0.0.0/0"
	}
	ip, n, err := net.ParseCIDR(dest)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("destination must be IPv4 CIDR, e.g. 198.51.100.0/24")
	}
	if !ip.Equal(n.IP) {
		return "", fmt.Errorf("destination has host bits set; use %s", n)
	}
	g := net.ParseIP(strings.TrimSpace(gw)).To4()
	if g == nil {
		return "", fmt.Errorf("enter a valid IPv4 gateway")
	}
	t := n.IP.String() + "|" + net.IP(n.Mask).String() + "|" + g.String()
	if m := strings.TrimSpace(metric); m != "" {
		v, err := strconv.ParseUint(m, 10, 32)
		if err != nil {
			return "", fmt.Errorf("metric must be a non-negative number")
		}
		t += "|" + strconv.FormatUint(v, 10)
	}
	return t, nil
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

// --- the six dialogs ---

func (w *window) openARP(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.ARPResult]{
		Key: "arp", Title: "ARP Cache", Size: ui.Size{W: 720, H: 460},
		Cols: []ui.Column{{Title: "IP Address", Width: 140}, {Title: "MAC Address", Width: 150},
			{Title: "Vendor", Width: 200}, {Title: "Type", Width: 80}, {Title: "Interface", Width: 110}},
		Cells: arpCells, Empty: "The ARP cache is empty.",
		Request: (*Service).ARPSnapshot,
		Entry: func(m *scan.ServiceMsg) (netinfo.ARPResult, bool) {
			if m.ARPEntry != nil && m.ARPSnapshot {
				return *m.ARPEntry, true
			}
			return netinfo.ARPResult{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.ARPSnapDone },
		Ops:  []string{"arp-delete", "arp-clear", "arp-ping"},
		Menu: func(d *SnapshotDialog[netinfo.ARPResult], sel []netinfo.ARPResult) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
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

// dnsMenuLabel names the DNS item: sensors that can only flush (systemd-resolved,
// macOS) get a flush action instead of a cache listing.
func dnsMenuLabel(svc *Service) string {
	if !svc.Has("dns-snapshot") && svc.Has("dns-flush") {
		return "Flush DNS Cache..."
	}
	return "DNS Cache..."
}

// flushDNS asks, then flushes the resolver cache of a sensor that cannot list it.
func (w *window) flushDNS(svc *Service) {
	if !svc.Running() {
		w.app.Toast("The sensor service on " + svc.Label + " is not running")
		return
	}
	if msg := hostChangeBlock(svc.Label, svc.HostChangesAllowed(), svc.Elevated(), false); msg != "" {
		w.app.Toast(msg)
		return
	}
	w.app.ConfirmDanger("Flush DNS cache", "Flush the DNS resolver cache on "+svc.Label+"?\n\nThis host cannot list individual cache entries.", "Flush",
		func() {
			if svc.Send(cmdDNSClear()) {
				w.app.Toast("DNS cache flush requested")
			}
		})
}

func (w *window) openDNS(svc *Service) {
	if !svc.Has("dns-snapshot") {
		if svc.Has("dns-flush") {
			w.flushDNS(svc)
		} else {
			w.app.Toast("DNS cache is not available on " + svc.Label)
		}
		return
	}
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

// routeNote is the Route Table footer remark: the default gateway bindings
// (interface, metric, MAC; backups marked) and the routing problems found.
func routeNote(rows []netinfo.RouteEntry) string {
	var parts []string
	for _, g := range netinfo.GatewayBindings(rows) {
		s := "default " + g.Interface + " via " + g.Gateway
		if g.MAC != "" {
			s += " (" + g.MAC + ")"
		}
		s += fmt.Sprintf(" metric %d", g.Metric)
		if !g.Active {
			s += " backup"
		}
		parts = append(parts, s)
	}
	for _, f := range netinfo.RouteFindings(rows) {
		parts = append(parts, f.Detail)
	}
	return strings.Join(parts, "; ")
}

func (w *window) openRoutes(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.RouteEntry]{
		Key: "routes", Title: "Route Table", Size: ui.Size{W: 820, H: 460},
		Cols: []ui.Column{{Title: "Destination", Width: 160}, {Title: "Gateway", Width: 140},
			{Title: "Interface", Width: 110}, {Title: "Metric", Width: 80, Align: ui.AlignRight},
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
		Ops:  []string{"route-add", "route-delete"},
		Note: routeNote,
		Footer: func(d *SnapshotDialog[netinfo.RouteEntry]) []FooterButton {
			if !d.svc.Has("route-add") {
				return nil
			}
			return []FooterButton{{Label: "Add Route...", Do: func() { routeAddDialog(d) }}}
		},
		Menu: func(d *SnapshotDialog[netinfo.RouteEntry], sel []netinfo.RouteEntry) []ui.MenuItem {
			if len(sel) != 1 {
				return nil
			}
			e := sel[0]
			return []ui.MenuItem{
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

// routeAddBody is the three-field form of the Add Route modal.
type routeAddBody struct {
	dest, gw, metric ui.Field
	err              string
	focused          bool
}

func (b *routeAddBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.App().Focus(&b.dest)
		b.focused = true
	}
	y := r.Y
	for _, f := range []struct {
		label string
		fld   *ui.Field
	}{{"Destination (CIDR or default)", &b.dest}, {"Gateway", &b.gw}, {"Metric (optional)", &b.metric}} {
		c.Text(f.label, r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		f.fld.Draw(c, r.X, y, r.W)
		y += c.Px(36)
	}
	if b.err != "" {
		c.Text(b.err, r.X, y, 13, false, th.Error)
	}
}
func (b *routeAddBody) Event(ui.Event) bool { return false }

func routeAddDialog(d *SnapshotDialog[netinfo.RouteEntry]) {
	if !d.NeedHostChange(true) {
		return
	}
	body := &routeAddBody{}
	dlg := &ui.Dialog{Title: "Add route", Body: body, BodySize: ui.Size{W: 420, H: 210}}
	submit := func() {
		t, err := parseRouteAdd(body.dest.Text, body.gw.Text, body.metric.Text)
		if err != nil {
			body.err = err.Error()
			return
		}
		d.Send(cmdRouteAdd(t))
		dlg.Close()
	}
	body.dest.OnEnter, body.gw.OnEnter, body.metric.OnEnter = submit, submit, submit
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Add", Default: true, Keep: true, Do: submit},
	}
	dlg.Open(d.Win())
}

func (w *window) openConnections(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.SocketEntry]{
		Key: "connections", Title: "Active Connections", Size: ui.Size{W: 1020, H: 500},
		Cols: []ui.Column{{Title: "Proto", Width: 80}, {Title: "Local", Width: 200}, {Title: "Bound to", Width: 120}, {Title: "Remote", Width: 200},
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
		c.App().Focus(&b.ip)
		b.focused = true
	}
	y := r.Y
	c.Text("IP address", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	b.ip.Draw(c, r.X, y, r.W)
	y += c.Px(36)
	c.Text("Hostnames (space separated)", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	b.names.Draw(c, r.X, y, r.W)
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
		Cols: []ui.Column{{Title: "Time", Width: 150}, {Title: "Source", Width: 180}, {Title: "Event ID", Width: 100, Align: ui.AlignRight},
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
	})
}
