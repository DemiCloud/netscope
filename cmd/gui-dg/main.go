// Package guidg is the DemiGlass front-end: pure Go, no cgo, runs on
// Windows and Linux. All network I/O goes through the sensor service.
package guidg

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/config"
	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

// page is one tab: a stable key (persisted), its title, table and flush hook.
type page struct {
	key, title string
	t          *ui.Table
	flush      func() // applies pending row changes; called once per frame tick
}

type window struct {
	app     *ui.App
	svc     *Service
	version string
	cfg     config.Config

	menu   ui.MenuBar
	target ui.Field
	tabs   ui.Tabs
	bar    ui.StatusBar
	pages  []*page

	dlgs     map[string]snapDialog // open snapshot dialogs by key
	dlgState map[string]string     // persisted dialog layouts and sizes ("dlg:*", "dlgsize:*")

	find     ui.Field
	findOpen bool
	focusFnd bool
	filtered *ui.Table // table the find text is currently applied to

	hosts          []scan.Result
	byIP           map[string]int
	hostsDirty     bool
	hostsAppended  bool
	hostsTable     *ui.Table
	mdns, ssdp     *grid
	wsd, dhcp      *grid
	network, svcs  *grid
	issues, report *grid

	wol *wolBody // the open Wake on LAN dialog, if any

	scanning  bool
	scanID    uint64
	scanStart time.Time
	status    string
}

// initialTarget picks the pre-filled scan target: the command line, then the
// configured default, then the first detected local subnet.
func initialTarget(arg string, cfg config.Config) string {
	if arg != "" {
		return arg
	}
	if cfg.Scan.DefaultTarget != "" {
		return cfg.Scan.DefaultTarget
	}
	if d := netinfo.DetectLocalSubnets(); len(d) > 0 {
		return d[0]
	}
	return "192.168.1.0/24"
}

// fitWidth is the logical width a status cell needs to show s whole.
func fitWidth(c *ui.Canvas, s string) float64 {
	return float64(c.TextWidth(s, 13, false))*100/float64(c.Px(100)) + 24
}

// Run opens the window and blocks until it closes.
func Run(version, target string) {
	w := &window{version: version, byIP: map[string]int{}, status: "starting sensor service..."}
	cfg, cfgPath, _ := config.Load()
	w.cfg = cfg
	stateDir := ""
	if cfgPath != "" {
		stateDir = filepath.Dir(cfgPath)
	}
	state := config.LoadState(stateDir)

	w.target.Text = initialTarget(target, cfg)
	w.target.Placeholder = "Target (CIDR, range or host)"
	w.target.OnEnter = w.startScan
	w.find.Placeholder = "Find in table"
	w.find.OnChange = w.syncFilter

	w.dlgState = map[string]string{}
	for k, v := range state.Layouts {
		if strings.HasPrefix(k, "dlg:") || strings.HasPrefix(k, "dlgsize:") {
			w.dlgState[k] = v
		}
	}
	w.buildPages(state)
	w.tabs.Reorderable = true
	w.tabs.OnMove = func(from, to int) { moveItem(w.pages, from, to) }
	w.tabs.OnMenu = w.tabMenu
	w.menu.Menus = w.menus()

	w.app = ui.New(ui.Config{Title: "NetScope", Size: ui.Size{W: 1100, H: 700}, Root: w})
	w.app.FollowSystem(ui.DarkTheme(), ui.LightTheme())

	// At most one table refresh per frame, however many results arrived.
	w.app.Every(33*time.Millisecond, w.flush)
	// Last Seen text and tint follow the clock even when nothing arrives.
	w.app.Every(30*time.Second, func() {
		now := time.Now()
		for _, g := range []*grid{w.mdns, w.ssdp, w.wsd} {
			g.age(now)
		}
	})

	w.svc = &Service{
		OnMsg: func(m scan.ServiceMsg) { w.app.PostAll(func() { w.onMsg(m) }) },
		OnDown: func(err error) {
			w.app.Post(func() {
				w.scanning = false
				w.status = "sensor service offline"
				if err != nil {
					w.status += ": " + err.Error()
				}
			})
		},
	}
	if err := w.svc.Start(); err != nil {
		w.status = "service start failed: " + err.Error()
	}
	defer w.svc.Shutdown()
	w.app.Post(w.app.Show)
	err := w.app.Run()
	w.saveState(stateDir, state)
	if err != nil {
		fmt.Println("net-scope gui:", err)
	}
}

// buildPages creates every tab and orders/restores them from saved state.
func (w *window) buildPages(state config.State) {
	w.hostsTable = w.newHostsTable()

	mk := func(cols []ui.Column, ph string, decay bool) *grid {
		g := newGrid(cols, ph)
		g.decay = decay
		return g
	}
	seen := ui.Column{Title: "Last Seen", Width: 90}
	w.mdns = mk([]ui.Column{{Title: "IP", Width: 120}, {Title: "Name", Width: 200}, {Title: "Service", Width: 140},
		{Title: "Device / Model", Width: 160}, {Title: "Capabilities", Width: 200}, {Title: "Notes", Width: 240}, seen},
		"No mDNS announcements seen yet.", true)
	w.ssdp = mk([]ui.Column{{Title: "IP", Width: 120}, {Title: "Server", Width: 240}, {Title: "Type", Width: 200},
		{Title: "Services", Width: 240}, {Title: "Location", Width: 280}, seen},
		"No SSDP announcements seen yet.", true)
	w.wsd = mk([]ui.Column{{Title: "IP", Width: 120}, {Title: "Types", Width: 200}, {Title: "Transport URLs", Width: 280},
		{Title: "Scopes", Width: 240}, {Title: "Endpoint UUID", Width: 280}, seen},
		"No WS-Discovery announcements seen yet.", true)
	w.dhcp = mk([]ui.Column{{Title: "Time", Width: 80}, {Title: "Type", Width: 90}, {Title: "Client MAC", Width: 140},
		{Title: "Hostname", Width: 160}, {Title: "Client IP", Width: 120}, {Title: "Requested IP", Width: 120},
		{Title: "Offered IP", Width: 120}, {Title: "Server IP", Width: 120}},
		dhcpPlaceholder(), false)
	w.network = mk([]ui.Column{{Title: "Time", Width: 80}, {Title: "Source", Width: 90}, {Title: "IP", Width: 120},
		{Title: "Name", Width: 220}, {Title: "Details", Width: 360}},
		"No network events yet.", false)
	w.report = mk([]ui.Column{{Title: "Section", Width: 140}, {Title: "Metric", Width: 200}, {Title: "Value", Width: 360}},
		"Run a scan to see its report.", false)
	w.svcs = mk([]ui.Column{{Title: "Service Name", Width: 220}, {Title: "IP", Width: 120}, {Title: "Hostname", Width: 200},
		{Title: "Version", Width: 200}, {Title: "Port", Width: 70}},
		"No services identified yet.", false)
	w.issues = mk([]ui.Column{{Title: "Severity", Width: 80}, {Title: "Category", Width: 100}, {Title: "Description", Width: 380},
		{Title: "Address", Width: 120}, {Title: "Detail", Width: 160}, {Title: "Time", Width: 80}},
		"No issues found.", false)
	w.issues.style = func(cells []string, col int) ui.CellStyle {
		if col == 0 {
			return severityStyle(cells[0])
		}
		return ui.CellStyle{}
	}

	def := []*page{
		{key: "hosts", title: "Hosts", t: w.hostsTable, flush: w.flushHosts},
		{key: "mdns", title: "mDNS", t: w.mdns.t, flush: w.mdns.flush},
		{key: "ssdp", title: "SSDP", t: w.ssdp.t, flush: w.ssdp.flush},
		{key: "wsd", title: "WS-Discovery", t: w.wsd.t, flush: w.wsd.flush},
		{key: "dhcp", title: "DHCP", t: w.dhcp.t, flush: w.dhcp.flush},
		{key: "network", title: "Network", t: w.network.t, flush: w.network.flush},
		{key: "report", title: "Scan Report", t: w.report.t, flush: w.report.flush},
		{key: "services", title: "Services", t: w.svcs.t, flush: w.svcs.flush},
		{key: "issues", title: "Issues", t: w.issues.t, flush: w.issues.flush},
	}
	byKey := map[string]*page{}
	var keys []string
	for _, p := range def {
		byKey[p.key] = p
		keys = append(keys, p.key)
	}
	for _, k := range orderKeys(keys, state.TabOrder) {
		p := byKey[k]
		w.pages = append(w.pages, p)
		w.tabs.Titles = append(w.tabs.Titles, p.title)
		w.tabs.Pages = append(w.tabs.Pages, &pageView{w: w, t: p.t})
		if l := state.Layouts[k]; l != "" {
			p.t.SetLayout(l)
		}
	}
	for i, p := range w.pages {
		if p.key == state.ActiveView {
			w.tabs.Selected = i
		}
	}
}

func dhcpPlaceholder() string {
	if dhcpSupported {
		return "No DHCP traffic captured (needs administrator rights)."
	}
	return "DHCP capture is available on Windows only."
}

func (w *window) saveState(dir string, state config.State) {
	state.TabOrder = state.TabOrder[:0]
	state.Layouts = map[string]string{}
	for _, p := range w.pages {
		state.TabOrder = append(state.TabOrder, p.key)
		state.Layouts[p.key] = p.t.Layout()
	}
	for k, v := range w.dlgState { // dialogs record theirs when they close
		state.Layouts[k] = v
	}
	if len(w.pages) > 0 {
		state.ActiveView = w.pages[w.tabs.Selected].key
	}
	config.SaveState(dir, state)
}

// flush applies pending row changes to every table; once per tick.
func (w *window) flush() {
	for _, p := range w.pages {
		p.flush()
	}
}

func (w *window) flushHosts() {
	switch {
	case w.hostsDirty:
		w.hostsTable.Refresh()
	case w.hostsAppended:
		w.hostsTable.Appended()
	}
	w.hostsDirty, w.hostsAppended = false, false
}

// --- service messages ---

func (w *window) onMsg(m scan.ServiceMsg) {
	now := time.Now()
	w.routeDialogs(&m)
	switch {
	case m.Ready:
		w.status = "sensor ready"
		if w.cfg.Scan.BroadcastListen != "" {
			w.svc.Send(scan.ServiceCmd{Cmd: "bcast-start", BcastListen: w.cfg.Scan.BroadcastListen})
		}
		if dhcpSupported && w.svc.Elevated() {
			w.svc.Send(scan.ServiceCmd{Cmd: "dhcp-start"})
		}
	case m.Done:
		if m.ScanID != w.scanID {
			return
		}
		w.scanning = false
		w.status = fmt.Sprintf("scan complete: %d hosts", len(w.hosts))
		if m.Stats != nil {
			w.report.reset(reportRows(*m.Stats, w.aliveCount(), now.Sub(w.scanStart)))
			var rows [][]string
			for _, i := range scanIssues(w.hosts, *m.Stats, now) {
				rows = append(rows, i.cells())
			}
			w.issues.reset(rows)
		}
	case m.Result != nil:
		if m.ScanID != w.scanID {
			return
		}
		w.putHost(*m.Result)
	case m.PTRUpdate != nil:
		if i, ok := w.byIP[m.PTRUpdate.IP]; ok && w.hosts[i].Hostname != m.PTRUpdate.Hostname {
			w.hosts[i].Hostname = m.PTRUpdate.Hostname
			w.hostsDirty = true
		}
	case m.WolResult != nil:
		w.wolResult(*m.WolResult)
	case m.MDNSView != nil:
		v := m.MDNSView
		w.mdns.upsert(v.Key, []string{v.IP, v.Name, v.ServiceType, v.DeviceModel, v.Capabilities, v.Notes}, now)
	case m.SSDPView != nil:
		v := m.SSDPView
		w.ssdp.upsert(v.IP, []string{v.IP, v.Server, v.Type, v.Services, v.Location}, now)
	case m.WSDView != nil:
		v := m.WSDView
		w.wsd.upsert(v.IP, []string{v.IP, v.Types, v.TransportURLs, v.Scopes, v.EndpointUUID}, now)
	case m.DHCP != nil:
		if c := dhcpCells(m.DHCP); c != nil {
			w.dhcp.upsert("", c, now)
		}
	case m.BcastSvc != nil:
		s := m.BcastSvc
		w.network.upsert("", []string{now.Format("15:04:05"), strings.ToUpper(s.Source), m.BcastIP, s.Name, s.Type}, now)
	case m.SvcUpdate != nil:
		s := m.SvcUpdate
		if s.Port == 0 {
			return // discovery-only entries are not listed
		}
		host := ""
		if i, ok := w.byIP[s.IP]; ok {
			host = w.hosts[i].Hostname
		}
		w.svcs.upsert(s.ID, []string{s.Name, s.IP, host, s.Version, fmt.Sprint(s.Port)}, now)
	}
}

func (w *window) aliveCount() int {
	n := 0
	for _, r := range w.hosts {
		if r.Alive {
			n++
		}
	}
	return n
}

func (w *window) putHost(r scan.Result) {
	ip := r.IP.String()
	if i, ok := w.byIP[ip]; ok {
		w.hosts[i] = r
		w.hostsDirty = true
		return
	}
	w.byIP[ip] = len(w.hosts)
	w.hosts = append(w.hosts, r)
	w.hostsAppended = true
}

func (w *window) startScan() {
	t := strings.TrimSpace(w.target.Text)
	if t == "" {
		w.status = "enter a target"
		return
	}
	cfg, _, _ := config.Load()
	w.cfg = cfg
	w.scanID++
	w.hosts, w.byIP = nil, map[string]int{}
	w.hostsTable.Refresh()
	if !w.svc.Scan(t, cfg.ToScanConfig(), w.scanID) {
		w.status = "sensor service not connected"
		return
	}
	w.scanning = true
	w.scanStart = time.Now()
	w.status = "scanning " + t
}

// --- menus ---

func (w *window) menus() []ui.Menu {
	return []ui.Menu{
		{Label: "File", Items: []ui.MenuItem{
			{Label: "Export All Hosts as JSON...", Do: func() { w.exportHosts("json") }},
			{Label: "Export All Hosts as CSV...", Do: func() { w.exportHosts("csv") }},
			{Separator: true},
			{Label: "Quit", Do: func() { w.app.Quit() }},
		}},
		{Label: "Edit", Items: []ui.MenuItem{
			{Label: "Find...", Shortcut: "Ctrl+F", Do: w.openFind},
		}},
		{Label: "Tools", Items: []ui.MenuItem{
			{Label: "Hosts...", Disabled: true},
			{Label: "Services...", Disabled: true},
			{Label: "MAC Vendor Lookup...", Do: w.openMACLookup},
			{Label: "Wake on LAN...", Do: w.openWoL},
			{Separator: true},
			{Label: "Cache", Sub: []ui.MenuItem{
				{Label: "ARP Cache...", Do: w.openARP},
				{Label: "Warm ARP Cache...", Disabled: true},
				{Label: "DNS Cache...", Do: w.openDNS},
			}},
			{Label: "Route Table...", Do: w.openRoutes},
			{Label: "Active Connections...", Do: w.openConnections},
			{Label: "Hosts File...", Do: w.openHostsFile},
			{Label: "Local Interfaces...", Disabled: true},
			{Label: "Network Event Log...", Do: w.openEventLog},
			{Separator: true},
			{Label: "Probe...", Disabled: true},
			{Label: "Port Scan...", Disabled: true},
			{Label: "Background Workers...", Disabled: true},
		}},
		{Label: "Help", Items: []ui.MenuItem{
			{Label: "Help / FAQ...", Do: w.openFAQ},
			{Separator: true},
			{Label: "Version Info", Do: w.openVersion},
			{Label: "About", Do: w.openAbout},
		}},
	}
}

func (w *window) exportHosts(kind string) {
	if len(w.hosts) == 0 {
		w.app.Toast("No hosts to export")
		return
	}
	w.app.SaveFile(ui.FileDialog{
		Title:   "Export hosts",
		Name:    "hosts." + kind,
		Filters: []ui.FileFilter{{Name: strings.ToUpper(kind), Exts: []string{kind}}},
	}, func(path string, err error) {
		if err != nil {
			w.app.Toast("Export failed: " + err.Error())
			return
		}
		if path == "" {
			return
		}
		var data []byte
		if kind == "json" {
			data, err = hostsJSON(w.hosts)
		} else {
			data, err = hostsCSV(w.hosts)
		}
		if err == nil {
			err = os.WriteFile(path, data, 0o644)
		}
		if err != nil {
			w.app.Toast("Export failed: " + err.Error())
			return
		}
		w.app.Toast(fmt.Sprintf("Exported %d hosts", len(w.hosts)))
	})
}

func (w *window) tabMenu(i int) []ui.MenuItem {
	return []ui.MenuItem{
		{Label: "Move Left", Disabled: i == 0, Do: func() { w.tabs.Move(i, i-1) }},
		{Label: "Move Right", Disabled: i >= len(w.pages)-1, Do: func() { w.tabs.Move(i, i+1) }},
	}
}

// pageView is one tab's page: the table, with the find filter synced first.
type pageView struct {
	w *window
	t *ui.Table
}

func (p *pageView) Draw(c *ui.Canvas, r ui.Rect) {
	p.w.syncFilter()
	p.t.Draw(c, r)
}

func (p *pageView) Event(e ui.Event) bool { return p.t.Event(e) }

// --- find bar ---

func (w *window) openFind() {
	w.findOpen, w.focusFnd = true, true
}

func (w *window) closeFind() {
	w.findOpen = false
	w.find.Text = ""
	w.syncFilter()
}

// syncFilter applies the find text to the active table and clears the filter
// from the one that was active before.
func (w *window) syncFilter() {
	cur := w.pages[w.tabs.Selected].t
	text := ""
	if w.findOpen {
		text = w.find.Text
	}
	if w.filtered != nil && w.filtered != cur {
		w.filtered.SetFilter("")
		w.filtered = nil
	}
	if text != "" || w.filtered != nil {
		cur.SetFilter(text)
		w.filtered = cur
	}
}

// --- drawing ---

func (w *window) Draw(c *ui.Canvas, r ui.Rect) {
	c.Fill(r, c.Theme().Background)
	h := w.bar.Height(c)
	findH := int32(0)
	if w.findOpen {
		findH = c.Px(36)
	}
	rows := ui.Down(r, 0, ui.Fixed(c.Px(26)), ui.Fixed(c.Px(40)), ui.Fixed(findH), ui.Flex(1), ui.Fixed(h))
	w.menu.Draw(c, rows[0])

	bar := rows[1]
	c.Field(&w.target, bar.X+c.Px(8), bar.Y+c.Px(6), c.Px(360))
	x := bar.X + c.Px(376)
	if w.scanning {
		c.Button("Stop", x, bar.Y+c.Px(6), 0, func() { w.svc.Stop(); w.scanning = false; w.status = "stopped" })
	} else {
		c.Button("Scan", x, bar.Y+c.Px(6), 0, w.startScan)
	}

	if w.findOpen {
		fr := rows[2]
		if w.focusFnd {
			c.Focus(&w.find)
			w.focusFnd = false
		}
		c.Field(&w.find, fr.X+c.Px(8), fr.Y+c.Px(4), c.Px(360))
		c.Button("Close", fr.X+c.Px(376), fr.Y+c.Px(4), 0, w.closeFind)
	}

	w.tabs.Draw(c, rows[3])

	w.bar.Sections = []ui.StatusSection{
		{Text: w.status},
		{Text: fmt.Sprintf("%d hosts", len(w.hosts)), Width: 100, Align: ui.AlignCenter},
		{Text: w.version, Width: fitWidth(c, w.version), Align: ui.AlignCenter},
	}
	w.bar.Draw(c, rows[4])
}

func (w *window) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Ctrl && e.Key == ui.KeyF {
		w.openFind()
		return true
	}
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape && w.findOpen {
		w.closeFind()
		return true
	}
	return w.menu.Event(e) || w.tabs.Event(e)
}
