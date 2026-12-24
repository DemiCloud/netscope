package guidg

import (
	"net"
	"os"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

// filterBody is a filter field above a table, the body of the Hosts and
// Services dialogs.
type filterBody struct {
	f       ui.Field
	t       *ui.Table
	focused bool
}

func newFilterBody(t *ui.Table, onChange, onEnter func()) *filterBody {
	b := &filterBody{t: t}
	b.f.Placeholder = "Filter"
	b.f.OnChange, b.f.OnEnter = func(string) { onChange() }, onEnter
	return b
}

func (b *filterBody) Draw(c *ui.Canvas, r ui.Rect) {
	if !b.focused {
		c.Focus(&b.f)
		b.focused = true
	}
	c.Field(&b.f, r.X, r.Y, r.W)
	h := c.Px(36)
	b.t.Draw(c, ui.Rect{X: r.X, Y: r.Y + h, W: r.W, H: r.H - h})
}

func (b *filterBody) Event(e ui.Event) bool { return b.t.Event(e) }

// hostPicker is the Tools > Hosts dialog.
type hostPicker struct {
	w    *window
	ips  []string
	body *filterBody
	dlg  *ui.Dialog
}

func (w *window) openHostPicker() {
	p := &hostPicker{w: w}
	t := &ui.Table{
		Columns:     []ui.Column{{Title: "IP", Width: 150}, {Title: "Hostname / NetBIOS", Width: 330}},
		Placeholder: "No hosts yet. Run a scan, or type a hostname and press Enter.",
	}
	t.Len = func() int { return len(p.ips) }
	t.Cell = func(r, c int) string {
		if c == 0 {
			return p.ips[r]
		}
		return w.reg.hosts[p.ips[r]].hostName()
	}
	t.Key = func(r int) string { return p.ips[r] }
	t.Less = func(c, a, b int) bool {
		if c == 0 {
			return ipLess(p.ips[a], p.ips[b])
		}
		return strings.ToLower(w.reg.hosts[p.ips[a]].hostName()) < strings.ToLower(w.reg.hosts[p.ips[b]].hostName())
	}
	t.OnActivate = func(row int) {
		if row >= 0 && row < len(p.ips) {
			w.hostDetailsIP(p.ips[row])
		}
	}
	t.OnMenu = p.menu
	p.body = newFilterBody(t, p.refresh, p.enter)
	p.ips = w.reg.filterIPs("")
	p.dlg = &ui.Dialog{Title: "Hosts", Body: p.body, BodySize: ui.Size{W: 520, H: 420},
		Right: []ui.DialogButton{{Label: "Close", Cancel: true, Do: func() { w.picker = nil }}}}
	w.picker = p
	p.dlg.Open(w.app)
}

func (p *hostPicker) refresh() {
	p.ips = p.w.reg.filterIPs(p.body.f.Text)
	p.body.t.Refresh()
}

// enter opens the only or selected match; with no match it resolves the text.
func (p *hostPicker) enter() {
	if sel := p.body.t.Selected(); len(sel) > 0 && sel[0] < len(p.ips) {
		p.w.hostDetailsIP(p.ips[sel[0]])
		return
	}
	if len(p.ips) > 0 {
		p.w.hostDetailsIP(p.ips[0])
		return
	}
	name := strings.TrimSpace(p.body.f.Text)
	switch {
	case name == "":
	case net.ParseIP(name) != nil:
		p.w.app.Toast("No data for " + name)
	case !p.w.svc.Has("resolve"):
		p.w.app.Toast("The sensor cannot resolve names")
	default:
		p.w.svc.Send(scan.ServiceCmd{Cmd: "resolve", Target: name})
		p.w.app.Toast("Resolving " + name + "...")
	}
}

func (p *hostPicker) menu(row int) []ui.MenuItem {
	if row < 0 || row >= len(p.ips) {
		return nil
	}
	var ips []string
	for _, i := range p.body.t.Selected() {
		if i < len(p.ips) {
			ips = append(ips, p.ips[i])
		}
	}
	if len(ips) == 0 {
		ips = []string{p.ips[row]}
	}
	w := p.w
	return []ui.MenuItem{
		{Label: "View Host", Disabled: len(ips) != 1, Do: func() { w.hostDetailsIP(ips[0]) }},
		{Label: "Copy Data", Do: func() {
			var rs []scan.Result
			for _, ip := range ips {
				rs = append(rs, w.reg.hosts[ip].merged())
			}
			if b, err := hostsJSON(rs); err == nil {
				w.app.SetClipboard(string(b))
			}
		}},
		{Separator: true},
		{Label: "Forget Host", Do: func() {
			w.app.ConfirmDanger("Forget host", forgetText(ips), "Forget", func() {
				w.forgetHosts(ips)
				p.refresh()
			})
		}},
	}
}

// resolved takes the answer to a "resolve" command typed into the picker.
func (w *window) resolved(m *scan.ResolveResult, now time.Time) {
	if m.Err != "" {
		w.app.Toast("Resolve failed: " + m.Err)
		return
	}
	for _, ip := range m.IPs {
		name := m.PTRNames[ip]
		if name == "" {
			name = m.Hostname
		}
		w.reg.setHostname(ip, name, now)
	}
	if w.picker != nil {
		w.picker.refresh()
	}
	if len(m.IPs) == 1 {
		w.hostDetailsIP(m.IPs[0])
	} else if len(m.IPs) == 0 {
		w.app.Toast("No addresses for " + m.Hostname)
	}
}

func forgetText(ips []string) string {
	who := ips[0]
	if len(ips) > 1 {
		who = "the selected hosts"
	}
	return "Remove " + who + " from the session?\n\nAll observations, scan results, and service history " +
		"will be deleted. The host may reappear if observed again."
}

// forgetHosts drops hosts from the registry, the Scanner table and the
// Services tab.
func (w *window) forgetHosts(ips []string) {
	w.reg.forget(ips...)
	for _, ip := range ips {
		w.changeLog().forget(ip)
	}
	drop := map[string]bool{}
	for _, ip := range ips {
		drop[ip] = true
	}
	keep := w.hosts[:0]
	for _, r := range w.hosts {
		if !drop[r.IP.String()] {
			keep = append(keep, r)
		}
	}
	w.hosts = keep
	w.byIP = make(map[string]int, len(keep))
	for i, r := range keep {
		w.byIP[r.IP.String()] = i
	}
	w.hostsTable.Refresh()
	w.svcs.drop(func(cells []string) bool { return len(cells) > 1 && drop[cells[1]] })
	w.svcs.t.Refresh()
}

// --- services ---

func (w *window) openServices() {
	var b *filterBody
	var idx []int // registry services behind the visible rows
	refresh := func() {
		q := strings.ToLower(strings.TrimSpace(b.f.Text))
		idx = idx[:0]
		for i, s := range w.reg.svcs {
			if q == "" || strings.Contains(strings.ToLower(strings.Join(w.reg.svcCells(s), "\t")), q) {
				idx = append(idx, i)
			}
		}
		b.t.Refresh()
	}
	t := &ui.Table{
		Columns: []ui.Column{{Title: "Service Name", Width: 260}, {Title: "IP", Width: 120}, {Title: "Hostname", Width: 200},
			{Title: "Source", Width: 80}, {Title: "Version", Width: 160}},
		Placeholder: "No services have been discovered yet. Run a scan with Banner Grab enabled, or wait for mDNS / SSDP / WSD traffic.",
	}
	t.Len = func() int { return len(idx) }
	t.Cell = func(r, c int) string { return w.reg.svcCells(w.reg.svcs[idx[r]])[c] }
	t.Key = func(r int) string { return w.reg.svcs[idx[r]].ID }
	open := func(row int) {
		if row >= 0 && row < len(idx) {
			w.serviceDetail(w.reg.svcs[idx[row]])
		}
	}
	t.OnActivate = open
	t.OnMenu = func(row int) []ui.MenuItem {
		if row < 0 || row >= len(idx) {
			return nil
		}
		s := w.reg.svcs[idx[row]]
		items := []ui.MenuItem{
			{Label: "Details...", Do: func() { w.serviceDetail(s) }},
			{Label: "Copy Service Fingerprint", Do: func() { w.app.SetClipboard(svcFingerprint(s)) }},
			{Separator: true},
		}
		return append(items, copyCellItems([]string{"Service Name", "IP", "Hostname", "Source", "Version"},
			w.reg.svcCells(s), w.app.SetClipboard)...)
	}
	b = newFilterBody(t, refresh, func() {
		if sel := t.Selected(); len(sel) > 0 {
			open(sel[0])
		} else {
			open(0)
		}
	})
	refresh()
	(&ui.Dialog{Title: "All Services", Body: b, BodySize: ui.Size{W: 860, H: 500},
		Right: []ui.DialogButton{{Label: "Close", Cancel: true}}}).Open(w.app)
}

func (w *window) serviceDetail(s scan.Service) {
	var dlg *ui.Dialog
	dlg = &ui.Dialog{Title: "Service " + svcDisplayName(s), Body: &tableBody{kvTable(w.app, w.reg.svcDetailProps(s))},
		BodySize: ui.Size{W: 560, H: 400},
		Left: []ui.DialogButton{
			{Label: "View Host", Keep: true, Do: func() {
				if _, ok := w.reg.hosts[s.IP]; !ok {
					w.app.Toast("No data for " + s.IP)
					return
				}
				dlg.Close()
				w.hostDetailsIP(s.IP)
			}},
			{Label: "Copy Fingerprint", Keep: true, Do: func() { w.app.SetClipboard(svcFingerprint(s)) }},
		},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}
	dlg.Open(w.app)
}

// --- host detail ---

// hostBody is the host detail layout: a status line, the properties and the
// Observations table.
type hostBody struct {
	status string
	props  *ui.Table
	obs    *ui.Table
}

func (b *hostBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	c.Text(b.status, r.X, r.Y, 13, false, th.Muted)
	y := r.Y + lh + c.Px(6)
	ph := (r.H - (y - r.Y)) * 2 / 5
	b.props.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: ph})
	y += ph + c.Px(6)
	b.obs.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: r.Y + r.H - y})
}

func (b *hostBody) Event(e ui.Event) bool { return b.props.Event(e) || b.obs.Event(e) }

// hostDetails shows a scan result from the Scanner table.
func (w *window) hostDetails(r scan.Result) {
	e := w.reg.ensure(r.IP.String(), time.Now())
	if !e.HasResult {
		e.Result, e.HasResult = r, true
	}
	w.hostDetailsIP(e.IP)
}

// hostDetailsIP shows everything the registry knows about ip.
func (w *window) hostDetailsIP(ip string) {
	e, ok := w.reg.hosts[ip]
	if !ok {
		w.app.Toast("No data for " + ip)
		return
	}
	obs := e.observations()
	body := &hostBody{status: e.statusLine(time.Now()), props: kvTable(w.app, append(hostProps(e.merged()), w.changeLog().props(ip)...))}
	t := &ui.Table{Columns: []ui.Column{{Title: "Type", Width: 110}, {Title: "Target", Width: 70},
		{Title: "Source", Width: 80}, {Title: "Result", Width: 340}},
		Placeholder: "No observations."}
	t.Len = func() int { return len(obs) }
	t.Cell = func(r, c int) string { return obs[r].cells()[c] }
	t.OnMenu = func(row int) []ui.MenuItem {
		if row < 0 || row >= len(obs) {
			return []ui.MenuItem{{Label: "Copy JSON", Do: func() {
				if b, err := hostsJSON([]scan.Result{e.merged()}); err == nil {
					w.app.SetClipboard(string(b))
				}
			}}}
		}
		sel := t.Selected()
		if len(sel) == 0 {
			sel = []int{row}
		}
		return []ui.MenuItem{
			{Label: "Copy", Do: func() {
				var lines []string
				for _, i := range sel {
					lines = append(lines, obs[i].text())
				}
				w.app.SetClipboard(strings.Join(lines, "\n"))
			}},
			{Label: "Delete", Do: func() {
				drop := map[int]bool{}
				for _, i := range sel {
					drop[i] = true
				}
				keep := obs[:0:0]
				for i, o := range obs {
					if !drop[i] {
						keep = append(keep, o)
					}
				}
				obs = keep
				t.Refresh()
			}},
		}
	}
	body.obs = t
	var dlg *ui.Dialog
	dlg = &ui.Dialog{Title: "Host " + ip, Body: body, BodySize: ui.Size{W: 640, H: 520},
		Left: []ui.DialogButton{
			{Label: "Copy Report", Keep: true, Do: func() { w.app.SetClipboard(e.reportWith(obs)) }},
			{Label: "Copy Fingerprint", Keep: true, Do: func() {
				r := e.merged()
				if !hasFP(r) {
					w.app.Toast("No fingerprint data for " + ip)
					return
				}
				w.app.SetClipboard(fpJSON(r))
			}},
			{Label: "Export Data...", Keep: true, Do: func() { w.exportHostData(e, obs) }},
			{Label: "Forget Host", Danger: true, Keep: true, Do: func() {
				dlg.Close()
				w.app.ConfirmDanger("Forget host", forgetText([]string{ip}), "Forget", func() {
					w.forgetHosts([]string{ip})
					if w.picker != nil {
						w.picker.refresh()
					}
				})
			}},
		},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}
	dlg.Open(w.app)
}

// exportHostData saves the host report to a text file.
func (w *window) exportHostData(e *hostEntry, obs []observation) {
	w.app.SaveFile(ui.FileDialog{
		Title:   "Export host data",
		Name:    strings.ReplaceAll(e.IP, ":", "_") + ".txt",
		Filters: []ui.FileFilter{{Name: "TXT", Exts: []string{"txt"}}},
	}, func(path string, err error) {
		if err == nil && path != "" {
			err = os.WriteFile(path, []byte(e.reportWith(obs)), 0o644)
			if err == nil {
				w.app.Toast("Exported " + e.IP)
			}
		}
		if err != nil {
			w.app.Toast("Export failed: " + err.Error())
		}
	})
}
