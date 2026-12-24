package guidg

import (
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// hostDBGrid is the Hosts tab: the sensor's host database, one row per host.
func hostDBGrid(w *window) *grid {
	g := newGrid([]ui.Column{{Title: "IP", Width: 130}, {Title: "Name", Width: 220}, {Title: "MAC", Width: 140},
		{Title: "Vendor", Width: 200}, {Title: "OS", Width: 150}, {Title: "Type", Width: 120}, {Title: "Sources", Width: 200}, {Title: "Alive", Width: 60},
		{Title: "First Seen", Width: 120}, {Title: "Last Seen", Width: 120}},
		"The sensor has not seen any hosts yet.")
	g.t.Less = func(c, a, b int) bool {
		if c == 0 {
			return ipLess(g.rows[a].id, g.rows[b].id)
		}
		return strings.ToLower(g.rows[a].cells[c]) < strings.ToLower(g.rows[b].cells[c])
	}
	g.t.OnActivate = func(row int) {
		if row >= 0 && row < len(g.rows) {
			w.hostDetailsIP(g.rows[row].id)
		}
	}
	g.t.OnMenu = func(row int) []ui.MenuItem {
		if row < 0 || row >= len(g.rows) {
			return nil
		}
		var ips []string
		for _, i := range g.t.Selected() {
			if i >= 0 && i < len(g.rows) {
				ips = append(ips, g.rows[i].id)
			}
		}
		if len(ips) == 0 {
			ips = []string{g.rows[row].id}
		}
		return w.hostsMenu(ips)
	}
	return g
}

// hostRow are the Hosts tab cells of ip: the sensor's record with whatever a
// scan found folded in. A scan is one contributor to a host, not its source.
func (w *window) hostRow(ip string) []string {
	r := w.reg.db[ip]
	var res scan.Result
	if e := w.reg.hosts[ip]; e != nil && e.HasResult {
		res = e.Result
	}
	osName, conf := r.OS, r.OSConfidence
	if res.OS != "" && res.OSConfidence >= conf {
		osName = res.OS
	}
	alive := ""
	if r.Alive || res.Alive {
		alive = "yes"
	}
	const f = "Jan 2 15:04"
	return []string{r.IP, r.Hostname, r.MAC, r.Vendor, string(osName), deviceLabel(res.Device),
		strings.Join(r.Sources, ", "), alive, r.FirstSeen.Local().Format(f), r.LastSeen.Local().Format(f)}
}

// hostRecord shows a record the sensor sent in the Hosts tab.
func (w *window) hostRecord(r scan.HostRecord, now time.Time) {
	w.reg.setRecord(r, now)
	w.hostDB.upsert(r.IP, w.hostRow(r.IP), now)
}

// hostsMenu is the context menu of the Hosts tab for the hosts ips.
func (w *window) hostsMenu(ips []string) []ui.MenuItem {
	items := w.hostsMenuBase(ips)
	if len(ips) == 1 {
		items = append(items, w.hostIdentityItems(ips[0])...)
	}
	return items
}

func (w *window) hostsMenuBase(ips []string) []ui.MenuItem {
	return []ui.MenuItem{
		{Label: "View Host", Disabled: len(ips) != 1, Do: func() { w.hostDetailsIP(ips[0]) }},
		{Label: "Copy Data", Do: func() {
			var rs []scan.Result
			for _, ip := range ips {
				if e := w.reg.hosts[ip]; e != nil {
					rs = append(rs, e.merged())
				}
			}
			if b, err := hostsJSON(rs); err == nil {
				w.app.SetClipboard(string(b))
			}
		}},
		{Separator: true},
		{Label: "Forget Host", Do: func() {
			w.app.ConfirmDanger("Forget host", forgetText(ips), "Forget", func() { w.forgetHosts(ips) })
		}},
	}
}
