package guidg

import (
	"slices"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// hostDBGrid is the Hosts tab: the sensor's host database, one row per host.
func hostDBGrid(w *window) *grid {
	g := newGrid([]ui.Column{{Title: "IP", Width: 130}, {Title: "Name", Width: 220}, {Title: "MAC", Width: 140},
		{Title: "Vendor", Width: 200}, {Title: "OS", Width: 150}, {Title: "Type", Width: 120}, {Title: "Sources", Width: 200}, {Title: "Alive", Width: 60},
		{Title: "First Seen", Width: 120}, {Title: "Last Seen", Width: 120}, {Title: "Other Addresses", Width: 220}},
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

// hostRow are the Hosts tab cells of the device at ip: its sensor records
// (one per address) with whatever a scan found folded in. A scan is one
// contributor to a host, not its source.
func (w *window) hostRow(ip string) []string {
	ips := w.reg.deviceIPs(ip)
	r := w.reg.db[ips[0]]
	var res scan.Result
	if e := w.reg.hosts[ips[0]]; e != nil && e.HasResult {
		res = e.Result
	}
	osName, conf := r.OS, r.OSConfidence
	var macs, srcs, others []string
	alive := r.Alive || res.Alive
	for i, a := range ips {
		rec := w.reg.db[a]
		if i > 0 {
			others = append(others, a)
			r.Hostname = cmpOr(r.Hostname, rec.Hostname)
			r.Vendor = cmpOr(r.Vendor, rec.Vendor)
			if rec.FirstSeen.Before(r.FirstSeen) {
				r.FirstSeen = rec.FirstSeen
			}
			if rec.LastSeen.After(r.LastSeen) {
				r.LastSeen = rec.LastSeen
			}
			alive = alive || rec.Alive
			if rec.OS != "" && rec.OSConfidence > conf {
				osName, conf = rec.OS, rec.OSConfidence
			}
		}
		if rec.MAC != "" && !slices.Contains(macs, rec.MAC) {
			macs = append(macs, rec.MAC)
		}
		for _, s := range rec.Sources {
			if !slices.Contains(srcs, s) {
				srcs = append(srcs, s)
			}
		}
	}
	if res.OS != "" && res.OSConfidence >= conf {
		osName = res.OS
	}
	yes := ""
	if alive {
		yes = "yes"
	}
	const f = "Jan 2 15:04"
	return []string{ips[0], r.Hostname, strings.Join(macs, ", "), r.Vendor, string(osName), deviceLabel(w.reg.allDevice(ips[0])),
		strings.Join(srcs, ", "), yes, r.FirstSeen.Local().Format(f), r.LastSeen.Local().Format(f), strings.Join(others, ", ")}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// hostRecord shows a record the sensor sent in the Hosts tab. Addresses of one
// device share a row, shown under the device's lowest address.
func (w *window) hostRecord(r scan.HostRecord, now time.Time) {
	w.reg.setRecord(r, now)
	ips := w.reg.deviceIPs(r.IP)
	if len(ips) > 1 {
		w.hostDB.drop(func(cells []string) bool { return slices.Contains(ips[1:], cells[0]) })
	}
	w.hostDB.upsert(ips[0], w.hostRow(r.IP), now)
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
