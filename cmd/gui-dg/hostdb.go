package guidg

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// hostDBGrid is the Hosts tab: the sensor's host database, one row per host.
func hostDBGrid(w *window) *grid {
	// Column 0 is the device's key address (its lowest): hidden, but the row's
	// identity for filters, menus and sorting. Name is always filled in.
	g := newGrid([]ui.Column{{Title: "Key", Width: 130, Hidden: true}, {Title: "Name", Width: 220}, {Title: "IPv4", Width: 130},
		{Title: "IPv6", Width: 230}, {Title: "MAC", Width: 140},
		{Title: "Vendor", Width: 200}, {Title: "OS", Width: 150}, {Title: "Type", Width: 120}, {Title: "Sources", Width: 200}, {Title: "Segment", Width: 230}, {Title: "Alive", Width: 60},
		{Title: "First Seen", Width: 120}, {Title: "Last Seen", Width: 120}},
		"The sensor has not seen any hosts yet.")
	g.chips = map[int]string{8: ", "} // Sources
	g.t.Less = func(c, a, b int) bool {
		if c == 0 {
			return ipLess(g.rows[a].id, g.rows[b].id)
		}
		if c == 2 || c == 3 { // address columns sort numerically by their first address
			x, _, _ := strings.Cut(g.rows[a].cells[c], " ")
			y, _, _ := strings.Cut(g.rows[b].cells[c], " ")
			x, y = strings.TrimSuffix(x, ","), strings.TrimSuffix(y, ",")
			if x == "" || y == "" {
				return y == "" && x != ""
			}
			return ipLess(x, y)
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
	osName := r.OS
	if res.OS != "" && res.OSConfidence >= r.OSConfidence {
		osName = res.OS
	}
	yes := ""
	if r.Alive || res.Alive {
		yes = "yes"
	}
	macs := r.MACs
	if len(macs) == 0 && r.MAC != "" {
		macs = []string{r.MAC}
	}
	const f = "Jan 2 15:04"
	v4, v6 := splitAddrs(ips)
	typ := deviceLabel(w.reg.allDevice(ips[0]))
	return []string{ips[0], displayName(r, ips[0], typ), strings.Join(v4, ", "), moreText(v6), moreText(macs), r.Vendor, string(osName), typ,
		strings.Join(r.Sources, ", "), segmentText(r), yes, r.FirstSeen.Local().Format(f), r.LastSeen.Local().Format(f)}
}

// splitAddrs separates addresses into IPv4 and IPv6, the IPv6 ones ordered
// with global and unique-local addresses before link-local.
func splitAddrs(ips []string) (v4, v6 []string) {
	for _, s := range ips {
		if p := net.ParseIP(s); p != nil && p.To4() == nil {
			v6 = append(v6, s)
		} else {
			v4 = append(v4, s)
		}
	}
	sort.SliceStable(v6, func(i, j int) bool {
		return !strings.HasPrefix(strings.ToLower(v6[i]), "fe80:") && strings.HasPrefix(strings.ToLower(v6[j]), "fe80:")
	})
	return v4, v6
}

// moreText shows the first value and how many more the device has: a device
// with several privacy addresses stays on one short line.
func moreText(vals []string) string {
	switch len(vals) {
	case 0:
		return ""
	case 1:
		return vals[0]
	}
	return fmt.Sprintf("%s (+%d)", vals[0], len(vals)-1)
}

var hexRun = regexp.MustCompile(`[0-9a-fA-F]{16,}`)

// displayName is what a device is called when listed: its hostname, else the
// friendliest name it announced (an mDNS instance such as "Living Room"),
// else its vendor and type, else its address. It is never empty.
func displayName(r scan.HostRecord, key, typ string) string {
	if r.Hostname != "" {
		return r.Hostname
	}
	for _, s := range r.Services {
		if s.Source == "mdns" && s.Name != "" && !hexRun.MatchString(s.Name) {
			return unescapeDNSLabel(s.Name)
		}
	}
	if r.Vendor != "" {
		if typ != "" {
			return r.Vendor + " " + typ
		}
		return r.Vendor
	}
	return key
}

// segmentText describes the local segment a device was heard on, e.g.
// "VLAN 10 · eth0.10 · 192.0.2.0/24". The VLAN comes from the interface name
// only; without switch credentials it is never guessed from the address.
func segmentText(r scan.HostRecord) string {
	if r.Subnet == "" {
		return ""
	}
	parts := make([]string, 0, 3)
	if r.VLAN > 0 {
		parts = append(parts, fmt.Sprintf("VLAN %d", r.VLAN))
	}
	if len(r.Ifaces) > 1 {
		parts = append(parts, strings.Join(r.Ifaces, "+"))
	} else {
		parts = append(parts, r.Iface)
	}
	return strings.Join(append(parts, r.Subnet), " · ")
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
	if w.svcs != nil && len(ips) > 1 {
		w.rekeyServices(ips, now)
	}
}

// hostRetired forgets addresses the sensor dropped as stale. The device's
// remaining addresses arrive as a host record right after.
func (w *window) hostRetired(ips []string) {
	w.reg.forget(ips...)
	w.hostDB.drop(func(cells []string) bool { return slices.Contains(ips, cells[0]) })
	if w.svcs != nil {
		w.svcs.drop(func(cells []string) bool { return len(cells) > 1 && slices.Contains(ips, cells[1]) })
	}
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
