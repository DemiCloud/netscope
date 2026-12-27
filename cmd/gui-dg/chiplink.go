package guidg

import (
	"net"
	"slices"
	"strings"
)

// Chip links: a click on a chip jumps to the tab or Hosts row it names.

// hostRowFor is the Hosts tab row of the device that ref names (an address,
// a MAC or a hostname), or -1.
func (w *window) hostRowFor(ref string) int {
	ref = strings.TrimSpace(ref)
	if i := strings.IndexByte(ref, '%'); i > 0 { // drop an IPv6 zone
		ref = ref[:i]
	}
	if ref == "" {
		return -1
	}
	canon := ref
	if p := net.ParseIP(ref); p != nil {
		canon = p.String()
	}
	for i, r := range w.hostDB.rows {
		if strings.EqualFold(r.id, canon) || (len(r.cells) > 1 && strings.EqualFold(r.cells[1], ref)) {
			return i
		}
		db := w.reg.db[w.reg.deviceIPs(r.id)[0]]
		if strings.EqualFold(db.Hostname, ref) {
			return i
		}
		for _, a := range db.Addrs {
			if p := net.ParseIP(a); p != nil && p.String() == canon {
				return i
			}
		}
		for _, m := range append([]string{db.MAC}, db.MACs...) {
			if m != "" && strings.EqualFold(m, ref) {
				return i
			}
		}
	}
	return -1
}

// openHost shows the Hosts tab with the device that ref names selected.
func (w *window) openHost(ref string) bool {
	i := w.hostRowFor(ref)
	if i < 0 {
		return false
	}
	w.showTab("hostdb")
	w.hostDB.t.Select(i)
	w.hostDB.t.ScrollTo(i)
	return true
}

// sourceTabs is the tab each host source name leads to.
var sourceTabs = map[string]string{
	"mdns": "mdns", "ssdp": "ssdp", "wsd": "wsd", "dhcp": "dhcp",
	"arp": "neighbors", "ndp": "ndp", "scan": "hosts", "service": "services",
}

// selectByAddr selects, in g, the rows whose column col holds one of ips.
func selectByAddr(g *grid, col int, ips []string) {
	var rows []int
	for i, r := range g.rows {
		if col < len(r.cells) && slices.Contains(ips, r.cells[col]) {
			rows = append(rows, i)
		}
	}
	if len(rows) > 0 {
		g.t.Select(rows...)
		g.t.ScrollTo(rows[0])
	}
}

// wireChipLinks connects the chips of the tabs to the pages they name.
func (w *window) wireChipLinks() {
	// Hosts: a source chip opens that source's tab, with the host's rows selected.
	w.hostDB.t.OnChipClick = func(row, col int, label string) {
		if col != 8 || row < 0 || row >= len(w.hostDB.rows) {
			return
		}
		key, ok := sourceTabs[strings.ToLower(label)]
		if !ok {
			return
		}
		w.showTab(key)
		ips := w.reg.deviceIPs(w.hostDB.rows[row].id)
		switch key {
		case "mdns":
			selectByAddr(w.mdns, 0, ips)
		case "ssdp":
			selectByAddr(w.ssdp, 0, ips)
		case "wsd":
			selectByAddr(w.wsd, 0, ips)
		}
	}
	// Neighbors: the device and its addresses link to the Hosts entry.
	w.neighbors.t.OnChipClick = func(row, col int, label string) {
		if w.openHost(label) || row < 0 || row >= len(w.neighbors.rows) || len(w.neighbors.rows[row].cells) < 5 {
			return
		}
		if col == 1 { // a device name with no host of that name: try its addresses
			for _, a := range splitChips(w.neighbors.rows[row].cells[4], ", ") {
				if w.openHost(a) {
					return
				}
			}
		}
	}
	// Services: Also At names other addresses of the same service.
	w.svcs.t.OnChipClick = func(_, col int, label string) {
		if col == 5 {
			w.openHost(label)
		}
	}
}
