package guidg

import (
	"strconv"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"

	"github.com/demicloud/netscope/internal/scan"
)

type gridRow struct {
	id    string
	cells []string
	seen  time.Time
}

// grid is a string-cell table backing store for the simple tabs. All access is
// on the UI thread. Changes set flags; flush applies them (once per tick).
type grid struct {
	t     *ui.Table
	rows  []gridRow
	byID  map[string]int
	decay bool // last column is "Last Seen" and rows are tinted by age
	style func(cells []string, col int) ui.CellStyle

	chips map[int]string // column to the separator of its list: shown as chips

	raw   map[string]string   // row id to the original records, where kept
	types map[string][]string // device row id to every type it announced

	dirty, added bool
}

// setRaw keeps the original records behind row id.
func (g *grid) setRaw(id, text string) {
	if g.raw == nil {
		g.raw = map[string]string{}
	}
	g.raw[id] = text
}

func newGrid(cols []ui.Column, placeholder string) *grid {
	g := &grid{t: &ui.Table{Columns: cols, Placeholder: placeholder}, byID: map[string]int{}}
	g.t.Len = func() int { return len(g.rows) }
	g.t.Cell = func(r, c int) string {
		if c < len(g.rows[r].cells) {
			return g.rows[r].cells[c]
		}
		return ""
	}
	g.t.Chips = func(r, c int) []string {
		if sep, ok := g.chips[c]; ok && c < len(g.rows[r].cells) {
			return splitChips(g.rows[r].cells[c], sep)
		}
		return nil
	}
	g.t.Key = func(r int) string { return g.rows[r].id }
	g.t.Style = func(r, c int) ui.CellStyle {
		if g.decay {
			return decayStyle(time.Since(g.rows[r].seen))
		}
		if g.style != nil {
			return g.style(g.rows[r].cells, c)
		}
		return ui.CellStyle{}
	}
	return g
}

// upsert replaces the row with id, or appends it; an empty id always appends.
// For decay grids the last cell (the age text) is added here.
func (g *grid) upsert(id string, cells []string, now time.Time) {
	if g.decay {
		cells = append(cells, fmtAge(now, now))
	}
	if id == "" {
		id = "#" + strconv.Itoa(len(g.rows))
	}
	if i, ok := g.byID[id]; ok {
		g.rows[i] = gridRow{id, cells, now}
		g.dirty = true
		return
	}
	g.byID[id] = len(g.rows)
	g.rows = append(g.rows, gridRow{id, cells, now})
	g.added = true
}

// reset replaces all rows.
func (g *grid) reset(rows [][]string) {
	g.rows, g.byID = nil, map[string]int{}
	for i, c := range rows {
		id := "#" + strconv.Itoa(i)
		g.byID[id] = i
		g.rows = append(g.rows, gridRow{id: id, cells: c})
	}
	g.dirty = true
}

// rawText joins the raw records of the rows at idx (data indices), once per
// distinct text, in the format of the Windows client: records split by "---".
func (g *grid) rawText(idx []int) string {
	seen := map[string]bool{}
	var parts []string
	for _, i := range idx {
		if i < 0 || i >= len(g.rows) {
			continue
		}
		if s, ok := g.raw[g.rows[i].id]; ok && !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n---\n")
}

// rawMenu is a row menu with the per-column copy items and "Copy raw data".
func (g *grid) rawMenu(put func(string)) func(row int) []ui.MenuItem {
	return func(row int) []ui.MenuItem {
		if row < 0 || row >= len(g.rows) {
			return nil
		}
		titles := make([]string, len(g.t.Columns))
		for i, c := range g.t.Columns {
			titles[i] = c.Title
		}
		items := copyCellItems(g.t, titles, g.rows[row].cells, put)
		sel := g.t.Selected()
		if len(sel) == 0 {
			sel = []int{row}
		}
		return append(items, ui.MenuItem{Separator: true},
			ui.MenuItem{Label: "Copy raw data", Do: func() { put(g.rawText(sel)) }})
	}
}

// drop removes the rows whose cells match pred.
func (g *grid) drop(pred func(cells []string) bool) {
	keep := g.rows[:0]
	for _, r := range g.rows {
		if !pred(r.cells) {
			keep = append(keep, r)
		}
	}
	g.rows = keep
	g.byID = make(map[string]int, len(keep))
	for i, r := range keep {
		g.byID[r.id] = i
	}
	g.dirty = true
}

// age refreshes the Last Seen text of every row.
func (g *grid) age(now time.Time) {
	if !g.decay {
		return
	}
	for i := range g.rows {
		c := g.rows[i].cells
		c[len(c)-1] = fmtAge(g.rows[i].seen, now)
	}
	g.dirty = true
}

func (g *grid) flush() {
	switch {
	case g.dirty:
		g.t.Refresh()
	case g.added:
		g.t.Appended()
	}
	g.dirty, g.added = false, false
}

// announce records a broadcast announcement (mDNS, SSDP, WS-Discovery) as one
// row per source, IP, name and type. A repeat refreshes the time and bumps the
// Seen count instead of adding a row.
func (g *grid) announce(ip string, s scan.ServiceInfo, now time.Time) {
	src := strings.ToUpper(s.Source)
	name := unescapeDNSLabel(s.Name)
	if src == "SSDP" || src == "WSD" {
		g.announceDevice(src, ip, name, s.Type, now)
		return
	}
	id := strings.Join([]string{src, ip, name, s.Type}, "|")
	n := 1
	if i, ok := g.byID[id]; ok && len(g.rows[i].cells) > 5 {
		n, _ = strconv.Atoi(g.rows[i].cells[5])
		n++
	}
	g.upsert(id, []string{now.Format("15:04:05"), src, ip, name, unescapeDNSLabel(s.Type), strconv.Itoa(n)}, now)
}

// announceDevice records an SSDP or WS-Discovery announcement as one row per
// source, IP and name: a device announces many types at once (an IGD sends nine
// SSDP notifications), and they all belong to the one device. The row shows the
// most telling type with a count of the rest; "Copy raw data" lists them all.
func (g *grid) announceDevice(src, ip, name, typ string, now time.Time) {
	id := strings.Join([]string{src, ip, name}, "|")
	if g.types == nil {
		g.types = map[string][]string{}
	}
	typ = unescapeDNSLabel(typ)
	if typ != "" && !containsStr(g.types[id], typ) {
		g.types[id] = append(g.types[id], typ)
	}
	n := 1
	if i, ok := g.byID[id]; ok && len(g.rows[i].cells) > 5 {
		n, _ = strconv.Atoi(g.rows[i].cells[5])
		n++
	}
	g.setRaw(id, strings.Join(g.types[id], "\n"))
	g.upsert(id, []string{now.Format("15:04:05"), src, ip, name, summarizeTypes(g.types[id]), strconv.Itoa(n)}, now)
}

// summarizeTypes picks the type that best names the device and counts the
// rest, e.g. "urn:schemas-upnp-org:device:InternetGatewayDevice:1 (+8)". Device
// types beat service types, and the generic root device and UUID entries come
// last.
func summarizeTypes(ts []string) string {
	if len(ts) == 0 {
		return ""
	}
	rank := func(t string) int {
		switch {
		case strings.Contains(t, ":device:InternetGatewayDevice:") ||
			strings.Contains(t, ":device:MediaServer:") ||
			strings.Contains(t, ":device:MediaRenderer:"):
			return -1 // the device itself, not one of its embedded devices
		case strings.HasPrefix(t, "uuid:") || t == "upnp:rootdevice":
			return 3
		case strings.Contains(t, ":service:"):
			return 2
		case strings.Contains(t, ":device:"):
			return 0
		}
		return 1
	}
	best := ts[0]
	for _, t := range ts[1:] {
		if rank(t) < rank(best) {
			best = t
		}
	}
	if len(ts) == 1 {
		return best
	}
	return best + " (+" + strconv.Itoa(len(ts)-1) + ")"
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// splitChips splits a joined list cell into its labels; a lone dash (nothing
// to list) gives none.
func splitChips(text, sep string) []string {
	var out []string
	for _, p := range strings.Split(text, sep) {
		if p = strings.TrimSpace(p); p != "" && p != "—" {
			out = append(out, p)
		}
	}
	return out
}
