package guidg

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
)

// servicesView is the Services tab: the per-device rows, or the same rows
// grouped by service with the devices that offer it.
type servicesView struct {
	w       *window
	pv      *pageView // one row per device and service
	by      *grid     // one row per service
	bypv    *pageView
	grouped bool
	last    [][]string
}

func newServicesView(w *window, pv *pageView) *servicesView {
	by := newGrid([]ui.Column{{Title: "Service Name", Width: 220}, {Title: "Port", Width: 70}, {Title: "Devices", Width: 80},
		{Title: "Addresses", Width: 420}, {Title: "Version", Width: 240}}, "No services identified yet.")
	by.chips = map[int]string{3: ", "}
	return &servicesView{w: w, pv: pv, by: by, bypv: &pageView{w: w, t: by.t}}
}

// groupServices turns per-device service rows (name, IP, hostname, version,
// port, other addresses) into one row per service name and port: name, port,
// device count, the devices' key addresses, and the distinct versions.
func groupServices(rows [][]string) [][]string {
	type agg struct {
		name, port string
		ips, vers  []string
	}
	byKey := map[string]*agg{}
	var order []*agg
	for _, c := range rows {
		if len(c) < 5 {
			continue
		}
		k := c[0] + "|" + c[4]
		a := byKey[k]
		if a == nil {
			a = &agg{name: c[0], port: c[4]}
			byKey[k] = a
			order = append(order, a)
		}
		if !slices.Contains(a.ips, c[1]) {
			a.ips = append(a.ips, c[1])
		}
		if c[3] != "" && !slices.Contains(a.vers, c[3]) {
			a.vers = append(a.vers, c[3])
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].name != order[j].name {
			return strings.ToLower(order[i].name) < strings.ToLower(order[j].name)
		}
		return order[i].port < order[j].port
	})
	out := make([][]string, 0, len(order))
	for _, a := range order {
		sort.Strings(a.ips)
		sort.Strings(a.vers)
		out = append(out, []string{a.name, a.port, strconv.Itoa(len(a.ips)), strings.Join(a.ips, ", "), strings.Join(a.vers, ", ")})
	}
	return out
}

// sync rebuilds the grouped rows from the per-device ones, touching the table
// only when they changed so a selection or scroll position survives.
func (v *servicesView) sync() {
	src := make([][]string, len(v.w.svcs.rows))
	for i, r := range v.w.svcs.rows {
		src[i] = r.cells
	}
	rows := groupServices(src)
	if slices.EqualFunc(rows, v.last, slices.Equal[[]string]) {
		return
	}
	v.last = rows
	v.by.reset(rows)
	v.by.flush()
}

func (v *servicesView) Draw(c *ui.Canvas, r ui.Rect) {
	rows := ui.Down(r, 0, ui.Fixed(c.Px(36)), ui.Flex(1))
	c.Checkbox(rows[0].X+c.Px(8), rows[0].Y+c.Px(6), v.grouped, "Group by service", func() { v.grouped = !v.grouped })
	if !v.grouped {
		v.pv.Draw(c, rows[1])
		return
	}
	v.sync()
	text := ""
	if v.w.findOpen {
		text = v.w.find.Text
	}
	v.by.t.SetFilter(text)
	v.bypv.Draw(c, rows[1])
}

func (v *servicesView) Event(e ui.Event) bool {
	if v.grouped {
		return v.bypv.Event(e)
	}
	return v.pv.Event(e)
}
