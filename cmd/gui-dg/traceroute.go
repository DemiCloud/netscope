package guidg

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

var traceColumns = []string{"Hop", "Address", "Name", "Min", "Avg", "Max", "\u0394", "Notes"}

// traceWin is the Traceroute window: a hop-by-hop path to one IPv4 host,
// streamed from the sensor.
type traceWin struct {
	*toolWin
	ip    ui.Field
	rows  []scan.TraceHop
	table *ui.Table

	runID           uint64
	running         bool
	start           time.Time
	result          string
	dirty, appended bool
}

var traceRunSeq uint64

func (w *window) openTraceroute(svc *Service, ip string) {
	w.openTool(svc, "traceroute", "Traceroute", ui.Size{W: 720, H: 520}, func(t *toolWin) tool {
		p := &traceWin{toolWin: t}
		p.ip.Text = ip
		p.ip.Placeholder = "Target IPv4"
		p.table = &ui.Table{
			Columns: []ui.Column{
				{Title: traceColumns[0], Width: 50, Align: ui.AlignRight},
				{Title: traceColumns[1], Width: 130},
				{Title: traceColumns[2], Width: 190},
				{Title: traceColumns[3], Width: 60, Align: ui.AlignRight},
				{Title: traceColumns[4], Width: 60, Align: ui.AlignRight},
				{Title: traceColumns[5], Width: 60, Align: ui.AlignRight},
				{Title: traceColumns[6], Width: 60, Align: ui.AlignRight},
				{Title: traceColumns[7], Width: 200},
			},
			Len:         func() int { return len(p.rows) },
			Cell:        func(r, c int) string { return traceCells(p.rows[r])[c] },
			Placeholder: "No hops yet.",
		}
		p.table.OnMenu = func(row int) []ui.MenuItem {
			if row < 0 || row >= len(p.rows) {
				return nil
			}
			return copyCellItems(traceColumns, traceCells(p.rows[row]), p.win.SetClipboard)
		}
		return p
	})
}

func traceMs(v float64, got int) string {
	if got == 0 {
		return emDash
	}
	return fmt.Sprintf("%.1f", v)
}

// traceNote is the Notes cell: anomaly flags in words, then extra responders.
func traceNote(h scan.TraceHop) string {
	var parts []string
	for _, f := range h.Flags {
		switch f {
		case scan.TraceFlagTimeout:
			parts = append(parts, "no reply")
		case scan.TraceFlagInversion:
			parts = append(parts, "RTT drops")
		case scan.TraceFlagReentry:
			parts = append(parts, "re-enters private space")
		default:
			parts = append(parts, f)
		}
	}
	if len(h.Others) > 0 {
		parts = append(parts, "also "+strings.Join(h.Others, ", "))
	}
	if h.Got > 0 && h.Got < h.Sent {
		parts = append(parts, fmt.Sprintf("%d/%d replied", h.Got, h.Sent))
	}
	return strings.Join(parts, "; ")
}

func traceCells(h scan.TraceHop) []string {
	addr, name := h.Addr, h.Name
	if addr == "" {
		addr = "*"
	}
	if name == "" {
		name = emDash
	}
	delta := emDash
	if h.Got > 0 && h.TTL > 1 && h.DeltaMs != 0 {
		delta = fmt.Sprintf("%+.1f", h.DeltaMs)
	}
	return []string{fmt.Sprint(h.TTL), addr, name,
		traceMs(h.MinMs, h.Got), traceMs(h.AvgMs, h.Got), traceMs(h.MaxMs, h.Got), delta, traceNote(h)}
}

// traceCopyText is the Copy Results text: a header and one row per hop.
func traceCopyText(hops []scan.TraceHop) string {
	var b strings.Builder
	b.WriteString(strings.Join(traceColumns, "\t") + "\n")
	for _, h := range hops {
		b.WriteString(strings.Join(traceCells(h), "\t") + "\n")
	}
	return b.String()
}

// traceStatus is the status line for a trace in progress or finished.
func traceStatus(running bool, hops int, reached bool, errText string, elapsed time.Duration, stopped bool) string {
	e := elapsedText(elapsed)
	switch {
	case running:
		return fmt.Sprintf("Tracing\u2026 %d hop(s) \u00b7 %s", hops, e)
	case errText != "":
		return "Stopped \u2014 " + errText
	case stopped:
		return fmt.Sprintf("Stopped \u00b7 %d hop(s) \u00b7 %s", hops, e)
	case reached:
		return fmt.Sprintf("Destination reached in %d hop(s) \u00b7 %s", hops, e)
	}
	return fmt.Sprintf("Destination not reached \u00b7 %d hop(s) \u00b7 %s", hops, e)
}

// traceCmd builds the sensor command for a trace to ip.
func traceCmd(ip string, runID uint64) (scan.ServiceCmd, error) {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil || p.To4() == nil {
		return scan.ServiceCmd{}, fmt.Errorf("%q is not an IPv4 address", ip)
	}
	return scan.ServiceCmd{Cmd: "traceroute", Target: ip, Trace: &scan.TraceSpec{RunID: runID}}, nil
}

func (p *traceWin) route(m *scan.ServiceMsg) {
	h := m.TraceHop
	if h == nil || p.closed || !p.running || h.RunID != p.runID {
		return
	}
	if h.Done {
		p.running = false
		reached := len(p.rows) > 0 && p.rows[len(p.rows)-1].Reached
		p.result = traceStatus(false, len(p.rows), reached, h.Err, time.Since(p.start), false)
		p.dirty = true
		return
	}
	p.rows = append(p.rows, *h)
	p.appended = true
}

func (p *traceWin) tick() {
	switch {
	case p.dirty:
		p.table.Refresh()
	case p.appended:
		p.table.Appended()
	}
	p.dirty, p.appended = false, false
}

func (p *traceWin) begin() {
	traceRunSeq++
	runID := uint64(time.Now().UnixNano()) + traceRunSeq
	cmd, err := traceCmd(p.ip.Text, runID)
	if err != nil {
		p.info("Traceroute", capitalize(err.Error())+".")
		return
	}
	if !p.svc.Send(cmd) {
		p.info("Traceroute", "The sensor service on "+p.svc.Label+" is not running.")
		return
	}
	p.runID, p.running = runID, true
	p.start, p.rows, p.result = time.Now(), nil, ""
	p.table.Refresh()
}

func (p *traceWin) halt() {
	if !p.running {
		return
	}
	p.running = false
	p.result = traceStatus(false, len(p.rows), false, "", time.Since(p.start), true)
	p.svc.Send(scan.ServiceCmd{Cmd: "traceroute-stop"})
}

func (p *traceWin) onQuit() { p.halt() }

func (p *traceWin) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	c.Fill(r, th.Background)
	pad := c.Px(8)
	y := r.Y + pad
	x := r.X + pad
	x += c.Text("Target", x, y+c.Px(6), 13, false, th.Muted) + c.Px(8)
	p.ip.Draw(c, x, y, c.Px(170))
	y += c.Px(40)
	foot := c.Px(76)
	p.table.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: r.H - (y - r.Y) - foot})

	fy := r.Y + r.H - foot + c.Px(6)
	x = r.X + pad
	if p.running {
		x += c.Button("Stop", x, fy, 0, p.halt) + pad
	} else {
		x += c.Button("Trace", x, fy, 0, p.begin) + pad
	}
	x += c.Button("Copy Results", x, fy, 0, func() {
		if len(p.rows) > 0 {
			p.win.SetClipboard(traceCopyText(p.rows))
		}
	}) + pad
	c.Button("Close", r.X+r.W-pad-c.Px(70), fy, 0, p.win.Quit)
	status := p.result
	if p.running {
		status = traceStatus(true, len(p.rows), false, "", time.Since(p.start), false)
	}
	c.Text(status, r.X+pad, fy+c.Px(40), 13, false, th.Muted)
}

func (p *traceWin) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape {
		p.win.Quit()
		return true
	}
	return p.table.Event(e)
}
