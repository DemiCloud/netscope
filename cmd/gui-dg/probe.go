package guidg

import (
	"fmt"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// probeWin is the Probe window: pick a deep probe, a target and a port, and
// watch the streamed output.
type probeWin struct {
	*toolWin
	ip, port  ui.Field
	probes    []scan.DeepProbe
	sel       int // index into probes, -1 none
	prevPort  int // the selected probe's default port
	out       *logArea
	runID     string
	runIP     string // the target of the run in progress
	runPort   int
	runName   string
	running   bool
	lastEvent time.Time
	dots      bool // a progress dot line is open
}

func (w *window) openProbe(svc *Service, ip string) {
	w.openTool(svc, "probe", "Probe", ui.Size{W: 720, H: 520}, func(t *toolWin) tool {
		p := &probeWin{toolWin: t, probes: scan.AllDeepProbes(), sel: -1, out: newLogArea()}
		p.ip.Text = ip
		p.ip.Placeholder = "Target IP"
		p.port.Placeholder = "Port"
		return p
	})
}

func (p *probeWin) route(m *scan.ServiceMsg) {
	e := m.ProbeEvent
	if p.closed || e == nil || e.RunID != p.runID || !p.running {
		return
	}
	p.lastEvent = time.Now()
	p.endDots()
	if e.Text != "" {
		p.out.add(e.Text)
	}
	if e.Done {
		if e.Err != "" {
			p.out.add("Error: " + e.Err)
		}
		p.out.add("\u2014\u2014\u2014 done \u2014\u2014\u2014")
		p.running = false
		if p.svc == p.host.svc { // the registry follows the active sensor
			res := "completed"
			if e.Err != "" {
				res = e.Err
			}
			p.host.reg.addProbe(p.runIP, scan.ProbeResult{Port: p.runPort, Type: p.runName, Result: res}, time.Now())
		}
	}
}

// endDots closes an open progress-dot line.
func (p *probeWin) endDots() { p.dots = false }

func (p *probeWin) tick() {
	if p.running && time.Since(p.lastEvent) >= time.Second {
		// a dot per second of silence on the last output line
		if !p.dots || len(p.out.lines) == 0 {
			p.out.add(".")
			p.dots = true
		} else {
			p.out.lines[len(p.out.lines)-1] += "."
			p.out.dirty = true
		}
		p.lastEvent = time.Now()
	}
	p.out.flush()
}

func (p *probeWin) selected() *scan.DeepProbe {
	if p.sel < 0 || p.sel >= len(p.probes) {
		return nil
	}
	return &p.probes[p.sel]
}

func (p *probeWin) choose(i int) {
	p.sel = i
	pr := p.probes[i]
	p.port.Text = nextProbePort(p.port.Text, p.prevPort, pr.DefaultPort)
	p.prevPort = pr.DefaultPort
}

func (p *probeWin) selector() []ui.MenuItem {
	var items []ui.MenuItem
	for _, g := range groupProbes(p.probes) {
		sub := make([]ui.MenuItem, 0, len(g.Probes))
		for _, i := range g.Probes {
			i := i
			sub = append(sub, ui.MenuItem{Label: p.probes[i].Name, Do: func() { p.choose(i) }})
		}
		items = append(items, ui.MenuItem{Label: g.Name, Sub: sub})
	}
	return items
}

func (p *probeWin) start() {
	runID := fmt.Sprintf("probe-%d", time.Now().UnixNano())
	cmd, port, err := probeCmd(p.ip.Text, p.port.Text, p.selected(), runID)
	if err != nil {
		p.info("Probe", capitalize(err.Error())+".")
		return
	}
	if !p.svc.Send(cmd) {
		p.info("Probe", "The sensor service on "+p.svc.Label+" is not running.")
		return
	}
	p.runID, p.running, p.lastEvent, p.dots = runID, true, time.Now(), false
	p.runIP, p.runPort, p.runName = cmd.Target, port, p.selected().Name
	p.out.reset()
	p.out.add(fmt.Sprintf("Running %s on %s:%d\u2026", p.selected().Name, cmd.Target, port))
}

func (p *probeWin) halt() {
	if !p.running {
		return
	}
	p.running = false
	p.out.add("\u2014\u2014\u2014 stopped \u2014\u2014\u2014")
}

func (p *probeWin) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	c.Fill(r, th.Background)
	pad := c.Px(8)
	y := r.Y + pad
	x := r.X + pad
	x += c.Text("Target", x, y+c.Px(6), 13, false, th.Muted) + c.Px(8)
	p.ip.Draw(c, x, y, c.Px(170))
	x += c.Px(182)
	x += c.Text("Port", x, y+c.Px(6), 13, false, th.Muted) + c.Px(8)
	p.port.Draw(c, x, y, c.Px(80))
	x += c.Px(92)
	if pr := p.selected(); pr != nil {
		c.Text(pr.Transport, x, y+c.Px(6), 13, false, th.Muted)
	}
	y += c.Px(40)
	label := "Select Probe \u25bc"
	if pr := p.selected(); pr != nil {
		label = pr.Name + " \u25bc"
	}
	x = r.X + pad
	menuY := y + c.RowHeight() // by value: y moves on before the click runs
	x += c.Button(label, x, y, 0, func() { c.OpenMenuItems(r.X+pad, menuY, p.selector()) }) + pad
	if p.running {
		x += c.Button("Stop", x, y, 0, p.halt) + pad
	} else {
		x += c.Button("Run", x, y, 0, p.start) + pad
	}
	x += c.Button("Copy Output", x, y, 0, func() { p.win.SetClipboard(p.out.text()) }) + pad
	y += c.Px(40)
	foot := c.Px(40)
	p.out.area.Draw(c, ui.Rect{X: r.X + pad, Y: y, W: r.W - 2*pad, H: r.H - (y - r.Y) - foot})
	if len(p.out.lines) == 0 {
		hint := "Select a probe, then press Run."
		if p.selected() != nil {
			hint = "Press Run to probe " + p.ip.Text + "."
		}
		c.Text(hint, r.X+2*pad, y+c.Px(8), 13, false, th.Muted)
	}
	c.Button("Close", r.X+r.W-pad-c.Px(70), r.Y+r.H-foot+c.Px(6), 0, p.win.Quit)
}

func (p *probeWin) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape {
		p.win.Quit()
		return true
	}
	return false
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return string(append([]byte{s[0] &^ 0x20}, s[1:]...))
}
