package guidg

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

var portModeLabels = []string{"Default ports", "Specific ports", "All ports"}

// portScanWin is the Port Scan window: a single-host TCP port scan streamed
// from the sensor.
type portScanWin struct {
	*toolWin
	ip, ports ui.Field
	mode      int
	preset    int
	rows      []int // open ports
	table     *ui.Table

	runID           string
	running         bool
	found           int
	scanned, total  int
	start           time.Time
	result          string // final status line
	dirty, appended bool
}

func (w *window) openPortScan(svc *Service, ip string) {
	w.openTool(svc, "portscan", "Port Scan", ui.Size{W: 560, H: 520}, func(t *toolWin) tool {
		p := &portScanWin{toolWin: t, preset: presetIndex(w.cfg.Scan.ThrottlePreset)}
		p.ip.Text = ip
		p.ip.Placeholder = "Target IP"
		p.ports.Placeholder = "22, 80, 443"
		p.table = &ui.Table{
			Columns: []ui.Column{{Title: "Port", Width: 90, Align: ui.AlignRight}, {Title: "Service", Width: 300}},
			Len:     func() int { return len(p.rows) },
			Cell:    func(r, c int) string { return portScanCells(p.rows[r])[c] },
			Less: func(c, a, b int) bool {
				if c == 0 {
					return p.rows[a] < p.rows[b]
				}
				return portScanCells(p.rows[a])[1] < portScanCells(p.rows[b])[1]
			},
			Placeholder: "No open ports.",
		}
		p.table.OnMenu = func(row int) []ui.MenuItem {
			if row < 0 || row >= len(p.rows) {
				return nil
			}
			return copyCellItems(p.table, []string{"Port", "Service"}, portScanCells(p.rows[row]), p.win.SetClipboard)
		}
		return p
	})
}

func portScanCells(port int) []string {
	name := scan.WellKnownPortName(port)
	if name == "" {
		name = emDash
	}
	return []string{strconv.Itoa(port), name}
}

// portScanCopyText is the Copy Results text: a header and one row per port.
func portScanCopyText(ports []int) string {
	var b strings.Builder
	b.WriteString("Port\tService\n")
	for _, p := range ports {
		b.WriteString(strings.Join(portScanCells(p), "\t") + "\n")
	}
	return b.String()
}

// portScanStatus is the status line for a scan in progress or finished.
func portScanStatus(running bool, scanned, total, found int, elapsed time.Duration, stopped bool) string {
	e := elapsedText(elapsed)
	switch {
	case running && total > 0:
		return fmt.Sprintf("Scanning\u2026 %d/%d scanned \u00b7 %d open \u00b7 %s", scanned, total, found, e)
	case running:
		return fmt.Sprintf("Scanning\u2026 %d scanned \u00b7 %d open \u00b7 %s", scanned, found, e)
	case stopped && found > 0:
		return fmt.Sprintf("Stopped \u2014 %d open port(s) found \u00b7 %s", found, e)
	case stopped:
		return "Stopped \u00b7 " + e
	case found == 0:
		return fmt.Sprintf("Scan complete \u2014 no open ports \u00b7 %d scanned \u00b7 %s", total, e)
	case found == 1:
		return fmt.Sprintf("Scan complete \u2014 1 open port \u00b7 %d/%d scanned \u00b7 %s", total, total, e)
	}
	return fmt.Sprintf("Scan complete \u2014 %d open ports \u00b7 %d/%d scanned \u00b7 %s", found, total, total, e)
}

func (p *portScanWin) route(m *scan.ServiceMsg) {
	if p.closed || !p.running {
		return
	}
	switch {
	case m.PortScanProgress != nil && m.PortScanProgress.RunID == p.runID:
		p.scanned = m.PortScanProgress.Scanned
		if p.total == 0 {
			p.total = m.PortScanProgress.Total
		}
	case m.PortScanEntry != nil && m.PortScanEntry.RunID == p.runID:
		e := m.PortScanEntry
		if m.PortScanDone {
			p.running = false
			if e.Total > 0 {
				p.total = e.Total
			}
			p.result = portScanStatus(false, p.total, p.total, p.found, time.Since(p.start), false)
			p.dirty = true
			return
		}
		p.rows = append(p.rows, e.Port)
		p.found++
		p.appended = true
	}
}

func (p *portScanWin) tick() {
	switch {
	case p.dirty:
		p.table.Refresh()
	case p.appended:
		p.table.Appended()
	}
	p.dirty, p.appended = false, false
}

func (p *portScanWin) begin() {
	runID := fmt.Sprintf("portscan-%d", time.Now().UnixNano())
	cmd, total, err := portScanCmd(p.ip.Text, p.mode, p.ports.Text, presetValues[p.preset], runID)
	if err != nil {
		p.info("Port Scan", capitalize(err.Error())+".")
		return
	}
	if !p.svc.Send(cmd) {
		p.info("Port Scan", "The sensor service on "+p.svc.Label+" is not running.")
		return
	}
	p.runID, p.running, p.found, p.scanned, p.total = runID, true, 0, 0, total
	p.start, p.rows, p.result = time.Now(), nil, ""
	p.table.Refresh()
}

func (p *portScanWin) halt() {
	if !p.running {
		return
	}
	p.running = false
	p.result = portScanStatus(false, p.scanned, p.total, p.found, time.Since(p.start), true)
	p.svc.Send(scan.ServiceCmd{Cmd: "port-scan-stop"})
}

func (p *portScanWin) onQuit() { p.halt() }

func (p *portScanWin) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	c.Fill(r, th.Background)
	pad := c.Px(8)
	y := r.Y + pad
	x := r.X + pad
	x += c.Text("Target", x, y+c.Px(6), 13, false, th.Muted) + c.Px(8)
	p.ip.Draw(c, x, y, c.Px(170))
	x += c.Px(182)
	mx, my := x, y+c.RowHeight() // by value: x and y move on before the click runs
	c.Button(portScanPresetLabel(p.preset), x, y, 0, func() {
		openMenu(c, mx, my, presetLabels, func(i int) { p.preset = i })
	})
	y += c.Px(40)
	x = r.X + pad
	mx, my = x, y+c.RowHeight()
	c.Button(portModeLabels[p.mode]+" \u25bc", x, y, 0, func() {
		openMenu(c, mx, my, portModeLabels, func(i int) { p.mode = i })
	})
	if p.mode == 1 {
		p.ports.Draw(c, x+c.Px(150), y, r.W-x-c.Px(150)-pad+r.X)
	}
	y += c.Px(40)
	foot := c.Px(76)
	p.table.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: r.H - (y - r.Y) - foot})

	fy := r.Y + r.H - foot + c.Px(6)
	x = r.X + pad
	if p.running {
		x += c.Button("Stop", x, fy, 0, p.halt) + pad
	} else {
		x += c.Button("Scan", x, fy, 0, p.begin) + pad
	}
	x += c.Button("Copy Results", x, fy, 0, func() {
		if len(p.rows) > 0 {
			p.win.SetClipboard(portScanCopyText(p.rows))
		}
	}) + pad
	c.Button("Close", r.X+r.W-pad-c.Px(70), fy, 0, p.win.Quit)
	status := p.result
	if p.running {
		status = portScanStatus(true, p.scanned, p.total, p.found, time.Since(p.start), false)
	}
	c.Text(status, r.X+pad, fy+c.Px(40), 13, false, th.Muted)
}

func portScanPresetLabel(i int) string { return presetLabels[i] + " \u25bc" }

func (p *portScanWin) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape {
		p.win.Quit()
		return true
	}
	return p.table.Event(e)
}
