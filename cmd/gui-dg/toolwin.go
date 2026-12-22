package guidg

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

// toolWin is the shared shell of the tool windows (Probe, Port Scan,
// Background Workers): one window per kind and sensor, bound to that sensor,
// registered in window.dlgs so routeDialogs reaches it.
type toolWin struct {
	host   *window
	win    *ui.App
	svc    *Service
	reg    string
	key    string
	closed bool
	size   ui.Size
	stop   func()
	quit   func() // optional: called when the window closes
}

func (t *toolWin) raise()            { t.win.Raise() }
func (t *toolWin) close()            { t.win.Quit() }
func (t *toolWin) service() *Service { return t.svc }
func (t *toolWin) base() *toolWin    { return t }

// tool is what a tool window implements on top of toolWin.
type tool interface {
	snapDialog
	ui.View
	base() *toolWin
	tick()
}

// openTool opens (or raises) the tool window of kind key on svc. mk builds the
// tool and must not touch the window yet.
func (w *window) openTool(svc *Service, key, title string, size ui.Size, mk func(t *toolWin) tool) {
	reg := dialogKey(key, svc)
	if d, ok := w.dlgs[reg]; ok {
		d.raise()
		return
	}
	if s, ok := parseSize(w.dlgState["dlgsize:"+key]); ok {
		size = s
	}
	tw := &toolWin{host: w, svc: svc, reg: reg, key: key, size: size}
	t := mk(tw)
	win, err := w.app.NewWindow(ui.Config{
		Title: dialogTitle(title, svc), Size: size, Root: t,
		OnClose:  tw.onClose,
		OnResize: func(s ui.Size) { tw.size = s },
	})
	if err != nil {
		w.app.Toast("Cannot open " + title + ": " + err.Error())
		return
	}
	tw.win = win
	if w.dlgs == nil {
		w.dlgs = map[string]snapDialog{}
	}
	w.dlgs[reg] = t
	if q, ok := t.(interface{ onQuit() }); ok {
		tw.quit = q.onQuit
	}
	tw.stop = win.Every(100*time.Millisecond, t.tick)
}

func (t *toolWin) onClose() {
	if t.quit != nil && !t.closed {
		t.quit()
	}
	t.closed = true
	if t.stop != nil {
		t.stop()
	}
	if t.host.dlgState == nil {
		t.host.dlgState = map[string]string{}
	}
	if t.size.W > 0 {
		t.host.dlgState["dlgsize:"+t.key] = fmt.Sprintf("%dx%d", t.size.W, t.size.H)
	}
	delete(t.host.dlgs, t.reg)
}

// info shows a short modal message on the tool window.
func (t *toolWin) info(title, text string) {
	(&ui.Dialog{Title: title, Body: &msgBody{text: text},
		Right: []ui.DialogButton{{Label: "OK", Default: true, Cancel: true}}}).Open(t.win)
}

// logArea is a read-only multi-line output that follows its end.
type logArea struct {
	area  *ui.TextArea
	lines []string
	dirty bool
}

func newLogArea() *logArea {
	a := ui.NewTextArea("")
	a.ReadOnly, a.NoLineNumbers = true, true
	return &logArea{area: a}
}

func (l *logArea) add(s string)  { l.lines = append(l.lines, s); l.dirty = true }
func (l *logArea) reset()        { l.lines, l.dirty = nil, true }
func (l *logArea) text() string  { return strings.Join(l.lines, "\n") }
func (l *logArea) flush() {
	if !l.dirty {
		return
	}
	l.dirty = false
	l.area.Set("")
	l.area.Insert(l.text())
}

// --- pure helpers (unit-tested) ---

// parsePortList parses comma- or space-separated ports into a sorted,
// de-duplicated list.
func parsePortList(s string) ([]int, error) {
	fields := strings.Fields(strings.ReplaceAll(s, ",", " "))
	if len(fields) == 0 {
		return nil, fmt.Errorf("no ports specified")
	}
	seen := map[int]bool{}
	var ports []int
	for _, f := range fields {
		p, err := strconv.Atoi(f)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%q is not a port from 1 to 65535", f)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

var portModes = []string{"default", "specific", "all"}

// portScanCmd validates the Port Scan form and builds the command and the
// number of ports it will check.
func portScanCmd(ip string, mode int, portsText, preset, runID string) (scan.ServiceCmd, int, error) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return scan.ServiceCmd{}, 0, fmt.Errorf("enter a valid IP address")
	}
	if mode < 0 || mode >= len(portModes) {
		mode = 0
	}
	spec := &scan.PortScanSpec{Mode: portModes[mode], RunID: runID, ThrottlePreset: preset}
	total := len(scan.DefaultConfig().Ports)
	switch portModes[mode] {
	case "all":
		total = 65535
	case "specific":
		ports, err := parsePortList(portsText)
		if err != nil {
			return scan.ServiceCmd{}, 0, fmt.Errorf("invalid port list: %w", err)
		}
		spec.Ports, total = ports, len(ports)
	}
	return scan.ServiceCmd{Cmd: "port-scan", Target: ip, PortScan: spec}, total, nil
}

// elapsedText formats a duration as "Xs" or "Xm Ys".
func elapsedText(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	m := int(d.Minutes())
	if s := int(d.Seconds()) - m*60; s != 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%dm", m)
}

// probeGroup is one submenu of the probe selector.
type probeGroup struct {
	Name   string
	Probes []int // indexes into the probe list
}

// groupProbes groups probes by Group, groups and members sorted by name.
func groupProbes(ps []scan.DeepProbe) []probeGroup {
	byName := map[string]*probeGroup{}
	var out []*probeGroup
	for i, p := range ps {
		g := byName[p.Group]
		if g == nil {
			g = &probeGroup{Name: p.Group}
			byName[p.Group] = g
			out = append(out, g)
		}
		g.Probes = append(g.Probes, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	res := make([]probeGroup, len(out))
	for i, g := range out {
		sort.Slice(g.Probes, func(a, b int) bool { return ps[g.Probes[a]].Name < ps[g.Probes[b]].Name })
		res[i] = *g
	}
	return res
}

// probeCmd validates the Probe form.
func probeCmd(ip, portText string, p *scan.DeepProbe, runID string) (scan.ServiceCmd, int, error) {
	ip = strings.TrimSpace(ip)
	switch {
	case p == nil:
		return scan.ServiceCmd{}, 0, fmt.Errorf("select a probe first")
	case ip == "":
		return scan.ServiceCmd{}, 0, fmt.Errorf("enter a target IP address")
	}
	port, err := strconv.Atoi(strings.TrimSpace(portText))
	if err != nil || port < 1 || port > 65535 {
		return scan.ServiceCmd{}, 0, fmt.Errorf("enter a port from 1 to 65535")
	}
	return scan.ServiceCmd{Cmd: "probe", Target: ip,
		Probe: &scan.ProbeSpec{Port: port, ExtProbeID: p.ID, RunID: runID}}, port, nil
}

// nextProbePort is the port field after selecting a probe: the new default
// when the field is empty or still holds the previous probe's default.
func nextProbePort(cur string, prevDefault, newDefault int) string {
	cur = strings.TrimSpace(cur)
	if cur == "" || cur == strconv.Itoa(prevDefault) {
		return strconv.Itoa(newDefault)
	}
	return cur
}
