package guidg

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// statusInfo is a snapshot of the active sensor and session for the Sensor
// Status dialog.
type statusInfo struct {
	Name       string
	Remote     bool
	Via        string // transport of a remote sensor ("SSH"); empty for local
	Daemon     bool
	Running    bool
	Elevated   bool
	Info       scan.ServiceMsg
	Listener   listenerState
	ProxyOn    bool
	Hosts      int
	GUIVersion string
}

// statusText renders the snapshot as "Label: value" lines in blank-line
// separated groups. Lines with an empty value are omitted.
func statusText(in statusInfo) string {
	var groups []string
	add := func(pairs ...[2]string) {
		var b strings.Builder
		for _, p := range pairs {
			if p[1] == "" {
				continue
			}
			b.WriteString(p[0] + ": " + p[1] + "\n")
		}
		if b.Len() > 0 {
			groups = append(groups, strings.TrimRight(b.String(), "\n"))
		}
	}

	kind, transport := "local", "child process"
	if in.Daemon {
		transport = "daemon"
	}
	if in.Remote {
		kind, transport = "remote", in.Via
	}
	state, priv := "starting", "User"
	if in.Running {
		state = "running"
	}
	if in.Elevated {
		priv = "Elevated"
	}
	add([2]string{"Sensor", in.Name}, [2]string{"Kind", kind}, [2]string{"Transport", transport},
		[2]string{"State", state}, [2]string{"Privilege", priv})

	i := in.Info
	proto := ""
	if i.ProtoVersion != 0 {
		proto = strconv.Itoa(i.ProtoVersion) + "." + strconv.Itoa(i.ProtoMinor)
	}
	osArch := strings.TrimSpace(i.OS + " " + i.Arch)
	if i.OS != "" && i.Arch != "" {
		osArch = i.OS + "/" + i.Arch
	}
	changes := "no"
	if i.HostChangesAllowed {
		changes = "yes"
	}
	add([2]string{"Sensor version", i.AppVersion}, [2]string{"Protocol", proto},
		[2]string{"Hostname", i.Hostname}, [2]string{"OS/Arch", osArch},
		[2]string{"Sensor ID", i.SensorID}, [2]string{"Capabilities", strings.Join(i.Capabilities, ", ")},
		[2]string{"Host changes allowed", changes})

	var ls [][2]string
	for n, name := range listenerNames {
		v := "not listening"
		if in.Listener.on[n] {
			v = "listening"
		}
		ls = append(ls, [2]string{name, v})
	}
	ls = append(ls, [2]string{"Listener", in.Listener.msg})
	if in.ProxyOn {
		ls = append(ls, [2]string{"Proxy mode", "on (multicast listeners are not routable over SOCKS5)"})
	}
	add(ls...)

	add([2]string{"Hosts this session", strconv.Itoa(in.Hosts)}, [2]string{"GUI version", in.GUIVersion})
	return strings.Join(groups, "\n\n")
}

// statusBody draws the Sensor Status snapshot as headed sections: a label and
// value grid, listener states and the capabilities as chips.
type statusBody struct {
	in statusInfo
}

const statusW = 540

// statusRow is one label/value row; col picks the value colour (nil: text).
type statusRow struct {
	label, value string
	col          func(th *ui.Theme) ui.RGBA
}

func (b *statusBody) sensorRows() []statusRow {
	in := b.in
	kind, transport := "local", "child process"
	if in.Daemon {
		transport = "daemon"
	}
	if in.Remote {
		kind, transport = "remote", in.Via
	}
	state, stateCol := "starting", func(th *ui.Theme) ui.RGBA { return th.Muted }
	if in.Running {
		state, stateCol = "running", func(th *ui.Theme) ui.RGBA { return th.Accent }
	}
	priv := "User"
	if in.Elevated {
		priv = "Elevated"
	}
	i := in.Info
	osArch := strings.TrimSpace(i.OS + " " + i.Arch)
	if i.OS != "" && i.Arch != "" {
		osArch = i.OS + "/" + i.Arch
	}
	proto := ""
	if i.ProtoVersion != 0 {
		proto = strconv.Itoa(i.ProtoVersion) + "." + strconv.Itoa(i.ProtoMinor)
	}
	changes := "no"
	if i.HostChangesAllowed {
		changes = "yes"
	}
	all := []statusRow{
		{"Kind", kind + " (" + transport + ")", nil},
		{"State", state, stateCol},
		{"Privilege", priv, nil},
		{"Version", i.AppVersion, nil},
		{"Protocol", proto, nil},
		{"Hostname", i.Hostname, nil},
		{"OS/Arch", osArch, nil},
		{"Sensor ID", i.SensorID, nil},
		{"Host changes", changes, nil},
	}
	var rows []statusRow
	for _, r := range all {
		if r.value != "" {
			rows = append(rows, r)
		}
	}
	return rows
}

func (b *statusBody) listenerRows() []statusRow {
	var rows []statusRow
	for n, name := range listenerNames {
		if b.in.Listener.on[n] {
			rows = append(rows, statusRow{name, "listening", func(th *ui.Theme) ui.RGBA { return th.Accent }})
		} else {
			rows = append(rows, statusRow{name, "not listening", func(th *ui.Theme) ui.RGBA { return th.Faint }})
		}
	}
	if b.in.Listener.msg != "" {
		rows = append(rows, statusRow{"Listener", b.in.Listener.msg, nil})
	}
	if b.in.ProxyOn {
		rows = append(rows, statusRow{"Proxy mode", "on (multicast is not routable over SOCKS5)", nil})
	}
	return rows
}

// size estimates the body height in logical pixels for BodySize.
func (b *statusBody) size() ui.Size {
	const row, head = 20, 30
	h := 40 // sensor name line
	h += head + row*len(b.sensorRows())
	h += head + row*len(b.listenerRows())
	if n := len(b.in.Info.Capabilities); n > 0 {
		h += head + 28*(n/6+1)
	}
	h += head + row*2
	return ui.Size{W: statusW, H: int32(h)}
}

func (b *statusBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	gap := c.Px(6)
	labelW := c.Px(110)
	y := r.Y

	name := b.in.Name
	if name == "" {
		name = "Sensor"
	}
	c.Text(name, r.X, y, 16, true, th.Text)
	y += c.LineHeight(16, true) + gap*2

	heading := func(s string) {
		c.Text(s, r.X, y, 13, true, th.Accent)
		y += lh + c.Px(2)
		c.Fill(ui.Rect{X: r.X, Y: y, W: r.W, H: 1}, th.Line)
		y += gap
	}
	rows := func(rs []statusRow) {
		for _, row := range rs {
			c.Text(row.label, r.X, y, 13, false, th.Muted)
			col := th.Text
			if row.col != nil {
				col = row.col(th)
			}
			ls := c.Wrap(row.value, r.W-labelW, 13)
			for i, l := range ls {
				c.Text(l, r.X+labelW, y, 13, false, col)
				if i < len(ls)-1 {
					y += lh
				}
			}
			y += lh + c.Px(3)
		}
		y += gap
	}

	heading("SENSOR")
	rows(b.sensorRows())
	heading("LISTENERS")
	rows(b.listenerRows())
	if caps := b.in.Info.Capabilities; len(caps) > 0 {
		heading("CAPABILITIES")
		y += c.Chips(r.X, y, r.W, caps, ui.ChipStyle{}) + gap*2
	}
	heading("SESSION")
	rows([]statusRow{{"Hosts", strconv.Itoa(b.in.Hosts), nil}, {"GUI version", b.in.GUIVersion, nil}})
}
func (b *statusBody) Event(ui.Event) bool { return false }

// openStatus shows a read-only snapshot of the active sensor.
func (w *window) openStatus() {
	in := statusInfo{
		Name:       w.svc.Label,
		Remote:     w.svc != w.local,
		Via:        w.svc.Via,
		Daemon:     w.svc.IsDaemon(),
		Running:    w.svc.Running(),
		Elevated:   w.svc.Elevated(),
		Info:       w.svc.Info(),
		Listener:   w.listener,
		ProxyOn:    w.proxyOn,
		Hosts:      len(w.hosts),
		GUIVersion: w.version,
	}
	text := statusText(in)
	body := &statusBody{in: in}
	dlg := &ui.Dialog{Title: "Sensor Status", Body: body, BodySize: body.size()}
	dlg.Left = []ui.DialogButton{{Label: "Copy to Clipboard", Keep: true, Do: func() { w.app.SetClipboard(text) }}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

// sensorStale reports whether a connected sensor runs a different release
// than the GUI. Development builds and unknown versions never count.
func sensorStale(sensorVer, guiVer string) bool {
	if sensorVer == "" || guiVer == "" || sensorVer == "dev" || guiVer == "dev" {
		return false
	}
	return sensorVer != guiVer
}

// protoNotice words the protocol gap between this GUI and a sensor's hello, or
// "" when they match. Same major: the older minor just lacks features, which the
// capability gates switch off. Different major: the connection is refused.
func protoNotice(p scan.ServiceMsg) string {
	switch {
	case !p.Ready || (p.ProtoVersion == scan.ProtocolVersion && p.ProtoMinor == scan.ProtocolMinor):
		return ""
	case p.ProtoVersion != scan.ProtocolVersion:
		return fmt.Sprintf("deprecated protocol %d.%d (this GUI speaks %d.%d): not connected until the older side is updated", p.ProtoVersion, p.ProtoMinor, scan.ProtocolVersion, scan.ProtocolMinor)
	case p.ProtoMinor < scan.ProtocolMinor:
		return fmt.Sprintf("older protocol %d.%d (this GUI speaks %d.%d): some features are disabled until the sensor is updated", p.ProtoVersion, p.ProtoMinor, scan.ProtocolVersion, scan.ProtocolMinor)
	}
	return fmt.Sprintf("sensor speaks newer protocol %d.%d (this GUI %d.%d): newer features are unused until the GUI is updated", p.ProtoVersion, p.ProtoMinor, scan.ProtocolVersion, scan.ProtocolMinor)
}
