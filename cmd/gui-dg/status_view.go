package guidg

import (
	"fmt"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"

	"github.com/demicloud/netscope/internal/netinfo"
)

// dashLine is one "label: value" row of a Status card. bad marks a value
// that needs the user's attention; off a feature that is not running.
type dashLine struct {
	label, value string
	bad, off     bool
}

// dashCard is one card of the Status tab.
type dashCard struct {
	icon, title string
	lines       []dashLine
	actions     []dashAction // buttons under the lines, left to right
}

// dashAction is one button of a dashCard.
type dashAction struct {
	label string
	do    func()
}

// dashTile is one clickable figure at the top of the Status tab.
type dashTile struct {
	icon, label, value, delta, tab string
}

// statusView is the Status tab: a dashboard of the session, the sensor and
// the network. It has no table of its own.
type statusView struct {
	w *window
}

// primaryInterface picks the interface the host reaches the network through:
// an up, non-loopback interface with a default gateway, else any with an
// IPv4 address.
func primaryInterface(ifs []netinfo.InterfaceEntry) *netinfo.InterfaceEntry {
	var any *netinfo.InterfaceEntry
	for i := range ifs {
		e := &ifs[i]
		if e.Type == "loopback" || e.State != "up" || len(e.Addrs4) == 0 {
			continue
		}
		if e.Gateway4 != "" {
			return e
		}
		if any == nil {
			any = e
		}
	}
	return any
}

// linkKind is the plain-language connection type of an interface.
func linkKind(typ string) string {
	switch typ {
	case "ethernet":
		return "Wired"
	case "wifi":
		return "Wi-Fi"
	case "tunnel":
		return "Tunnel"
	case "virtual":
		return "Virtual"
	}
	return "Other"
}

func (w *window) dashTiles() []dashTile {
	n := func(g *grid) string {
		if g == nil {
			return "0"
		}
		return fmt.Sprint(len(g.rows))
	}
	events := 0
	if w.tl != nil {
		events = len(w.tl.events)
	}
	return []dashTile{
		{"\u2302", "Hosts Discovered", fmt.Sprint(len(w.reg.ips())), "", "hostdb"},
		{"\u25B2", "Open Issues", n(w.issues), "", "issues"},
		{"\u2666", "Changes Detected", n(w.changesG), "", "changes"},
		{"\u2261", "Events Recorded", fmt.Sprint(events), "", "timeline"},
	}
}

func (w *window) sensorCard() dashCard {
	c := dashCard{icon: "\u25CF", title: "Sensor"}
	if w.svc == nil {
		return c
	}
	name := w.svc.Label
	if name == "" {
		name = "This Computer"
	}
	c.lines = append(c.lines, dashLine{label: "Sensor", value: name})
	if w.svc.Running() {
		c.lines = append(c.lines, dashLine{label: "Status", value: "Online"})
	} else {
		c.lines = append(c.lines, dashLine{label: "Status", value: "Offline", bad: true})
	}
	loc := "Local"
	if w.svc != w.local {
		loc = "Remote"
		if w.svc.Via != "" {
			loc += " via " + w.svc.Via
		}
	}
	c.lines = append(c.lines, dashLine{label: "Location", value: loc})
	if w.svc.Elevated() {
		c.lines = append(c.lines, dashLine{label: "Privileges", value: "Elevated"})
	} else {
		c.lines = append(c.lines, dashLine{label: "Privileges", value: "Standard (limited)", off: true})
	}
	if w.canElevate() {
		c.actions = append(c.actions, dashAction{label: "Elevate Sensor", do: w.elevateSensor})
	}
	// Sensor release and wire protocol are separate facts, shown separately.
	peer := w.svc.Peer()
	if peer.Ready {
		c.lines = append(c.lines,
			dashLine{label: "Version", value: peer.AppVersion},
			dashLine{label: "Protocol", value: fmt.Sprintf("%d.%d", peer.ProtoVersion, peer.ProtoMinor)})
	}
	if msg := protoNotice(peer); msg != "" {
		c.lines = append(c.lines, dashLine{label: "Update", value: msg, bad: true})
	} else if info := w.svc.Info(); sensorStale(info.AppVersion, w.version) {
		if w.svc == w.local {
			c.lines = append(c.lines, dashLine{label: "Update", value: "older than GUI; File > Relaunch Sensor", bad: true})
		} else {
			c.lines = append(c.lines, dashLine{label: "Update", value: "differs from GUI; update the sensor", bad: true})
		}
	}
	mode := "Subprocess"
	if w.svc.IsDaemon() {
		mode = "Daemon"
	}
	c.lines = append(c.lines, dashLine{label: "Mode", value: mode})
	if info := w.svc.Info(); info.OS != "" {
		c.lines = append(c.lines, dashLine{label: "Platform", value: info.OS})
	}
	return c
}

// networkCard describes the network the active sensor sits on.
func (w *window) networkCard() dashCard {
	title := "Network"
	if w.remoteSensor() {
		title = "Sensor Network"
	}
	c := w.ifCard(title, w.ifs, w.subnets)
	if w.svc.Has("if-snapshot") {
		c.actions = append(c.actions, dashAction{label: "Refresh", do: w.requestInterfaces})
	}
	return c
}

// hostCard describes this computer's own network, read from the OS. It is
// shown only when the sensor is remote, where it differs from the sensor's.
func (w *window) hostCard() dashCard {
	c := w.ifCard("This Computer", w.hostIfs, netinfo.SubnetsFromInterfaces(w.hostIfs))
	c.actions = append(c.actions, dashAction{label: "Refresh", do: w.refreshHostIfs})
	return c
}

// remoteSensor reports whether the active sensor runs on another machine.
func (w *window) remoteSensor() bool { return w.svc != nil && w.svc != w.local }

// ifCard is a network card for one set of interfaces.
func (w *window) ifCard(title string, ifs []netinfo.InterfaceEntry, subnets []string) dashCard {
	c := dashCard{icon: "\u25CB", title: title}
	e := primaryInterface(ifs)
	if e == nil {
		c.lines = append(c.lines, dashLine{label: "Link", value: "No active network found", bad: true})
		return c
	}
	c.lines = append(c.lines,
		dashLine{label: "Connection", value: linkKind(e.Type)},
		dashLine{label: "Interface", value: e.Name},
	)
	ip := e.Addrs4[0]
	if i := strings.IndexByte(ip, '/'); i >= 0 {
		ip = ip[:i]
	}
	c.lines = append(c.lines, dashLine{label: "Local IP", value: ip})
	if len(subnets) > 0 {
		c.lines = append(c.lines, dashLine{label: "Subnet", value: subnets[0]})
	} else {
		c.lines = append(c.lines, dashLine{label: "Subnet", value: e.Addrs4[0]})
	}
	if e.Gateway4 != "" {
		c.lines = append(c.lines, dashLine{label: "Gateway", value: e.Gateway4})
	}
	if len(e.DNSServers) > 0 {
		c.lines = append(c.lines, dashLine{label: "DNS", value: strings.Join(e.DNSServers, ", ")})
	}
	if e.DNSSuffix != "" {
		c.lines = append(c.lines, dashLine{label: "Domain", value: e.DNSSuffix})
	}
	if e.Speed > 0 {
		c.lines = append(c.lines, dashLine{label: "Link Speed", value: fmt.Sprintf("%d Mbps", e.Speed)})
	}
	return c
}

func (w *window) listenerCard() dashCard {
	c := dashCard{icon: "\u25A0", title: "Passive Listeners"}
	if w.listener.msg != "" {
		c.lines = append(c.lines, dashLine{label: "State", value: w.listener.msg, off: true})
		return c
	}
	for i, name := range listenerNames {
		if w.listener.on[i] {
			c.lines = append(c.lines, dashLine{label: name, value: "Listening"})
		} else {
			c.lines = append(c.lines, dashLine{label: name, value: "Off", off: true})
		}
	}
	return c
}

// dashCards are the detail cards, left to right.
func (w *window) dashCards() []dashCard {
	if w.remoteSensor() {
		return []dashCard{w.sensorCard(), w.networkCard(), w.hostCard(), w.listenerCard()}
	}
	return []dashCard{w.sensorCard(), w.networkCard(), w.listenerCard()}
}

// showTab selects the tab with the given key.
func (w *window) showTab(key string) {
	for i, p := range w.pages {
		if p.key == key {
			w.tabs.Selected = i
			w.syncFilter()
			return
		}
		for j, s := range p.subs {
			if s.key == key && p.inner != nil {
				w.tabs.Selected = i
				p.inner.Selected = j
				w.syncFilter()
				return
			}
		}
	}
}

func (v *statusView) Event(e ui.Event) bool { return false }

func (v *statusView) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	pad, gap := c.Px(14), c.Px(12)
	r = ui.Rect{X: r.X + pad, Y: r.Y + pad, W: max(r.W-2*pad, 0), H: max(r.H-2*pad, 0)}

	tiles := v.w.dashTiles()
	tw := max((r.W-gap*int32(len(tiles)-1))/int32(len(tiles)), 0)
	var th0 int32
	for i, t := range tiles {
		st := ui.StatTile{Icon: t.icon, Label: t.label, Value: t.value, Delta: t.delta,
			OnClick: func() { v.w.showTab(t.tab) }}
		th0 = max(th0, st.Height(c))
		st.Draw(c, ui.Rect{X: r.X + int32(i)*(tw+gap), Y: r.Y, W: tw, H: th0})
	}

	cards := v.w.dashCards()
	cw := max((r.W-gap*int32(len(cards)-1))/int32(len(cards)), 0)
	top := r.Y + th0 + gap
	lh := c.LineHeight(13, false) + c.Px(5)
	for i, k := range cards {
		// The widest label sets the column, so a backend whose text metrics
		// differ from the pixel default (the terminal) never runs a label
		// into its value.
		labelW := c.Px(86)
		for _, l := range k.lines {
			labelW = max(labelW, c.TextWidth(l.label, 13, false)+c.Px(12))
		}
		kc := ui.Card{Icon: k.icon, Title: k.title}
		btnH := int32(0)
		if len(k.actions) > 0 {
			btnH = c.Px(40)
		}
		h := min(kc.Height(c, int32(len(k.lines))*lh+btnH), max(r.Y+r.H-top, 0))
		in := kc.Draw(c, ui.Rect{X: r.X + int32(i)*(cw+gap), Y: top, W: cw, H: h})
		y := in.Y
		for _, l := range k.lines {
			c.Text(l.label, in.X, y, 13, false, th.Muted)
			col := th.Text
			switch {
			case l.bad:
				col = th.Error
			case l.off:
				col = th.Muted
			}
			c.Text(c.Ellipsize(l.value, max(in.W-labelW, 0), 13, false), in.X+labelW, y, 13, false, col)
			y += lh
		}
		bx := in.X
		for _, a := range k.actions {
			bx += c.Button(a.label, bx, y+c.Px(8), 0, a.do) + c.Px(8)
		}
	}
}
