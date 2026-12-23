package guidg

import (
	"fmt"
	"net"
	"strings"

	"github.com/DemiCloud/DemiBase/bom"
	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

const (
	repoURL      = "https://github.com/demicloud/net-scope"
	faqURL       = repoURL + "/wiki/FAQ"
	defaultBcast = "255.255.255.255"
)

// --- pure helpers (unit-tested) ---

// normalizeMAC parses XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX and bare
// XXXXXXXXXXXX forms.
func normalizeMAC(raw string) (net.HardwareAddr, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 12 && !strings.ContainsAny(raw, ":-.") {
		var b strings.Builder
		for i, c := range raw {
			if i > 0 && i%2 == 0 {
				b.WriteByte(':')
			}
			b.WriteRune(c)
		}
		raw = b.String()
	}
	mac, err := net.ParseMAC(raw)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("invalid MAC address, use the format AA:BB:CC:DD:EE:FF")
	}
	return mac, nil
}

// macVendorText is the result line of a MAC Vendor Lookup.
func macVendorText(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "Enter a MAC address first.", false
	}
	mac, err := normalizeMAC(raw)
	if err != nil {
		return "Invalid MAC address. Use the format AA:BB:CC:DD:EE:FF.", false
	}
	if v := scan.LookupVendor(mac); v != "" {
		return v, true
	}
	return "Unknown vendor (OUI not found in database).", true
}

// wolArgs validates the Wake on LAN form; an empty broadcast is the limited
// broadcast address.
func wolArgs(mac, bcast string) (string, string, error) {
	if strings.TrimSpace(mac) == "" {
		return "", "", fmt.Errorf("Enter a MAC address first.")
	}
	hw, err := normalizeMAC(mac)
	if err != nil {
		return "", "", err
	}
	bcast = strings.TrimSpace(bcast)
	if bcast == "" {
		bcast = defaultBcast
	}
	if net.ParseIP(bcast) == nil {
		return "", "", fmt.Errorf("invalid broadcast address")
	}
	return hw.String(), bcast, nil
}

// --- shared modal body ---

// textBody draws its lines top to bottom, wrapped to the body width.
type textBody struct {
	lines []string
}

func (b *textBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	y := r.Y
	for _, l := range b.lines {
		if l == "" {
			y += lh / 2
			continue
		}
		for _, wl := range c.Wrap(l, r.W, 13) {
			c.Text(wl, r.X, y, 13, false, th.Text)
			y += lh
		}
	}
}
func (b *textBody) Event(ui.Event) bool { return false }

// --- Wake on LAN ---

type wolBody struct {
	mac, bcast ui.Field
	result     string
	isErr      bool
	w          *window
	svc        *Service // the sensor that sends the packet
	focused    bool
}

func (b *wolBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	y := r.Y
	if !b.focused {
		c.Focus(&b.mac)
		b.focused = true
	}
	c.Text("MAC address", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	c.Field(&b.mac, r.X, y, r.W)
	y += c.Px(36)
	c.Text("Broadcast address", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	c.Field(&b.bcast, r.X, y, r.W)
	y += c.Px(40)
	col := th.Text
	if b.isErr {
		col = th.Error
	}
	c.Text(b.result, r.X, y, 13, false, col)
}
func (b *wolBody) Event(ui.Event) bool { return false }

func (b *wolBody) send() {
	mac, bcast, err := wolArgs(b.mac.Text, b.bcast.Text)
	if err != nil {
		b.result, b.isErr = err.Error(), true
		return
	}
	b.result, b.isErr = "Sending...", false
	if !b.svc.Send(scan.ServiceCmd{Cmd: "wake", WolMAC: mac, WolBroadcast: bcast}) {
		b.result, b.isErr = "Error: sensor service not running.", true
	}
}

// wolResult shows the service's answer in the open dialog.
func (w *window) wolResult(r scan.WolResult) {
	if r.Err == "" {
		w.status = "WoL -> " + r.MAC
	}
	b := w.wol
	if b == nil {
		return
	}
	if r.Err == "" {
		b.result, b.isErr = "Magic packet sent to "+r.MAC+".", false
	} else {
		b.result, b.isErr = "Error: "+r.Err, true
	}
}

// selectedMAC is the MAC of the first selected host on the Hosts tab.
func (w *window) selectedMAC() string {
	for _, i := range w.hostsTable.Selected() {
		if i >= 0 && i < len(w.hosts) && w.hosts[i].MAC != nil {
			return w.hosts[i].MAC.String()
		}
	}
	return ""
}

func (w *window) openWoL() {
	if w.wol != nil {
		return
	}
	b := &wolBody{w: w, svc: w.svc}
	b.mac.Text = w.selectedMAC()
	b.bcast.Text = defaultBcast
	b.mac.OnEnter, b.bcast.OnEnter = b.send, b.send
	dlg := &ui.Dialog{Title: dialogTitle("Wake on LAN", w.svc), Body: b, BodySize: ui.Size{W: 420, H: 170}}
	dlg.Right = []ui.DialogButton{
		{Label: "Close", Cancel: true, Do: func() { w.wol = nil }},
		{Label: "Wake", Default: true, Keep: true, Do: b.send},
	}
	w.wol = b
	dlg.Open(w.app)
}

// --- MAC Vendor Lookup ---

type macBody struct {
	in      ui.Field
	result  string
	isErr   bool
	focused bool
}

func (b *macBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	y := r.Y
	if !b.focused {
		c.Focus(&b.in)
		b.focused = true
	}
	c.Text("MAC address", r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	c.Field(&b.in, r.X, y, r.W)
	y += c.Px(40)
	if b.result != "" {
		c.Text("Vendor", r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		col := th.Text
		if b.isErr {
			col = th.Error
		}
		for _, l := range c.Wrap(b.result, r.W, 13) {
			c.Text(l, r.X, y, 13, false, col)
			y += lh
		}
	}
}
func (b *macBody) Event(ui.Event) bool { return false }

func (b *macBody) lookup() {
	text, ok := macVendorText(b.in.Text)
	b.result, b.isErr = text, !ok
}

func (w *window) openMACLookup() {
	b := &macBody{}
	b.in.Text = w.selectedMAC()
	b.in.OnEnter = b.lookup
	dlg := &ui.Dialog{Title: "MAC Vendor Lookup", Body: b, BodySize: ui.Size{W: 420, H: 170}}
	dlg.Right = []ui.DialogButton{
		{Label: "Close", Cancel: true},
		{Label: "Look Up", Default: true, Keep: true, Do: b.lookup},
	}
	dlg.Open(w.app)
}

// --- Help ---

func (w *window) openFAQ() {
	if err := ui.Open(faqURL); err != nil {
		w.app.Toast("Cannot open browser: " + err.Error())
	}
}

func versionText(version string) string {
	return "Version: " + version + "\n\n" +
		"Network inspection and reconnaissance: active probing, passive signal analysis and change detection for LAN environments.\n\n" +
		"Source: " + repoURL + "\n\n" +
		"CLI equivalent: net-scope --version"
}

func (w *window) openVersion() {
	text := versionText(w.version)
	dlg := &ui.Dialog{
		Title:    "Version",
		Body:     &textBody{lines: strings.Split(text, "\n")},
		BodySize: ui.Size{W: 440, H: 190},
	}
	dlg.Left = []ui.DialogButton{{Label: "Copy to Clipboard", Keep: true, Do: func() { w.app.SetClipboard(text) }}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

// sbomText lists the components the running binary is built from, one per
// line.
func sbomText(list []bom.Component) string {
	var b strings.Builder
	for _, c := range list {
		b.WriteString(c.Name)
		if c.Version != "" {
			b.WriteString(" " + c.Version)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (w *window) openSBOM() {
	text := sbomText(bom.List())
	dlg := &ui.Dialog{
		Title:    "Software Bill of Materials",
		Body:     &textBody{lines: strings.Split(text, "\n")},
		BodySize: ui.Size{W: 560, H: 380},
	}
	dlg.Left = []ui.DialogButton{{Label: "Copy to Clipboard", Keep: true, Do: func() { w.app.SetClipboard(text) }}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

func (w *window) openAbout() {
	dlg := &ui.Dialog{
		Title: "About NetScope",
		Body: &textBody{lines: []string{
			"NetScope " + w.version,
			"",
			"Network inspection and reconnaissance for LAN environments.",
			"Active probing, passive signal analysis, change detection across scans.",
			"",
			"github.com/demicloud/net-scope",
		}},
		BodySize: ui.Size{W: 420, H: 150},
	}
	dlg.Right = []ui.DialogButton{{Label: "OK", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

// warmARP asks sensor svc to ping the scan target so its ARP cache fills; it
// needs a target (an IP or CIDR) in the scan bar.
func (w *window) warmARP(svc *Service) {
	target := strings.TrimSpace(w.target.Text)
	if target == "" {
		w.app.Toast("Enter a target IP or CIDR in the scan bar first.")
		return
	}
	if !svc.Send(scan.ServiceCmd{Cmd: "arp-ping", Target: target}) {
		w.app.Toast("Sensor is not running.")
		return
	}
	w.status = "pinging hosts to warm the ARP cache of " + svc.Label
}
