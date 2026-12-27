package guidg

import (
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/scan"
)

// restartChanged names the settings that differ between old and next and only
// take effect when the application restarts: the default target pre-fills the
// scan target once, and the broadcast listener and the proxy-mode seed are
// read at startup.
func restartChanged(old, next config.Config) []string {
	var out []string
	if old.Scan.DefaultTarget != next.Scan.DefaultTarget {
		out = append(out, "Default target")
	}
	if old.Scan.BroadcastListen != next.Scan.BroadcastListen {
		out = append(out, "Broadcast listen")
	}
	if old.Scan.SOCKSProxy != next.Scan.SOCKSProxy {
		out = append(out, "SOCKS5 proxy")
	}
	if old.Update.Check != next.Update.Check {
		out = append(out, "Check for updates")
	}
	return out
}

// settingsForm is the Options > Settings dialog body.
type settingsForm struct {
	w *window

	timeout, concurrency, ports, snmp, iface ui.Field
	bcast, target, socks, conf, settle       ui.Field
	ping, banner, netbios, allPorts          bool
	closeSensor, checkUpdates, notifyNew     bool
	preset                                   int
	err                                      string
	focused                                  bool
}

const settingsLabelW = 190

func (b *settingsForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	if !b.focused {
		c.App().Focus(&b.timeout)
		b.focused = true
	}
	b.ports.Disabled = b.allPorts
	pitch := c.RowHeight() + c.Px(8)
	lw := c.Px(settingsLabelW)
	fy := func(y int32) int32 { return y + (c.RowHeight()-c.LineHeight(13, false))/2 }
	y := r.Y
	for _, row := range []struct {
		label string
		f     *ui.Field
	}{
		{"Timeout (e.g. 1s)", &b.timeout},
		{"Concurrency", &b.concurrency},
		{"Ports (comma-separated)", &b.ports},
		{"SNMP community", &b.snmp},
		{"Interface", &b.iface},
		{"Broadcast listen (restart)", &b.bcast},
		{"Default target (restart)", &b.target},
		{"SOCKS5 proxy (restart)", &b.socks},
		{"Service min. confidence", &b.conf},
		{"Notify settle (seconds)", &b.settle},
	} {
		c.Text(row.label, r.X, fy(y), 13, false, th.Muted)
		row.f.Draw(c, r.X+lw, y, r.W-lw)
		y += pitch
	}
	c.Text("Throttle preset", r.X, fy(y), 13, false, th.Muted)
	my := y + c.RowHeight() // by value: y moves on before the click runs
	c.Button(presetLabels[b.preset]+" \u25bc", r.X+lw, y, 0, func() {
		openMenu(c, r.X+lw, my, presetLabels, func(i int) { b.preset = i })
	})
	y += pitch
	x := r.X
	x += c.Checkbox(x, y, b.ping, "Ping first", func() { b.ping = !b.ping }) + c.Px(16)
	x += c.Checkbox(x, y, b.banner, "Banner grab", func() { b.banner = !b.banner }) + c.Px(16)
	x += c.Checkbox(x, y, b.netbios, "NetBIOS", func() { b.netbios = !b.netbios }) + c.Px(16)
	c.Checkbox(x, y, b.allPorts, "All ports", func() { b.allPorts = !b.allPorts })
	y += pitch
	x = r.X
	x += c.Checkbox(x, y, b.closeSensor, "Close sensor on exit", func() { b.closeSensor = !b.closeSensor }) + c.Px(16)
	x += c.Checkbox(x, y, b.checkUpdates, "Check for updates", func() { b.checkUpdates = !b.checkUpdates }) + c.Px(16)
	c.Checkbox(x, y, b.notifyNew, "Notify on new device", func() { b.notifyNew = !b.notifyNew })
	y += pitch
	c.Text("Config file: "+configPathLabel(), r.X, y, 13, false, th.Muted)
	y += pitch
	if b.err != "" {
		c.Text(b.err, r.X, y, 13, false, th.Error)
	}
}

func (b *settingsForm) Event(ui.Event) bool { return false }

// form reads the dialog into a config.ScanForm.
func (b *settingsForm) form() config.ScanForm {
	return config.ScanForm{
		Timeout: b.timeout.Text, Concurrency: b.concurrency.Text, Ports: b.ports.Text,
		SNMPCommunity: b.snmp.Text, Interface: b.iface.Text, BroadcastListen: b.bcast.Text,
		DefaultTarget: b.target.Text, SOCKSProxy: b.socks.Text, ServiceMinConfidence: b.conf.Text,
		ThrottlePreset: presetValues[b.preset],
		PingFirst:      b.ping, BannerGrab: b.banner, NetBIOS: b.netbios, AllPorts: b.allPorts,
		CloseSensorOnExit: b.closeSensor,
		CheckUpdates:      b.checkUpdates, NotifyNewDevice: b.notifyNew, NotifySettle: b.settle.Text,
	}
}

func (b *settingsForm) load(f config.ScanForm) {
	b.timeout.Text, b.concurrency.Text, b.ports.Text = f.Timeout, f.Concurrency, f.Ports
	b.snmp.Text, b.iface.Text, b.bcast.Text = f.SNMPCommunity, f.Interface, f.BroadcastListen
	b.target.Text, b.socks.Text, b.conf.Text = f.DefaultTarget, f.SOCKSProxy, f.ServiceMinConfidence
	b.ping, b.banner, b.netbios, b.allPorts = f.PingFirst, f.BannerGrab, f.NetBIOS, f.AllPorts
	b.closeSensor = f.CloseSensorOnExit
	b.checkUpdates, b.notifyNew, b.settle.Text = f.CheckUpdates, f.NotifyNewDevice, f.NotifySettle
	b.preset = presetIndex(f.ThrottlePreset)
}

// validate returns the config with the form applied, or sets b.err.
func (b *settingsForm) validate() (config.Config, bool) {
	next, err := b.w.cfg.Apply(b.form())
	if err != nil {
		b.err = err.Error()
		return next, false
	}
	b.err = ""
	return next, true
}

// applySettings makes next the live configuration. Scan options are read from
// w.cfg when a scan starts; the throttle combo follows the preset.
func (w *window) applySettings(next config.Config) {
	old := w.cfg
	w.cfg = next
	w.preset.Selected = presetIndex(next.Scan.ThrottlePreset)
	if r := restartChanged(old, next); len(r) > 0 {
		w.app.Toast("Saved. Applies on restart: " + strings.Join(r, ", "))
		return
	}
	w.app.Toast("Settings saved")
}

func (w *window) openSettings() {
	b := &settingsForm{w: w}
	b.load(config.NewScanForm(w.cfg))
	dlg := &ui.Dialog{Title: "Settings", Body: b, BodySize: ui.Size{W: 560, H: 20 + 14*40}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Save", Default: true, Keep: true, Do: func() {
			next, ok := b.validate()
			if !ok {
				return
			}
			dlg.Close()
			w.saveSettings(next)
		}},
	}
	dlg.Open(w.app)
}

// configPathLabel is the file Settings will write, or a hint when none exists.
func configPathLabel() string {
	if p := config.ExistingPath(); p != "" {
		return p
	}
	return "none yet"
}

// saveSettings applies next and persists it: to the existing config file, or,
// when there is none, after asking where to put one.
func (w *window) saveSettings(next config.Config) {
	if p := config.ExistingPath(); p != "" {
		w.persist(next, p)
		return
	}
	body := &textBody{lines: []string{
		"No config file exists yet. Where should the settings be saved?",
		"",
		"Profile: " + config.ConfigPath(),
		"Beside the program: " + config.ExeLocalPath(),
	}}
	dlg := &ui.Dialog{Title: "Save Settings", Body: body, BodySize: ui.Size{W: 520, H: 130}}
	dlg.Left = []ui.DialogButton{{Label: "Cancel", Cancel: true}}
	dlg.Right = []ui.DialogButton{
		{Label: "Don't Save", Do: func() { w.applySettings(next) }},
		{Label: "Beside Program", Do: func() { w.persist(next, config.ExeLocalPath()) }},
		{Label: "Profile", Default: true, Do: func() { w.persist(next, config.ConfigPath()) }},
	}
	dlg.Open(w.app)
}

func (w *window) persist(next config.Config, path string) {
	if err := config.SaveTo(next, path); err != nil {
		w.app.Toast("Save failed: " + err.Error())
		return
	}
	w.applySettings(next)
}

// --- Options > Databases > Mac Vendors ---

// dbForm is the Mac Vendors dialog body. The OUI database shown and used for
// vendor lookups is this process's, so it always works on This Computer's
// sensor and data directory.
type dbForm struct {
	w      *window
	status string
	busy   bool
	err    string
}

func (b *dbForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	y := r.Y
	text := func(s string, col ui.RGBA) {
		for _, l := range c.Wrap(s, r.W, 13) {
			c.Text(l, r.X, y, 13, false, col)
			y += lh
		}
		y += c.Px(6)
	}
	text("Maps MAC address prefixes to manufacturer names; used for the Vendor columns.", th.Text)
	text(b.status, th.Text)
	text("Data directory: "+config.DataDir(), th.Muted)
	text("A downloaded copy (maclookup.app, about 7 MB) replaces the built-in data; delete oui.json to revert.", th.Muted)
	if b.busy {
		text("Downloading...", th.Muted)
	} else if b.err != "" {
		text(b.err, th.Error)
	}
}

func (b *dbForm) Event(ui.Event) bool { return false }

func (b *dbForm) refresh() { b.status = scan.OUIStatus(config.DataDir()) }

// download asks This Computer's sensor to fetch a fresh oui.json.
func (b *dbForm) download() {
	if b.busy {
		return
	}
	if !b.w.local.Send(scan.ServiceCmd{Cmd: "oui-update", DataDir: config.DataDir()}) {
		b.err = "The sensor service is not running."
		return
	}
	b.busy, b.err = true, ""
}

// onOUI handles the result of an oui-update from the local sensor. The service
// is a separate process and reloaded only its own copy, so reload this one.
func (w *window) onOUI(m *scan.ServiceMsg) {
	b := w.dbDlg
	if b == nil || !b.busy || (!m.OUIComplete && m.OUIErr == "") {
		return
	}
	if m.OUIErr != "" {
		b.busy, b.err = false, "Download failed: "+m.OUIErr
		return
	}
	go func() {
		scan.ReloadVendorDB(config.DataDir())
		w.app.Post(func() {
			b.busy = false
			b.refresh()
			w.app.Toast("MAC vendor database updated")
		})
	}()
}

func (w *window) openDatabases() {
	b := &dbForm{w: w}
	b.refresh()
	w.dbDlg = b
	dlg := &ui.Dialog{Title: "Databases: Mac Vendors", Body: b, BodySize: ui.Size{W: 520, H: 200}}
	dlg.Left = []ui.DialogButton{{Label: "Download updated database", Keep: true, Do: b.download}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true, Do: func() { w.dbDlg = nil }}}
	dlg.Open(w.app)
}
