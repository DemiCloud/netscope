package guidg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/sensor"
)

// reconnectDelay is the wait before reconnect attempt n (0-based): 2s doubling to 30s.
func reconnectDelay(n int) time.Duration {
	d := 2 * time.Second
	for i := 0; i < n && d < 30*time.Second; i++ {
		d *= 2
	}
	return min(d, 30*time.Second)
}

// validateSensor checks a saved-sensor form; names must be unique except for
// the entry being edited (idx, or -1 when adding).
func validateSensor(list []config.SensorConfig, idx int, s config.SensorConfig) error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("name is required")
	}
	if strings.EqualFold(s.Name, "This Computer") {
		return errors.New("name is reserved")
	}
	for i, o := range list {
		if i != idx && strings.EqualFold(o.Name, s.Name) {
			return errors.New("name already in use")
		}
	}
	if (s.SSH == "") == (s.TLS == "") {
		return errors.New("set exactly one of SSH destination and TLS address")
	}
	if s.TLS != "" {
		return validateTLSEndpoint(sensor.Endpoint{Addr: s.TLS, Pin: s.Pin, Socks: s.Socks})
	}
	if err := sensor.ValidateHost(s.SSH); err != nil {
		return err
	}
	_, err := sensor.Target{SSH: s.SSH, RemoteCommand: s.RemoteCommand, RemoteSocket: s.RemoteSocket}.Args()
	return err
}

// resetViews drops every sensor-derived table so another sensor's data never mixes in.
func (w *window) resetViews() {
	for _, g := range []*grid{w.mdns, w.ssdp, w.wsd, w.dhcp, w.neighbors, w.ndp, w.network, w.svcs, w.issues, w.report, w.hostDB} {
		g.reset(nil)
	}
	w.hosts, w.byIP = nil, map[string]int{}
	w.reg.reset()
	w.dhcpLog = dhcpLog{}
	w.tl.reset()
	w.changeLog().reset()
	w.lastDone, w.haveLast, w.scansDone = nil, false, 0
	w.hostsTable.Refresh()
	w.scanning, w.ifLoading = false, false
	w.ifs, w.ifsNew, w.subnets, w.autoSubnet = nil, nil, nil, ""
	w.listener = listenerMsg("Listener starting\u2026")
	w.retry = 0
}

// selectSensor makes the saved sensor idx (or This Computer when idx < 0) active.
func (w *window) selectSensor(idx int) {
	old := w.svc
	var next *Service
	if idx < 0 {
		next = w.local
	} else {
		s := w.cfg.Sensors[idx]
		if s.TLS != "" {
			next = w.newService(s.Name, newTLSTransport(s))
			next.Via = "TLS"
		} else {
			next = w.newService(s.Name, newSSHTransport(s))
			next.Via = "SSH"
		}
	}
	if next == old {
		return
	}
	w.svc = next
	w.scanID++ // late results of the old sensor never match
	w.resetViews()
	w.autoTarget = true
	w.target.Set("")
	w.status = "connecting to " + next.Label + "..."
	if old != w.local {
		old.Shutdown()
	}
	if next != w.local {
		w.refreshHostIfs()
		if err := next.Start(); err != nil {
			w.status = "sensor start failed: " + err.Error()
		}
	} else {
		w.requestInterfaces()
	}
	w.menu.Menus = w.menus()
}

// sensorIndex is the position of the saved sensor called name, or -1.
func sensorIndex(list []config.SensorConfig, name string) int {
	return slices.IndexFunc(list, func(s config.SensorConfig) bool { return s.Name == name })
}

// restoreSensor reconnects to the sensor in use when the GUI last closed, if
// it is still saved. A target given on the command line is kept.
func (w *window) restoreSensor(name, target string) {
	i := sensorIndex(w.cfg.Sensors, name)
	if i < 0 {
		return
	}
	w.selectSensor(i)
	if target != "" {
		w.target.Set(target)
		w.autoTarget = false
	}
}

// onDown handles a drop of the active sensor's connection.
func (w *window) onDown(s *Service, err error) {
	w.scanning = false
	w.ifLoading = false
	var de *DetachedError
	switch {
	case errors.As(err, &de):
		w.status = "sensor detached: " + de.Reason
		return
	case errors.Is(err, sensor.ErrRefused):
		// Retrying cannot help and trips the sensor's failure limit.
		w.status = "sensor does not trust this computer"
		w.explainRefusal(s.Label)
		return
	case err != nil:
		w.status = "sensor offline: " + err.Error()
	default:
		w.status = "sensor offline"
	}
	if s.Transport == nil {
		return // no way to reconnect
	}
	d := reconnectDelay(w.retry)
	w.retry++
	w.status += " (reconnecting in " + d.Round(time.Second).String() + ")"
	time.AfterFunc(d, func() {
		w.app.Post(func() {
			if s != w.svc || s.Running() {
				return
			}
			if err := s.Start(); err != nil {
				w.onDown(s, err)
			}
		})
	})
}

// sensorPickerMenu lists This Computer and the saved sensors, then the editors.
func (w *window) sensorPickerMenu() []ui.MenuItem {
	items := []ui.MenuItem{{Label: "This Computer", Radio: true, Checked: w.svc == w.local, Do: func() { w.selectSensor(-1) }}}
	var edit, remove []ui.MenuItem
	for i, s := range w.cfg.Sensors {
		i, s := i, s
		via := "SSH"
		if s.TLS != "" {
			via = "TLS"
		}
		items = append(items, ui.MenuItem{Label: s.Name + " (" + via + ")", Radio: true, Checked: w.svc != w.local && w.svc.Label == s.Name,
			Do: func() { w.selectSensor(i) }})
		edit = append(edit, ui.MenuItem{Label: s.Name, Do: func() { w.openSensorForm(i) }})
		remove = append(remove, ui.MenuItem{Label: s.Name, Do: func() { w.removeSensor(i) }})
	}
	items = append(items, ui.MenuItem{Separator: true},
		ui.MenuItem{Label: "Add Sensor...", Do: w.openAddForm},
		ui.MenuItem{Label: "Add SSH Sensor...", Do: func() { w.openSensorForm(-1) }},
		ui.MenuItem{Label: "Pair with One-Time String...", Do: w.openPairForm},
		ui.MenuItem{Label: "Copy Client Fingerprint", Do: w.copyClientFingerprint})
	if len(edit) > 0 {
		items = append(items, ui.MenuItem{Label: "Edit Sensor", Sub: edit}, ui.MenuItem{Label: "Remove Sensor", Sub: remove})
	}
	return items
}

func (w *window) saveSensors() error {
	return config.SaveTo(w.cfg, config.ConfigPath())
}

func (w *window) removeSensor(i int) {
	if i < 0 || i >= len(w.cfg.Sensors) {
		return
	}
	name := w.cfg.Sensors[i].Name
	w.app.ConfirmDanger("Remove sensor", "Remove the saved sensor \""+name+"\"?", "Remove", func() { w.doRemoveSensor(i, name) })
}

// doRemoveSensor deletes the saved sensor i (called name) once confirmed.
func (w *window) doRemoveSensor(i int, name string) {
	if i >= len(w.cfg.Sensors) || w.cfg.Sensors[i].Name != name {
		return
	}
	if w.svc != w.local && w.svc.Label == name {
		w.selectSensor(-1)
	}
	w.cfg.Sensors = append(w.cfg.Sensors[:i:i], w.cfg.Sensors[i+1:]...)
	if err := w.saveSensors(); err != nil {
		w.app.Toast("Save failed: " + err.Error())
	}
	w.menu.Menus = w.menus()
}

// sensorForm is the Add/Edit Sensor dialog body.
type sensorForm struct {
	w                          *window
	idx                        int
	name, ssh, command, socket ui.Field
	tls, pin, socks            ui.Field
	isTLS                      bool
	mine                       string // this computer's fingerprint, shown when adding by address
	err                        string
	focused                    bool
}

func (b *sensorForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		if b.isTLS {
			c.App().Focus(&b.tls)
		} else {
			c.App().Focus(&b.name)
		}
		b.focused = true
	}
	y := r.Y
	if b.mine != "" {
		c.Text("This computer's fingerprint (the sensor's config must list it):", r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		c.Text(b.mine, r.X, y, 13, false, th.Text)
		y += lh + c.Px(10)
	}
	type row struct {
		label string
		f     *ui.Field
	}
	rows := []row{
		{"Name", &b.name},
		{"SSH destination (user@host or ssh://user@host:port)", &b.ssh},
		{"Remote command (default netscope)", &b.command},
		{"Remote socket (default: the daemon's)", &b.socket},
	}
	if b.isTLS {
		rows = []row{
			{"Address (IP or host, port " + sensor.DefaultPort + " if none)", &b.tls},
			{"Sensor fingerprint (leave empty to check it on first connect)", &b.pin},
			{"Name (optional)", &b.name},
			{"SOCKS5 proxy (optional host:port)", &b.socks},
		}
	}
	for _, f := range rows {
		c.Text(f.label, r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		f.f.Draw(c, r.X, y, r.W)
		y += c.Px(40)
	}
	if b.err != "" {
		c.Text(b.err, r.X, y, 13, false, th.Error)
	}
}
func (b *sensorForm) Event(ui.Event) bool { return false }

func (b *sensorForm) save() bool {
	s := config.SensorConfig{
		Name: strings.TrimSpace(b.name.Text), SSH: strings.TrimSpace(b.ssh.Text),
		RemoteCommand: strings.TrimSpace(b.command.Text), RemoteSocket: strings.TrimSpace(b.socket.Text),
	}
	if b.isTLS {
		s = tlsSensor(b.name.Text, b.tls.Text, b.pin.Text, b.socks.Text)
	}
	if b.isTLS && s.Pin == "" {
		return b.trustOnFirstUse(s)
	}
	if err := validateSensor(b.w.cfg.Sensors, b.idx, s); err != nil {
		b.err = err.Error()
		return false
	}
	b.store(s)
	return true
}

// trustOnFirstUse connects to the sensor, shows the fingerprint it presents
// and saves the sensor with that pin once the user confirms it.
func (b *sensorForm) trustOnFirstUse(s config.SensorConfig) bool {
	w := b.w
	probe := s
	probe.Pin = strings.Repeat("0", 32) // only the address and proxy are checked here
	if err := validateSensor(w.cfg.Sensors, b.idx, probe); err != nil {
		b.err = err.Error()
		return false
	}
	path, err := clientKeyPath()
	if err != nil {
		b.err = err.Error()
		return false
	}
	key, err := sensor.LoadOrCreateKey(path)
	if err != nil {
		b.err = err.Error()
		return false
	}
	w.app.Toast("Contacting " + s.TLS + "...")
	go func() {
		pin, err := sensor.ProbePin(context.Background(), s.TLS, s.Socks, key)
		w.app.Post(func() {
			if err != nil {
				w.app.Toast("Could not reach the sensor: " + err.Error())
				return
			}
			s.Pin = pin
			w.app.Confirm("Trust this sensor?", "The sensor at "+s.TLS+" presents the fingerprint\n\n"+
				sensor.FormatPin(pin)+"\n\nCompare it with `netscope sensor fingerprint` on the sensor. "+
				"Trust it only if they match.", "Trust", func() {
				b.store(s)
			})
		})
	}()
	return true
}

// tlsSensor builds a saved sensor from typed fields: the port and the name
// may be left out.
func tlsSensor(name, addr, pin, socks string) config.SensorConfig {
	s := config.SensorConfig{Name: strings.TrimSpace(name), TLS: sensor.WithDefaultPort(addr),
		Pin: sensor.NormalizePin(pin), Socks: strings.TrimSpace(socks)}
	if s.Name == "" {
		s.Name, _, _ = net.SplitHostPort(s.TLS)
	}
	return s
}

// store saves s as a new sensor or over the one being edited, and connects to
// it when it is new or in use.
func (b *sensorForm) store(s config.SensorConfig) {
	w := b.w
	list := append([]config.SensorConfig(nil), w.cfg.Sensors...)
	i, connect := b.idx, true
	if i < 0 {
		i, list = len(list), append(list, s)
	} else {
		connect = w.svc != w.local && w.svc.Label == list[i].Name
		list[i] = s
	}
	w.cfg.Sensors = list
	if err := w.saveSensors(); err != nil {
		w.app.Toast("Save failed: " + err.Error())
	}
	w.menu.Menus = w.menus()
	if connect {
		w.selectSensor(i)
	}
}

// openAddForm adds a sensor reached by address and fingerprint.
func (w *window) openAddForm() {
	pin, err := clientFingerprint()
	if err != nil {
		w.app.Toast("Client fingerprint: " + err.Error())
		return
	}
	b := &sensorForm{w: w, idx: -1, isTLS: true, mine: pin}
	dlg := &ui.Dialog{Title: "Add Sensor", Body: b, BodySize: ui.Size{W: 520, H: 320}}
	dlg.Left = []ui.DialogButton{{Label: "Copy My Fingerprint", Keep: true, Do: w.copyClientFingerprint}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Connect", Default: true, Keep: true, Do: func() {
			if b.save() {
				dlg.Close()
			}
		}},
	}
	dlg.Open(w.app)
}

// authorizedClient is the sensor config entry that trusts a client.
func authorizedClient(name, pin string) string {
	return fmt.Sprintf("[[authorized_clients]]\nname = %q\nfingerprint = %q\n", name, pin)
}

// explainRefusal says how to make the sensor trust this computer.
func (w *window) explainRefusal(label string) {
	pin, err := clientFingerprint()
	if err != nil {
		w.app.Toast("Client fingerprint: " + err.Error())
		return
	}
	name, _ := os.Hostname()
	entry := authorizedClient(name, pin)
	w.app.Confirm("Sensor does not trust this computer",
		label+" refused the connection. Add this to the sensor's config file, restart the sensor, "+
			"then select it again from the sensor menu:\n\n"+entry,
		"Copy", func() { w.app.SetClipboard(entry) })
}

func (w *window) openSensorForm(idx int) {
	b := &sensorForm{w: w, idx: idx}
	title := "Add Sensor"
	if idx >= 0 && idx < len(w.cfg.Sensors) {
		s := w.cfg.Sensors[idx]
		b.name.Text, b.ssh.Text, b.command.Text, b.socket.Text = s.Name, s.SSH, s.RemoteCommand, s.RemoteSocket
		b.isTLS = s.TLS != ""
		b.tls.Text, b.pin.Text, b.socks.Text = s.TLS, s.Pin, s.Socks
		title = "Edit Sensor"
	} else {
		b.idx = -1
	}
	dlg := &ui.Dialog{Title: title, Body: b, BodySize: ui.Size{W: 460, H: 230}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Save", Default: true, Keep: true, Do: func() {
			if b.save() {
				dlg.Close()
			}
		}},
	}
	dlg.Open(w.app)
}

// pairForm is the Pair TLS Sensor dialog body: the one-time netscope:// string
// printed by `netscope sensor pair` on the sensor.
type pairForm struct {
	w                *window
	name, uri, socks ui.Field
	err              string
	focused          bool
}

func (b *pairForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.App().Focus(&b.name)
		b.focused = true
	}
	y := r.Y
	for _, f := range []struct {
		label string
		f     *ui.Field
	}{
		{"Name", &b.name},
		{"Pairing string (netscope://... from `netscope sensor pair`)", &b.uri},
		{"SOCKS5 proxy (optional host:port)", &b.socks},
	} {
		c.Text(f.label, r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		f.f.Draw(c, r.X, y, r.W)
		y += c.Px(40)
	}
	if b.err != "" {
		c.Text(b.err, r.X, y, 13, false, th.Error)
	}
}
func (b *pairForm) Event(ui.Event) bool { return false }

// pair validates the form and pairs in the background. The sensor is saved
// only after the sensor accepted the token.
func (b *pairForm) pair() bool {
	w := b.w
	name := strings.TrimSpace(b.name.Text)
	socks := strings.TrimSpace(b.socks.Text)
	u, err := sensor.ParsePairingURI(b.uri.Text)
	if err != nil {
		b.err = err.Error()
		return false
	}
	s := config.SensorConfig{Name: name, TLS: u.Addr, Pin: u.Pin, Socks: socks}
	if err := validateSensor(w.cfg.Sensors, -1, s); err != nil {
		b.err = err.Error()
		return false
	}
	path, err := clientKeyPath()
	if err != nil {
		b.err = err.Error()
		return false
	}
	key, err := sensor.LoadOrCreateKey(path)
	if err != nil {
		b.err = err.Error()
		return false
	}
	w.app.Toast("Pairing with " + u.Addr + "...")
	go func() {
		err := sensor.Pair(context.Background(), u, key, name, socks)
		w.app.Post(func() {
			if err != nil {
				w.app.Toast("Pairing failed: " + err.Error())
				return
			}
			w.cfg.Sensors = append(append([]config.SensorConfig(nil), w.cfg.Sensors...), s)
			if err := w.saveSensors(); err != nil {
				w.app.Toast("Save failed: " + err.Error())
			}
			w.menu.Menus = w.menus()
			w.selectSensor(len(w.cfg.Sensors) - 1)
		})
	}()
	return true
}

func (w *window) openPairForm() {
	b := &pairForm{w: w}
	dlg := &ui.Dialog{Title: "Pair TLS Sensor", Body: b, BodySize: ui.Size{W: 520, H: 200}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Pair", Default: true, Keep: true, Do: func() {
			if b.pair() {
				dlg.Close()
			}
		}},
	}
	dlg.Open(w.app)
}

// clientFingerprint is this GUI's TLS client pin, creating the key on first use.
func clientFingerprint() (string, error) {
	path, err := clientKeyPath()
	if err != nil {
		return "", err
	}
	key, err := sensor.LoadOrCreateKey(path)
	if err != nil {
		return "", err
	}
	pin, err := sensor.SPKIPin(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return sensor.FormatPin(pin), nil
}

// copyClientFingerprint puts this GUI's TLS client pin on the clipboard, for a
// sensor's authorized_clients list.
func (w *window) copyClientFingerprint() {
	pin, err := clientFingerprint()
	if err != nil {
		w.app.Toast("Client fingerprint: " + err.Error())
		return
	}
	w.app.SetClipboard(pin)
	w.app.Toast("Client fingerprint copied")
}
