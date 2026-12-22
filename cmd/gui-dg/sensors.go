package guidg

import (
	"errors"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/config"
	"github.com/demicloud/net-scope/internal/sensor"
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
	if err := sensor.ValidateHost(s.SSH); err != nil {
		return err
	}
	_, err := sensor.Target{SSH: s.SSH, RemoteCommand: s.RemoteCommand, RemoteSocket: s.RemoteSocket}.Args()
	return err
}

// resetViews drops every sensor-derived table so another sensor's data never mixes in.
func (w *window) resetViews() {
	for _, g := range []*grid{w.mdns, w.ssdp, w.wsd, w.dhcp, w.network, w.svcs, w.issues, w.report} {
		g.reset(nil)
	}
	w.hosts, w.byIP = nil, map[string]int{}
	w.rebuildView()
	w.hostsTable.Refresh()
	w.scanning, w.ifLoading = false, false
	w.ifs, w.subnets = nil, nil
	w.listener = "Listener starting\u2026"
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
		next = w.newService(s.Name, newSSHTransport(s))
		next.Via = "SSH"
	}
	if next == old {
		return
	}
	w.svc = next
	w.scanID++ // late results of the old sensor never match
	w.resetViews()
	w.autoTarget = true
	w.target.Text = ""
	w.status = "connecting to " + next.Label + "..."
	if old != w.local {
		old.Shutdown()
	}
	if next != w.local {
		if err := next.Start(); err != nil {
			w.status = "sensor start failed: " + err.Error()
		}
	} else {
		w.requestInterfaces()
	}
	w.menu.Menus = w.menus()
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
	case err != nil:
		w.status = "sensor offline: " + err.Error()
	default:
		w.status = "sensor offline"
	}
	if s.Transport == nil {
		return // This Computer: no automatic respawn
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
		items = append(items, ui.MenuItem{Label: s.Name + " (SSH)", Radio: true, Checked: w.svc != w.local && w.svc.Label == s.Name,
			Do: func() { w.selectSensor(i) }})
		edit = append(edit, ui.MenuItem{Label: s.Name, Do: func() { w.openSensorForm(i) }})
		remove = append(remove, ui.MenuItem{Label: s.Name, Do: func() { w.removeSensor(i) }})
	}
	items = append(items, ui.MenuItem{Separator: true}, ui.MenuItem{Label: "Add Sensor...", Do: func() { w.openSensorForm(-1) }})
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
	err                        string
	focused                    bool
}

func (b *sensorForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.Focus(&b.name)
		b.focused = true
	}
	y := r.Y
	for _, f := range []struct {
		label string
		f     *ui.Field
	}{
		{"Name", &b.name},
		{"SSH destination (user@host or ssh://user@host:port)", &b.ssh},
		{"Remote command (default net-scope)", &b.command},
		{"Remote socket (default: the daemon's)", &b.socket},
	} {
		c.Text(f.label, r.X, y, 13, false, th.Muted)
		y += lh + c.Px(2)
		c.Field(f.f, r.X, y, r.W)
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
	if err := validateSensor(b.w.cfg.Sensors, b.idx, s); err != nil {
		b.err = err.Error()
		return false
	}
	w := b.w
	list := append([]config.SensorConfig(nil), w.cfg.Sensors...)
	if b.idx < 0 {
		list = append(list, s)
	} else {
		list[b.idx] = s
	}
	w.cfg.Sensors = list
	if err := w.saveSensors(); err != nil {
		w.app.Toast("Save failed: " + err.Error())
	}
	w.menu.Menus = w.menus()
	return true
}

func (w *window) openSensorForm(idx int) {
	b := &sensorForm{w: w, idx: idx}
	title := "Add Sensor"
	if idx >= 0 && idx < len(w.cfg.Sensors) {
		s := w.cfg.Sensors[idx]
		b.name.Text, b.ssh.Text, b.command.Text, b.socket.Text = s.Name, s.SSH, s.RemoteCommand, s.RemoteSocket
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
