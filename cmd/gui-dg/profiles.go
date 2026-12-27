package guidg

import (
	"fmt"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/config"
)

// --- Scan > Profile ---

// profileMenu lists the effective profiles as a radio group, with None first.
func (w *window) profileMenu() []ui.MenuItem {
	items := []ui.MenuItem{{Label: "None", Radio: true, Checked: w.activeProfile == "", Do: func() { w.selectProfile("") }}}
	for _, p := range w.cfg.EffectiveProfiles() {
		name := p.Name
		items = append(items, ui.MenuItem{Label: name, Radio: true, Checked: strings.EqualFold(w.activeProfile, name),
			Do: func() { w.selectProfile(name) }})
	}
	return append(items, ui.MenuItem{Separator: true}, ui.MenuItem{Label: "Manage Profiles", Do: w.openProfiles})
}

// activeProfileValue returns the selected profile, if it still exists.
func (w *window) activeProfileValue() (config.Profile, bool) {
	if w.activeProfile == "" {
		return config.Profile{}, false
	}
	return w.cfg.FindProfile(w.activeProfile)
}

// selectProfile makes name the active profile ("" for none). The toolbar's
// throttle preset and Proxy Mode follow it; the other settings apply when a
// scan starts, so the saved Settings are never overwritten by a profile.
func (w *window) selectProfile(name string) {
	w.activeProfile = ""
	if name != "" {
		p, ok := w.cfg.FindProfile(name)
		if !ok {
			return
		}
		w.activeProfile = p.Name
		w.preset.Selected = presetIndex(p.ThrottlePreset)
		if w.proxyOn != p.UseProxy {
			w.toggleProxy()
		}
		w.status = "profile: " + p.Name
	}
	if w.menu.Menus != nil {
		w.menu.Menus = w.menus()
	}
}

// profileScanConfig returns cfg with the active profile applied, and whether
// scanning is allowed (a passive-only profile refuses it).
func (w *window) profileScanConfig(cfg config.Config) (config.Config, bool) {
	p, ok := w.activeProfileValue()
	if !ok {
		return cfg, true
	}
	if p.PassiveOnly {
		return cfg, false
	}
	return cfg.ApplyProfile(p), true
}

// saveProfiles validates and persists list as the configured profiles.
func (w *window) saveProfiles(list []config.Profile) error {
	if err := config.ValidateProfiles(list); err != nil {
		return err
	}
	next := w.cfg
	next.Profiles = list
	path := config.ExistingPath()
	if path == "" {
		path = config.ConfigPath()
	}
	if err := config.SaveTo(next, path); err != nil {
		return err
	}
	w.cfg = next
	if w.activeProfile != "" {
		if p, ok := w.cfg.FindProfile(w.activeProfile); ok {
			w.activeProfile = p.Name
		} else {
			w.activeProfile = ""
		}
	}
	w.menu.Menus = w.menus()
	return nil
}

// --- Options > Manage Profiles ---

// profilesBody is the Manage Profiles dialog body: the list of profiles.
type profilesBody struct {
	w    *window
	list ui.List
	err  string
}

func (b *profilesBody) Draw(c *ui.Canvas, r ui.Rect) {
	h := r.H
	if b.err != "" {
		h -= c.RowHeight()
		c.Text(b.err, r.X, r.Y+h+c.Px(4), 13, false, c.Theme().Error)
	}
	b.list.Draw(c, ui.Rect{X: r.X, Y: r.Y, W: r.W, H: h})
}

func (b *profilesBody) Event(e ui.Event) bool { return b.list.Event(e) }

func profileLabel(p config.Profile) string {
	s := p.Name
	if p.PassiveOnly {
		s += " (passive only)"
	}
	return s
}

func (b *profilesBody) refresh() {
	list := b.w.cfg.EffectiveProfiles()
	b.list.Items = b.list.Items[:0]
	for _, p := range list {
		b.list.Items = append(b.list.Items, profileLabel(p))
	}
	if b.list.Selected >= len(list) {
		b.list.Selected = len(list) - 1
	}
}

// editable returns the profiles as they will be saved: the configured ones,
// or a copy of the built-ins on the first change.
func (b *profilesBody) editable() []config.Profile {
	return append([]config.Profile(nil), b.w.cfg.EffectiveProfiles()...)
}

func (b *profilesBody) commit(list []config.Profile) bool {
	if err := b.w.saveProfiles(list); err != nil {
		b.err = err.Error()
		return false
	}
	b.err = ""
	b.refresh()
	return true
}

func (b *profilesBody) remove() {
	i := b.list.Selected
	list := b.editable()
	if i < 0 || i >= len(list) {
		return
	}
	name := list[i].Name
	b.w.app.ConfirmDanger("Delete profile", fmt.Sprintf("Delete the profile %q?", name), "Delete", func() {
		b.commit(append(list[:i:i], list[i+1:]...))
	})
}

func (w *window) openProfiles() {
	b := &profilesBody{w: w}
	b.list.Selected = -1
	b.refresh()
	b.list.OnActivate = func(i int) { w.openProfileForm(b, i) }
	dlg := &ui.Dialog{Title: "Manage Profiles", Body: b, BodySize: ui.Size{W: 420, H: 260}}
	dlg.Left = []ui.DialogButton{
		{Label: "Add...", Keep: true, Do: func() { w.openProfileForm(b, -1) }},
		{Label: "Edit...", Keep: true, Do: func() { w.openProfileForm(b, b.list.Selected) }},
		{Label: "Delete", Keep: true, Danger: true, Do: b.remove},
	}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

// --- Add / Edit Profile ---

// profileForm is the Add/Edit Profile dialog body.
type profileForm struct {
	name, timeout, concurrency, ports, snmp, bcast  ui.Field
	allPorts, ping, banner, netbios, proxy, passive bool
	preset                                          int
	err                                             string
	focused                                         bool
}

func (b *profileForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	if !b.focused {
		c.App().Focus(&b.name)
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
		{"Name", &b.name},
		{"Timeout (e.g. 1s)", &b.timeout},
		{"Concurrency", &b.concurrency},
		{"Ports (comma-separated)", &b.ports},
		{"SNMP community (blank: off)", &b.snmp},
		{"Broadcast listen (0s: off)", &b.bcast},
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
	x += c.Checkbox(x, y, b.proxy, "Proxy Mode", func() { b.proxy = !b.proxy }) + c.Px(16)
	c.Checkbox(x, y, b.passive, "Passive only (no scans)", func() { b.passive = !b.passive })
	y += pitch
	if b.err != "" {
		c.Text(b.err, r.X, y, 13, false, th.Error)
	}
}

func (b *profileForm) Event(ui.Event) bool { return false }

func (b *profileForm) form() config.ProfileForm {
	return config.ProfileForm{
		Name: b.name.Text, Timeout: b.timeout.Text, Concurrency: b.concurrency.Text, Ports: b.ports.Text,
		BroadcastListen: b.bcast.Text, SNMPCommunity: b.snmp.Text, ThrottlePreset: presetValues[b.preset],
		AllPorts: b.allPorts, PingFirst: b.ping, BannerGrab: b.banner, NetBIOS: b.netbios,
		UseProxy: b.proxy, PassiveOnly: b.passive,
	}
}

func (b *profileForm) load(f config.ProfileForm) {
	b.name.Text, b.timeout.Text, b.concurrency.Text, b.ports.Text = f.Name, f.Timeout, f.Concurrency, f.Ports
	b.snmp.Text, b.bcast.Text = f.SNMPCommunity, f.BroadcastListen
	b.allPorts, b.ping, b.banner, b.netbios, b.proxy, b.passive = f.AllPorts, f.PingFirst, f.BannerGrab, f.NetBIOS, f.UseProxy, f.PassiveOnly
	b.preset = presetIndex(f.ThrottlePreset)
}

// openProfileForm edits profile idx of the manager, or adds one when idx < 0.
// A new profile starts from the current Settings.
func (w *window) openProfileForm(m *profilesBody, idx int) {
	list := m.editable()
	if idx >= len(list) {
		return
	}
	b := &profileForm{}
	title := "Edit Profile"
	if idx >= 0 {
		b.load(config.NewProfileForm(list[idx]))
	} else {
		title = "Add Profile"
		f := config.NewScanForm(w.cfg)
		b.load(config.ProfileForm{
			Timeout: f.Timeout, Concurrency: f.Concurrency, Ports: f.Ports, BroadcastListen: f.BroadcastListen,
			SNMPCommunity: f.SNMPCommunity, ThrottlePreset: f.ThrottlePreset, AllPorts: f.AllPorts,
			PingFirst: f.PingFirst, BannerGrab: f.BannerGrab, NetBIOS: f.NetBIOS,
		})
	}
	dlg := &ui.Dialog{Title: title, Body: b, BodySize: ui.Size{W: 500, H: 20 + 9*40}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Save", Default: true, Keep: true, Do: func() {
			p, err := b.form().Parse()
			if err != nil {
				b.err = err.Error()
				return
			}
			if idx < 0 {
				list = append(list, p)
			} else {
				list[idx] = p
			}
			if err := config.ValidateProfiles(list); err != nil {
				b.err = err.Error()
				return
			}
			if !m.commit(list) {
				b.err = m.err
				return
			}
			dlg.Close()
		}},
	}
	dlg.Open(w.app)
}
