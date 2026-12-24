package guidg

import "github.com/DemiCloud/DemiGlass/ui"

// themeChoices are the selectable colour schemes, in menu order.
var themeChoices = []struct{ key, label string }{
	{"system", "System"},
	{"light", "Light"},
	{"dark", "Dark"},
}

// setTheme applies a colour scheme; anything but "light" or "dark" follows the
// operating system.
func (w *window) setTheme(key string) {
	switch key {
	case "light":
		w.app.SetTheme(ui.LightTheme())
	case "dark":
		w.app.SetTheme(ui.DarkTheme())
	default:
		key = "system"
		w.app.FollowSystem(ui.DarkTheme(), ui.LightTheme())
	}
	w.theme = key
}

// themeItems is the Options > Theme submenu.
func (w *window) themeItems() []ui.MenuItem {
	items := make([]ui.MenuItem, 0, len(themeChoices))
	for _, t := range themeChoices {
		items = append(items, ui.MenuItem{
			Label:     t.label,
			Radio:     true,
			CheckedFn: func() bool { return w.theme == t.key },
			Do:        func() { w.setTheme(t.key) },
		})
	}
	return items
}
