package guidg

import (
	"bytes"
	"image/png"
	"os"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
)

// emptyView is the root of the tray-only app: it never shows a window.
type emptyView struct{}

func (emptyView) Draw(*ui.Canvas, ui.Rect) {}
func (emptyView) Event(ui.Event) bool      { return false }

// trayMenu is the sensor icon's right-click menu.
func trayMenu(version string, launch, exit func()) []ui.MenuItem {
	return []ui.MenuItem{
		{Label: strings.TrimSpace("NetScope Sensor " + version), Disabled: true},
		{Separator: true},
		{Label: "Launch GUI", Do: launch},
		{Separator: true},
		{Label: "Exit", Do: exit},
	}
}

// RunTray shows a notification-area icon for a running sensor daemon and blocks
// until done is closed or the user chooses Exit (which calls exit). Its menu
// offers Launch GUI (starts a detached `net-scope gui`) and Exit. It reports
// false, with no icon shown, when the platform or session has no tray or no
// display: the caller keeps serving without one.
func RunTray(version string, done <-chan struct{}, exit func()) (shown bool) {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	launch := func() { _ = launchDaemon(exe, []string{"gui"}) }
	icon, _ := png.Decode(bytes.NewReader(iconPNG))
	app := ui.New(ui.Config{Title: "NetScope Sensor", Size: ui.Size{W: 200, H: 100}, Icon: icon, Root: emptyView{}, Hidden: true})
	app.Post(func() {
		shown = app.SetTray(&ui.Tray{
			Icon:    icon,
			Tooltip: strings.TrimSpace("NetScope sensor " + version),
			Menu: trayMenu(version, launch, func() {
				exit()
				app.Quit()
			}),
			OnClick: launch,
		})
		if !shown {
			app.Quit()
		}
	})
	go func() {
		<-done
		app.Quit()
	}()
	if err := app.Run(); err != nil {
		return false
	}
	return shown
}
