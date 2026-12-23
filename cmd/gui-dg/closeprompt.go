package guidg

import (
	"runtime"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/config"
)

// Values of config.Config.CloseSensor.
const (
	closeKeep = "keep"
	closeStop = "stop"
)

// closeBody is the close prompt's text and "Don't ask again" checkbox.
type closeBody struct{ remember bool }

func (b *closeBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	y := r.Y
	for _, l := range []string{
		"The sensor service is running in the background.",
		"Keep it running so the next launch picks up where you left off,",
		"or stop it?",
	} {
		c.Text(l, r.X, y, 13, false, th.Text)
		y += c.LineHeight(13, false) + c.Px(4)
	}
	c.Checkbox(r.X, y+c.Px(12), b.remember, "Don't ask again", func() { b.remember = !b.remember })
}

func (b *closeBody) Event(ui.Event) bool { return false }

// localDaemonLive reports whether closing would leave a daemon behind.
func (w *window) localDaemonLive() bool { return w.local.Running() && w.local.IsDaemon() }

// closePolicy is the effective choice: "keep", "stop" or "" for ask. macOS has
// no close-request hook, so it never asks and stops the daemon unless the user
// chose to keep it.
func (w *window) closePolicy() string {
	switch w.cfg.CloseSensor {
	case closeKeep, closeStop:
		return w.cfg.CloseSensor
	}
	if runtime.GOOS == "darwin" {
		return closeStop
	}
	return ""
}

// endLocal runs when the window has closed: it stops the local daemon where the
// policy says so (the only path on macOS) and otherwise just detaches.
func (w *window) endLocal() {
	if w.localDaemonLive() && w.closePolicy() == closeStop {
		w.local.StopSensor()
		return
	}
	w.local.Shutdown()
}

// onCloseRequest runs under the UI lock when the user closes the window. It
// returns true to close at once and false after opening the prompt.
func (w *window) onCloseRequest() bool {
	if !w.localDaemonLive() {
		return true
	}
	switch w.closePolicy() {
	case closeKeep:
		return true
	case closeStop:
		w.local.StopSensor()
		return true
	}
	w.askClose()
	return false
}

// quit is Quit from the menu: it asks like closing the window does.
func (w *window) quit() {
	if w.onCloseRequest() {
		w.app.Quit()
	}
}

func (w *window) askClose() {
	body := &closeBody{}
	finish := func(choice string) {
		if body.remember {
			w.cfg.CloseSensor = choice
			if err := config.SaveTo(w.cfg, config.ConfigPath()); err != nil {
				w.app.Toast("Could not save the choice: " + err.Error())
			}
		}
		if choice == closeStop {
			w.local.StopSensor()
		}
		w.app.Quit()
	}
	dlg := &ui.Dialog{Title: "Close NetScope", Body: body, BodySize: ui.Size{W: 460, H: 110}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Stop Sensor", Danger: true, Do: func() { finish(closeStop) }},
		{Label: "Keep Running", Default: true, Do: func() { finish(closeKeep) }},
	}
	dlg.Open(w.app)
}
