package guidg

// localDaemonLive reports whether closing would leave a daemon behind.
func (w *window) localDaemonLive() bool { return w.local.Running() && w.local.IsDaemon() }

// stopLocal reports whether closing the GUI ends the local sensor daemon: the
// close_sensor_on_exit setting, on by default so the app behaves like a
// traditional desktop program.
func (w *window) stopLocal() bool { return w.localDaemonLive() && w.cfg.CloseSensorOnExit }

// endLocal runs when the window has closed: it stops the local daemon where the
// setting says so (the only path on macOS, which has no close-request hook)
// and otherwise just detaches.
func (w *window) endLocal() {
	if w.stopLocal() {
		w.local.StopSensor()
		return
	}
	w.local.Shutdown()
}

// onCloseRequest runs under the UI lock when the user closes the window.
func (w *window) onCloseRequest() bool {
	if w.stopLocal() {
		w.local.StopSensor()
	}
	return true
}

// quit is Quit from the menu.
func (w *window) quit() {
	if w.onCloseRequest() {
		w.app.Quit()
	}
}
