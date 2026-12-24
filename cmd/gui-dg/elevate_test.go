package guidg

import "testing"

func hasItem(w *window, label string) bool {
	for _, it := range w.fileItems() {
		if it.Label == label {
			return true
		}
	}
	return false
}

func TestElevateOfferedWhileStandard(t *testing.T) {
	s := &Service{}
	w := &window{local: s, svc: s}
	if !hasItem(w, "Elevate Sensor") {
		t.Error("File menu lacks Elevate Sensor while standard")
	}
	if c := w.sensorCard(); c.action != "Elevate Sensor" || c.do == nil {
		t.Errorf("sensor card action = %q", c.action)
	}
	s.elevated = true
	for _, it := range w.fileItems() {
		if it.Label == "Elevate Sensor" {
			t.Error("Elevate still offered while elevated")
		}
		if it.Label == "Sensor Elevated" && !(it.Disabled && it.Dot.A > 0) {
			t.Error("elevated item should be grayed with a status light")
		}
	}
	if w.sensorCard().action != "" {
		t.Error("Sensor card offers Elevate while already elevated")
	}
	w.svc = &Service{}
	s.elevated = false
	if hasItem(w, "Elevate Sensor") {
		t.Error("Elevate shown for a remote sensor")
	}
}
