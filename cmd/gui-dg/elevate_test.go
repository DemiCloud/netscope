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
	if !hasItem(w, "Elevate Sensor...") {
		t.Error("File menu lacks Elevate Sensor while standard")
	}
	if c := w.sensorCard(); c.action != "Elevate Sensor" || c.do == nil {
		t.Errorf("sensor card action = %q", c.action)
	}
	s.elevated = true
	if hasItem(w, "Elevate Sensor...") || w.sensorCard().action != "" {
		t.Error("Elevate offered while already elevated")
	}
	w.svc = &Service{}
	s.elevated = false
	if w.canElevate() {
		t.Error("Elevate offered for a remote sensor")
	}
}
