package guidg

import (
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
)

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
	if c := w.sensorCard(); len(c.actions) != 1 || c.actions[0].label != "Elevate Sensor" || c.actions[0].do == nil {
		t.Errorf("sensor card actions = %+v", c.actions)
	}
	s.elevated = true
	for _, it := range w.fileItems() {
		if it.Label == "Elevate Sensor" && !(it.Checked && it.Disabled && it.Dot.A > 0) {
			t.Error("elevated item should be a grayed, green check")
		}
	}
	if len(w.sensorCard().actions) != 0 {
		t.Error("Sensor card offers Elevate while already elevated")
	}
	w.svc = &Service{}
	s.elevated = false
	if hasItem(w, "Elevate Sensor") {
		t.Error("Elevate shown for a remote sensor")
	}
}

func TestRelaunchMenuLocalOnly(t *testing.T) {
	find := func(w *window) (ui.MenuItem, bool) {
		for _, it := range w.fileItems() {
			if it.Label == "Relaunch Sensor" {
				return it, true
			}
		}
		return ui.MenuItem{}, false
	}
	s := &Service{}
	w := &window{local: s, svc: s}
	if it, ok := find(w); !ok || it.Disabled {
		t.Errorf("local sensor: Relaunch Sensor = %+v, found %v", it, ok)
	}
	w.svc = &Service{}
	if it, ok := find(w); !ok || !it.Disabled {
		t.Errorf("remote sensor: Relaunch Sensor must be present and disabled, got %+v, found %v", it, ok)
	}
}
