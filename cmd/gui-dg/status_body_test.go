package guidg

import "testing"

func TestStatusBodyRows(t *testing.T) {
	b := &statusBody{in: statusInfo{Name: "local", Running: true, Elevated: true}}
	rows := b.sensorRows()
	got := map[string]string{}
	for _, r := range rows {
		got[r.label] = r.value
	}
	if got["State"] != "running" || got["Privilege"] != "Elevated" {
		t.Errorf("rows = %v", got)
	}
	if _, ok := got["Hostname"]; ok {
		t.Error("empty values must be omitted")
	}
	if n := len(b.listenerRows()); n != len(listenerNames) {
		t.Errorf("listener rows = %d, want %d", n, len(listenerNames))
	}
	if b.size().H <= 0 {
		t.Error("size must be positive")
	}
}
