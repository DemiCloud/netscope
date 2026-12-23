package guidg

import "testing"

func TestListenerRuns(t *testing.T) {
	tests := []struct {
		name   string
		state  listenerState
		text   string
		struck []string
	}{
		{"all on", listening(true), "Listening: mDNS \u00b7 SSDP \u00b7 WSD \u00b7 DHCP", nil},
		{"dhcp off", listening(false), "Listening: mDNS \u00b7 SSDP \u00b7 WSD \u00b7 DHCP", []string{"DHCP"}},
		{"none on", listenerState{}, "Not listening: mDNS \u00b7 SSDP \u00b7 WSD \u00b7 DHCP", []string{"mDNS", "SSDP", "WSD", "DHCP"}},
		{"message", listenerMsg("Listener starting"), "Listener starting", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.text(); got != tc.text {
				t.Errorf("text = %q, want %q", got, tc.text)
			}
			var struck []string
			for _, r := range tc.state.runs() {
				if r.Strike {
					struck = append(struck, r.Text)
				}
			}
			if len(struck) != len(tc.struck) {
				t.Fatalf("struck = %v, want %v", struck, tc.struck)
			}
			for i := range struck {
				if struck[i] != tc.struck[i] {
					t.Errorf("struck = %v, want %v", struck, tc.struck)
				}
			}
		})
	}
	if n := len(listenerMsg("x").runs()); n != 1 {
		t.Errorf("message runs = %d, want 1", n)
	}
}
