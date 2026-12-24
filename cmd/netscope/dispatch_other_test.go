//go:build linux

package main

import "testing"

func TestGraphicalSession(t *testing.T) {
	cases := []struct {
		name                  string
		display, wayland, ssh string
		want                  bool
	}{
		{"none", "", "", "", false},
		{"x11", ":0", "", "", true},
		{"wayland", "", "wayland-0", "", true},
		{"ssh with forwarded display", ":10", "", "192.0.2.1 22 192.0.2.2 50000", false},
	}
	for _, c := range cases {
		t.Setenv("DISPLAY", c.display)
		t.Setenv("WAYLAND_DISPLAY", c.wayland)
		t.Setenv("SSH_CONNECTION", c.ssh)
		if got := graphicalSession(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
