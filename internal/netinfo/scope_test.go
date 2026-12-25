package netinfo

import "testing"

func TestScopeOf(t *testing.T) {
	local := map[string]string{"192.0.2.10": "eth0"}
	for addr, want := range map[string]string{
		"0.0.0.0": "all interfaces", "::": "all interfaces", "127.0.0.1": "loopback",
		"::1": "loopback", "192.0.2.10": "eth0", "198.51.100.9": "", "": "",
	} {
		if got := scopeOf(addr, local); got != want {
			t.Errorf("scopeOf(%q) = %q, want %q", addr, got, want)
		}
	}
}
