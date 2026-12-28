package scan

import (
	"net"
	"testing"
)

// A crashed probe must be counted and must not lose a host that answered ARP.
func TestSalvage(t *testing.T) {
	s := &Scanner{}
	ip := net.ParseIP("192.0.2.7")
	macs := map[string]net.HardwareAddr{ip.String(): {2, 0, 0, 0, 0, 7}}

	r := s.salvage("boom", Result{IP: ip, Partial: true}, macs)
	if !r.Alive || r.MAC == nil || r.Partial {
		t.Fatalf("host lost: %+v", r)
	}
	s.salvage("again", Result{IP: net.ParseIP("192.0.2.8")}, macs)
	if s.Stats.Panics != 2 || s.Stats.PanicMsg != "192.0.2.7: boom" {
		t.Fatalf("stats = %d %q", s.Stats.Panics, s.Stats.PanicMsg)
	}
}
