package scan

import (
	"testing"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestFlapTrackerCountsDownUpCycles(t *testing.T) {
	f := newFlapTracker()
	sample := func(state string) []netinfo.InterfaceEntry {
		return []netinfo.InterfaceEntry{
			{Name: "eth0", State: state, Type: "ethernet"},
			{Name: "lo", State: "up", Type: "loopback"},
		}
	}
	for _, s := range []string{"up", "up", "down", "down", "up", "down", "up"} {
		f.observe(sample(s))
	}
	if got := f.count("eth0"); got != 2 {
		t.Fatalf("eth0 flaps = %d, want 2", got)
	}
	if f.total() != 2 {
		t.Fatalf("total = %d, want 2", f.total())
	}
	if f.count("lo") != 0 {
		t.Fatal("loopback must not be counted")
	}
}

func TestFlapTrackerFirstSampleDownIsNotAFlap(t *testing.T) {
	f := newFlapTracker()
	f.observe([]netinfo.InterfaceEntry{{Name: "eth1", State: "down", Type: "ethernet"}})
	if f.count("eth1") != 0 {
		t.Fatal("a first sample must not count")
	}
	f.observe([]netinfo.InterfaceEntry{{Name: "eth1", State: "up", Type: "ethernet"}})
	if f.count("eth1") != 1 {
		t.Fatalf("down→up should count once, got %d", f.count("eth1"))
	}
}
