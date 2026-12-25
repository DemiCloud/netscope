package scan

import (
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestHostRecordCarriesSegment(t *testing.T) {
	es := []netinfo.InterfaceEntry{
		{Name: "eth0.10", State: "up", Type: "ethernet", Addrs4: []string{"192.0.2.5/24"}},
		{Name: "eth1", State: "up", Type: "ethernet", Addrs4: []string{"198.51.100.5/24"}},
	}
	var h hostTable
	h.segment = cachedSegments(func() []netinfo.InterfaceEntry { return es }, time.Hour)
	now := time.Now()
	arp := func(ip, mac string) []HostRecord {
		return h.observe(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: ip, MAC: mac}}, now)
	}
	got := arp("192.0.2.9", "00:00:5e:00:53:01")
	if len(got) != 1 || got[0].Iface != "eth0.10" || got[0].Subnet != "192.0.2.0/24" || got[0].VLAN != 10 {
		t.Fatalf("on-link record = %+v", got)
	}
	if got := arp("192.0.2.9", "00:00:5e:00:53:01"); len(got) != 0 {
		t.Errorf("repeat reported a change: %+v", got)
	}
	if got := arp("203.0.113.9", "00:00:5e:00:53:02"); len(got) != 1 || got[0].Iface != "" {
		t.Errorf("off-link record has a segment: %+v", got)
	}
	// One device on two interfaces lists both.
	h.observe(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "198.51.100.9", MAC: "00:00:5e:00:53:01"}}, now)
	var ent HostRecord
	for _, r := range h.snapshot() {
		if r.MAC == "00:00:5e:00:53:01" {
			ent = r
		}
	}
	if len(ent.Ifaces) != 2 || ent.Iface != "eth0.10" {
		t.Errorf("multi-homed entity = iface %q ifaces %v addrs %v", ent.Iface, ent.Ifaces, ent.Addrs)
	}
}
