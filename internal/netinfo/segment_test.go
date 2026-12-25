package netinfo

import "testing"

func TestSegmentFor(t *testing.T) {
	es := []InterfaceEntry{
		{Name: "lo", State: "up", Type: "loopback", Addrs4: []string{"127.0.0.1/8"}},
		{Name: "eth0", State: "up", Type: "ethernet", Addrs4: []string{"192.0.2.5/24"}, Addrs6: []string{"2001:db8::5/64"}},
		{Name: "eth0.10", State: "up", Type: "ethernet", Addrs4: []string{"198.51.100.2/24"}},
		{Name: "eth1", State: "down", Type: "ethernet", Addrs4: []string{"203.0.113.2/24"}},
	}
	for _, c := range []struct {
		ip   string
		want Segment
		ok   bool
	}{
		{"192.0.2.77", Segment{"eth0", "192.0.2.0/24", 0}, true},
		{"198.51.100.9", Segment{"eth0.10", "198.51.100.0/24", 10}, true},
		{"2001:db8::9", Segment{"eth0", "2001:db8::/64", 0}, true},
		{"203.0.113.9", Segment{}, false}, // interface down
		{"10.9.9.9", Segment{}, false},
		{"junk", Segment{}, false},
	} {
		got, ok := SegmentFor(c.ip, es)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v %v, want %+v %v", c.ip, got, ok, c.want, c.ok)
		}
	}
}

func TestVLANFromName(t *testing.T) {
	for n, want := range map[string]int{"eth0.10": 10, "vlan20": 20, "eth0": 0, "br0.5000": 0, "en0.0": 0, "Ethernet.30": 30} {
		if got := VLANFromName(n); got != want {
			t.Errorf("%s: %d want %d", n, got, want)
		}
	}
}
