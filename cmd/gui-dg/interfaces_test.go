package guidg

import (
	"testing"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func TestIfProps(t *testing.T) {
	e := netinfo.InterfaceEntry{
		Name: "eth0", Index: 2, Type: "ethernet", State: "up", MAC: "02:00:00:00:00:01",
		Addrs4: []string{"192.0.2.2/24", "192.0.2.3/24"}, MTU: 1500, Speed: 1000, Broadcast: true,
		DNSServers: []string{"192.0.2.1"},
	}
	got := map[string]string{}
	for _, p := range ifProps(e) {
		got[p[0]] = p[1]
	}
	want := map[string]string{
		"Interface": "eth0", "IPv4 [1]": "192.0.2.2/24", "IPv4 [2]": "192.0.2.3/24",
		"MTU": "1500 bytes", "Speed": "1 Gbps", "Broadcast": "yes", "DNS Server": "192.0.2.1",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["Multicast"]; ok {
		t.Error("empty flag listed")
	}
	if _, ok := got["Received (bytes)"]; ok {
		t.Error("counters listed without traffic")
	}
}

func TestFmtCount(t *testing.T) {
	for in, want := range map[uint64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := fmtCount(in); got != want {
			t.Errorf("fmtCount(%d) = %q", in, got)
		}
	}
}
