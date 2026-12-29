package guidg

import (
	"testing"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestDHCPLease(t *testing.T) {
	for secs, want := range map[uint32]string{0: "", 90: "1m30s", 600: "10m", 3600: "1h", 5400: "1h30m", 0xffffffff: "infinite"} {
		if got := dhcpLease(secs); got != want {
			t.Errorf("dhcpLease(%d) = %q, want %q", secs, got, want)
		}
	}
}

func TestDHCPTestNote(t *testing.T) {
	rows := []netinfo.DHCPEvent{{ServerIP: "192.0.2.1"}, {ServerIP: "192.0.2.1", Relay: "192.0.2.254"}}
	if n := dhcpTestNote(rows); n != "" {
		t.Errorf("one server: %q", n)
	}
	rows = append(rows, netinfo.DHCPEvent{ServerIP: "192.0.2.66"})
	if n := dhcpTestNote(rows); n != "2 servers answered" {
		t.Errorf("two servers: %q", n)
	}
}
