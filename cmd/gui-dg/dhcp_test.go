package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func TestDHCPCells(t *testing.T) {
	e := &netinfo.DHCPEvent{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), ClientMAC: "aa:bb:cc:dd:ee:ff",
		Hostname: "host", OfferedIP: "192.0.2.5", ServerIP: "192.0.2.1"}
	c := dhcpCells(e)
	if len(c) != 8 || c[0] != "03:04:05" || c[2] != e.ClientMAC || c[6] != "192.0.2.5" || c[7] != "192.0.2.1" {
		t.Fatalf("cells = %v", c)
	}
}
