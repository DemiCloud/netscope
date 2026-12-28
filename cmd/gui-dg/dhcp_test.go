package guidg

import (
	"slices"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

const dhcpTestMAC = "00:00:5e:00:53:01"

func dhcpAt(ms int, typ netinfo.DHCPMsgType, xid uint32) netinfo.DHCPEvent {
	return netinfo.DHCPEvent{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Add(time.Duration(ms) * time.Millisecond),
		Type: typ, XID: xid, ClientMAC: dhcpTestMAC}
}

// A client refused its old address by silence starts over under a new
// transaction ID: still one row, and no lease claimed without an ACK.
func TestDHCPExchange(t *testing.T) {
	var l dhcpLog
	old := dhcpAt(0, netinfo.DHCPRequest, 1)
	old.RequestedIP = "192.0.2.21"
	retry := dhcpAt(3000, netinfo.DHCPRequest, 2)
	retry.RequestedIP, retry.ServerIP, retry.Hostname = "192.0.2.26", "198.51.100.41", "host"
	l.add(old)
	l.add(dhcpAt(2000, netinfo.DHCPDiscover, 2))
	x, _ := l.add(retry)
	want := []string{"03:04:05", dhcpTestMAC, "host", "Requested address", "192.0.2.21 \u2192 192.0.2.26", "", "198.51.100.41"}
	if got := x.cells(); !slices.Equal(got, want) {
		t.Fatalf("cells = %q, want %q", got, want)
	}

	ack := dhcpAt(3100, netinfo.DHCPAck, 2)
	ack.OfferedIP = "192.0.2.26"
	if y, _ := l.add(ack); y != x || x.result() != "Leased" {
		t.Fatalf("result = %q", x.result())
	}
	if y, _ := l.add(dhcpAt(60000, netinfo.DHCPRelease, 3)); y == x || y.result() != "Released" {
		t.Fatalf("a later message joined the old exchange: %q", y.result())
	}
}

func TestDHCPRelayedCopy(t *testing.T) {
	var l dhcpLog
	if _, copied := l.add(dhcpAt(0, netinfo.DHCPDiscover, 1)); copied {
		t.Fatal("first message is a copy")
	}
	relayed := dhcpAt(2, netinfo.DHCPDiscover, 1)
	relayed.Relay = "192.0.2.1"
	x, copied := l.add(relayed)
	if !copied || len(x.events) != 2 || x.cells()[5] != "192.0.2.1" {
		t.Fatalf("copied = %v, cells = %q", copied, x.cells())
	}
	if _, copied := l.add(dhcpAt(4000, netinfo.DHCPDiscover, 1)); copied {
		t.Fatal("a retransmission is a copy")
	}
}
