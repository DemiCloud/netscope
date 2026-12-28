package netinfo

import (
	"testing"
	"time"
)

func TestDHCPDedup(t *testing.T) {
	var d dhcpDedup
	now := time.Now()
	ev := DHCPEvent{Time: now, Type: DHCPDiscover, XID: 1, ClientMAC: "00:00:5e:00:53:01"}
	if !d.first(ev) {
		t.Fatal("first copy dropped")
	}
	if d.first(ev) {
		t.Fatal("second copy kept")
	}
	other := ev
	other.Type = DHCPRequest
	if !d.first(other) {
		t.Fatal("different message dropped")
	}
	ev.Time = now.Add(4 * time.Second)
	if !d.first(ev) {
		t.Fatal("retransmission dropped")
	}
}
