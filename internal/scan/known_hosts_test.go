package scan

import (
	"net"
	"testing"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func TestKnownHostsObserve(t *testing.T) {
	var k knownHosts
	msgs := []ServiceMsg{
		{Result: &Result{IP: net.ParseIP("192.0.2.1"), Alive: true}},
		{Result: &Result{IP: net.ParseIP("192.0.2.2")}}, // probed, silent
		{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.3"}},
		{ARPEntry: &netinfo.ARPResult{IP: "224.0.0.251"}},
		{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.3"}}, // repeat
		{SSDPView: &SSDPView{IP: "192.0.2.4"}},
	}
	want := []int{1, 0, 2, 0, 0, 3}
	for i := range msgs {
		k.observe(&msgs[i])
		if msgs[i].KnownHosts != want[i] {
			t.Errorf("msg %d: KnownHosts = %d, want %d", i, msgs[i].KnownHosts, want[i])
		}
	}
}
