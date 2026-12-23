package scan

import (
	"testing"

	"github.com/demicloud/net-scope/internal/netinfo"
)

// A neighbour re-advertises every ~30 s; the hub keeps only the latest per
// protocol, source and port and replays it to a late client.
func TestHubL2DiscRetainedPerNeighbour(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	ev := func(proto, port, dev string) ServiceMsg {
		return ServiceMsg{L2Disc: &netinfo.L2DiscEvent{Protocol: proto, SrcMAC: "02:00:5e:10:00:01", PortID: port, Device: dev}}
	}
	injectLive(h, ev("LLDP", "Gi1", "old"))
	injectLive(h, ev("LLDP", "Gi1", "new"))
	injectLive(h, ev("LLDP", "Gi2", "other"))
	injectLive(h, ev("CDP", "Gi1", "cdp"))

	c := attachT(t, h)
	c.recv() // ready
	c.recv() // sync begin
	var got []string
	for {
		m := c.recv()
		if m.SyncEnd {
			break
		}
		if m.L2Disc != nil {
			got = append(got, m.L2Disc.Device)
		}
	}
	if len(got) != 3 || got[0] != "new" || got[1] != "other" || got[2] != "cdp" {
		t.Fatalf("replay = %v", got)
	}
}

func TestL2DiscCommandsKnown(t *testing.T) {
	for _, c := range []string{"l2disc-start", "l2disc-stop"} {
		if !knownCmds[c] {
			t.Errorf("%s not dispatchable", c)
		}
	}
}
