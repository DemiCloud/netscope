package scan

import (
	"testing"

	"github.com/demicloud/net-scope/internal/netinfo"
)

// A host repeats the same neighbour message; the hub keeps only the latest
// per kind, sender and target and replays it to a late client.
func TestHubNDPRetainedPerSenderAndTarget(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	ev := func(kind, ip, target, link string) ServiceMsg {
		return ServiceMsg{NDP: &netinfo.NDPEvent{Kind: kind, SrcMAC: "02:00:5e:10:00:0a", SrcIP: ip, Target: target, Link: link}}
	}
	injectLive(h, ev("NA", "fe80::a", "fe80::a", "old"))
	injectLive(h, ev("NA", "fe80::a", "fe80::a", "new"))
	injectLive(h, ev("NA", "fe80::a", "2001:db8::a", "other"))
	injectLive(h, ev("NS", "fe80::a", "fe80::b", "ns"))

	c := attachT(t, h)
	c.recv() // ready
	c.recv() // sync begin
	var got []string
	for {
		m := c.recv()
		if m.SyncEnd {
			break
		}
		if m.NDP != nil {
			got = append(got, m.NDP.Link)
		}
	}
	if len(got) != 3 || got[0] != "new" || got[1] != "other" || got[2] != "ns" {
		t.Fatalf("replay = %v", got)
	}
}

func TestNDPCommandsKnown(t *testing.T) {
	for _, c := range []string{"ndp-start", "ndp-stop"} {
		if !knownCmds[c] {
			t.Errorf("%s not dispatchable", c)
		}
	}
}
