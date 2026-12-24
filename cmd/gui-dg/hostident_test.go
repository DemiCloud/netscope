package guidg

import (
	"testing"

	"github.com/demicloud/netscope/internal/scan"
)

func TestParseMergeTarget(t *testing.T) {
	db := map[string]scan.HostRecord{"192.0.2.1": {IP: "192.0.2.1"}, "192.0.2.2": {IP: "192.0.2.2"}}
	for _, c := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{" 192.0.2.2 ", "192.0.2.2", false},
		{"192.0.2.1", "", true}, // itself
		{"192.0.2.9", "", true}, // unknown
		{"router", "", true},    // not an address
	} {
		got, err := parseMergeTarget(db, "192.0.2.1", c.in)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("parseMergeTarget(%q) = %q, %v", c.in, got, err)
		}
	}
}

func TestHostCommands(t *testing.T) {
	if c := cmdHostMerge("192.0.2.1", "192.0.2.2"); c.Cmd != "host-merge" || c.HostIP != "192.0.2.1" || c.HostTo != "192.0.2.2" {
		t.Errorf("merge = %+v", c)
	}
	if c := cmdHostSeparate("192.0.2.1"); c.Cmd != "host-move" || c.HostTo != "" {
		t.Errorf("separate = %+v", c)
	}
	if c := cmdHostClear("192.0.2.1"); c.Cmd != "host-clear-override" {
		t.Errorf("clear = %+v", c)
	}
}

func TestHostEditEventText(t *testing.T) {
	ev := scan.HostEvent{Kind: scan.EventHostSplit, Old: "192.0.2.1", Detail: "by user"}
	if eventType(ev.Kind) != tlHostSplit || eventText(ev) == "" {
		t.Errorf("split event: %q %q", eventType(ev.Kind), eventText(ev))
	}
}
