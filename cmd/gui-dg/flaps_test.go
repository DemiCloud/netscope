package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

func TestInterfaceFlapsShownAndWarned(t *testing.T) {
	c := ifCells(netinfo.InterfaceEntry{Name: "eth0", Flaps: 3})
	if c[len(c)-1] != "3" {
		t.Fatalf("flaps cell = %q, want 3", c[len(c)-1])
	}
	rows := scanIssues(nil, scan.ScanStats{IfaceFlaps: 2}, time.Unix(0, 0))
	found := false
	for _, r := range rows {
		if r.Severity == "Warning" && r.Category == "Interface" {
			found = true
		}
	}
	if !found {
		t.Fatal("no interface flap warning")
	}
	if len(scanIssues(nil, scan.ScanStats{}, time.Unix(0, 0))) != 0 {
		t.Fatal("no flaps must give no issue")
	}
}
