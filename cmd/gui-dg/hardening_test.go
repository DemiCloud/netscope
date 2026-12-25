package guidg

import (
	"testing"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestHardeningNoteAndRank(t *testing.T) {
	rows := []netinfo.HardeningCheck{
		{Status: netinfo.HardenFail}, {Status: netinfo.HardenWarn},
		{Status: netinfo.HardenWarn}, {Status: netinfo.HardenPass},
	}
	if got := hardeningNote(rows); got != "1 fail 2 warnings" {
		t.Fatalf("note = %q", got)
	}
	if hardeningNote(rows[3:]) != "" {
		t.Fatal("all-pass must have no note")
	}
	if hardeningRank(netinfo.HardenFail) >= hardeningRank(netinfo.HardenPass) {
		t.Fatal("fail must sort before pass")
	}
	if c := hardeningCells(netinfo.HardeningCheck{Status: "fail", Title: "T"}); c[0] != "FAIL" || c[1] != "T" {
		t.Fatalf("cells = %v", c)
	}
}
