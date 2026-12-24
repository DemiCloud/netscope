package guidg

import (
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
)

func TestTimelineViewSetEvents(t *testing.T) {
	v := newTimelineView(&pageView{})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v.setEvents([]timelineEvent{
		{Time: at, Type: "New Host", Host: "192.0.2.1", Detail: "up"},
		{Time: at.Add(time.Second), Type: "DHCP", Detail: "lease"},
	})
	if v.tl.Selected() != -1 {
		t.Errorf("selected = %d, want -1", v.tl.Selected())
	}
	v.setEvents(nil) // a session reset must not panic
}

func TestTimelineViewFollowsTableFilter(t *testing.T) {
	rows := [][]string{{"a"}, {"b"}, {"a"}}
	tb := &ui.Table{
		Columns: []ui.Column{{Title: "T", Width: 50}},
		Len:     func() int { return len(rows) },
		Cell:    func(r, c int) string { return rows[r][c] },
	}
	tb.Refresh() // a table builds its row order on Refresh or Draw
	v := newTimelineView(&pageView{t: tb})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v.setEvents([]timelineEvent{{Time: at, Type: "x"}, {Time: at, Type: "x"}, {Time: at, Type: "x"}})
	if len(v.shown) != 3 {
		t.Fatalf("shown = %v, want all 3", v.shown)
	}
	tb.SetFilter("b")
	v.applyFilter()
	if len(v.shown) != 1 || v.shown[0] != 1 {
		t.Fatalf("shown = %v, want [1]", v.shown)
	}
	v.tl.OnChange(0)
	if sel := tb.Selected(); len(sel) != 1 || sel[0] != 1 {
		t.Errorf("table selection = %v, want [1]", sel)
	}
}
