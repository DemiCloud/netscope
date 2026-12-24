package guidg

import (
	"testing"
	"time"
)

func TestTimelineViewSetEvents(t *testing.T) {
	w := keepWindow()
	v := newTimelineView(&pageView{w: w, t: w.timelineG.t})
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
