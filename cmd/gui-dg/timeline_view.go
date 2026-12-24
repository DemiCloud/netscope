package guidg

import "github.com/DemiCloud/DemiGlass/ui"

// timelineView is the Timeline tab: a swimlane of the session's events (one
// lane per event type) above the event table.
type timelineView struct {
	page    *pageView
	sp      ui.Splitter
	tl      ui.Timeline
	paneA   ui.Rect // the swimlane's rect as last drawn
	tlFocus bool    // the swimlane, not the table, takes key presses
}

func newTimelineView(p *pageView) *timelineView {
	v := &timelineView{page: p}
	v.sp = ui.Splitter{Pos: 0.4, MinA: 120, MinB: 100}
	v.tl.Follow = true
	// Table row i is event i, so a marker click selects its row.
	v.tl.OnSelect = func(i int) {
		if p.t != nil {
			p.t.Select(i)
			p.t.ScrollTo(i)
		}
	}
	return v
}

// setEvents loads the session's events into the swimlane.
func (v *timelineView) setEvents(evs []timelineEvent) {
	out := make([]ui.TimelineEvent, len(evs))
	for i, e := range evs {
		label := e.Host
		if label == "" {
			label = e.Type
		}
		out[i] = ui.TimelineEvent{Time: e.Time, Lane: e.Type, Label: label, Detail: e.Detail}
	}
	v.tl.SetEvents(out)
}

func (v *timelineView) Draw(c *ui.Canvas, r ui.Rect) {
	a, b := v.sp.Draw(c, r)
	v.paneA = a
	v.tl.Draw(c, a)
	v.page.w.syncFilter()
	v.page.syncEmpty()
	v.page.t.Draw(c, b)
}

func (v *timelineView) Event(e ui.Event) bool {
	if v.sp.Event(e) {
		return true
	}
	in := e.X >= v.paneA.X && e.X < v.paneA.X+v.paneA.W && e.Y >= v.paneA.Y && e.Y < v.paneA.Y+v.paneA.H
	switch e.Kind {
	case ui.EventMouseDown:
		v.tlFocus = in
		fallthrough
	case ui.EventMouseUp, ui.EventMouseMove, ui.EventWheel:
		if in {
			return v.tl.Event(e)
		}
	case ui.EventKey:
		if v.tlFocus {
			return v.tl.Event(e)
		}
	}
	return v.page.Event(e)
}
