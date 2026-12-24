package guidg

import (
	"slices"

	"github.com/DemiCloud/DemiGlass/ui"
)

// timelineView is the Timeline tab: a swimlane of the session's events (one
// lane per event type) above the event table.
type timelineView struct {
	page    *pageView
	sp      ui.Splitter
	tl      ui.Timeline
	paneA   ui.Rect // the swimlane's rect as last drawn
	tlFocus bool    // the swimlane, not the table, takes key presses

	all    []ui.TimelineEvent // every event, in table row order
	loaded bool
	shown  []int // event index of each swimlane event (the table's filter applied)
}

func newTimelineView(p *pageView) *timelineView {
	v := &timelineView{page: p}
	v.sp = ui.Splitter{Pos: 0.4, MinA: 120, MinB: 100}
	v.tl.Follow = true
	v.tl.MarkerSize = 11
	// Table row i is event i, so a marker click selects its row.
	v.tl.OnChange = func(i int) {
		if p.t != nil && i >= 0 && i < len(v.shown) {
			p.t.Select(v.shown[i])
			p.t.ScrollTo(v.shown[i])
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
	v.all = out
	v.loaded = false
	v.applyFilter()
}

// applyFilter shows in the swimlane the events the table's filter lets
// through, so the find box narrows both. It reloads only when that set changes.
func (v *timelineView) applyFilter() {
	if v.page == nil || v.page.t == nil {
		v.tl.SetEvents(v.all)
		v.shown = nil
		return
	}
	rows := v.page.t.ShownRows()
	slices.Sort(rows) // the swimlane is chronological, whatever the table's sort
	if v.loaded && slices.Equal(rows, v.shown) {
		return
	}
	v.shown, v.loaded = rows, true
	evs := make([]ui.TimelineEvent, 0, len(rows))
	for _, r := range rows {
		if r >= 0 && r < len(v.all) {
			evs = append(evs, v.all[r])
		}
	}
	v.tl.SetEvents(evs)
}

func (v *timelineView) Draw(c *ui.Canvas, r ui.Rect) {
	a, b := v.sp.Draw(c, r)
	v.paneA = a
	v.tl.Draw(c, a)
	v.page.w.syncFilter()
	v.page.syncEmpty()
	v.page.t.Draw(c, b)
	v.applyFilter()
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
