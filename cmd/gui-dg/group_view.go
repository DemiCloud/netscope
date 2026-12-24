package guidg

import "github.com/DemiCloud/DemiGlass/ui"

// groupView is a tab whose content is a row of sub-tabs, each a table: related
// tables share one top-level tab instead of crowding the tab bar.
type groupView struct {
	tabs ui.Tabs
}

// newGroupView builds p's sub-tabs and selects the one named by sel, if any.
func newGroupView(w *window, p *page, sel string) *groupView {
	v := &groupView{}
	for i, s := range p.subs {
		v.tabs.Titles = append(v.tabs.Titles, s.title)
		v.tabs.Pages = append(v.tabs.Pages, &pageView{w: w, t: s.t})
		if s.key == sel {
			v.tabs.Selected = i
		}
	}
	v.tabs.OnChange = func(int) { w.syncFilter() }
	p.inner = &v.tabs
	return v
}

func (v *groupView) Draw(c *ui.Canvas, r ui.Rect) { v.tabs.Draw(c, r) }

func (v *groupView) Event(e ui.Event) bool { return v.tabs.Event(e) }
