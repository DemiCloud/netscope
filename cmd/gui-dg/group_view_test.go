package guidg

import (
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
)

func TestPageTableFollowsSubTab(t *testing.T) {
	a, b := &ui.Table{}, &ui.Table{}
	p := group("g", "G", &sub{key: "a", t: a, flush: func() {}}, &sub{key: "b", t: b, flush: func() {}})
	if p.table() != nil {
		t.Fatal("a group page has no table before its view exists")
	}
	v := newGroupView(&window{}, p, "b")
	if p.table() != b {
		t.Fatal("saved sub-tab b should be selected")
	}
	v.tabs.Selected = 0
	if p.table() != a {
		t.Fatal("table must follow the selected sub-tab")
	}
}

func TestTabAliasesCoverMergedTabs(t *testing.T) {
	for old, want := range map[string]string{"mdns": "discovery", "network": "discovery", "ndp": "neighbors", "changes": "findings", "report": "findings"} {
		if tabAlias[old] != want {
			t.Errorf("tabAlias[%q] = %q, want %q", old, tabAlias[old], want)
		}
	}
}
