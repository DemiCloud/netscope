package guidg

import "testing"

func TestFilteredEmptyPlaceholder(t *testing.T) {
	w := keepWindow()
	p := &pageView{w: w, t: w.hostsTable}
	const own = "No hosts yet. Enter a target and press Scan."
	w.hostsTable.Placeholder = own

	find(w, 0, "nomatch-xyz")
	p.syncEmpty()
	if got := w.hostsTable.Placeholder; got != filteredEmpty {
		t.Errorf("no match: placeholder %q", got)
	}
	find(w, 0, "")
	p.syncEmpty()
	if got := w.hostsTable.Placeholder; got != own {
		t.Errorf("filter cleared: placeholder %q", got)
	}
	find(w, 0, "192.0.2.1")
	p.syncEmpty()
	if got := w.hostsTable.Placeholder; got != own {
		t.Errorf("rows match: placeholder %q", got)
	}

	// an empty tab keeps its own text even with a filter active
	e := &pageView{w: w, t: w.pages[2].t}
	e.t.Placeholder = "Nothing here."
	find(w, 2, "abc")
	e.syncEmpty()
	if got := e.t.Placeholder; got != "Nothing here." {
		t.Errorf("empty tab: placeholder %q", got)
	}
}

func TestHostsTableOpensDetails(t *testing.T) {
	w := keepWindow()
	if w.hostsTable.OnActivate == nil {
		t.Fatal("Scanner table has no OnActivate")
	}
	w.hostsTable.OnActivate(-1) // out of range rows are ignored
	w.hostsTable.OnActivate(len(w.hosts))
}
