package guidg

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

func testHost(ip string, alive bool, ports ...int) scan.Result {
	return scan.Result{IP: net.ParseIP(ip), Alive: alive, OpenPorts: ports}
}

// keepWindow is a window with the Scanner and a Services tab wired as in buildPages.
func keepWindow() *window {
	w := &window{byIP: map[string]int{}, find: ui.Field{}, findOpen: true}
	w.hostsTable = w.newHostsTable()
	w.hostsTable.Keep = w.keepHost
	w.svcs = newGrid([]ui.Column{{Title: "Service Name"}, {Title: "IP"}, {Title: "Hostname"}}, "")
	w.svcs.t.Keep = w.keepByIP(w.svcs, 1)
	notes := newGrid([]ui.Column{{Title: "Note"}}, "")
	w.hostCols = map[*ui.Table]int{w.hostsTable: -1, w.svcs.t: 1}
	w.pages = []*page{{key: "hosts", t: w.hostsTable}, {key: "services", t: w.svcs.t}, {key: "notes", t: notes.t}}
	w.putHost(testHost("192.0.2.1", true, 22))
	w.putHost(testHost("192.0.2.2", true, 80))
	w.putHost(testHost("192.0.2.3", false))
	w.svcs.upsert("a", []string{"ssh", "192.0.2.1", "one"}, time.Time{})
	w.svcs.upsert("b", []string{"http", "192.0.2.2", "two"}, time.Time{})
	w.svcs.upsert("c", []string{"x", "198.51.100.9", "unscanned"}, time.Time{})
	w.hostsTable.Refresh()
	w.svcs.t.Refresh()
	return w
}

func find(w *window, tab int, q string) {
	w.tabs.Selected = tab
	w.find.Text = q
	w.syncFilter()
}

func TestScannerKeepPredicates(t *testing.T) {
	w := keepWindow()
	find(w, 0, "")
	if n := len(w.hostsTable.ShownRows()); n != 3 {
		t.Fatalf("no filter: %d rows", n)
	}
	find(w, 0, "open:22")
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("open:22 -> %v", got)
	}
	find(w, 0, "-open:22 alive")
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("-open:22 alive -> %v", got)
	}
	find(w, 0, "alive 192.0.2.2") // predicate and free text together
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("alive + text -> %v", got)
	}
	w.activeOnly = true
	find(w, 0, "")
	w.hostsTable.Refresh()
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{0, 1}) {
		t.Errorf("active only -> %v", got)
	}
	// a host going down is dropped on the next refresh
	w.hosts[0].Alive = false
	w.hostsTable.Refresh()
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("host down -> %v", got)
	}
}

func TestServicesKeepPredicatesByHost(t *testing.T) {
	w := keepWindow()
	find(w, 1, "open:22")
	if got := w.svcs.t.ShownRows(); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("open:22 -> %v", got)
	}
	find(w, 1, "-alive") // the unscanned address has no result, so it is not alive
	if got := w.svcs.t.ShownRows(); !reflect.DeepEqual(got, []int{2}) {
		t.Errorf("-alive -> %v", got)
	}
	find(w, 1, "alive ssh") // free text still filters by cell text
	if got := w.svcs.t.ShownRows(); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("alive ssh -> %v", got)
	}
	find(w, 0, "open:22") // the Scanner picks the same text up on switching back
	if got := w.hostsTable.ShownRows(); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("scanner -> %v", got)
	}
	find(w, 1, "open:22") // and the Services tab is filtered again on switching over
	if got := w.svcs.t.ShownRows(); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("services after switch -> %v", got)
	}
}

func TestUnmappedTabKeepsPlainText(t *testing.T) {
	w := keepWindow()
	find(w, 2, "open:22") // no host mapping: matched as plain text, no predicates
	if w.hostFlt.HasPredicates() || w.hostTbl != nil {
		t.Error("predicates must not apply to a tab without a host mapping")
	}
	find(w, 1, "")
	if n := len(w.svcs.t.ShownRows()); n != 3 {
		t.Errorf("services unfiltered: %d rows", n)
	}
}
