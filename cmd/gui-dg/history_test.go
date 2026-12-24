package guidg

import (
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

func TestChangeLogHistoryPerHost(t *testing.T) {
	l := newChangeLog()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a, b := net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")
	l.add(2, []scan.Change{{IP: a, Kind: scan.ChangePortOpened, Port: 22}, {IP: b, Kind: scan.ChangeNewHost}}, at)
	l.add(3, []scan.Change{{IP: a, Kind: scan.ChangeHostGone}}, at.Add(time.Minute))

	want := [][2]string{
		{"Change, scan 2", "03:04:05  Port 22 opened"},
		{"Change, scan 3", "03:05:05  host no longer responding"},
	}
	if got := l.props("192.0.2.1"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := l.props("192.0.2.2"); len(got) != 1 || !strings.HasSuffix(got[0][1], "host appeared") {
		t.Errorf("got %v", got)
	}
	l.forget("192.0.2.1")
	if len(l.props("192.0.2.1")) != 0 || len(l.props("192.0.2.2")) != 1 {
		t.Error("forget must drop only that host")
	}
	l.reset()
	if len(l.props("192.0.2.2")) != 0 {
		t.Error("reset must drop everything")
	}
}

func TestChangeReportRows(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	if got := changeReportRows(nil, false); len(got) != 1 || got[0][2] != "no previous scan to compare" {
		t.Errorf("first scan: %v", got)
	}
	if got := changeReportRows(nil, true); len(got) != 1 || got[0][2] != "no changes" {
		t.Errorf("no changes: %v", got)
	}
	got := changeReportRows([]scan.Change{
		{IP: ip, Kind: scan.ChangeNewHost},
		{IP: ip, Kind: scan.ChangePortOpened, Port: 22},
		{IP: ip, Kind: scan.ChangePortOpened, Port: 80},
	}, true)
	want := [][]string{
		{"Changes", "Since previous scan", "1 new, 2 changed"},
		{"Changes", "new host", "1"},
		{"Changes", "port opened", "2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

// doneWindow is a window with just the state a scan's messages touch.
func doneWindow() *window {
	w := &window{svc: &Service{}, byIP: map[string]int{}, reg: newRegistry(), tl: newTimeline(),
		scanning: true, scanID: 1}
	w.changesG = newGrid([]ui.Column{{Title: "Change"}, {Title: "IP"}, {Title: "Detail"}}, "")
	w.report = newGrid([]ui.Column{{Title: "S"}, {Title: "M"}, {Title: "V"}}, "")
	w.issues = newGrid([]ui.Column{{Title: "S"}}, "")
	return w
}

func scanOf(w *window, id uint64, hosts ...scan.Result) {
	w.scanID = id
	w.scanning = true
	w.hosts, w.byIP = nil, map[string]int{}
	for _, h := range hosts {
		w.putHost(h)
	}
}

func TestDoneRecordsHistoryAndReport(t *testing.T) {
	w := doneWindow()
	scanOf(w, 1, testHost("192.0.2.1", true, 22))
	w.onMsg(w.svc, scan.ServiceMsg{Done: true, ScanID: 1, Stats: &scan.ScanStats{}})
	if len(w.changeLog().props("192.0.2.1")) != 0 {
		t.Error("the first scan has nothing to compare against")
	}
	scanOf(w, 2, testHost("192.0.2.1", true, 22, 80))
	w.onMsg(w.svc, scan.ServiceMsg{Done: true, ScanID: 2, Stats: &scan.ScanStats{}})
	got := w.changeLog().props("192.0.2.1")
	if len(got) != 1 || got[0][0] != "Change, scan 2" || !strings.HasSuffix(got[0][1], "Port 80 opened") {
		t.Errorf("history %v", got)
	}
	var summary string
	for _, r := range w.report.rows {
		if r.cells[0] == "Changes" && r.cells[1] == "Since previous scan" {
			summary = r.cells[2]
		}
	}
	if summary != "1 changed" {
		t.Errorf("report summary %q", summary)
	}
}

// A cancelled scan ends with a Done for the same scan id; it must not become
// the baseline of the next diff nor report the unfinished hosts as gone.
func TestStoppedScanKeepsLastDone(t *testing.T) {
	w := doneWindow()
	scanOf(w, 1, testHost("192.0.2.1", true, 22), testHost("192.0.2.2", true))
	w.onMsg(w.svc, scan.ServiceMsg{Done: true, ScanID: 1, Stats: &scan.ScanStats{}})

	scanOf(w, 2, testHost("192.0.2.1", true, 22)) // 192.0.2.2 not reached yet
	w.stopScan()
	w.onMsg(w.svc, scan.ServiceMsg{Done: true, ScanID: 2, Stats: &scan.ScanStats{}})
	if len(w.lastDone) != 2 || w.scansDone != 1 {
		t.Fatalf("stopped scan replaced lastDone: %d hosts, %d scans", len(w.lastDone), w.scansDone)
	}
	if len(w.changeLog().props("192.0.2.2")) != 0 {
		t.Error("stopped scan reported a host as gone")
	}
	if w.scanning || w.status != "stopped" {
		t.Errorf("scanning=%v status=%q", w.scanning, w.status)
	}
}

func TestSensorEventsDedupeAndOrder(t *testing.T) {
	tl := newTimeline()
	now := time.Now()
	old := scan.HostEvent{ID: 1, Time: now.Add(-48 * time.Hour), Kind: scan.EventNewDevice, IP: "192.0.2.7", MAC: "aa:bb:cc:00:00:07"}
	live := scan.HostEvent{ID: 2, Time: now, Kind: scan.EventServiceUp, IP: "192.0.2.7", Port: 22, Service: "ssh"}
	tl.sensorEvent(live)
	tl.sensorEvent(old) // a replay arrives after a live event
	tl.sensorEvent(live)
	if len(tl.events) != 2 || tl.events[0].Type != tlNewDevice {
		t.Fatalf("events = %+v", tl.events)
	}
	if got := tl.eventProps("192.0.2.7", 24*time.Hour, now); len(got) != 1 || got[0][0] != tlServiceUp {
		t.Fatalf("24h props = %v", got)
	}
	if got := tl.eventProps("192.0.2.7", 7*24*time.Hour, now); len(got) != 2 {
		t.Fatalf("7d props = %v", got)
	}
}
