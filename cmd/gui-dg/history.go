package guidg

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// histEntry is one change of one host, with the scan that found it.
type histEntry struct {
	scan int // 1-based number of the completed scan that showed the change
	at   time.Time
	c    scan.Change
}

// changeLog is the per-host change history of the session, filled from the
// diff of each completed scan against the one before.
type changeLog struct {
	byIP map[string][]histEntry
}

func newChangeLog() *changeLog { return &changeLog{byIP: map[string][]histEntry{}} }

// add records the changes found by completed scan number n.
func (l *changeLog) add(n int, cs []scan.Change, at time.Time) {
	for _, c := range cs {
		ip := c.IP.String()
		l.byIP[ip] = append(l.byIP[ip], histEntry{n, at, c})
	}
}

func (l *changeLog) reset() { l.byIP = map[string][]histEntry{} }

// forget drops the history of ip.
func (l *changeLog) forget(ip string) { delete(l.byIP, ip) }

// props lists the history of ip as name/value rows for the host detail view,
// oldest first; it is empty when nothing changed.
func (l *changeLog) props(ip string) [][2]string {
	var out [][2]string
	for _, e := range l.byIP[ip] {
		out = append(out, [2]string{
			fmt.Sprintf("Change, scan %d", e.scan),
			e.at.Format("15:04:05") + "  " + changeText(e.c),
		})
	}
	return out
}

// changeText is the one-line text of a change, as the Changes tab words it.
func changeText(c scan.Change) string {
	switch c.Kind {
	case scan.ChangeNewHost:
		return "host appeared"
	case scan.ChangeHostGone:
		return "host no longer responding"
	}
	return c.Detail()
}

// changeReportRows is the Scan Report summary of a scan's changes. compared
// is false for the first scan of the session, which has nothing to compare to.
func changeReportRows(cs []scan.Change, compared bool) [][]string {
	if !compared {
		return [][]string{{"Changes", "Since previous scan", "no previous scan to compare"}}
	}
	n := map[scan.ChangeKind]int{}
	for _, c := range cs {
		n[c.Kind]++
	}
	rows := [][]string{{"Changes", "Since previous scan", scan.Summarize(cs)}}
	for _, k := range []scan.ChangeKind{scan.ChangeNewHost, scan.ChangeHostGone, scan.ChangePortOpened,
		scan.ChangePortClosed, scan.ChangeServiceChanged, scan.ChangeMACChanged, scan.ChangeOSChanged} {
		if n[k] > 0 {
			rows = append(rows, []string{"Changes", string(k), fmt.Sprint(n[k])})
		}
	}
	return rows
}

// Ranges of the per-host event history.
var histRanges = []struct {
	Label string
	Span  time.Duration
}{
	{"Last 24 hours", 24 * time.Hour},
	{"Last 7 days", 7 * 24 * time.Hour},
	{"Last 30 days", 30 * 24 * time.Hour},
}

// historyLoad is how far back the GUI asks the sensor for events on attach:
// the longest range.
const historyLoad = 30 * 24 * time.Hour

// eventType is the Timeline "Event Type" of a sensor event.
func eventType(k scan.EventKind) string {
	switch k {
	case scan.EventNewDevice:
		return tlNewDevice
	case scan.EventDeviceGone:
		return tlDeviceGone
	case scan.EventDeviceBack:
		return tlDeviceBack
	case scan.EventIPChanged:
		return tlIPChanged
	case scan.EventMACChanged:
		return tlMACChanged
	case scan.EventServiceUp:
		return tlServiceUp
	case scan.EventServiceDown:
		return tlServiceDwn
	case scan.EventConfigChanged:
		return tlConfig
	case scan.EventHostMerged:
		return tlHostMerged
	case scan.EventHostSplit:
		return tlHostSplit
	}
	return string(k)
}

// eventText is the one-line description of a sensor event.
func eventText(ev scan.HostEvent) string {
	who := ev.Hostname
	if who == "" {
		who = ev.Vendor
	}
	switch ev.Kind {
	case scan.EventNewDevice:
		return joinNonEmpty(" ", "MAC", ev.MAC, who)
	case scan.EventDeviceGone:
		return "no longer responding"
	case scan.EventDeviceBack:
		return "responding again"
	case scan.EventIPChanged:
		return ev.Old + " \u2192 " + ev.New
	case scan.EventMACChanged:
		return ev.Old + " \u2192 " + ev.New
	case scan.EventServiceUp:
		return joinNonEmpty(" ", fmt.Sprintf("port %d", ev.Port), ev.Service, "opened")
	case scan.EventServiceDown:
		return joinNonEmpty(" ", fmt.Sprintf("port %d", ev.Port), ev.Service, "closed")
	case scan.EventConfigChanged:
		return ev.Detail + ": " + ev.Old + " \u2192 " + ev.New
	case scan.EventHostMerged:
		return ev.Old + " is the same device as " + ev.New + " (" + ev.Detail + ")"
	case scan.EventHostSplit:
		if ev.New == "" {
			return ev.Old + " is a separate device (" + ev.Detail + ")"
		}
		return ev.Old + " moved to the device of " + ev.New + " (" + ev.Detail + ")"
	}
	return ev.Detail
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

// host is the Timeline "Host / IP" cell of a sensor event.
func eventHost(ev scan.HostEvent) string {
	if ev.IP != "" {
		return ev.IP
	}
	return "network"
}

// sensorEvent logs a sensor change event on the Timeline and in the per-host
// history, once per event ID (a replay and the live stream can overlap), and
// keeps the Timeline in time order.
func (t *timeline) sensorEvent(ev scan.HostEvent) {
	if t.evSeen == nil {
		t.evSeen, t.byIP = map[uint64]bool{}, map[string][]scan.HostEvent{}
	}
	if t.evSeen[ev.ID] {
		return
	}
	t.evSeen[ev.ID] = true
	t.add(ev.Time, eventType(ev.Kind), eventHost(ev), eventText(ev))
	if n := len(t.events); n > 1 && t.events[n-2].Time.After(ev.Time) {
		sort.SliceStable(t.events, func(i, j int) bool { return t.events[i].Time.Before(t.events[j].Time) })
	}
	if ev.IP != "" {
		t.byIP[ev.IP] = append(t.byIP[ev.IP], ev)
	}
}

// eventProps lists the sensor events of ip within span as name/value rows for
// the host detail view, oldest first.
func (t *timeline) eventProps(ip string, span time.Duration, now time.Time) [][2]string {
	var out [][2]string
	for _, ev := range t.byIP[ip] {
		if now.Sub(ev.Time) > span {
			continue
		}
		out = append(out, [2]string{eventType(ev.Kind), stamp(ev.Time, now) + "  " + eventText(ev)})
	}
	return out
}

func (w *window) histRangeItems() []ui.MenuItem {
	var out []ui.MenuItem
	for i, r := range histRanges {
		i := i
		out = append(out, ui.MenuItem{Label: r.Label, CheckedFn: func() bool { return w.histRange == i },
			Do: func() { w.histRange = i }})
	}
	return out
}
