package guidg

import (
	"fmt"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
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
