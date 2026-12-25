package guidg

import (
	"fmt"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// --- pure formatting (unit-tested) ---

func snapshotRows(l scan.SnapshotList) [][]string {
	rows := make([][]string, 0, len(l.Snapshots))
	for _, s := range l.Snapshots {
		rows = append(rows, []string{s.Name, s.Time.Local().Format("2006-01-02 15:04:05"), fmt.Sprint(s.Hosts)})
	}
	return rows
}

func snapshotChangeRows(d scan.SnapshotDiff) [][]string {
	rows := make([][]string, 0, len(d.Changes))
	for _, c := range d.Changes {
		rows = append(rows, []string{c.Kind, c.IP, c.Name, strings.Join(c.Detail, "; ")})
	}
	return rows
}

// snapshotDefaultName is the name offered for a new snapshot.
func snapshotDefaultName(now time.Time) string { return now.Format("2006-01-02-1504") }

func cmdSnapshotSave(name string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "snapshot-save", Snapshot: name}
}
func cmdSnapshotDelete(name string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "snapshot-delete", Snapshot: name}
}

// cmdSnapshotDiff compares from with to; an empty to is the live database.
func cmdSnapshotDiff(from, to string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "snapshot-diff", Snapshot: from, SnapshotTo: to}
}

// --- dialog ---

type entitySnapBody struct {
	name    ui.Field
	list    *ui.Table
	changes *ui.Table
	snaps   [][]string
	diff    [][]string
	head    string
	focused bool
}

func (b *entitySnapBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.App().Focus(&b.name)
		b.focused = true
	}
	c.Text("Snapshot name", r.X, r.Y, 13, false, th.Muted)
	y := r.Y + lh + c.Px(2)
	b.name.Draw(c, r.X, y, r.W)
	y += c.Px(40)
	lh2 := (r.Y + r.H - y - lh - c.Px(8)) * 2 / 5
	b.list.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: lh2})
	y += lh2 + c.Px(6)
	c.Text(b.head, r.X, y, 13, false, th.Muted)
	y += lh + c.Px(2)
	b.changes.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: r.Y + r.H - y})
}

func (b *entitySnapBody) Event(e ui.Event) bool { return b.list.Event(e) || b.changes.Event(e) }

// selected names the snapshots chosen in the list, in list order.
func (b *entitySnapBody) selected() []string {
	var out []string
	for _, i := range b.list.Selected() {
		if i >= 0 && i < len(b.snaps) {
			out = append(out, b.snaps[i][0])
		}
	}
	return out
}

func newSnapTable(rows func() [][]string, cols []ui.Column, empty string) *ui.Table {
	t := &ui.Table{Columns: cols, Placeholder: empty}
	t.Len = func() int { return len(rows()) }
	t.Cell = func(r, c int) string {
		if row := rows()[r]; c < len(row) {
			return row[c]
		}
		return ""
	}
	return t
}

func (w *window) openSnapshots() {
	if w.snap != nil {
		return
	}
	svc := w.svc
	b := &entitySnapBody{head: "Changes"}
	b.name.Text = snapshotDefaultName(time.Now())
	b.list = newSnapTable(func() [][]string { return b.snaps },
		[]ui.Column{{Title: "Snapshot", Width: 300}, {Title: "Taken", Width: 200}, {Title: "Hosts", Width: 80, Align: ui.AlignRight}},
		"No snapshots yet. Name one and press Save.")
	b.changes = newSnapTable(func() [][]string { return b.diff },
		[]ui.Column{{Title: "Change", Width: 80}, {Title: "IP", Width: 130}, {Title: "Name", Width: 180}, {Title: "Detail", Width: 400}},
		"Select a snapshot and press Compare.")
	save := func() {
		if !svc.Send(cmdSnapshotSave(strings.TrimSpace(b.name.Text))) {
			w.app.Toast("Sensor service not running")
		}
	}
	b.name.OnEnter = save
	compare := func() {
		sel := b.selected()
		switch len(sel) {
		case 1:
			svc.Send(cmdSnapshotDiff(sel[0], ""))
		case 2:
			svc.Send(cmdSnapshotDiff(sel[0], sel[1]))
		default:
			w.app.Toast("Select one snapshot (compared with now) or two")
		}
	}
	del := func() {
		for _, n := range b.selected() {
			svc.Send(cmdSnapshotDelete(n))
		}
	}
	dlg := &ui.Dialog{Title: dialogTitle("Snapshots", svc), Body: b, BodySize: ui.Size{W: 820, H: 520}}
	dlg.Left = []ui.DialogButton{
		{Label: "Delete", Keep: true, Do: del},
	}
	dlg.Right = []ui.DialogButton{
		{Label: "Close", Cancel: true, Do: func() { w.snap = nil }},
		{Label: "Compare", Keep: true, Do: compare},
		{Label: "Save", Default: true, Keep: true, Do: save},
	}
	w.snap = &entitySnapDlg{body: b, svc: svc}
	svc.Send(scan.ServiceCmd{Cmd: "snapshot-list"})
	dlg.Open(w.app)
}

// entitySnapDlg ties the open dialog to the sensor it asks.
type entitySnapDlg struct {
	body *entitySnapBody
	svc  *Service
}

// snapshotMsg applies a sensor reply to the open dialog.
func (w *window) snapshotMsg(inst *Service, m *scan.ServiceMsg) {
	d := w.snap
	if d == nil || d.svc != inst {
		return
	}
	b := d.body
	switch {
	case m.Snapshots != nil:
		b.snaps = snapshotRows(*m.Snapshots)
		b.list.Refresh()
	case m.SnapshotDiff != nil:
		to := m.SnapshotDiff.To
		if to == "" {
			to = "now"
		}
		b.diff = snapshotChangeRows(*m.SnapshotDiff)
		b.head = fmt.Sprintf("Changes from %s to %s: %d", m.SnapshotDiff.From, to, len(b.diff))
		b.changes.Refresh()
	}
}
