package guidg

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// snapDialog is the type-erased face of a SnapshotDialog[T] for the registry.
type snapDialog interface {
	raise()
	close()
	route(m *scan.ServiceMsg)
	service() *Service // the sensor this dialog is bound to
}

// FooterButton is an extra button in a snapshot dialog's footer.
type FooterButton struct {
	Label string
	Do    func()
}

// SnapshotSpec describes one snapshot-style dialog: a filterable, sortable
// table of rows streamed from the sensor service.
type SnapshotSpec[T any] struct {
	Key, Title string // Key is the persisted identity ("arp", "dns", ...)
	Size       ui.Size
	Cols       []ui.Column
	Cells      func(T) []string
	Less       func(col int, a, b T) bool // optional
	Empty      string                     // placeholder when there are no rows

	Request func(*Service) bool              // starts the snapshot stream
	Entry   func(*scan.ServiceMsg) (T, bool) // a row of the stream
	Done    func(*scan.ServiceMsg) bool      // end of the stream
	Ops     []string                         // CacheOp names that refresh the dialog
	// Note returns an extra footer remark about the loaded rows, or "".
	Note func(rows []T) string

	// Menu returns the dialog-specific context menu items for the selected
	// rows; the framework appends "Copy as".
	Menu func(d *SnapshotDialog[T], sel []T) []ui.MenuItem
	// Open is called for Enter / double click on a row.
	Open func(d *SnapshotDialog[T], v T)
	// Footer returns extra footer buttons (Clear All, Add Entry...).
	Footer func(d *SnapshotDialog[T]) []FooterButton
}

// SnapshotDialog is a child window with a filter field over a table, a
// status line, Refresh, context menu, copy and export.
type SnapshotDialog[T any] struct {
	Spec SnapshotSpec[T]

	host *window
	win  *ui.App
	svc  *Service // the sensor the dialog was opened from; never changes
	reg  string   // key in window.dlgs

	rows   []T
	table  *ui.Table
	filter ui.Field

	loading  bool
	again    bool // a refresh was requested while loading
	dirty    bool
	appended bool
	closed   bool
	status   string
	size     ui.Size
	stop     func()
}

// dialogKey identifies a dialog kind on one sensor, so the same table can be
// open for two hosts at once.
func dialogKey(key string, svc *Service) string { return key + "@" + svc.Label }

// dialogTitle names the host the dialog shows.
func dialogTitle(title string, svc *Service) string { return title + " \u2014 " + svc.Label }

// openSnapshot opens the dialog on svc, or raises the existing one of that
// kind for that sensor.
func openSnapshot[T any](w *window, svc *Service, spec SnapshotSpec[T]) {
	reg := dialogKey(spec.Key, svc)
	if d, ok := w.dlgs[reg]; ok {
		d.raise()
		return
	}
	d := &SnapshotDialog[T]{Spec: spec, host: w, svc: svc, reg: reg}
	d.table = &ui.Table{Columns: spec.Cols, Placeholder: spec.Empty}
	d.table.Len = func() int { return len(d.rows) }
	d.table.Cell = func(r, c int) string {
		cells := spec.Cells(d.rows[r])
		if c < len(cells) {
			return cells[c]
		}
		return ""
	}
	if spec.Less != nil {
		d.table.Less = func(c, a, b int) bool { return spec.Less(c, d.rows[a], d.rows[b]) }
	}
	d.table.OnMenu = d.menu
	if spec.Open != nil {
		d.table.OnActivate = func(r int) {
			if r >= 0 && r < len(d.rows) {
				spec.Open(d, d.rows[r])
			}
		}
	}
	d.filter.Placeholder = "Filter"
	d.filter.OnChange = func(string) { d.table.SetFilter(d.filter.Text) }
	if l := w.dlgState["dlg:"+spec.Key]; l != "" {
		d.table.SetLayout(l)
	}
	size := spec.Size
	if s, ok := parseSize(w.dlgState["dlgsize:"+spec.Key]); ok {
		size = s
	}
	d.size = size

	newWindow := w.app.NewWindow
	if w.newWindow != nil {
		newWindow = w.newWindow
	}
	win, err := newWindow(ui.Config{
		Title: dialogTitle(spec.Title, svc), Size: size, Root: d,
		OnClose:  d.onClose,
		OnShow:   func() { d.win.Focus(&d.filter) },
		OnResize: func(s ui.Size) { d.size = s },
	})
	if err != nil {
		w.app.Toast("Cannot open " + spec.Title + ": " + err.Error())
		return
	}
	d.win = win
	if w.dlgs == nil {
		w.dlgs = map[string]snapDialog{}
	}
	w.dlgs[reg] = d
	d.stop = win.Every(33*time.Millisecond, d.tick)
	d.refresh()
}

func (d *SnapshotDialog[T]) raise()            { d.win.Raise() }
func (d *SnapshotDialog[T]) service() *Service { return d.svc }
func (d *SnapshotDialog[T]) close()            { d.win.Quit() }

// onClose runs under the UI lock when the window is gone: stop streaming,
// save layout and size, leave the registry.
func (d *SnapshotDialog[T]) onClose() {
	d.closed = true
	if d.stop != nil {
		d.stop()
	}
	k := d.Spec.Key
	if d.host.dlgState == nil {
		d.host.dlgState = map[string]string{}
	}
	d.host.dlgState["dlg:"+k] = d.table.Layout()
	if d.size.W > 0 {
		d.host.dlgState["dlgsize:"+k] = fmt.Sprintf("%dx%d", d.size.W, d.size.H)
	}
	delete(d.host.dlgs, d.reg)
}

// refresh restarts the stream; while one is running it is queued instead
// (the wire has no request id, so two streams cannot be told apart).
func (d *SnapshotDialog[T]) refresh() {
	if d.loading {
		d.again = true
		return
	}
	d.rows = nil
	d.table.Refresh()
	d.again = false
	if d.Spec.Request == nil || !d.Spec.Request(d.svc) {
		d.status = "sensor service not connected"
		return
	}
	d.loading = true
	d.status = ""
}

func (d *SnapshotDialog[T]) tick() {
	switch {
	case d.dirty:
		d.table.Refresh()
	case d.appended:
		d.table.Appended()
	}
	d.dirty, d.appended = false, false
}

// route consumes service messages that belong to this dialog.
func (d *SnapshotDialog[T]) route(m *scan.ServiceMsg) {
	if d.closed {
		return
	}
	if e, ok := d.Spec.Entry(m); ok {
		if d.loading {
			d.rows = append(d.rows, e)
			d.appended = true
		}
		return
	}
	if d.Spec.Done(m) {
		d.loading = false
		d.dirty = true
		if d.again {
			d.tick()
			d.refresh()
		}
		return
	}
	if m.CacheOp != nil && contains(d.Spec.Ops, m.CacheOp.Op) {
		if m.CacheOp.OK {
			d.refresh()
		} else {
			d.win.Toast(m.CacheOp.Op + " failed: " + m.CacheOp.Err)
		}
	}
}

// selected returns the rows selected in the table, or just row when the
// right click was outside the selection.
func (d *SnapshotDialog[T]) selected(row int) []T {
	return pickRows(d.rows, d.table.Selected(), row)
}

func (d *SnapshotDialog[T]) menu(row int) []ui.MenuItem {
	if row < 0 || row >= len(d.rows) {
		return nil
	}
	sel := d.selected(row)
	var items []ui.MenuItem
	if d.Spec.Menu != nil {
		items = d.Spec.Menu(d, sel)
	}
	if len(sel) == 1 {
		if len(items) > 0 {
			items = append(items, ui.MenuItem{Separator: true})
		}
		titles := make([]string, len(d.table.Columns))
		for i, c := range d.table.Columns {
			titles[i] = c.Title
		}
		items = append(items, copyCellItems(d.table, titles, d.Spec.Cells(sel[0]), d.Copy)...)
	} else {
		if len(items) > 0 {
			items = append(items, ui.MenuItem{Separator: true})
		}
		items = append(items, ui.MenuItem{Label: fmt.Sprintf("Copy %d Rows", len(sel)),
			Do: func() { d.Copy(tableText(shownTitles(d.table), d.table.Rows(true))) }})
	}
	if len(items) > 0 {
		items = append(items, ui.MenuItem{Separator: true})
	}
	return append(items, ui.MenuItem{Label: "Copy as", Sub: []ui.MenuItem{
		{Label: "TSV", Do: func() { d.win.SetClipboard(rowsTSV(shownTitles(d.table), d.table.Rows(true))) }},
		{Label: "CSV", Do: func() { d.win.SetClipboard(rowsCSV(shownTitles(d.table), d.table.Rows(true))) }},
		{Label: "JSON", Do: func() {
			if b, err := json.MarshalIndent(sel, "", "  "); err == nil {
				d.win.SetClipboard(string(b))
			}
		}},
	}})
}

// copyCellItems builds "Copy <Column>" for every non-empty cell of the clicked
// row, plus "Copy Row", or "Copy N Rows" when t has several rows selected. It
// is the one copy mechanism shared by all tables. t may be nil.
func copyCellItems(t *ui.Table, titles, cells []string, put func(string)) []ui.MenuItem {
	var items []ui.MenuItem
	for i, t := range titles {
		if i >= len(cells) || cells[i] == "" || cells[i] == emDash {
			continue
		}
		v := cells[i]
		items = append(items, ui.MenuItem{Label: "Copy " + t, Do: func() { put(v) }})
	}
	if t != nil {
		if n := len(t.Selected()); n > 1 {
			return append(items, ui.MenuItem{Label: fmt.Sprintf("Copy %d Rows", n),
				Do: func() { put(tableText(shownTitles(t), t.Rows(true))) }})
		}
	}
	return append(items, ui.MenuItem{Label: "Copy Row", Do: func() { put(tableText(titles, [][]string{cells})) }})
}

// Copy puts s on the clipboard (helper for Spec.Menu).
func (d *SnapshotDialog[T]) Copy(s string) { d.win.SetClipboard(s) }

// CopyRow is one row's cells tab-joined, for a Spec.Menu item.
func (d *SnapshotDialog[T]) CopyRow(v T) string {
	return strings.Join(d.Spec.Cells(v), "\t")
}

// Confirm opens a modal yes/no question on this window; the text names the
// host the change applies to.
func (d *SnapshotDialog[T]) Confirm(title, text, action string, danger bool, do func()) {
	dlg := &ui.Dialog{
		Title: title, Body: &msgBody{text: text + "\n\nHost: " + d.svc.Label},
		Right: []ui.DialogButton{
			{Label: "Cancel", Cancel: true},
			{Label: action, Default: !danger, Danger: danger, Do: do},
		},
	}
	dlg.Open(d.win)
}

// Info shows a short message modal.
func (d *SnapshotDialog[T]) Info(title, text string) {
	dlg := &ui.Dialog{Title: title, Body: &msgBody{text: text},
		Right: []ui.DialogButton{{Label: "OK", Default: true, Cancel: true}}}
	dlg.Open(d.win)
}

// NeedService reports whether the service is connected, telling the user if not.
func (d *SnapshotDialog[T]) NeedService() bool {
	if d.svc.Running() {
		return true
	}
	d.Info("Sensor service", "The sensor service on "+d.svc.Label+" is not running.")
	return false
}

// NeedHostChange gates a host-changing action: the sensor must be connected,
// allow host changes, and, when elevated is set, run with administrator rights.
func (d *SnapshotDialog[T]) NeedHostChange(elevated bool) bool {
	if !d.NeedService() {
		return false
	}
	if msg := hostChangeBlock(d.svc.Label, d.svc.HostChangesAllowed(), d.svc.Elevated(), elevated); msg != "" {
		d.Info("Host changes", msg)
		return false
	}
	return true
}

// hostChangeBlock explains why a host change on the sensor called label cannot
// run, or returns "" when it can.
func hostChangeBlock(label string, allowed, haveElevated, needElevated bool) string {
	switch {
	case !allowed:
		return "Host changes are disabled on " + label + ". They can be enabled in that sensor's own configuration."
	case needElevated && !haveElevated:
		return "This action needs administrator rights on " + label + "."
	}
	return ""
}

// Send sends a write command; the refresh follows the CacheOp result.
func (d *SnapshotDialog[T]) Send(cmd scan.ServiceCmd) {
	if !d.svc.Send(cmd) {
		d.win.Toast("sensor service not connected")
	}
}

// Win is the dialog's window, for modals opened by Spec callbacks.
func (d *SnapshotDialog[T]) Win() *ui.App { return d.win }

// --- export ---

func (d *SnapshotDialog[T]) export() {
	if d.table.Shown() == 0 {
		d.win.Toast("Nothing to export")
		return
	}
	d.win.SaveFile(ui.FileDialog{
		Title: "Export " + d.Spec.Title,
		Name:  d.Spec.Key + ".csv",
		Filters: []ui.FileFilter{
			{Name: "CSV", Exts: []string{"csv"}},
			{Name: "JSON", Exts: []string{"json"}},
		},
	}, func(path string, err error) {
		if err != nil {
			d.win.Toast("Export failed: " + err.Error())
			return
		}
		if path == "" {
			return
		}
		data := d.table.Export(ui.ExportCSV, true)
		if strings.EqualFold(pathExt(path), ".json") {
			var b []byte
			if b, err = csvToJSON(data); err == nil {
				data = string(b)
			}
		}
		if err == nil {
			err = os.WriteFile(path, []byte(data), 0o644)
		}
		if err != nil {
			d.win.Toast("Export failed: " + err.Error())
			return
		}
		d.win.Toast(fmt.Sprintf("Exported %d rows", d.table.Shown()))
	})
}

// --- view ---

func (d *SnapshotDialog[T]) Draw(c *ui.Canvas, r ui.Rect) {
	c.Fill(r, c.Theme().Background)
	rows := ui.Down(r, 0, ui.Fixed(c.Px(40)), ui.Flex(1), ui.Fixed(c.Px(40)))

	top := rows[0]
	d.filter.Draw(c, top.X+c.Px(8), top.Y+c.Px(6), c.Px(300))
	c.Button("Refresh", top.X+c.Px(316), top.Y+c.Px(6), 0, d.refresh)

	d.table.Draw(c, rows[1])

	foot := rows[2]
	x := foot.X + c.Px(8)
	if d.Spec.Footer != nil {
		for _, b := range d.Spec.Footer(d) {
			x += c.Button(b.Label, x, foot.Y+c.Px(6), 0, b.Do) + c.Px(8)
		}
	}
	x += c.Button("Export...", x, foot.Y+c.Px(6), 0, d.export) + c.Px(12)
	lh := c.LineHeight(13, false)
	c.Text(d.statusText(), x, foot.Y+(foot.H-lh)/2, 13, false, c.Theme().Muted)
}

func (d *SnapshotDialog[T]) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape {
		d.win.Quit()
		return true
	}
	return d.table.Event(e)
}

func (d *SnapshotDialog[T]) statusText() string {
	s := statusLine(d.loading, d.status, d.table.Shown(), len(d.rows))
	if d.Spec.Note != nil && !d.loading {
		if n := d.Spec.Note(d.rows); n != "" {
			s += " \u2014 " + n
		}
	}
	return s
}

// statusLine is the footer count: loading, an error, "N entries" or "M of N".
func statusLine(loading bool, status string, shown, total int) string {
	switch {
	case loading:
		return fmt.Sprintf("Loading... %d", total)
	case status != "":
		return status
	case shown != total:
		return fmt.Sprintf("%d of %d entries", shown, total)
	case total == 1:
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", total)
}

// msgBody is a wrapped text body for ui.Dialog.
type msgBody struct{ text string }

func (b *msgBody) Draw(c *ui.Canvas, r ui.Rect) {
	l := ui.Label{Text: b.text, Wrap: true}
	l.Draw(c, r.X, r.Y, r.W)
}
func (b *msgBody) Event(ui.Event) bool { return false }

// --- pure helpers ---

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func pathExt(p string) string {
	for i := len(p) - 1; i >= 0 && p[i] != '/' && p[i] != '\\'; i-- {
		if p[i] == '.' {
			return p[i:]
		}
	}
	return ""
}

func parseSize(s string) (ui.Size, bool) {
	w, h, ok := strings.Cut(s, "x")
	if !ok {
		return ui.Size{}, false
	}
	wi, e1 := strconv.Atoi(w)
	hi, e2 := strconv.Atoi(h)
	if e1 != nil || e2 != nil || wi < 200 || hi < 150 || wi > 10000 || hi > 10000 {
		return ui.Size{}, false
	}
	return ui.Size{W: int32(wi), H: int32(hi)}, true
}

// csvToJSON converts a header+rows CSV into a JSON array of objects.
func csvToJSON(data string) ([]byte, error) {
	recs, err := csv.NewReader(strings.NewReader(data)).ReadAll()
	if err != nil {
		return nil, err
	}
	out := []map[string]string{}
	if len(recs) > 0 {
		for _, rec := range recs[1:] {
			m := map[string]string{}
			for i, h := range recs[0] {
				if i < len(rec) {
					m[h] = rec[i]
				}
			}
			out = append(out, m)
		}
	}
	return json.MarshalIndent(out, "", "  ")
}
