package guidg

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/scan"
)

// handlerProtocols are the protocols whose launch command can be overridden,
// with the port each is offered for.
var handlerProtocols = []struct {
	name string
	port int
}{
	{"http", 80}, {"https", 443}, {"ssh", 22}, {"rdp", 3389}, {"ftp", 21}, {"telnet", 23}, {"smb", 445},
}

// handlerRows are the table rows of Help > Connection Handlers: protocol,
// port and what will be launched.
func handlerRows(cfg config.Config) [][3]string {
	rows := make([][3]string, 0, len(handlerProtocols))
	for _, p := range handlerProtocols {
		cmd := strings.TrimSpace(cfg.Scan.ProtocolHandlers[p.name])
		if cmd == "" {
			cmd = "OS default"
		}
		rows = append(rows, [3]string{p.name, fmt.Sprint(p.port), cmd})
	}
	return rows
}

// handlersBody is the read-only handler overview.
type handlersBody struct{ w *window }

func (b *handlersBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false) + c.Px(6)
	cols := []int32{r.X, r.X + c.Px(90), r.X + c.Px(150)}
	for i, h := range []string{"Protocol", "Port", "Will launch"} {
		c.Text(h, cols[i], r.Y, 13, true, th.Text)
	}
	y := r.Y + lh + c.Px(4)
	for _, row := range handlerRows(b.w.cfg) {
		for i, s := range row {
			c.Text(s, cols[i], y, 13, false, th.Text)
		}
		y += lh
	}
}

func (b *handlersBody) Event(ui.Event) bool { return false }

func (w *window) openHandlers() {
	dlg := &ui.Dialog{Title: "Connection Handlers", Body: &handlersBody{w}, BodySize: ui.Size{W: 520, H: 230}}
	dlg.Left = []ui.DialogButton{{Label: "Configure...", Do: w.openHandlerEditor}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}

// handlerForm edits one launch command per protocol.
type handlerForm struct {
	w       *window
	fields  []ui.Field
	focused bool
}

func (b *handlerForm) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	if !b.focused {
		c.App().Focus(&b.fields[0])
		b.focused = true
	}
	pitch := c.RowHeight() + c.Px(8)
	lw := c.Px(90)
	y := r.Y
	for i, p := range handlerProtocols {
		c.Text(p.name, r.X, y+(c.RowHeight()-c.LineHeight(13, false))/2, 13, false, th.Muted)
		b.fields[i].Draw(c, r.X+lw, y, r.W-lw)
		y += pitch
	}
	c.Text("%s is the host IP. Blank uses the OS default. Example: putty.exe -ssh %s", r.X, y, 13, false, th.Muted)
}

func (b *handlerForm) Event(ui.Event) bool { return false }

func (b *handlerForm) values() map[string]string {
	m := map[string]string{}
	for i, p := range handlerProtocols {
		m[p.name] = b.fields[i].Text
	}
	return m
}

func (w *window) openHandlerEditor() {
	b := &handlerForm{w: w, fields: make([]ui.Field, len(handlerProtocols))}
	for i, p := range handlerProtocols {
		b.fields[i].Text = w.cfg.Scan.ProtocolHandlers[p.name]
		b.fields[i].Placeholder = "OS default"
	}
	dlg := &ui.Dialog{Title: "Configure Connection Handlers", Body: b, BodySize: ui.Size{W: 560, H: 20 + 8*40}}
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Save", Default: true, Do: func() {
			next := w.cfg.WithProtocolHandlers(b.values())
			path := config.ExistingPath()
			if path == "" {
				path = config.ConfigPath()
			}
			if err := config.SaveTo(next, path); err != nil {
				w.app.Toast("Save failed: " + err.Error())
				return
			}
			w.cfg = next
			w.app.Toast("Connection handlers saved")
		}},
	}
	dlg.Open(w.app)
}

// --- File > Export Current Scan ---

// sortedByIP returns a copy of rs ordered by numeric IP, unparsable last.
func sortedByIP(rs []scan.Result) []scan.Result {
	out := slices.Clone(rs)
	slices.SortStableFunc(out, func(a, b scan.Result) int {
		ia, ib := a.IP.To16(), b.IP.To16()
		switch {
		case ia == nil && ib == nil:
			return 0
		case ia == nil:
			return 1
		case ib == nil:
			return -1
		}
		return slices.Compare(ia, ib)
	})
	return out
}

// exportScan writes the current scan in the CLI's JSON or CSV format.
func (w *window) exportScan(kind string) {
	if len(w.hosts) == 0 {
		w.app.Toast("No scan results to export")
		return
	}
	rs := sortedByIP(w.hosts)
	w.app.SaveFile(ui.FileDialog{
		Title:   "Export current scan",
		Name:    "scan." + kind,
		Filters: []ui.FileFilter{{Name: strings.ToUpper(kind), Exts: []string{kind}}},
	}, func(path string, err error) {
		if err == nil && path != "" {
			if err = writeScan(path, kind, rs); err == nil {
				w.app.Toast(fmt.Sprintf("Exported %d hosts", len(rs)))
				return
			}
		}
		if err != nil {
			w.app.Toast("Export failed: " + err.Error())
		}
	})
}

func writeScan(path, kind string, rs []scan.Result) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if kind == "json" {
		err = scan.WriteJSON(f, rs)
	} else {
		err = scan.WriteCSV(f, rs)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
