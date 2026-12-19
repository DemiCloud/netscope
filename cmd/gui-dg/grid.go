package guidg

import (
	"strconv"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
)

type gridRow struct {
	id    string
	cells []string
	seen  time.Time
}

// grid is a string-cell table backing store for the simple tabs. All access is
// on the UI thread. Changes set flags; flush applies them (once per tick).
type grid struct {
	t     *ui.Table
	rows  []gridRow
	byID  map[string]int
	decay bool // last column is "Last Seen" and rows are tinted by age
	style func(cells []string, col int) ui.CellStyle

	dirty, added bool
}

func newGrid(cols []ui.Column, placeholder string) *grid {
	g := &grid{t: &ui.Table{Columns: cols, Placeholder: placeholder}, byID: map[string]int{}}
	g.t.Len = func() int { return len(g.rows) }
	g.t.Cell = func(r, c int) string {
		if c < len(g.rows[r].cells) {
			return g.rows[r].cells[c]
		}
		return ""
	}
	g.t.Key = func(r int) string { return g.rows[r].id }
	g.t.Style = func(r, c int) ui.CellStyle {
		if g.decay {
			return decayStyle(time.Since(g.rows[r].seen))
		}
		if g.style != nil {
			return g.style(g.rows[r].cells, c)
		}
		return ui.CellStyle{}
	}
	return g
}

// upsert replaces the row with id, or appends it; an empty id always appends.
// For decay grids the last cell (the age text) is added here.
func (g *grid) upsert(id string, cells []string, now time.Time) {
	if g.decay {
		cells = append(cells, fmtAge(now, now))
	}
	if id == "" {
		id = "#" + strconv.Itoa(len(g.rows))
	}
	if i, ok := g.byID[id]; ok {
		g.rows[i] = gridRow{id, cells, now}
		g.dirty = true
		return
	}
	g.byID[id] = len(g.rows)
	g.rows = append(g.rows, gridRow{id, cells, now})
	g.added = true
}

// reset replaces all rows.
func (g *grid) reset(rows [][]string) {
	g.rows, g.byID = nil, map[string]int{}
	for i, c := range rows {
		id := "#" + strconv.Itoa(i)
		g.byID[id] = i
		g.rows = append(g.rows, gridRow{id: id, cells: c})
	}
	g.dirty = true
}

// age refreshes the Last Seen text of every row.
func (g *grid) age(now time.Time) {
	if !g.decay {
		return
	}
	for i := range g.rows {
		c := g.rows[i].cells
		c[len(c)-1] = fmtAge(g.rows[i].seen, now)
	}
	g.dirty = true
}

func (g *grid) flush() {
	switch {
	case g.dirty:
		g.t.Refresh()
	case g.added:
		g.t.Appended()
	}
	g.dirty, g.added = false, false
}
