package guidg

import (
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/DemiCloud/DemiGlass/ui"
)

// tableText is rows under their titles in space-aligned columns, without the
// columns that are empty in every row. It is meant to be pasted and read;
// "Copy as" is for spreadsheets and scripts.
func tableText(titles []string, rows [][]string) string {
	var keep []int
	for c := range titles {
		if slices.ContainsFunc(rows, func(r []string) bool { return c < len(r) && r[c] != "" && r[c] != emDash }) {
			keep = append(keep, c)
		}
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, r := range append([][]string{titles}, rows...) {
		line := make([]string, len(keep))
		for i, c := range keep {
			if c < len(r) {
				line[i] = tsvCell(r[c])
			}
		}
		fmt.Fprintln(w, strings.Join(line, "\t"))
	}
	w.Flush()
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return strings.Join(lines, "\n")
}

// shownTitles are the titles of t's visible columns in display order, matching
// the rows of t.Rows.
func shownTitles(t *ui.Table) []string {
	var out []string
	for _, i := range t.ColumnOrder() {
		if !t.Columns[i].Hidden {
			out = append(out, t.Columns[i].Title)
		}
	}
	return out
}
