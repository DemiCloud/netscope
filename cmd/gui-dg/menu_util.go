package guidg

import "github.com/DemiCloud/DemiGlass/ui"

// openMenu opens a context menu of plain labels at x, y; pick gets the index.
func openMenu(c *ui.Canvas, x, y int32, labels []string, pick func(int)) {
	items := make([]ui.MenuItem, len(labels))
	for i, l := range labels {
		items[i] = ui.MenuItem{Label: l, Do: func() { pick(i) }}
	}
	c.OpenMenuItems(x, y, items)
}
