package guidg

import "github.com/DemiCloud/DemiGlass/ui"

// scannerView is the Scanner tab: the scan controls above the host table.
type scannerView struct {
	w  *window
	pv *pageView
}

func (v *scannerView) Draw(c *ui.Canvas, r ui.Rect) {
	w := v.w
	rows := ui.Down(r, 0, ui.Fixed(c.Px(40)), ui.Flex(1))
	bar := rows[0]
	by := bar.Y + c.Px(6)
	w.target.Draw(c, bar.X+c.Px(8), by, c.Px(360))
	x := bar.X + c.Px(376)
	if w.detectReady {
		w.applyDetect(c)
	}
	bx := x
	x += c.Button("Detect", x, by, 0, func() { w.detectSubnet(bx, by) }) + c.Px(8)
	if w.scanning {
		x += c.Button("Stop", x, by, 0, w.stopScan)
	} else {
		x += c.Button("Scan", x, by, 0, w.startScan)
	}
	x += c.Px(16)
	x += c.Checkbox(x, by, w.activeOnly, "Active only", w.toggleActiveOnly) + c.Px(16)
	w.preset.Draw(c, x, by, c.Px(110))
	v.pv.Draw(c, rows[1])
}

func (v *scannerView) Event(e ui.Event) bool {
	return v.w.preset.Event(e) || v.pv.Event(e)
}
