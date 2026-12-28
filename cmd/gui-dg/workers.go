package guidg

import (
	"fmt"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// workExpire is how long a finished queue item stays listed.
const workExpire = 10 * time.Second

// workState is one sensor's background-work picture, kept for as long as the
// sensor is known so the dialog shows current state when it opens.
type workState struct {
	order   []string // worker names in first-seen order
	workers map[string]scan.WorkerStatus
	qorder  []string // queue IPs in first-seen order
	queue   map[string]scan.WorkItemState
	done    map[string]time.Time // finish time of done/dead items
}

func newWorkState() *workState {
	return &workState{workers: map[string]scan.WorkerStatus{}, queue: map[string]scan.WorkItemState{}, done: map[string]time.Time{}}
}

// apply folds one service message in; it reports whether anything changed.
func (s *workState) apply(m *scan.ServiceMsg, now time.Time) bool {
	changed := false
	if ws := m.WorkerStatus; ws != nil {
		if _, ok := s.workers[ws.Name]; !ok {
			s.order = append(s.order, ws.Name)
		}
		s.workers[ws.Name] = *ws
		changed = true
	}
	if wi := m.WorkUpdate; wi != nil {
		if _, ok := s.queue[wi.IP]; !ok {
			s.qorder = append(s.qorder, wi.IP)
		}
		s.queue[wi.IP] = wi.State
		if wi.State == scan.WorkDone || wi.State == scan.WorkDead {
			s.done[wi.IP] = now
		} else {
			delete(s.done, wi.IP)
		}
		changed = true
	}
	return changed
}

// expire drops finished items older than workExpire.
func (s *workState) expire(now time.Time) bool {
	changed := false
	for ip, t := range s.done {
		if now.Sub(t) >= workExpire {
			delete(s.done, ip)
			delete(s.queue, ip)
			changed = true
		}
	}
	if changed {
		keep := s.qorder[:0]
		for _, ip := range s.qorder {
			if _, ok := s.queue[ip]; ok {
				keep = append(keep, ip)
			}
		}
		s.qorder = keep
	}
	return changed
}

// counts returns queue totals by state.
func (s *workState) counts() (queued, running, finished int) {
	for _, st := range s.queue {
		switch st {
		case scan.WorkQueued:
			queued++
		case scan.WorkRunning:
			running++
		default:
			finished++
		}
	}
	return
}

func (s *workState) summary() string {
	q, r, f := s.counts()
	return fmt.Sprintf("%d queued \u00b7 %d running \u00b7 %d finished", q, r, f)
}

func workerCells(ws scan.WorkerStatus) []string {
	st := "Stopped"
	if ws.Running {
		st = "Running"
	}
	d := ws.Detail
	if d == "" {
		d = emDash
	}
	return []string{ws.Name, st, d}
}

// workState returns (creating) the state for sensor svc.
func (w *window) workStateFor(svc *Service) *workState {
	if w.work == nil {
		w.work = map[*Service]*workState{}
	}
	s := w.work[svc]
	if s == nil {
		s = newWorkState()
		w.work[svc] = s
	}
	return s
}

type workersWin struct {
	*toolWin
	st      *workState
	workers *ui.Table
	queue   *ui.Table
}

func (w *window) openWorkers(svc *Service) {
	st := w.workStateFor(svc)
	w.openTool(svc, "workers", "Background Workers", ui.Size{W: 620, H: 520}, func(t *toolWin) tool {
		d := &workersWin{toolWin: t, st: st}
		d.workers = &ui.Table{
			Columns:     []ui.Column{{Title: "Worker", Width: 200}, {Title: "State", Width: 90}, {Title: "Detail", Width: 280}},
			Len:         func() int { return len(st.order) },
			Cell:        func(r, c int) string { return workerCells(st.workers[st.order[r]])[c] },
			Placeholder: "No workers reported.",
		}
		d.workers.OnMenu = func(row int) []ui.MenuItem {
			if row < 0 || row >= len(st.order) {
				return nil
			}
			return copyCellItems(d.workers, []string{"Worker", "State", "Detail"}, workerCells(st.workers[st.order[row]]), d.win.SetClipboard)
		}
		d.queue = &ui.Table{
			Columns: []ui.Column{{Title: "Host", Width: 200}, {Title: "State", Width: 120}},
			Len:     func() int { return len(st.qorder) },
			Cell: func(r, c int) string {
				ip := st.qorder[r]
				if c == 0 {
					return ip
				}
				return capitalize(string(st.queue[ip]))
			},
			Placeholder: "Scan queue is empty.",
		}
		d.queue.OnMenu = func(row int) []ui.MenuItem {
			if row < 0 || row >= len(st.qorder) {
				return nil
			}
			ip := st.qorder[row]
			return copyCellItems(d.queue, []string{"Host", "State"}, []string{ip, capitalize(string(st.queue[ip]))}, d.win.SetClipboard)
		}
		return d
	})
}

func (d *workersWin) route(*scan.ServiceMsg) {}

func (d *workersWin) tick() {
	if d.st.expire(time.Now()) {
		d.queue.Refresh()
	}
	d.workers.Refresh()
	d.queue.Refresh()
}

func (d *workersWin) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	c.Fill(r, th.Background)
	pad := c.Px(8)
	y := r.Y + pad
	c.Text("Service Workers", r.X+pad, y, 13, true, th.Muted)
	y += c.Px(22)
	h := (r.H - c.Px(130)) / 2
	d.workers.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: h})
	y += h + pad
	c.Text("Scan Queue \u2014 "+d.st.summary(), r.X+pad, y, 13, true, th.Muted)
	y += c.Px(22)
	d.queue.Draw(c, ui.Rect{X: r.X, Y: y, W: r.W, H: r.H - (y - r.Y) - c.Px(48)})
	c.Button("Close", r.X+r.W-pad-c.Px(70), r.Y+r.H-c.Px(40), 0, d.win.Quit)
}

func (d *workersWin) Event(e ui.Event) bool {
	if e.Kind == ui.EventKey && e.Key == ui.KeyEscape {
		d.win.Quit()
		return true
	}
	if d.queue.Event(e) {
		return true
	}
	return d.workers.Event(e)
}
