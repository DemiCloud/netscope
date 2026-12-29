package guidg

import (
	"fmt"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// hardeningCells is one row of the Security Check dialog.
func hardeningCells(c netinfo.HardeningCheck) []string {
	return []string{strings.ToUpper(c.Status), c.Title, c.Detail, c.Hint}
}

// hardeningRank orders fail before warn before unknown before pass.
func hardeningRank(s string) int {
	switch s {
	case netinfo.HardenFail:
		return 0
	case netinfo.HardenWarn:
		return 1
	case netinfo.HardenUnknown:
		return 2
	}
	return 3
}

// hardeningNote summarizes the failing and warning checks.
func hardeningNote(rows []netinfo.HardeningCheck) string {
	var fail, warn int
	for _, r := range rows {
		switch r.Status {
		case netinfo.HardenFail:
			fail++
		case netinfo.HardenWarn:
			warn++
		}
	}
	if fail == 0 && warn == 0 {
		return ""
	}
	return strings.TrimSpace(plural(fail, "fail") + " " + plural(warn, "warning"))
}

func plural(n int, word string) string {
	if n == 0 {
		return ""
	}
	if n > 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

func (w *window) openHardening(svc *Service) {
	openSnapshot(w, svc, SnapshotSpec[netinfo.HardeningCheck]{
		Key: "hardening", Title: "Security Check", Size: ui.Size{W: 1040, H: 360},
		Cols: []ui.Column{{Title: "Result", Width: 100}, {Title: "Check", Width: 260},
			{Title: "Detail", Width: 240}, {Title: "Remediation", Width: 420}},
		Cells: hardeningCells, Empty: "No checks for this operating system.",
		Less: func(col int, a, b netinfo.HardeningCheck) bool {
			if col == 0 {
				return hardeningRank(a.Status) < hardeningRank(b.Status)
			}
			ca, cb := hardeningCells(a), hardeningCells(b)
			return ca[col] < cb[col]
		},
		Request: func(s *Service) bool { return s.Send(scan.ServiceCmd{Cmd: "hardening-snapshot"}) },
		Entry: func(m *scan.ServiceMsg) (netinfo.HardeningCheck, bool) {
			if m.HardeningEntry != nil {
				return *m.HardeningEntry, true
			}
			return netinfo.HardeningCheck{}, false
		},
		Done: func(m *scan.ServiceMsg) bool { return m.HardeningSnapDone },
		Note: hardeningNote,
	})
}
