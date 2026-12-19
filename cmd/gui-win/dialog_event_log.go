//go:build windows

// dialog_event_log.go — Network Event Log viewer dialog.
//
// Opened via Tools > Network Event Log…
// Queries the Windows Event Log for network-relevant entries via the sensor
// service ("eventlog-snapshot" command). Requires elevation to read the
// Security log (Firewall drops); the System log sources work without it.
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────┐
//   │  Filter…                                                  │
//   ├──────────────────────────────────────────────────────────┤
//   │  Time              │ Source              │ ID   │ Level  │ Summary
//   │  …                                                        │
//   ├──────────────────────────────────────────────────────────┤
//   │  [Refresh]                                                │
//   └──────────────────────────────────────────────────────────┘

package guiwin

import (
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
)

var evtLogColTitles = []string{"Time", "Source", "Event ID", "Level", "Summary"}

func evtLogColWidths(total int32) []int32 {
	timeW := int32(145)
	sourceW := int32(220)
	idW := int32(65)
	levelW := int32(80)
	summaryW := total - timeW - sourceW - idW - levelW - 4
	if summaryW < 100 {
		summaryW = 100
	}
	return []int32{timeW, sourceW, idW, levelW, summaryW}
}

func evtLogRowCells(e netinfo.EventLogEntry) []string {
	// Format the timestamp: strip the 'T' and timezone for display brevity.
	ts := e.Time
	if len(ts) >= 19 {
		ts = ts[:10] + " " + ts[11:19]
	}
	return []string{
		ts,
		e.Source,
		evtLogIDStr(e.EventID),
		e.Level,
		e.Summary,
	}
}

// evtLogEntryMatchesFilter returns true when entry matches the active filter.
func evtLogEntryMatchesFilter(e netinfo.EventLogEntry, f string) bool {
	if f == "" {
		return true
	}
	return strings.Contains(strings.ToLower(e.Time), f) ||
		strings.Contains(strings.ToLower(e.Source), f) ||
		strings.Contains(strings.ToLower(e.Log), f) ||
		strings.Contains(strings.ToLower(e.Level), f) ||
		strings.Contains(strings.ToLower(e.Summary), f) ||
		strings.Contains(evtLogIDStr(e.EventID), f)
}

func evtLogIDStr(id uint32) string {
	if id == 0 {
		return "0"
	}
	buf := [10]byte{}
	pos := len(buf)
	for id > 0 {
		pos--
		buf[pos] = byte('0' + id%10)
		id /= 10
	}
	return string(buf[pos:])
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idEvtLogCopyTime = iota + 1
	idEvtLogCopySource
	idEvtLogCopyID
	idEvtLogCopySummary
	idEvtLogCopyRow
)

func showEvtLogContextMenu(d *SnapshotDialog[netinfo.EventLogEntry], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	mf := func() uint32 {
		if row < 0 {
			return MF_STRING | MF_GRAYED
		}
		return MF_STRING
	}

	appendMenu(menu, mf(), idEvtLogCopyTime, "Copy Time")
	appendMenu(menu, mf(), idEvtLogCopySource, "Copy Source")
	appendMenu(menu, mf(), idEvtLogCopyID, "Copy Event ID")
	appendMenu(menu, mf(), idEvtLogCopySummary, "Copy Summary")
	appendMenu(menu, mf(), idEvtLogCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idEvtLogCopyTime:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 0))
	case idEvtLogCopySource:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idEvtLogCopyID:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 2))
	case idEvtLogCopySummary:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 4))
	case idEvtLogCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(evtLogColTitles))))
		}
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(evtLogColTitles)), evtLogColTitles, nil)
	}
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var evtLogDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.EventLogEntry]{
	ClassName: "NetScopeEvtLog",
	Title:     "Network Event Log",
	Width:     900,
	Height:    520,
	Cols: SnapshotColSpec[netinfo.EventLogEntry]{
		Titles:  evtLogColTitles,
		Widths:  evtLogColWidths,
		Cells:   evtLogRowCells,
		Matches: evtLogEntryMatchesFilter,
	},
	RequestFn:   requestEventLogSnapshot,
	ContextMenu: showEvtLogContextMenu,
	OnEmpty: func(d *SnapshotDialog[netinfo.EventLogEntry]) {
		// The loading overlay doubles as the empty-state label here.
		if hint := d.LoadingHint(); hint != 0 {
			setWindowText(hint, "No network events found in the last 24 hours.")
			showWindow(hint, SW_SHOW)
		}
	},
})

// showEvtLogDialog opens (or focuses) the Network Event Log dialog.
func showEvtLogDialog(parent HWND) { evtLogDlg.Show(parent) }

// closeEvtLogDialog destroys the dialog and resets state.
func closeEvtLogDialog() { evtLogDlg.Close() }

// evtLogDialogAddRow is called from the main WndProc for WM_EVT_SNAP_ENTRY.
func evtLogDialogAddRow(e netinfo.EventLogEntry) { evtLogDlg.AddRow(e) }

// evtLogDialogLoadingDone is called from the main WndProc for WM_EVT_SNAP_DONE.
func evtLogDialogLoadingDone() { evtLogDlg.LoadingDone() }
