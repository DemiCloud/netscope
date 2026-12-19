//go:build windows

// dialog_connections.go — Active TCP/UDP Connections viewer dialog.
//
// Opened via Tools > Active Connections…
// Shows all open TCP and UDP sockets with PID and process name. Fetched from
// the sensor service via the "socket-snapshot" command (process names for
// system processes are more complete when the sensor is elevated).
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────────────────────┐
//   │  Filter…                                                                  │
//   ├──────────────────────────────────────────────────────────────────────────┤
//   │ Proto │ Local               │ Remote              │ State       │ PID │ Process │
//   │  …                                                                        │
//   ├──────────────────────────────────────────────────────────────────────────┤
//   │  [Refresh]                                                                │
//   └──────────────────────────────────────────────────────────────────────────┘

package guiwin

import (
	"fmt"
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
)

var connColTitles = []string{"Proto", "Local", "Remote", "State", "PID", "Process"}

func connColWidths(total int32) []int32 {
	protoW := int32(50)
	stateW := int32(105)
	pidW := int32(55)
	localW := int32(165)
	remoteW := int32(165)
	processW := total - protoW - stateW - pidW - localW - remoteW - 4
	if processW < 80 {
		processW = 80
	}
	return []int32{protoW, localW, remoteW, stateW, pidW, processW}
}

func connRowCells(e netinfo.SocketEntry) []string {
	local := connAddrStr(e.LocalAddr, e.LocalPort)
	remote := connAddrStr(e.RemoteAddr, e.RemotePort)
	pid := ""
	if e.PID != 0 {
		pid = fmt.Sprintf("%d", e.PID)
	}
	return []string{e.Proto, local, remote, e.State, pid, e.Process}
}

func connAddrStr(addr string, port uint16) string {
	if addr == "" || port == 0 {
		return "—" // em-dash for "not applicable"
	}
	// Wrap IPv6 addresses in brackets.
	if strings.ContainsRune(addr, ':') {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

func connEntryMatchesFilter(e netinfo.SocketEntry, f string) bool {
	local := strings.ToLower(connAddrStr(e.LocalAddr, e.LocalPort))
	remote := strings.ToLower(connAddrStr(e.RemoteAddr, e.RemotePort))
	return strings.Contains(strings.ToLower(e.Proto), f) ||
		strings.Contains(local, f) ||
		strings.Contains(remote, f) ||
		strings.Contains(strings.ToLower(e.State), f) ||
		strings.Contains(strings.ToLower(e.Process), f) ||
		strings.Contains(fmt.Sprintf("%d", e.PID), f)
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idConnCopyLocal = iota + 1
	idConnCopyRemote
	idConnCopyProcess
	idConnCopyRow
)

func showConnContextMenu(d *SnapshotDialog[netinfo.SocketEntry], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	hasSelection := row >= 0
	mf := menuFlagIfSelected(hasSelection)

	appendMenu(menu, mf(MF_STRING), idConnCopyLocal, "Copy Local")
	appendMenu(menu, mf(MF_STRING), idConnCopyRemote, "Copy Remote")
	appendMenu(menu, mf(MF_STRING), idConnCopyProcess, "Copy Process")
	appendMenu(menu, mf(MF_STRING), idConnCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idConnCopyLocal:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idConnCopyRemote:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 2))
	case idConnCopyProcess:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 5))
	case idConnCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(connColTitles))))
		}
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(connColTitles)), connColTitles, nil)
	}
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var connDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.SocketEntry]{
	ClassName: "NetScopeConnections",
	Title:     "Active Connections",
	Width:     820,
	Height:    480,
	Cols: SnapshotColSpec[netinfo.SocketEntry]{
		Titles:  connColTitles,
		Widths:  connColWidths,
		Cells:   connRowCells,
		Matches: connEntryMatchesFilter,
	},
	RequestFn:     requestSocketSnapshot,
	NotRunningMsg: "The sensor service is not running.\n\nStart or elevate the sensor from the toolbar, then use Refresh.",
	ContextMenu:   showConnContextMenu,
})

// showConnectionsDialog opens (or focuses) the modeless Active Connections dialog.
func showConnectionsDialog(parent HWND) { connDlg.Show(parent) }

// closeConnectionsDialog destroys the modeless Active Connections dialog.
func closeConnectionsDialog() { connDlg.Close() }

// connDialogAddRow is called on the UI thread for each WM_SOCKET_SNAP_ENTRY.
func connDialogAddRow(e netinfo.SocketEntry) { connDlg.AddRow(e) }

// connDialogLoadingDone is called on WM_SOCKET_SNAP_DONE.
func connDialogLoadingDone() { connDlg.LoadingDone() }
