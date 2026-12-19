//go:build windows

// dialog_hosts_file.go — System Hosts File editor dialog.
//
// Opened via Tools > Hosts File…
// Displays entries from the system hosts file (Windows: C:\Windows\System32\drivers\etc\hosts,
// Linux: /etc/hosts). Entries are fetched via the sensor service (hosts-snapshot command).
// Adding or removing entries requires an elevated sensor on most systems.
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
// The Add-Entry sub-dialog below is unrelated plumbing (a small modal), kept
// as-is.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────────┐
//   │  Filter…                                                      │
//   ├──────────────────────────────────────────────────────────────┤
//   │  IP Address         │ Hostnames                │ Comment      │
//   │  …                                                            │
//   ├──────────────────────────────────────────────────────────────┤
//   │  [Add Entry]                         [Refresh]               │
//   └──────────────────────────────────────────────────────────────┘

package guiwin

import (
	"strings"
	"syscall"

	"github.com/demicloud/net-scope/internal/netinfo"
)

// ---------------------------------------------------------------------------
// Control IDs — add-entry dialog
// ---------------------------------------------------------------------------

const (
	idAddHostIP = iota + 1
	idAddHostNames
	idAddHostOK
	idAddHostCancel
	idAddHostIPLabel
	idAddHostHNLabel
)

var hostsFileColTitles = []string{"IP Address", "Hostnames", "Comment"}

func hostsColWidths(total int32) []int32 {
	ipW := int32(130)
	commentW := int32(160)
	hnW := total - ipW - commentW - 4
	if hnW < 150 {
		hnW = 150
	}
	return []int32{ipW, hnW, commentW}
}

func hostsRowCells(e netinfo.HostsEntry) []string {
	return []string{e.IP, strings.Join(e.Hostnames, " "), e.Comment}
}

func hostsEntryMatchesFilter(e netinfo.HostsEntry, f string) bool {
	return strings.Contains(strings.ToLower(e.IP), f) ||
		strings.Contains(strings.ToLower(strings.Join(e.Hostnames, " ")), f) ||
		strings.Contains(strings.ToLower(e.Comment), f)
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idHostsCopyIP = iota + 1
	idHostsCopyHostname
	idHostsCopyRow
	idHostsDeleteEntry
)

func showHostsContextMenu(d *SnapshotDialog[netinfo.HostsEntry], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	hasSelection := row >= 0
	mf := menuFlagIfSelected(hasSelection)

	appendMenu(menu, mf(MF_STRING), idHostsCopyIP, "Copy IP")
	appendMenu(menu, mf(MF_STRING), idHostsCopyHostname, "Copy Hostnames")
	appendMenu(menu, mf(MF_STRING), idHostsCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendMenu(menu, mf(MF_STRING), idHostsDeleteEntry, "Delete Entry")

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idHostsCopyIP:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 0))
	case idHostsCopyHostname:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idHostsCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(hostsFileColTitles))))
		}
	case idHostsDeleteEntry:
		hostsDeleteSelected(d, parent)
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(hostsFileColTitles)), hostsFileColTitles, nil)
	}
}

// ---------------------------------------------------------------------------
// Delete helpers
// ---------------------------------------------------------------------------

// hostsEntryTarget builds the "IP\thostname1 hostname2..." key used by
// requestHostsDelete to identify a hosts file line.
func hostsEntryTarget(e netinfo.HostsEntry) string {
	return e.IP + "\t" + strings.Join(e.Hostnames, " ")
}

// hostsDeleteSelected deletes all selected list rows.
func hostsDeleteSelected(d *SnapshotDialog[netinfo.HostsEntry], parent HWND) {
	if !serviceRunning() {
		showInfo(parent, "The sensor service is not running.\n\nStart the sensor from the toolbar and try again.", "Hosts File")
		return
	}
	rows := listViewGetSelectedRows(d.ListView())
	if len(rows) == 0 {
		return
	}
	noun := "entry"
	if len(rows) > 1 {
		noun = "entries"
	}
	if !confirmDestructive(parent,
		"Delete the selected hosts file "+noun+"?\n\nThis requires an elevated sensor; the operation may fail if the sensor is not running as administrator.",
		"Hosts File") {
		return
	}
	for _, r := range rows {
		// Reconstruct the target from the list display (fallback to looking
		// up in d.Rows() for the exact hostnames list).
		ip := listViewGetCellText(d.ListView(), r, 0)
		hn := listViewGetCellText(d.ListView(), r, 1)
		target := ip + "\t" + hn
		// Prefer the original entry from the last snapshot for accurate matching.
		for _, e := range d.Rows() {
			if e.IP == ip && strings.Join(e.Hostnames, " ") == hn {
				target = hostsEntryTarget(e)
				break
			}
		}
		requestHostsDelete(target)
	}
}

// ---------------------------------------------------------------------------
// Add-entry dialog
// ---------------------------------------------------------------------------

var (
	hwndAddHostIP    HWND
	hwndAddHostNames HWND
)

// hostsAddResult holds the result of the add-entry dialog.
var hostsAddResult struct {
	ip        string
	hostnames []string
	ok        bool
}

var addHostWndProc = syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch uint32(msg) {
	case WM_CREATE:
		createAddHostControls(HWND(hwnd))
		return 0

	case WM_CTLCOLORSTATIC:
		return ctlColorDialog(wParam)

	case WM_COMMAND:
		switch loword(wParam) {
		case idAddHostOK:
			ip := strings.TrimSpace(getWindowText(hwndAddHostIP))
			parts := strings.Fields(getWindowText(hwndAddHostNames))
			if ip == "" || len(parts) == 0 {
				showInfo(HWND(hwnd), "Enter an IP address and at least one hostname.", "Add Entry")
				return 0
			}
			hostsAddResult.ip = ip
			hostsAddResult.hostnames = parts
			hostsAddResult.ok = true
			closeModal(HWND(hwnd))
		case idAddHostCancel:
			hostsAddResult.ok = false
			closeModal(HWND(hwnd))
		}
		return 0

	case WM_CLOSE:
		hostsAddResult.ok = false
		closeModal(HWND(hwnd))
		return 0
	}
	return defWindowProc(HWND(hwnd), uint32(msg), wParam, lParam)
})

func createAddHostControls(hwnd HWND) {
	inst := getModuleHandle()
	r := getClientRect(hwnd)
	cW := r.Right

	const pad int32 = 10
	const labelH int32 = 16
	const editH int32 = 22
	const gap int32 = 4
	const btnH int32 = 26
	const btnW int32 = 80

	y := pad

	// IP label + edit
	createWindowEx(0, "STATIC", "IP Address:",
		WS_CHILD|WS_VISIBLE|SS_LEFT,
		pad, y, cW-pad*2, labelH, hwnd, HMENU(idAddHostIPLabel), inst)
	y += labelH + 2
	ipEd, _ := createWindowEx(WS_EX_CLIENTEDGE, "EDIT", "",
		WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,
		pad, y, cW-pad*2, editH, hwnd, HMENU(idAddHostIP), inst)
	hwndAddHostIP = ipEd
	y += editH + gap + 4

	// Hostnames label + edit
	createWindowEx(0, "STATIC", "Hostnames (space-separated):",
		WS_CHILD|WS_VISIBLE|SS_LEFT,
		pad, y, cW-pad*2, labelH, hwnd, HMENU(idAddHostHNLabel), inst)
	y += labelH + 2
	hnEd, _ := createWindowEx(WS_EX_CLIENTEDGE, "EDIT", "",
		WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,
		pad, y, cW-pad*2, editH, hwnd, HMENU(idAddHostNames), inst)
	hwndAddHostNames = hnEd
	y += editH + gap + 8

	// OK / Cancel
	makePushButton(hwnd, "OK", idAddHostOK, cW-pad-btnW*2-8, y, btnW, btnH)
	makePushButton(hwnd, "Cancel", idAddHostCancel, cW-pad-btnW, y, btnW, btnH)
}

// showAddHostEntryDialog shows a modal dialog to collect IP + hostnames, then
// sends a hosts-add request to the sensor service.
func showAddHostEntryDialog(parent HWND) {
	if !serviceRunning() {
		showInfo(parent, "The sensor service is not running.\n\nStart the sensor from the toolbar and try again.", "Hosts File")
		return
	}

	hostsAddResult.ok = false
	hostsAddResult.ip = ""
	hostsAddResult.hostnames = nil

	registerDialogClass("NetScopeAddHost", addHostWndProc)
	dlg, err := createWindowEx(
		WS_EX_DLGMODALFRAME,
		"NetScopeAddHost", "Add Hosts Entry",
		WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN,
		0, 0, 340, 165,
		parent, 0, getModuleHandle(),
	)
	if err != nil || dlg == 0 {
		return
	}
	centerWindowOver(dlg, parent)
	setFontAllChildren(dlg, appFont)
	showWindow(dlg, SW_SHOW)
	updateWindow(dlg)
	runModal(dlg, parent)

	if !hostsAddResult.ok {
		return
	}
	if !requestHostsAdd(hostsAddResult.ip, hostsAddResult.hostnames) {
		showError(parent, ErrSendCommand, "Failed to send command to sensor service.", "Hosts File")
	}
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var hostsDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.HostsEntry]{
	ClassName: "NetScopeHosts",
	Title:     "Hosts File",
	Width:     680,
	Height:    420,
	Cols: SnapshotColSpec[netinfo.HostsEntry]{
		Titles:  hostsFileColTitles,
		Widths:  hostsColWidths,
		Cells:   hostsRowCells,
		Matches: hostsEntryMatchesFilter,
	},
	RequestFn:     requestHostsSnapshot,
	NotRunningMsg: "The sensor service is not running.\n\nStart the sensor from the toolbar, then use Refresh.",
	RightButton: &SnapshotButtonSpec[netinfo.HostsEntry]{
		Label: "Add Entry…", Width: 90,
		OnClick: func(d *SnapshotDialog[netinfo.HostsEntry]) { showAddHostEntryDialog(d.HWND()) },
	},
	ContextMenu: showHostsContextMenu,
})

// showHostsDialog opens (or focuses) the modeless Hosts File dialog.
func showHostsDialog(parent HWND) { hostsDlg.Show(parent) }

// closeHostsDialog tears down the Hosts File dialog.
func closeHostsDialog() { hostsDlg.Close() }

// hostsDialogAddRow is called on the UI thread for each WM_HOSTS_SNAP_ENTRY.
func hostsDialogAddRow(e netinfo.HostsEntry) { hostsDlg.AddRow(e) }

// hostsDialogLoadingDone is called on WM_HOSTS_SNAP_DONE.
func hostsDialogLoadingDone() { hostsDlg.LoadingDone() }

// hostsDialogRefresh is called after a hosts-add/hosts-delete op succeeds.
func hostsDialogRefresh() { hostsDlg.Refresh() }
