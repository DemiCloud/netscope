//go:build windows

// dialog_dns_cache.go — DNS Resolver Cache viewer dialog.
//
// Opened via Tools > DNS Cache…
// Shows entries in the Windows DNS Client service resolver cache. Entries are
// fetched from the sensor service via the "dns-snapshot" command; clearing is
// done via "dns-clear" (usually does not require elevation).
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────┐
//   │  Filter…                                                  │
//   ├──────────────────────────────────────────────────────────┤
//   │  Record Name                           │ Type            │
//   │  …                                                        │
//   ├──────────────────────────────────────────────────────────┤
//   │  [Refresh]                              [Clear All]       │
//   └──────────────────────────────────────────────────────────┘

package guiwin

import (
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
)

var dnsColTitles = []string{"Record Name", "Type"}

func dnsColWidths(total int32) []int32 {
	typeW := int32(70)
	nameW := total - typeW - 4
	if nameW < 100 {
		nameW = 100
	}
	return []int32{nameW, typeW}
}

func dnsEntryMatchesFilter(e netinfo.DNSCacheEntry, f string) bool {
	return strings.Contains(strings.ToLower(e.Name), f) ||
		strings.Contains(strings.ToLower(e.Type), f)
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idDNSCopyName = iota + 1
	idDNSCopyType
	idDNSCopyRow
	idDNSDeleteEntry
	idDNSClearAll
)

func showDNSContextMenu(d *SnapshotDialog[netinfo.DNSCacheEntry], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	hasSelection := row >= 0
	mf := menuFlagIfSelected(hasSelection)

	appendMenu(menu, mf(MF_STRING), idDNSCopyName, "Copy Name")
	appendMenu(menu, mf(MF_STRING), idDNSCopyType, "Copy Type")
	appendMenu(menu, mf(MF_STRING), idDNSCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendMenu(menu, mf(MF_STRING), idDNSDeleteEntry, "Delete Entry")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendMenu(menu, MF_STRING, idDNSClearAll, "Clear All Cache")

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idDNSCopyName:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 0))
	case idDNSCopyType:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idDNSCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(dnsColTitles))))
		}
	case idDNSDeleteEntry:
		selRows := listViewGetSelectedRows(d.ListView())
		if len(selRows) > 0 {
			if !serviceRunning() {
				showInfo(parent, "Sensor service is not running. Start the sensor and try again.", "DNS Cache")
			} else {
				for _, r := range selRows {
					name := listViewGetCellText(d.ListView(), r, 0)
					if name != "" {
						requestDNSDelete(name)
					}
				}
			}
		}
	case idDNSClearAll:
		dnsConfirmClearAll(parent)
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(dnsColTitles)), dnsColTitles, nil)
	}
}

// ---------------------------------------------------------------------------
// Clear confirmation
// ---------------------------------------------------------------------------

func dnsConfirmClearAll(parent HWND) {
	if confirmYesNo(parent,
		"Clear the Windows DNS resolver cache?\n\nAll cached lookups will be discarded. Windows will re-query DNS servers as needed.",
		"DNS Cache") {
		if !requestDNSClear() {
			showInfo(parent, "Sensor service is not running. Start the sensor and try again.", "DNS Cache")
		}
	}
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var dnsCacheDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.DNSCacheEntry]{
	ClassName: "NetScopeDNSCache",
	Title:     "DNS Resolver Cache",
	Width:     560,
	Height:    460,
	Cols: SnapshotColSpec[netinfo.DNSCacheEntry]{
		Titles: dnsColTitles,
		Widths: dnsColWidths,
		Cells: func(e netinfo.DNSCacheEntry) []string {
			return []string{e.Name, e.Type}
		},
		Matches: dnsEntryMatchesFilter,
	},
	RequestFn:     requestDNSSnapshot,
	NotRunningMsg: "The sensor service is not running.\n\nStart the sensor from the toolbar, then use Refresh.",
	RightButton: &SnapshotButtonSpec[netinfo.DNSCacheEntry]{
		Label: "Clear All", Width: 90,
		OnClick: func(d *SnapshotDialog[netinfo.DNSCacheEntry]) { dnsConfirmClearAll(d.HWND()) },
	},
	ContextMenu: showDNSContextMenu,
})

// showDNSCacheDialog opens (or focuses) the modeless DNS Cache dialog.
func showDNSCacheDialog(parent HWND) { dnsCacheDlg.Show(parent) }

// closeDNSCacheDialog destroys the modeless DNS Cache dialog.
func closeDNSCacheDialog() { dnsCacheDlg.Close() }

// dnsCacheDialogAddRow is called on the UI thread for each WM_DNS_SNAP_ENTRY.
func dnsCacheDialogAddRow(e netinfo.DNSCacheEntry) { dnsCacheDlg.AddRow(e) }

// dnsCacheDialogLoadingDone is called on WM_DNS_SNAP_DONE.
func dnsCacheDialogLoadingDone() { dnsCacheDlg.LoadingDone() }

// dnsCacheDialogRefresh is called after a dns-delete/dns-clear op succeeds.
func dnsCacheDialogRefresh() { dnsCacheDlg.Refresh() }
