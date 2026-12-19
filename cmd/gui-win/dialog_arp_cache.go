//go:build windows

// dialog_arp_cache.go — ARP Cache viewer dialog.
//
// Opened via Tools > ARP Cache…
// Shows the current Windows ARP neighbour table (IPv4 → MAC). Entries are
// fetched from the sensor service via the "arp-snapshot" command so that
// delete/clear operations (which require admin) can be performed under the
// same elevated context.
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────┐
//   │  Filter…                                                  │
//   ├──────────────────────────────────────────────────────────┤
//   │  IP Address  │ MAC Address       │ Vendor     │ Type │ If│
//   │  …                                                        │
//   ├──────────────────────────────────────────────────────────┤
//   │  [Refresh]                              [Clear All]       │
//   └──────────────────────────────────────────────────────────┘

package guiwin

import (
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

var arpColTitles = []string{"IP Address", "MAC Address", "Vendor", "Type", "Interface"}

func arpColWidths(total int32) []int32 {
	ifW := int32(50)
	typeW := int32(70)
	ipW := int32(130)
	macW := int32(130)
	vendorW := total - ipW - macW - typeW - ifW - 4
	if vendorW < 80 {
		vendorW = 80
	}
	return []int32{ipW, macW, vendorW, typeW, ifW}
}

func arpRowCells(e netinfo.ARPResult) []string {
	vendor := scan.LookupVendor(mustParseMAC(e.MAC))
	if vendor == "" {
		vendor = "—"
	}
	ifStr := "—"
	if e.IfIndex > 0 {
		ifStr = uintToStr(e.IfIndex)
	}
	return []string{e.IP, e.MAC, vendor, e.Type, ifStr}
}

func arpEntryMatchesFilter(e netinfo.ARPResult, f string) bool {
	vendor := strings.ToLower(scan.LookupVendor(mustParseMAC(e.MAC)))
	for _, field := range []string{e.IP, e.MAC, vendor, e.Type} {
		if strings.Contains(strings.ToLower(field), f) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idARPCopyIP = iota + 1
	idARPCopyMAC
	idARPCopyRow
	idARPDelete
)

func showARPContextMenu(d *SnapshotDialog[netinfo.ARPResult], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	hasSelection := row >= 0
	mf := menuFlagIfSelected(hasSelection)

	appendMenu(menu, mf(MF_STRING), idARPCopyIP, "Copy IP")
	appendMenu(menu, mf(MF_STRING), idARPCopyMAC, "Copy MAC")
	appendMenu(menu, mf(MF_STRING), idARPCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)
	appendMenu(menu, MF_SEPARATOR, 0, "")
	delFlag := mf(MF_STRING)
	appendMenu(menu, delFlag, idARPDelete, "Delete Entry")

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idARPCopyIP:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 0))
	case idARPCopyMAC:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idARPCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(arpColTitles))))
		}
	case idARPDelete:
		if !serviceElevated {
			showInfo(parent,
				"Deleting ARP entries requires an elevated sensor.\n\nUse the “Elevate Sensor” button in the toolbar.",
				"ARP Cache")
			return
		}
		for _, r := range listViewGetSelectedRows(d.ListView()) {
			ip := listViewGetCellText(d.ListView(), r, 0)
			if ip != "" && ip != "—" {
				requestARPDelete(ip)
			}
		}
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(arpColTitles)), arpColTitles, nil)
	}
}

// ---------------------------------------------------------------------------
// Clear confirmation
// ---------------------------------------------------------------------------

func arpConfirmClearAll(parent HWND) {
	if !serviceElevated {
		showInfo(parent,
			"Clearing the ARP cache requires an elevated sensor.\n\nUse the “Elevate Sensor” button in the toolbar to restart the sensor with admin rights.",
			"ARP Cache")
		return
	}
	if confirmYesNo(parent,
		"Clear all dynamic ARP entries?\n\nWindows will re-learn them automatically as you communicate with local hosts.",
		"ARP Cache") {
		requestARPClear()
	}
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var arpCacheDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.ARPResult]{
	ClassName: "NetScopeARPCache",
	Title:     "ARP Cache",
	Width:     680,
	Height:    420,
	Cols: SnapshotColSpec[netinfo.ARPResult]{
		Titles:  arpColTitles,
		Widths:  arpColWidths,
		Cells:   arpRowCells,
		Matches: arpEntryMatchesFilter,
	},
	RequestFn:     requestARPSnapshot,
	NotRunningMsg: "The sensor service is not running.\n\nStart or elevate the sensor from the toolbar, then use Refresh.",
	RightButton: &SnapshotButtonSpec[netinfo.ARPResult]{
		Label: "Clear All", Width: 90,
		OnClick: func(d *SnapshotDialog[netinfo.ARPResult]) { arpConfirmClearAll(d.HWND()) },
	},
	ContextMenu: showARPContextMenu,
})

// showARPCacheDialog opens (or focuses) the modeless ARP Cache dialog.
func showARPCacheDialog(parent HWND) { arpCacheDlg.Show(parent) }

// closeARPCacheDialog destroys the modeless ARP Cache dialog.
func closeARPCacheDialog() { arpCacheDlg.Close() }

// arpCacheDialogAddRow is called on the UI thread for each WM_ARP_SNAP_ENTRY.
func arpCacheDialogAddRow(e netinfo.ARPResult) { arpCacheDlg.AddRow(e) }

// arpCacheDialogLoadingDone is called on WM_ARP_SNAP_DONE.
func arpCacheDialogLoadingDone() { arpCacheDlg.LoadingDone() }

// arpCacheDialogRefresh is called after an arp-delete/arp-clear op succeeds.
func arpCacheDialogRefresh() { arpCacheDlg.Refresh() }

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// mustParseMAC parses a MAC string; returns nil on error.
func mustParseMAC(s string) []byte {
	// net.HardwareAddr is []byte; parse manually to avoid import cycle
	// (we need scan.LookupVendor which takes net.HardwareAddr).
	// Just use the scan package's exported wrapper.
	mac, _ := parseMACBytes(s)
	return mac
}

// parseMACBytes parses a colon-separated MAC string into bytes.
// Returns nil on error.
func parseMACBytes(s string) ([]byte, bool) {
	if len(s) < 17 {
		return nil, false
	}
	b := make([]byte, 6)
	n, _ := parseMACInto(s, b)
	if n != 6 {
		return nil, false
	}
	return b, true
}

func parseMACInto(s string, b []byte) (int, error) {
	i := 0
	for _, part := range strings.Split(s, ":") {
		if i >= len(b) {
			break
		}
		var v uint64
		for _, c := range part {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= uint64(c - '0')
			case c >= 'a' && c <= 'f':
				v |= uint64(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v |= uint64(c-'A') + 10
			}
		}
		b[i] = byte(v)
		i++
	}
	return i, nil
}

// uintToStr converts a uint32 to a decimal string.
func uintToStr(n uint32) string {
	if n == 0 {
		return "0"
	}
	buf := make([]byte, 0, 10)
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	return string(buf)
}
