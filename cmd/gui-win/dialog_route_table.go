//go:build windows

// dialog_route_table.go — IPv4 Route Table viewer dialog.
//
// Opened via Tools > Route Table…
// Shows the system IPv4 forwarding table. Entries are fetched from the sensor
// service via the "route-snapshot" command. Route deletion requires elevation
// because DeleteIpForwardEntry demands admin rights.
//
// Built on the generic snapshot-list dialog (fw_snapshot_dialog.go) — see
// that file for the shared filter/list/loading/footer/lifecycle mechanics.
//
// Layout:
//   ┌──────────────────────────────────────────────────────────┐
//   │  Filter…                                                  │
//   ├──────────────────────────────────────────────────────────┤
//   │  Destination  │ Gateway  │  If  │ Metric │ Proto │ Type  │
//   │  …                                                        │
//   ├──────────────────────────────────────────────────────────┤
//   │  [Refresh]                                                │
//   └──────────────────────────────────────────────────────────┘

package guiwin

import (
	"fmt"
	"net"
	"strings"

	"github.com/demicloud/net-scope/internal/netinfo"
)

var routeColTitles = []string{"Destination", "Gateway", "Interface", "Metric", "Protocol", "Type"}

func routeColWidths(total int32) []int32 {
	ifW := int32(40)
	metricW := int32(55)
	protoW := int32(65)
	typeW := int32(60)
	gwW := int32(130)
	destW := total - gwW - ifW - metricW - protoW - typeW - 4
	if destW < 120 {
		destW = 120
	}
	return []int32{destW, gwW, ifW, metricW, protoW, typeW}
}

func routeRowCells(e netinfo.RouteEntry) []string {
	return []string{
		routeDestCIDR(e),
		e.Gateway,
		fmt.Sprintf("%d", e.IfIndex),
		fmt.Sprintf("%d", e.Metric),
		e.Protocol,
		e.Type,
	}
}

func routeEntryMatchesFilter(e netinfo.RouteEntry, f string) bool {
	cidr := strings.ToLower(routeDestCIDR(e))
	return strings.Contains(cidr, f) ||
		strings.Contains(strings.ToLower(e.Gateway), f) ||
		strings.Contains(strings.ToLower(e.Protocol), f) ||
		strings.Contains(strings.ToLower(e.Type), f) ||
		strings.Contains(fmt.Sprintf("%d", e.IfIndex), f) ||
		strings.Contains(fmt.Sprintf("%d", e.Metric), f)
}

// routeDestCIDR formats e.Dest/e.Mask as a CIDR string, e.g. "192.168.1.0/24".
func routeDestCIDR(e netinfo.RouteEntry) string {
	mask := net.ParseIP(e.Mask).To4()
	if mask == nil {
		return e.Dest
	}
	ones, _ := net.IPMask(mask).Size()
	return fmt.Sprintf("%s/%d", e.Dest, ones)
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

const (
	idRouteCopyDest = iota + 1
	idRouteCopyGW
	idRouteCopyRow
	idRouteDeleteEntry
)

func showRouteContextMenu(d *SnapshotDialog[netinfo.RouteEntry], parent HWND, row int32, pt POINT) {
	menu := createPopupMenu()
	defer destroyMenu(menu)

	hasSelection := row >= 0
	mf := menuFlagIfSelected(hasSelection)

	appendMenu(menu, mf(MF_STRING), idRouteCopyDest, "Copy Destination")
	appendMenu(menu, mf(MF_STRING), idRouteCopyGW, "Copy Gateway")
	appendMenu(menu, mf(MF_STRING), idRouteCopyRow, "Copy Row")
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendCopyAsSubmenu(menu)
	appendMenu(menu, MF_SEPARATOR, 0, "")
	appendMenu(menu, mf(MF_STRING), idRouteDeleteEntry, "Delete Route")

	cmd := trackPopupMenu(menu, TPM_LEFTALIGN|TPM_TOPALIGN|TPM_RETURNCMD, pt.X, pt.Y, parent)
	switch cmd {
	case idRouteCopyDest:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 0))
	case idRouteCopyGW:
		copyToClipboard(parent, listViewSelectedText(d.ListView(), 1))
	case idRouteCopyRow:
		if row >= 0 {
			copyToClipboard(parent, listViewGetRowTSV(d.ListView(), row, int32(len(routeColTitles))))
		}
	case idRouteDeleteEntry:
		if !serviceElevated {
			showInfo(parent,
				"Deleting routes requires an elevated sensor.\n\nUse the “Elevate Sensor” button in the toolbar.",
				"Route Table")
			return
		}
		for _, r := range listViewGetSelectedRows(d.ListView()) {
			if target := routeDeleteTarget(d, r); target != "" {
				requestRouteDelete(target)
			}
		}
	default:
		rows := listViewGetSelectedRows(d.ListView())
		handleCopyAsCmd(parent, d.ListView(), cmd, rows, int32(len(routeColTitles)), routeColTitles, nil)
	}
}

// routeDeleteTarget returns the "dest|mask|gateway" target string for the
// given visible list-row index, used by requestRouteDelete. Returns "" when
// the row index is out of range (can happen if a filter is applied and the
// visible-row index differs from d.Rows() index — in that case we look up
// Dest and Gateway from the cell text to find the matching entry).
func routeDeleteTarget(d *SnapshotDialog[netinfo.RouteEntry], listRow int32) string {
	cidr := listViewGetCellText(d.ListView(), listRow, 0)
	gw := listViewGetCellText(d.ListView(), listRow, 1)
	if cidr == "" || gw == "" {
		return ""
	}
	// Look up the full entry (with raw Mask) from the last snapshot.
	for _, e := range d.Rows() {
		if routeDestCIDR(e) == cidr && e.Gateway == gw {
			return e.Dest + "|" + e.Mask + "|" + e.Gateway
		}
	}
	// Fallback: parse the CIDR to reconstruct dest and mask.
	destIP, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	_ = destIP
	mask := net.IP(ipnet.Mask).String()
	return ipnet.IP.String() + "|" + mask + "|" + gw
}

// ---------------------------------------------------------------------------
// Dialog instance and public entry points
// ---------------------------------------------------------------------------

var routeTableDlg = newSnapshotDialog(SnapshotDialogSpec[netinfo.RouteEntry]{
	ClassName: "NetScopeRouteTable",
	Title:     "Route Table",
	Width:     780,
	Height:    480,
	Cols: SnapshotColSpec[netinfo.RouteEntry]{
		Titles:  routeColTitles,
		Widths:  routeColWidths,
		Cells:   routeRowCells,
		Matches: routeEntryMatchesFilter,
	},
	RequestFn:     requestRouteSnapshot,
	NotRunningMsg: "The sensor service is not running.\n\nStart or elevate the sensor from the toolbar, then use Refresh.",
	ContextMenu:   showRouteContextMenu,
})

// showRouteTableDialog opens (or focuses) the modeless Route Table dialog.
func showRouteTableDialog(parent HWND) { routeTableDlg.Show(parent) }

// closeRouteTableDialog destroys the modeless Route Table dialog.
func closeRouteTableDialog() { routeTableDlg.Close() }

// routeTableDialogAddRow is called on the UI thread for each WM_ROUTE_SNAP_ENTRY.
func routeTableDialogAddRow(e netinfo.RouteEntry) { routeTableDlg.AddRow(e) }

// routeTableDialogLoadingDone is called on WM_ROUTE_SNAP_DONE.
func routeTableDialogLoadingDone() { routeTableDlg.LoadingDone() }

// routeTableDialogRefresh is called after a route-delete op succeeds.
func routeTableDialogRefresh() { routeTableDlg.Refresh() }
