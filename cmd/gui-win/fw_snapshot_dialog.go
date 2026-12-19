//go:build windows

// Win32 framework — generic "snapshot list" dialog.
//
// This file is part of the Win32 framework layer (see fw_win32.go). It owns
// the structure shared by every modeless dialog that streams a filterable,
// sortable table from the sensor service and shows it in a ListView: filter
// edit → ListView → "Loading…" overlay → Refresh (+ optional second) footer
// button → right-click context menu → snapshot population
// (AddRow/LoadingDone) → filter predicate → singleton show/focus/close
// lifecycle.
//
// A concrete dialog (see dialog_dns_cache.go for the smallest example)
// becomes a SnapshotDialogSpec[T] value plus whatever is genuinely
// feature-specific: column widths, row formatting, the filter predicate,
// and the right-click context menu.
//
// Per-instance Win32 control IDs (idSnap*) are safe to share across every
// dialog built on this type: Win32 only requires a control ID to be unique
// within its own window, and each instance is its own window class.

package guiwin

import (
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	idSnapFilter  int32 = 1
	idSnapList    int32 = 2
	idSnapRefresh int32 = 3
	idSnapRight   int32 = 4
)

const (
	snapPad       int32 = 8
	snapBtnH      int32 = 26
	snapFilterH   int32 = 24
	snapFilterGap int32 = 6
)

// SnapshotColSpec describes the ListView columns for a snapshot dialog.
type SnapshotColSpec[T any] struct {
	Titles  []string
	Widths  func(totalW int32) []int32
	Cells   func(T) []string
	Matches func(entry T, filterText string) bool
}

// SnapshotButtonSpec describes the optional second footer button (the first,
// "Refresh", is always present and wired to Refresh()).
type SnapshotButtonSpec[T any] struct {
	Label   string
	Width   int32
	OnClick func(d *SnapshotDialog[T])
}

// SnapshotDialogSpec configures one snapshot-list dialog.
type SnapshotDialogSpec[T any] struct {
	ClassName     string
	Title         string
	Width, Height int32
	Cols          SnapshotColSpec[T]

	// RequestFn sends the sensor-service snapshot request (e.g.
	// requestARPSnapshot). Returns false if the service isn't running.
	RequestFn func() bool

	// NotRunningMsg is shown as a modal via showInfo when RequestFn fails on
	// the initial Show(). Empty means no popup (only the loading-hint text
	// is updated), matching dialogs that handle this inline instead.
	NotRunningMsg string

	// RightButton is the optional second footer button (e.g. "Clear All",
	// "Add Entry…"). Nil means Refresh-only.
	RightButton *SnapshotButtonSpec[T]

	// ContextMenu builds and tracks the right-click menu for a ListView row
	// (row is -1 when nothing is under the cursor). Fully owned by the
	// caller — copy fields, delete/elevation checks, and confirmations all
	// differ enough per dialog that templating further would leak
	// feature-specific concepts back into this type.
	ContextMenu func(d *SnapshotDialog[T], parent HWND, row int32, pt POINT)

	// OnEmpty, if set, is called from LoadingDone when the snapshot finished
	// with zero rows (e.g. Event Log's "No network events found…" message).
	OnEmpty func(d *SnapshotDialog[T])
}

// SnapshotDialog is the runtime state for one snapshot-list dialog. Create
// one with newSnapshotDialog at package scope; it is safe to reuse across
// repeated Show()/Close() cycles.
type SnapshotDialog[T any] struct {
	spec    SnapshotDialogSpec[T]
	wndProc uintptr

	hwndDlg         HWND
	hwndList        HWND
	hwndFilter      HWND
	hwndLoadingHint HWND

	hwndAtomic uintptr // 0 when closed; loaded/stored so other goroutines can check IsOpen()

	allRows    []T
	filterText string
	loading    bool
}

// newSnapshotDialog builds a SnapshotDialog and registers its window
// procedure. Call once per dialog at package-var init time.
func newSnapshotDialog[T any](spec SnapshotDialogSpec[T]) *SnapshotDialog[T] {
	d := &SnapshotDialog[T]{spec: spec}
	d.wndProc = syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		return d.handleMessage(HWND(hwnd), uint32(msg), wParam, lParam)
	})
	return d
}

// ---------------------------------------------------------------------------
// Window procedure
// ---------------------------------------------------------------------------

func (d *SnapshotDialog[T]) handleMessage(hwnd HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case WM_CREATE:
		d.createControls(hwnd)
		return 0

	case WM_CTLCOLORSTATIC:
		return ctlColorDialog(wParam)

	case WM_COMMAND:
		switch loword(wParam) {
		case idSnapFilter:
			if hiword(wParam) == EN_CHANGE {
				d.filterText = strings.ToLower(getWindowText(d.hwndFilter))
				d.repopulate()
			}
		case idSnapRefresh:
			d.Refresh()
		case idSnapRight:
			if d.spec.RightButton != nil {
				d.spec.RightButton.OnClick(d)
			}
		}
		return 0

	case WM_SIZE:
		d.resizeControls(hwnd)
		return 0

	case WM_KEYDOWN:
		if wParam == VK_ESCAPE {
			d.Close()
		}
		return 0

	case WM_CLOSE:
		d.Close()
		return 0
	}
	return defWindowProc(hwnd, msg, wParam, lParam)
}

// ---------------------------------------------------------------------------
// Control creation / layout
// ---------------------------------------------------------------------------

func (d *SnapshotDialog[T]) createControls(hwnd HWND) {
	inst := getModuleHandle()
	r := getClientRect(hwnd)
	cW, cH := r.Right, r.Bottom

	filt, _ := createWindowEx(WS_EX_CLIENTEDGE, "EDIT", "",
		WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,
		snapPad, snapPad, cW-snapPad*2, snapFilterH, hwnd, HMENU(idSnapFilter), inst)
	cueText := utf16("Filter…")
	sendMessage(filt, EM_SETCUEBANNER, 1, uintptr(unsafe.Pointer(cueText)))
	d.hwndFilter = filt

	listY := snapPad + snapFilterH + snapFilterGap
	listH := d.listHeight(cH)

	lv, _ := createWindowEx(0, WC_LISTVIEW, "",
		WS_CHILD|WS_VISIBLE|WS_VSCROLL|LVS_REPORT|LVS_SHOWSELALWAYS,
		snapPad, listY, cW-snapPad*2, listH, hwnd, HMENU(idSnapList), inst)
	sendMessage(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
		LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_HEADERDRAGDROP)

	widths := d.spec.Cols.Widths(cW - snapPad*2)
	subclassListViewManaged(lv, d.spec.Cols.Titles, nil, nil, nil, func(hw HWND, row int32, pt POINT) {
		d.spec.ContextMenu(d, getParent(hw), row, pt)
	})
	for i, title := range d.spec.Cols.Titles {
		listViewAddColumn(lv, int32(i), title, widths[i])
	}
	d.hwndList = lv

	hintY := listY + listH/2 - 9
	d.hwndLoadingHint, _ = createWindowEx(0, "STATIC", "Loading…",
		WS_CHILD|WS_VISIBLE|SS_CENTER,
		snapPad, hintY, cW-snapPad*2, 18, hwnd, 0, inst)

	btnY := cH - snapPad - snapBtnH
	makePushButton(hwnd, "Refresh", HMENU(idSnapRefresh), snapPad, btnY, 80, snapBtnH)
	if rb := d.spec.RightButton; rb != nil {
		makePushButton(hwnd, rb.Label, HMENU(idSnapRight), cW-snapPad-rb.Width, btnY, rb.Width, snapBtnH)
	}
}

func (d *SnapshotDialog[T]) resizeControls(hwnd HWND) {
	if d.hwndList == 0 {
		return
	}
	r := getClientRect(hwnd)
	cW, cH := r.Right, r.Bottom

	listY := snapPad + snapFilterH + snapFilterGap
	listH := d.listHeight(cH)

	setWindowPos(d.hwndFilter, 0, snapPad, snapPad, cW-snapPad*2, snapFilterH, SWP_NOZORDER|SWP_NOACTIVATE)
	setWindowPos(d.hwndList, 0, snapPad, listY, cW-snapPad*2, listH, SWP_NOZORDER|SWP_NOACTIVATE)

	widths := d.spec.Cols.Widths(cW - snapPad*2)
	for i, w := range widths {
		sendMessage(d.hwndList, LVM_SETCOLUMNWIDTH, uintptr(i), uintptr(uint32(w)))
	}

	hintY := listY + listH/2 - 9
	setWindowPos(d.hwndLoadingHint, 0, snapPad, hintY, cW-snapPad*2, 18, SWP_NOZORDER|SWP_NOACTIVATE)
}

func (d *SnapshotDialog[T]) listHeight(cH int32) int32 {
	h := cH - (snapPad + snapFilterH + snapFilterGap) - snapFilterGap - snapBtnH - snapPad
	if h < 40 {
		h = 40
	}
	return h
}

// ---------------------------------------------------------------------------
// Data population
// ---------------------------------------------------------------------------

// AddRow appends one snapshot entry, inserting it into the ListView if it
// currently matches the active filter. Call from the UI thread only.
func (d *SnapshotDialog[T]) AddRow(e T) {
	d.allRows = append(d.allRows, e)
	if d.filterText != "" && !d.spec.Cols.Matches(e, d.filterText) {
		return
	}
	listViewAppendRow(d.hwndList, d.spec.Cols.Cells(e))
}

// LoadingDone hides the loading overlay once a snapshot finishes streaming.
func (d *SnapshotDialog[T]) LoadingDone() {
	d.loading = false
	if d.hwndLoadingHint != 0 {
		showWindow(d.hwndLoadingHint, SW_HIDE)
	}
	if len(d.allRows) == 0 && d.spec.OnEmpty != nil {
		d.spec.OnEmpty(d)
	}
}

// Refresh clears the list and re-requests a snapshot. A no-op while a
// previous request is still loading.
func (d *SnapshotDialog[T]) Refresh() {
	if d.loading {
		return
	}
	if d.hwndList != 0 {
		sendMessage(d.hwndList, LVM_DELETEALLITEMS, 0, 0)
	}
	d.allRows = nil
	d.startLoad()
}

func (d *SnapshotDialog[T]) startLoad() bool {
	if d.hwndLoadingHint != 0 {
		setWindowText(d.hwndLoadingHint, "Loading…")
		showWindow(d.hwndLoadingHint, SW_SHOW)
	}
	d.loading = true
	if d.spec.RequestFn() {
		return true
	}
	d.loading = false
	if d.hwndLoadingHint != 0 {
		setWindowText(d.hwndLoadingHint, "Sensor service is not running.")
	}
	return false
}

// repopulate rebuilds the ListView from allRows using the current filter.
func (d *SnapshotDialog[T]) repopulate() {
	sendMessage(d.hwndList, LVM_DELETEALLITEMS, 0, 0)
	for _, e := range d.allRows {
		if d.filterText != "" && !d.spec.Cols.Matches(e, d.filterText) {
			continue
		}
		listViewAppendRow(d.hwndList, d.spec.Cols.Cells(e))
	}
}

// ---------------------------------------------------------------------------
// Accessors — used by a dialog's ContextMenu / button OnClick hooks.
// ---------------------------------------------------------------------------

// HWND returns the dialog's own window handle (use as the parent for
// showInfo/confirmYesNo/etc. from context-menu or button handlers).
func (d *SnapshotDialog[T]) HWND() HWND { return d.hwndDlg }

// ListView returns the ListView handle.
func (d *SnapshotDialog[T]) ListView() HWND { return d.hwndList }

// LoadingHint returns the "Loading…" overlay's STATIC control handle. Most
// dialogs never need this directly; it's exposed for OnEmpty hooks that want
// to repurpose the overlay as an empty-state message (e.g. Event Log's "No
// network events found…").
func (d *SnapshotDialog[T]) LoadingHint() HWND { return d.hwndLoadingHint }

// Rows returns every entry from the last snapshot (unfiltered order), for
// handlers that need to reconstruct a delete/lookup key.
func (d *SnapshotDialog[T]) Rows() []T { return d.allRows }

// ColTitles returns the configured column titles.
func (d *SnapshotDialog[T]) ColTitles() []string { return d.spec.Cols.Titles }

// ---------------------------------------------------------------------------
// Public lifecycle
// ---------------------------------------------------------------------------

// IsOpen reports whether the dialog is currently open. Safe to call from any
// goroutine (used by service.go to decide whether to post a snapshot entry).
func (d *SnapshotDialog[T]) IsOpen() bool {
	return atomic.LoadUintptr(&d.hwndAtomic) != 0
}

// Show opens (or focuses) the modeless dialog and kicks off the initial
// snapshot request.
func (d *SnapshotDialog[T]) Show(parent HWND) {
	if d.IsOpen() {
		setForegroundWindow(d.hwndDlg)
		return
	}

	d.allRows = nil
	d.filterText = ""

	registerDialogClass(d.spec.ClassName, d.wndProc)
	dlg, err := createWindowEx(
		WS_EX_DLGMODALFRAME,
		d.spec.ClassName, d.spec.Title,
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
		0, 0, d.spec.Width, d.spec.Height,
		parent, 0, getModuleHandle(),
	)
	if err != nil || dlg == 0 {
		return
	}
	centerWindowOver(dlg, parent)
	setFontAllChildren(dlg, appFont)
	showWindow(dlg, SW_SHOW)
	updateWindow(dlg)
	d.hwndDlg = dlg
	atomic.StoreUintptr(&d.hwndAtomic, uintptr(dlg))

	if !d.startLoad() && d.spec.NotRunningMsg != "" {
		showInfo(dlg, d.spec.NotRunningMsg, d.spec.Title)
	}
}

// Close destroys the dialog and resets all state.
func (d *SnapshotDialog[T]) Close() {
	if d.hwndDlg == 0 {
		return
	}
	atomic.StoreUintptr(&d.hwndAtomic, 0)
	destroyWindow(d.hwndDlg)
	d.hwndDlg = 0
	d.hwndList = 0
	d.hwndFilter = 0
	d.hwndLoadingHint = 0
	d.allRows = nil
}
