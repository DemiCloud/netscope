//go:build windows

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"github.com/demicloud/netscope/internal/scan"
)

var (
	modKernel32Disp   = syscall.NewLazyDLL("kernel32.dll")
	procAllocConsole  = modKernel32Disp.NewProc("AllocConsole")
	procFreeConsole   = modKernel32Disp.NewProc("FreeConsole")
	procGetConsoleWin = modKernel32Disp.NewProc("GetConsoleWindow")
	procConsoleProcs  = modKernel32Disp.NewProc("GetConsoleProcessList")
	modUser32Disp     = syscall.NewLazyDLL("user32.dll")
	procShowWindow    = modUser32Disp.NewProc("ShowWindow")
)

const swHide = 0

func hideOwnConsole() {
	hwnd, _, _ := procGetConsoleWin.Call()
	if hwnd != 0 {
		procShowWindow.Call(hwnd, swHide)
	}
}

// The exe is built for the console subsystem, so a terminal waits for it and
// CLI output stays in order. Started from Explorer or a shortcut, Windows gives
// it a console of its own with this process alone on it; that console is closed
// (dropConsole) before the GUI window replaces it.

// consoleProcs returns how many processes share this console: 0 for none, 1
// for a console made for this process alone, 2 or more for a terminal's.
func consoleProcs() int {
	var pids [2]uint32
	n, _, _ := procConsoleProcs.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	return int(n)
}

// needConsole gives a CLI run somewhere to print when it was started with no
// console (a service or a hidden launcher).
func needConsole() {
	if consoleProcs() == 0 {
		procAllocConsole.Call()
		reopenConsoleHandles()
	}
}

// prepConsole gives a console command somewhere to print.
func prepConsole() { needConsole() }

// guiByDefault reports whether a bare `netscope` opens the GUI: always on Windows.
func guiByDefault() bool { return true }

// dropConsole closes a console that Windows made for this process alone.
func dropConsole() {
	if consoleProcs() == 1 {
		procFreeConsole.Call()
	}
}

// hasTUI reports whether the tui command exists on this platform.
const hasTUI = false

func run() {
	// ── service subcommand ──────────────────────────────────────────────────
	// Spawned internally by the GUI: netscope service <addr> <fingerprint>
	if len(os.Args) == 4 && os.Args[1] == "service" {
		hideOwnConsole()
		conn, err := scan.DialService(os.Args[2], os.Args[3])
		if err != nil {
			fmt.Fprintf(os.Stderr, "service dial: %v\n", err)
			writeSvcErrorLog(err)
			os.Exit(1)
		}
		defer func() {
			if r := recover(); r != nil {
				writeSvcCrashLog(r)
				os.Exit(2)
			}
		}()
		if err := scan.RunServiceConn(conn); err != nil {
			fmt.Fprintf(os.Stderr, "service: %v\n", err)
			writeSvcErrorLog(err)
			os.Exit(1)
		}
		return
	}

	dispatch(os.Args[1:])
}

func reopenConsoleHandles() {
	// CONIN$ / CONOUT$ are Windows magic filenames for the attached console.
	if f, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
		os.Stdin = f
		syscall.Stdin = syscall.Handle(f.Fd())
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = f
		syscall.Stdout = syscall.Handle(f.Fd())
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stderr = f
		syscall.Stderr = syscall.Handle(f.Fd())
	}
}
