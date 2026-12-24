//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/config"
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

// dropConsole closes a console that Windows made for this process alone.
func dropConsole() {
	if consoleProcs() == 1 {
		procFreeConsole.Call()
	}
}

// modes lists the front-end subcommands for the usage text.
const modes = "cli|gui"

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

	// ── explicit subcommand ──────────────────────────────────────────────────
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "sensor":
			os.Exit(runSensor(os.Args[2:]))
		case "cli":
			os.Args = append(os.Args[:1], os.Args[2:]...)
			needConsole()
			runCLI()
			return
		case "tui":
			// TUI is not available on Windows.
			needConsole()
			fmt.Fprintln(os.Stderr, "netscope: tui mode is not available on Windows")
			os.Exit(1)
		case "gui", "gui-dg":
			os.Args = append(os.Args[:1], os.Args[2:]...)
			target := ""
			for _, a := range os.Args[1:] {
				if !strings.HasPrefix(a, "-") {
					target = a
					break
				}
			}
			guidg.Run(version, target)
			return
		}
	}

	// ── no explicit subcommand: config default or platform heuristic ─────────
	cfg, _, _ := config.Load()
	switch cfg.DefaultMode {
	case "cli":
		needConsole()
		runCLI()
		return
	case "tui":
		needConsole()
		fmt.Fprintln(os.Stderr, "netscope: tui mode is not available on Windows")
		os.Exit(1)
	case "gui":
		dropConsole()
		guidg.Run(version, "")
		return
	}

	// Platform default: CLI when launched from a terminal (a console shared with
	// other processes), GUI on double-click.
	if consoleProcs() >= 2 {
		runCLI()
		return
	}

	// No terminal. Any flag-style arg means the user wants CLI
	// (e.g. netscope --help from a launcher shortcut).
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			needConsole()
			runCLI()
			return
		}
	}

	target := ""
	for _, arg := range os.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	dropConsole()
	guidg.Run(version, target)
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
