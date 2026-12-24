//go:build !windows

package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/demicloud/netscope/internal/scan"
)

func run() {
	// ── service subcommand ──────────────────────────────────────────────────
	// Spawned internally by the GUI: netscope service <addr> <fingerprint>
	if len(os.Args) == 4 && os.Args[1] == "service" {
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

// hasTUI reports whether the tui command exists on this platform.
const hasTUI = true

// guiByDefault reports whether a bare `netscope` opens the GUI.
func guiByDefault() bool { return graphicalSession() }

// prepConsole and dropConsole are Windows console handling; no-ops here.
func prepConsole() {}
func dropConsole() {}

// graphicalSession reports whether a desktop is available to open a window on.
func graphicalSession() bool {
	if os.Getenv("SSH_CONNECTION") != "" {
		return false
	}
	switch runtime.GOOS {
	case "darwin":
		return true
	case "linux":
		return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
	return false
}
