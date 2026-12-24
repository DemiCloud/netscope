//go:build !windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/config"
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

	// ── explicit subcommand ──────────────────────────────────────────────────
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "sensor":
			os.Exit(runSensor(os.Args[2:]))
		case "cli":
			os.Args = append(os.Args[:1], os.Args[2:]...)
			runCLI()
			return
		case "tui":
			os.Args = append(os.Args[:1], os.Args[2:]...)
			runTUI()
			return
		case "gui":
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

	// ── no explicit subcommand: config default or platform default (CLI) ─────
	cfg, _, _ := config.Load()
	switch cfg.DefaultMode {
	case "tui":
		runTUI()
		return
	case "gui":
		guidg.Run(version, "")
		return
	}

	// Bare `netscope` in a graphical session opens the GUI; a target or flags,
	// no display, or an SSH login keep the CLI.
	if len(os.Args) == 1 && graphicalSession() {
		guidg.Run(version, "")
		return
	}
	runCLI()
}

// modes lists the front-end subcommands for the usage text.
const modes = "cli|gui|tui"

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
