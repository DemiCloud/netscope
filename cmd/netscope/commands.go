package main

import (
	"fmt"
	"os"
	"strings"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/config"
)

// defaultCommand picks the command for a bare `netscope`: default_mode from
// the config, else the GUI where a display is available, else the terminal UI.
func defaultCommand() string {
	cfg, _, _ := config.Load()
	switch cfg.DefaultMode {
	case "tui":
		return "tui"
	case "gui":
		return "gui"
	case "cli", "scan":
		return "scan"
	}
	if guiByDefault() {
		return "gui"
	}
	return "tui"
}

// dispatch runs the command named by args[0] (args excludes the program name).
func dispatch(args []string) {
	if handleGlobalArgs(args) {
		return
	}
	cmd, rest := "", args
	if len(args) > 0 {
		cmd, rest = args[0], args[1:]
	} else {
		cmd = defaultCommand()
	}
	switch cmd {
	case "gui", "gui-dg", "tui":
		target := ""
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				target = a
				break
			}
		}
		if cmd == "tui" {
			// DemiGlass draws the same widget tree in the terminal.
			prepConsole()
			os.Setenv("DEMIGLASS_BACKEND", "tui")
		} else {
			os.Setenv("DEMIGLASS_BACKEND", "")
			dropConsole()
		}
		guidg.Run(version, target)
	case "scan":
		prepConsole()
		os.Args = append([]string{os.Args[0]}, rest...)
		runCLI()
	case "sensor":
		os.Exit(runSensor(rest))
	case "status":
		os.Exit(runStatus(rest))
	case "update":
		os.Exit(runUpdate(rest))
	default:
		fmt.Fprintf(os.Stderr, "netscope: unknown command %q (see 'netscope help')\n", cmd)
		os.Exit(2)
	}
}
