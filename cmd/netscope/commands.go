package main

import (
	"fmt"
	"os"
	"strings"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/config"
)

// tuiRun runs the terminal UI; set by tui_notwindows.go where it exists.
var tuiRun func()

// defaultCommand picks the command for a bare `netscope`: default_mode from
// the config, else the GUI where a display is available, else "".
func defaultCommand() string {
	cfg, _, _ := config.Load()
	switch cfg.DefaultMode {
	case "tui":
		if hasTUI {
			return "tui"
		}
	case "gui":
		return "gui"
	case "cli", "scan":
		return "scan"
	}
	if guiByDefault() {
		return "gui"
	}
	return ""
}

// dispatch runs the command named by args[0] (args excludes the program name).
func dispatch(args []string) {
	if handleGlobalArgs(args) {
		return
	}
	cmd, rest := "", args
	if len(args) > 0 {
		cmd, rest = args[0], args[1:]
	} else if cmd = defaultCommand(); cmd == "" {
		fmt.Fprint(os.Stderr, globalHelp())
		os.Exit(2)
	}
	switch cmd {
	case "gui", "gui-dg":
		target := ""
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				target = a
				break
			}
		}
		dropConsole()
		guidg.Run(version, target)
	case "scan":
		prepConsole()
		os.Args = append([]string{os.Args[0]}, rest...)
		runCLI()
	case "tui":
		if !hasTUI || tuiRun == nil {
			fmt.Fprintln(os.Stderr, "netscope: tui is not available on this platform")
			os.Exit(2)
		}
		os.Args = append([]string{os.Args[0]}, rest...)
		tuiRun()
	case "sensor":
		os.Exit(runSensor(rest))
	case "status":
		os.Exit(runStatus(rest))
	default:
		fmt.Fprintf(os.Stderr, "netscope: unknown command %q (see 'netscope help')\n", cmd)
		os.Exit(2)
	}
}
