package main

import (
	"fmt"
	"os"
	"strings"
)

const globalHelpHead = `Network inspection and reconnaissance for LAN environments.

Usage: netscope [COMMAND] [OPTIONS]

Options:
  -h, --help     show help
  -V, --version  print version and exit

Commands:
  gui     graphical UI (the default where a display is available)
  scan    scan a target and print the results
`

const globalHelpTUI = "  tui     terminal UI\n"

const globalHelpTail = `  sensor  run or reach a sensor daemon
  status  show a running sensor's status
  help    show help for a command

Run 'netscope help COMMAND' for a command's options.
`

const guiHelp = `Open the graphical UI.

Usage: netscope gui [TARGET]

Options:
  -h, --help  show help
`

// globalHelp returns the top-level help text.
func globalHelp() string {
	s := globalHelpHead
	if hasTUI {
		s += globalHelpTUI
	}
	return s + globalHelpTail
}

// commandHelp returns the help text for one command, or "" if unknown. The scan
// and tui flag sets print their own help, so they are reached by re-running
// the command with --help.
func commandHelp(cmd string) string {
	switch cmd {
	case "gui", "gui-dg":
		return guiHelp
	case "sensor":
		return sensorHelp
	case "status":
		return statusHelp
	}
	return ""
}

func isHelpFlag(a string) bool { return a == "-h" || a == "--help" }

// handleGlobalArgs answers -h/--help, -V/--version, `help [COMMAND]` and
// `gui --help` before any command runs. It reports whether it did.
func handleGlobalArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch a := args[0]; {
	case isHelpFlag(a):
		fmt.Print(globalHelp())
		return true
	case a == "-V" || a == "--version":
		fmt.Printf("netscope %s\n", version)
		return true
	case a == "help":
		if len(args) == 1 {
			fmt.Print(globalHelp())
			return true
		}
		switch c := args[1]; c {
		case "scan", "tui":
			if c == "tui" && (!hasTUI || tuiRun == nil) {
				break
			}
			// The flag set owns its help text: run it with --help.
			os.Args = []string{os.Args[0], "--help"}
			runCommandHelp(c)
			return true
		default:
			if h := commandHelp(c); h != "" {
				fmt.Print(h)
				return true
			}
		}
		fmt.Fprintf(os.Stderr, "netscope: no help for %q\n", strings.Join(args[1:], " "))
		os.Exit(2)
	case a == "gui" || a == "gui-dg":
		for _, x := range args[1:] {
			if isHelpFlag(x) {
				fmt.Print(guiHelp)
				return true
			}
		}
	}
	return false
}

// runCommandHelp prints the --help of the scan or tui flag set and exits 0.
func runCommandHelp(cmd string) {
	if cmd == "tui" {
		tuiRun()
	} else {
		runCLI()
	}
	os.Exit(0)
}
