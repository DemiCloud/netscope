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
  tui     terminal UI (the default without a display)
  scan    scan a target and print the results
  sensor  run or reach a sensor daemon
  status  show a running sensor's status
  update  update to the latest release
  help    show help for a command

Run 'netscope help COMMAND' for a command's options.
`

const guiHelp = `Open the graphical UI.

Usage: netscope gui [TARGET]

Options:
  -h, --help  show help
`

const tuiHelp = `Open the terminal UI.

Usage: netscope tui [TARGET]

Options:
  -h, --help  show help
`

// globalHelp returns the top-level help text.
func globalHelp() string { return globalHelpHead }

// commandHelp returns the help text for one command, or "" if unknown. The scan
// flag set prints its own help, so it is reached by re-running the command
// with --help.
func commandHelp(cmd string) string {
	switch cmd {
	case "gui", "gui-dg":
		return guiHelp
	case "tui":
		return tuiHelp
	case "sensor":
		return sensorHelp
	case "status":
		return statusHelp
	case "update":
		return updateHelp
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
		case "scan":
			// The flag set owns its help text: run it with --help.
			os.Args = []string{os.Args[0], "--help"}
			runCLI()
			os.Exit(0)
		default:
			if h := commandHelp(c); h != "" {
				fmt.Print(h)
				return true
			}
		}
		fmt.Fprintf(os.Stderr, "netscope: no help for %q\n", strings.Join(args[1:], " "))
		os.Exit(2)
	case a == "gui" || a == "gui-dg" || a == "tui":
		for _, x := range args[1:] {
			if isHelpFlag(x) {
				fmt.Print(commandHelp(a))
				return true
			}
		}
	}
	return false
}
