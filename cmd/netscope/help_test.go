package main

import (
	"strings"
	"testing"
)

func TestGlobalHelpListsCommands(t *testing.T) {
	h := globalHelp()
	for _, c := range []string{"gui", "tui", "scan", "sensor", "status", "help"} {
		if !strings.Contains(h, "  "+c) {
			t.Errorf("global help missing %q", c)
		}
	}
}

func TestCommandHelp(t *testing.T) {
	for _, c := range []string{"gui", "tui", "sensor", "status"} {
		if commandHelp(c) == "" {
			t.Errorf("no help for %s", c)
		}
	}
}
