package main

import (
	"strings"
	"testing"
)

func TestGlobalHelpListsCommands(t *testing.T) {
	h := globalHelp()
	for _, c := range []string{"gui", "scan", "sensor", "status", "help"} {
		if !strings.Contains(h, "  "+c) {
			t.Errorf("global help missing %q", c)
		}
	}
	if strings.Contains(h, "  tui") != hasTUI {
		t.Errorf("tui listed = %v, hasTUI = %v", !hasTUI, hasTUI)
	}
}

func TestCommandHelp(t *testing.T) {
	for _, c := range []string{"gui", "sensor", "status"} {
		if commandHelp(c) == "" {
			t.Errorf("no help for %s", c)
		}
	}
}
