//go:build linux

package netinfo

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// EventLogSupported reports whether journalctl is available.
func EventLogSupported() bool {
	_, err := exec.LookPath("journalctl")
	return err == nil
}

// maxJournalEntries bounds the snapshot size.
const maxJournalEntries = 2000

// ReadNetworkEventLog returns recent network-related journal entries from
// the last maxHours hours (NetworkManager, systemd-networkd, systemd-resolved,
// wpa_supplicant, dhcpcd, dhclient), newest first. Returns nil when
// journalctl is missing or the journal is unreadable.
func ReadNetworkEventLog(maxHours int) []EventLogEntry {
	if !EventLogSupported() {
		return nil
	}
	if maxHours <= 0 {
		maxHours = 24
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := []string{"-o", "json", "--no-pager", "--since", fmt.Sprintf("-%dh", maxHours),
		"-n", fmt.Sprint(maxJournalEntries)}
	for _, u := range []string{"NetworkManager", "systemd-networkd", "systemd-resolved", "wpa_supplicant", "dhcpcd"} {
		args = append(args, "-u", u)
	}
	args = append(args, "-t", "dhclient")
	out, err := exec.CommandContext(ctx, "journalctl", args...).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	return parseJournalJSON(string(out), maxJournalEntries)
}
