//go:build darwin

package netinfo

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"time"
)

func runCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, out)
	}
	return out, nil
}

// ReadARPTableFull returns the IPv4 neighbour table parsed from `arp -an`.
func ReadARPTableFull() []ARPResult {
	out, err := runCmd("arp", "-an")
	if err != nil {
		return nil
	}
	return parseArpAn(string(out), ifIndexByName)
}

// DeleteARPEntry removes the neighbour entry for an IPv4 address (`arp -d`).
// Requires root.
func DeleteARPEntry(ipStr string) error {
	if net.ParseIP(ipStr).To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	_, err := runCmd("arp", "-d", ipStr)
	return err
}

// FlushARPCache deletes every dynamic neighbour entry (`arp -a -d`). The
// ifIndex argument is ignored. Requires root.
func FlushARPCache(_ uint32) error {
	_, err := runCmd("arp", "-a", "-d")
	return err
}
