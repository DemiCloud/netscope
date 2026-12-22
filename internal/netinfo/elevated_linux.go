//go:build linux

package netinfo

import (
	"os"
	"strconv"
	"strings"
)

// capNetRaw is the capability bit for CAP_NET_RAW (linux/capability.h).
const capNetRaw = 13

// IsElevated reports whether the process can open raw sockets: effective
// uid 0, or CAP_NET_RAW in the effective set (e.g. granted with setcap).
func IsElevated() bool {
	if os.Geteuid() == 0 {
		return true
	}
	b, err := os.ReadFile("/proc/self/status")
	return err == nil && hasEffCap(string(b), capNetRaw)
}

// hasEffCap reports whether capability bit is set in the CapEff line of a
// /proc/<pid>/status dump.
func hasEffCap(status string, bit uint) bool {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			m, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && m&(1<<bit) != 0
		}
	}
	return false
}
