//go:build !windows && !linux

package netinfo

import "os"

// IsElevated reports whether the process runs as root (effective uid 0).
func IsElevated() bool { return os.Geteuid() == 0 }
