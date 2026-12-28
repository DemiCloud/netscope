//go:build !windows && !linux && !freebsd

package netinfo

// platformHardening has no OS-specific checks here.
func platformHardening() []HardeningCheck { return nil }
