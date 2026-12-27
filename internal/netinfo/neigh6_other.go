//go:build !linux && !windows && !freebsd && !darwin

package netinfo

// ReadNeighborsV6 returns nil on platforms without a reader.
func ReadNeighborsV6() []ARPResult { return nil }
