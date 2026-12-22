//go:build !windows && !linux

package netinfo

// ReadNetworkEventLog is not supported on this platform.
func ReadNetworkEventLog(_ int) []EventLogEntry { return nil }
