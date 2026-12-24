//go:build !freebsd && !linux && !darwin && !windows

package scan

// platformCaps adjusts the capability list for the running OS.
func platformCaps(caps []string) []string { return caps }
