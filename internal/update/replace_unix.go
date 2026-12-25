//go:build !windows

package update

import "os"

// Replace atomically replaces exePath with newPath.
func Replace(newPath, exePath string) error {
	return os.Rename(newPath, exePath)
}

// CleanOld is a no-op on this platform.
func CleanOld(exePath string) {}
