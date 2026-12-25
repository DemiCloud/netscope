//go:build windows

package update

import "os"

// Replace swaps exePath for newPath; the running image is renamed to ".old".
func Replace(newPath, exePath string) error {
	old := exePath + ".old"
	os.Remove(old)
	if err := os.Rename(exePath, old); err != nil {
		return err
	}
	if err := os.Rename(newPath, exePath); err != nil {
		os.Rename(old, exePath)
		return err
	}
	return nil
}

// CleanOld removes a stale ".old" left by a previous Replace.
func CleanOld(exePath string) {
	os.Remove(exePath + ".old")
}
