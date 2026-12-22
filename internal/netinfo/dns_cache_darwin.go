//go:build darwin

package netinfo

import "errors"

// DNSCacheSupported reports that the macOS resolver cache can be flushed
// (not listed).
func DNSCacheSupported() bool { return true }

// ReadDNSCache returns nil: macOS does not expose the mDNSResponder cache
// contents without private APIs.
func ReadDNSCache() []DNSCacheEntry { return nil }

// FlushDNSCache clears the directory-service cache and signals mDNSResponder
// to drop its records. Requires root.
func FlushDNSCache() error {
	if _, err := runCmd("dscacheutil", "-flushcache"); err != nil {
		return err
	}
	_, err := runCmd("killall", "-HUP", "mDNSResponder")
	return err
}

// DeleteDNSCacheEntry is not supported: macOS cannot drop single entries.
func DeleteDNSCacheEntry(_ string) error {
	return errors.New("deleting single DNS cache entries is not supported on this platform")
}
