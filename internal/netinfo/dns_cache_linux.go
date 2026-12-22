//go:build linux

package netinfo

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ErrDNSCacheUnsupported is returned when no flushable resolver cache exists.
var ErrDNSCacheUnsupported = errors.New("no systemd-resolved DNS cache (resolvectl not found)")

// DNSCacheSupported reports whether the system resolver cache can be managed
// (systemd-resolved with resolvectl on PATH).
func DNSCacheSupported() bool {
	_, err := exec.LookPath("resolvectl")
	return err == nil
}

// ReadDNSCache returns nil: systemd-resolved does not expose per-entry cache
// contents. Use ReadDNSCacheStats for the aggregate counters.
func ReadDNSCache() []DNSCacheEntry { return nil }

// ReadDNSCacheStats returns the cache counters from `resolvectl statistics`
// as ordered "Name: value" lines (cache size, hits, misses).
func ReadDNSCacheStats() ([]string, error) {
	if !DNSCacheSupported() {
		return nil, ErrDNSCacheUnsupported
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "resolvectl", "statistics").Output()
	if err != nil {
		return nil, fmt.Errorf("resolvectl statistics: %w", err)
	}
	return parseResolvectlCacheStats(string(out)), nil
}

// parseResolvectlCacheStats extracts the lines of the "Cache" section of
// `resolvectl statistics` output.
func parseResolvectlCacheStats(text string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			in = false
		case !strings.HasPrefix(line, " "):
			// Unindented line: a section header such as "Cache".
			in = strings.EqualFold(strings.TrimSuffix(trim, ":"), "Cache")
		case in:
			out = append(out, trim)
		}
	}
	return out
}

// FlushDNSCache empties the systemd-resolved caches (`resolvectl
// flush-caches`). Requires privilege (polkit or root).
func FlushDNSCache() error {
	if !DNSCacheSupported() {
		return ErrDNSCacheUnsupported
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "resolvectl", "flush-caches").CombinedOutput(); err != nil {
		return fmt.Errorf("resolvectl flush-caches: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DeleteDNSCacheEntry is not supported: resolved cannot drop single entries.
func DeleteDNSCacheEntry(_ string) error {
	return errors.New("deleting single DNS cache entries is not supported on this platform")
}
