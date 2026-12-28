//go:build freebsd || linux || darwin

package netinfo

import (
	"net"
	"testing"
	"time"
)

// A neighbour learned after the last dump must not stay hidden until the
// snapshot expires.
func TestLookupARPCacheRefreshesOnMiss(t *testing.T) {
	var learned net.HardwareAddr
	ip := net.ParseIP("192.0.2.7")
	readARPSnapshot = func() map[string]net.HardwareAddr {
		return map[string]net.HardwareAddr{ip.String(): learned}
	}
	t.Cleanup(func() { readARPSnapshot, arpCache = ReadARPTable, nil })
	arpCache = nil

	if mac := LookupARPCache(ip); mac != nil {
		t.Fatalf("empty table returned %v", mac)
	}
	learned = net.HardwareAddr{2, 0, 0, 0, 0, 7}
	arpAt = time.Now().Add(-200 * time.Millisecond)
	if mac := LookupARPCache(ip); mac == nil {
		t.Fatal("new neighbour not seen after a miss")
	}
}
