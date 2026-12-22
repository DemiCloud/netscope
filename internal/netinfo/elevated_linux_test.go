//go:build linux

package netinfo

import "testing"

func TestHasEffCap(t *testing.T) {
	st := "Name:\tx\nCapEff:\t0000000000002000\nCapBnd:\t000001ffffffffff\n"
	if !hasEffCap(st, capNetRaw) {
		t.Error("CAP_NET_RAW (bit 13) should be set")
	}
	if hasEffCap(st, 12) || hasEffCap("Name:\tx\n", capNetRaw) {
		t.Error("false positive")
	}
}
