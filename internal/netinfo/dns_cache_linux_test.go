//go:build linux

package netinfo

import "testing"

func TestParseResolvectlCacheStats(t *testing.T) {
	in := `DNSSEC supported by current servers: no

Transactions
Current Transactions: 0
  Total Transactions: 12

Cache
  Current Cache Size: 7
          Cache Hits: 3
        Cache Misses: 9

DNSSEC Verdicts
              Secure: 0
`
	got := parseResolvectlCacheStats(in)
	want := []string{"Current Cache Size: 7", "Cache Hits: 3", "Cache Misses: 9"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: %q != %q", i, got[i], want[i])
		}
	}
}
