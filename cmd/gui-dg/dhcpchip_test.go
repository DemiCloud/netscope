package guidg

import (
	"slices"
	"testing"
)

func TestDHCPChips(t *testing.T) {
	cells := []string{"12:00:00", "00:00:5e:00:53:01", "phone", "Leased", "192.0.2.5" + dhcpArrow + "192.0.2.9", "192.0.2.1", ""}
	known := func(refs ...string) func(string) bool {
		return func(r string) bool { return slices.Contains(refs, r) }
	}
	for _, tc := range []struct {
		name  string
		col   int
		known func(string) bool
		want  []string
	}{
		{"client MAC vouches for its addresses", dhcpColAddress, known("00:00:5e:00:53:01"), []string{"192.0.2.5", "192.0.2.9"}},
		{"one known address", dhcpColAddress, known("192.0.2.9"), []string{"192.0.2.5", "192.0.2.9"}},
		{"relay is not the client", dhcpColRelay, known("00:00:5e:00:53:01"), nil},
		{"known relay", dhcpColRelay, known("192.0.2.1"), []string{"192.0.2.1"}},
		{"nothing known", dhcpColName, known(), nil},
		{"empty cell", dhcpColServer, known(""), nil},
		{"result is not a host", 3, known("Leased"), nil},
	} {
		if got := dhcpChips(cells, tc.col, tc.known); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
