package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
)

func TestAnnounceDedupes(t *testing.T) {
	g := &grid{byID: map[string]int{}}
	now := time.Now()
	s := scan.ServiceInfo{Source: "mdns", Name: `Living\ Room\ TV`, Type: "_airplay._tcp"}
	for i := 0; i < 3; i++ {
		g.announce("192.0.2.10", s, now)
	}
	g.announce("192.0.2.11", s, now)
	if len(g.rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(g.rows))
	}
	c := g.rows[0].cells
	if c[3] != "Living Room TV" || c[5] != "3" {
		t.Errorf("cells = %v", c)
	}
}
