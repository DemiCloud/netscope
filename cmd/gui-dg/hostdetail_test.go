package guidg

import (
	"net"
	"strings"
	"testing"

	"github.com/demicloud/net-scope/internal/scan"
)

func TestHostReport(t *testing.T) {
	r := scan.Result{IP: net.ParseIP("192.0.2.7"), Alive: true, Hostname: "host.example.com", OpenPorts: []int{22}}
	got := hostReport(r)
	for _, want := range []string{"IP: 192.0.2.7\n", "Hostname: host.example.com\n", "Open ports: 22"} {
		if !strings.Contains(got, want) {
			t.Errorf("report missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "MAC:") || strings.Contains(got, "TTL") {
		t.Errorf("empty values not omitted:\n%s", got)
	}
}
