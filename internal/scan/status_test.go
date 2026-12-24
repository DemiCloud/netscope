package scan

import "testing"

func TestHubStatusCountsDistinctHosts(t *testing.T) {
	h := &Hub{kept: map[string]ServiceMsg{
		"r:192.0.2.1": {}, "a:192.0.2.1": {}, "a:192.0.2.2": {}, "other": {},
	}}
	if got := h.Status().Hosts; got != 2 {
		t.Fatalf("Hosts = %d, want 2", got)
	}
	if h.Status().Attached {
		t.Fatal("Attached = true with no client")
	}
}
