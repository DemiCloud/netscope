package scan

import (
	"slices"
	"testing"
	"time"
)

func TestRetireStaleIPv6(t *testing.T) {
	now := time.Now()
	old := now.Add(-retireAfter - time.Hour)
	add := func(ht *hostTable, ip, id string, heard time.Time, manual bool) {
		ht.init(now)
		ht.hosts[ip] = &HostRecord{IP: ip, ID: id, Manual: manual, LastSeen: heard}
		ht.state[ip] = &hostState{heard: heard}
	}
	tests := []struct {
		name  string
		setup func(ht *hostTable)
		want  []string // retired
		left  int      // addresses left in the table
	}{
		{"stale temp address of a device with another address", func(ht *hostTable) {
			add(ht, "192.0.2.5", "d1", now, false)
			add(ht, "2001:db8::1", "d1", old, false)
			add(ht, "2001:db8::2", "d1", now, false)
		}, []string{"2001:db8::1"}, 2},
		{"recent address stays", func(ht *hostTable) {
			add(ht, "2001:db8::1", "d1", now.Add(-time.Hour), false)
			add(ht, "2001:db8::2", "d1", now, false)
		}, nil, 2},
		{"only address stays however old", func(ht *hostTable) {
			add(ht, "2001:db8::1", "d1", old, false)
		}, nil, 1},
		{"device that is all stale keeps its newest address", func(ht *hostTable) {
			add(ht, "2001:db8::1", "d1", old.Add(-time.Hour), false)
			add(ht, "2001:db8::2", "d1", old, false)
			add(ht, "2001:db8::3", "d1", old.Add(-2*time.Hour), false)
		}, []string{"2001:db8::1", "2001:db8::3"}, 1},
		{"IPv4 is never retired", func(ht *hostTable) {
			add(ht, "192.0.2.5", "d1", old, false)
			add(ht, "2001:db8::2", "d1", now, false)
		}, nil, 2},
		{"manual address stays", func(ht *hostTable) {
			add(ht, "2001:db8::1", "d1", old, true)
			add(ht, "2001:db8::2", "d1", now, false)
		}, nil, 2},
		{"another device is untouched", func(ht *hostTable) {
			add(ht, "2001:db8::1", "d1", old, false)
			add(ht, "2001:db8::2", "d2", now, false)
		}, nil, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ht hostTable
			tc.setup(&ht)
			got, recs := ht.retireStale(now)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("retired %v, want %v", got, tc.want)
			}
			if len(ht.hosts) != tc.left || len(ht.state) != tc.left {
				t.Errorf("table holds %d hosts, %d states, want %d", len(ht.hosts), len(ht.state), tc.left)
			}
			if (len(got) > 0) != (len(recs) > 0) {
				t.Fatalf("got %d records for %d retired", len(recs), len(got))
			}
			for _, r := range recs {
				for _, a := range got {
					if slices.Contains(r.Addrs, a) {
						t.Errorf("entity still lists retired %s: %v", a, r.Addrs)
					}
				}
			}
		})
	}
}

func TestHubForgetsRetiredHost(t *testing.T) {
	h := NewHub(EngineOptions{}, false)
	h.mu.Lock()
	h.retain(ServiceMsg{HostRec: &HostRecord{IP: "2001:db8::1", Addrs: []string{"2001:db8::1", "2001:db8::2"}}})
	h.retain(ServiceMsg{HostRetired: []string{"2001:db8::1"}})
	h.mu.Unlock()
	for _, k := range h.keys {
		if k == "h:2001:db8::1" {
			t.Fatal("retired address still replayed")
		}
	}
}
