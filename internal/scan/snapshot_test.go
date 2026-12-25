package scan

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestDiffEntities(t *testing.T) {
	old := []HostRecord{
		{IP: "192.0.2.1", ID: "a", Hostname: "alice", MACs: []string{"00:00:5e:00:53:01"}, Ports: []int{22}},
		{IP: "192.0.2.2", ID: "b", Hostname: "bob"},
		{IP: "192.0.2.3"}, // no ID: matched by address
	}
	cur := []HostRecord{
		{IP: "192.0.2.1", ID: "a", Hostname: "alice", MACs: []string{"00:00:5e:00:53:01"}, Ports: []int{22, 443}},
		{IP: "192.0.2.20", ID: "b", Hostname: "bob"}, // same device, new address
		{IP: "192.0.2.4"},
	}
	got := diffEntities(old, cur)
	byIP := map[string]SnapshotChange{}
	for _, c := range got {
		byIP[c.IP] = c
	}
	if c := byIP["192.0.2.1"]; c.Kind != "changed" || !slices.Equal(c.Detail, []string{"port added: 443"}) {
		t.Errorf("alice = %+v", c)
	}
	if c := byIP["192.0.2.20"]; c.Kind != "changed" || len(c.Detail) != 2 ||
		!strings.Contains(strings.Join(c.Detail, ";"), "address added: 192.0.2.20") {
		t.Errorf("bob moved = %+v", c)
	}
	if byIP["192.0.2.4"].Kind != "added" || byIP["192.0.2.3"].Kind != "removed" {
		t.Errorf("added/removed = %+v", got)
	}
	if len(got) != 4 {
		t.Errorf("got %d changes, want 4: %+v", len(got), got)
	}
	if got := diffEntities(cur, cur); len(got) != 0 {
		t.Errorf("identical databases differ: %+v", got)
	}
}

func TestSnapshotStore(t *testing.T) {
	e := NewEngine(EngineOptions{HistoryDir: t.TempDir()})
	now := time.Now()
	arp := func(ip, mac string) {
		e.hosts.observe(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: ip, MAC: mac}}, now)
	}
	arp("192.0.2.1", "00:00:5e:00:53:01")
	if _, err := e.snapshotSave("before", now); err != nil {
		t.Fatal(err)
	}
	arp("192.0.2.2", "00:00:5e:00:53:02")
	d, err := e.snapshotDiff("before", "")
	if err != nil || len(d.Changes) != 1 || d.Changes[0].Kind != "added" || d.Changes[0].IP != "192.0.2.2" {
		t.Fatalf("diff against live = %+v, %v", d, err)
	}
	if _, err := e.snapshotSave("after", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if d, err := e.snapshotDiff("after", "before"); err != nil || len(d.Changes) != 1 || d.Changes[0].Kind != "removed" {
		t.Errorf("diff between snapshots = %+v, %v", d, err)
	}
	if l := e.snapshotList(); len(l) != 2 || l[0].Name != "after" || l[0].Hosts != 2 {
		t.Errorf("list = %+v", l)
	}
	if err := e.snapshotDelete("before"); err != nil {
		t.Fatal(err)
	}
	if err := e.snapshotDelete("before"); err == nil {
		t.Error("deleting twice succeeded")
	}
	if _, err := e.snapshotDiff("before", ""); err == nil {
		t.Error("diff of a deleted snapshot succeeded")
	}
}

func TestSnapshotNamesStayInTheStore(t *testing.T) {
	e := NewEngine(EngineOptions{HistoryDir: t.TempDir()})
	for _, n := range []string{"", "../x", "a/b", `a\b`, ".hidden", strings.Repeat("a", 65), "/etc/passwd"} {
		if _, err := e.snapshotSave(n, time.Now()); err == nil {
			t.Errorf("name %q accepted", n)
		}
		if err := e.snapshotDelete(n); err == nil {
			t.Errorf("delete of %q accepted", n)
		}
	}
	if _, err := NewEngine(EngineOptions{}).snapshotSave("x", time.Now()); err == nil {
		t.Error("saved without a history store")
	}
}
