package guidg

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestSnapshotRows(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rows := snapshotRows(scan.SnapshotList{Snapshots: []scan.SnapshotInfo{{Name: "a", Time: at, Hosts: 3}}})
	if len(rows) != 1 || rows[0][0] != "a" || rows[0][2] != "3" {
		t.Fatalf("rows = %v", rows)
	}
	ch := snapshotChangeRows(scan.SnapshotDiff{Changes: []scan.SnapshotChange{
		{Kind: "changed", IP: "192.0.2.5", Name: "h", Detail: []string{"vendor: A -> B", "os: x -> y"}}}})
	if ch[0][0] != "changed" || ch[0][3] != "vendor: A -> B; os: x -> y" {
		t.Fatalf("changes = %v", ch)
	}
}

func TestSnapshotCmds(t *testing.T) {
	if c := cmdSnapshotDiff("a", ""); c.Cmd != "snapshot-diff" || c.Snapshot != "a" || c.SnapshotTo != "" {
		t.Fatalf("diff = %+v", c)
	}
	if got := snapshotDefaultName(time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)); got != "2026-01-02-0304" {
		t.Fatalf("name = %q", got)
	}
}

func TestScanIssuesFlagWeakCertificates(t *testing.T) {
	r := scan.Result{Alive: true, IP: net.ParseIP("192.0.2.9"), PortServices: []scan.PortService{
		{Port: 443, Details: map[string]string{"tls_flags": "self-signed, expired"}}}}
	got := scanIssues([]scan.Result{r}, scan.ScanStats{}, time.Now())
	if len(got) != 1 || got[0].cells()[2] != "TLS certificate: self-signed, expired" {
		t.Fatalf("issues = %+v", got)
	}
}
