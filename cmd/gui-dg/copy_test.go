package guidg

import (
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
)

func TestCopyCellItems(t *testing.T) {
	var got string
	items := copyCellItems(nil, []string{"IP", "MAC", "Vendor"}, []string{"192.0.2.1", "aa:bb:cc:dd:ee:ff", emDash}, func(s string) { got = s })
	if len(items) != 3 || items[0].Label != "Copy IP" || items[1].Label != "Copy MAC" || items[2].Label != "Copy Row" {
		t.Fatalf("labels: %+v", items)
	}
	items[1].Do()
	if got != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("copy: %q", got)
	}
	items[2].Do()
	if want := "IP         MAC\n192.0.2.1  aa:bb:cc:dd:ee:ff"; got != want {
		t.Fatalf("row: %q, want %q", got, want)
	}
}

func TestTableText(t *testing.T) {
	got := tableText([]string{"Type", "From", "Relay"}, [][]string{
		{"DISCOVER", "", ""},
		{"ACK", "192.0.2.1", emDash},
	})
	if want := "Type      From\nDISCOVER\nACK       192.0.2.1"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCopySelectedRows(t *testing.T) {
	rows := [][]string{{"192.0.2.1", "a"}, {"192.0.2.2", "b"}}
	tb := &ui.Table{Columns: []ui.Column{{Title: "IP"}, {Title: "Name"}}}
	tb.Len = func() int { return len(rows) }
	tb.Cell = func(r, c int) string { return rows[r][c] }
	tb.Refresh()
	tb.Select(0, 1)
	var got string
	items := copyCellItems(tb, []string{"IP", "Name"}, rows[0], func(s string) { got = s })
	last := items[len(items)-1]
	if last.Label != "Copy 2 Rows" {
		t.Fatalf("label: %q", last.Label)
	}
	last.Do()
	if want := "IP         Name\n192.0.2.1  a\n192.0.2.2  b"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
