package guidg

import "testing"

func TestCopyCellItems(t *testing.T) {
	var got string
	items := copyCellItems([]string{"IP", "MAC", "Vendor"}, []string{"192.0.2.1", "aa:bb:cc:dd:ee:ff", emDash}, func(s string) { got = s })
	if len(items) != 3 || items[0].Label != "Copy IP" || items[1].Label != "Copy MAC" || items[2].Label != "Copy Row" {
		t.Fatalf("labels: %+v", items)
	}
	items[1].Do()
	if got != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("copy: %q", got)
	}
	items[2].Do()
	if got != "192.0.2.1\taa:bb:cc:dd:ee:ff\t"+emDash {
		t.Fatalf("row: %q", got)
	}
}
