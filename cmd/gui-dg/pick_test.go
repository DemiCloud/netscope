package guidg

import (
	"reflect"
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
)

func TestPickRows(t *testing.T) {
	all := []string{"a", "b", "c", "d"}
	tests := []struct {
		name string
		idx  []int
		row  int
		want []string
	}{
		{"inside selection keeps order", []int{3, 1}, 1, []string{"d", "b"}},
		{"outside selection is just the row", []int{3, 1}, 0, []string{"a"}},
		{"out of range dropped", []int{2, 9}, 2, []string{"c"}},
		{"no row", nil, -1, []string{}},
	}
	for _, tc := range tests {
		if got := pickRows(all, tc.idx, tc.row); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

// Under sort and filter ShownRows and Selected hold data indices, so a
// selection maps back to the right items.
func TestPickRowsFollowsSortAndFilter(t *testing.T) {
	data := []string{"b", "c", "a", "bb"}
	tb := &ui.Table{Columns: []ui.Column{{Title: "V"}}}
	tb.Len = func() int { return len(data) }
	tb.Cell = func(r, c int) string { return data[r] }
	tb.SetFilter("b")
	tb.SortBy(0, true)
	shown := tb.ShownRows()
	if got := pickRows(data, shown, shown[0]); !reflect.DeepEqual(got, []string{"bb", "b"}) {
		t.Fatalf("got %v", got)
	}
}
