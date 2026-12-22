package guidg

// pickRows maps data row indices (Table.Selected, Table.ShownRows, the row
// passed to OnMenu: all data indices, never display positions) back to items,
// in the order given. When row is not among idx (a right click outside the
// selection) it yields just that row. Out of range indices are dropped.
func pickRows[T any](all []T, idx []int, row int) []T {
	hit := false
	for _, i := range idx {
		if i == row {
			hit = true
		}
	}
	if !hit {
		idx = []int{row}
	}
	out := make([]T, 0, len(idx))
	for _, i := range idx {
		if i >= 0 && i < len(all) {
			out = append(out, all[i])
		}
	}
	return out
}
