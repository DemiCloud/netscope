package scan

import "testing"

func TestResultFinal(t *testing.T) {
	if (Result{Alive: true, Partial: true}).Final() {
		t.Error("partial result must not be final")
	}
	if !(Result{Alive: true}).Final() || !(Result{}).Final() {
		t.Error("non-partial results must be final")
	}
}
