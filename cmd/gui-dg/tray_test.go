package guidg

import "testing"

func TestTrayMenu(t *testing.T) {
	var launched, exited bool
	m := trayMenu(func() { launched = true }, func() { exited = true })
	var labels []string
	for _, it := range m {
		if !it.Separator {
			labels = append(labels, it.Label)
		}
		if it.Do != nil {
			it.Do()
		}
	}
	if len(labels) != 2 || labels[0] != "Launch GUI" || labels[1] != "Exit" {
		t.Errorf("labels = %v", labels)
	}
	if !launched || !exited {
		t.Errorf("launched=%v exited=%v", launched, exited)
	}
}
