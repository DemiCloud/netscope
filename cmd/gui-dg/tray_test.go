package guidg

import "testing"

func TestTrayMenu(t *testing.T) {
	var launched, exited bool
	m := trayMenu("v1.2.3", func() { launched = true }, func() { exited = true })
	var labels []string
	for _, it := range m {
		if !it.Separator {
			labels = append(labels, it.Label)
		}
		if it.Do != nil && !it.Disabled {
			it.Do()
		}
	}
	if len(labels) != 3 || labels[0] != "NetScope Sensor v1.2.3" || labels[1] != "Launch GUI" || labels[2] != "Exit" {
		t.Errorf("labels = %v", labels)
	}
	if !launched || !exited {
		t.Errorf("launched=%v exited=%v", launched, exited)
	}
}
