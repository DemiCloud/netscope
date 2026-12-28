package scan

import "testing"

func TestCleanInstanceName(t *testing.T) {
	for in, want := range map[string]string{
		"0200005E0053@Living Room": "Living Room",
		"Laser - Color @ print":    "Laser - Color @ print",
		`Laser\ @\ print`:          `Laser\ @\ print`,
		"cafe@host":                "cafe@host",
		"Plain Name":               "Plain Name",
	} {
		if got := cleanInstanceName(in); got != want {
			t.Errorf("cleanInstanceName(%q) = %q, want %q", in, got, want)
		}
	}
}
