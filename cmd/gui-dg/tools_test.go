package guidg

import "testing"

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff", true},
		{"AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", true},
		{"  aabbccddeeff ", "aa:bb:cc:dd:ee:ff", true},
		{"aabbccddee", "", false},
		{"zz:bb:cc:dd:ee:ff", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, err := normalizeMAC(tc.in)
		if (err == nil) != tc.ok || (tc.ok && got.String() != tc.want) {
			t.Errorf("normalizeMAC(%q) = %v, %v", tc.in, got, err)
		}
	}
}

func TestMacVendorText(t *testing.T) {
	if s, ok := macVendorText(""); ok || s == "" {
		t.Errorf("empty: %q %v", s, ok)
	}
	if _, ok := macVendorText("nope"); ok {
		t.Error("invalid MAC reported ok")
	}
	if s, ok := macVendorText("02:00:00:00:00:01"); !ok || s == "" {
		t.Errorf("valid MAC: %q %v", s, ok)
	}
}

func TestWolArgs(t *testing.T) {
	mac, b, err := wolArgs("AABBCCDDEEFF", "")
	if err != nil || mac != "aa:bb:cc:dd:ee:ff" || b != defaultBcast {
		t.Errorf("got %q %q %v", mac, b, err)
	}
	if _, b, _ := wolArgs("aa:bb:cc:dd:ee:ff", "192.0.2.255"); b != "192.0.2.255" {
		t.Errorf("bcast %q", b)
	}
	for _, bad := range [][2]string{{"", ""}, {"xx", ""}, {"aa:bb:cc:dd:ee:ff", "not-an-ip"}} {
		if _, _, err := wolArgs(bad[0], bad[1]); err == nil {
			t.Errorf("wolArgs(%q,%q) accepted", bad[0], bad[1])
		}
	}
}
