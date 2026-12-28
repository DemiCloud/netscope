//go:build !windows

package netinfo

import "testing"

func TestGradeLLMNR(t *testing.T) {
	cases := []struct{ text, want string }{
		{"[Resolve]\nLLMNR=no\n", HardenPass},
		{"[Resolve]\n#LLMNR=yes\n", HardenWarn},
		{"[Resolve]\nLLMNR=yes\n", HardenWarn},
		{"[Resolve]\nLLMNR=resolve\n", HardenPass},
	}
	for _, c := range cases {
		if got := gradeLLMNR(c.text, true).Status; got != c.want {
			t.Errorf("%q: %s, want %s", c.text, got, c.want)
		}
	}
	if gradeLLMNR("", false).Status != HardenUnknown {
		t.Error("missing file must be unknown")
	}
}

func TestGradeSMB1(t *testing.T) {
	cases := []struct {
		text string
		have bool
		want string
	}{
		{"[global]\n server min protocol = NT1\n", true, HardenFail},
		{"[global]\n server min protocol = SMB2\n", true, HardenPass},
		{"[global]\n workgroup = EXAMPLE\n", true, HardenPass},
		{"", false, HardenPass},
	}
	for _, c := range cases {
		if got := gradeSMB1(c.text, c.have, "smb.conf").Status; got != c.want {
			t.Errorf("%q: %s, want %s", c.text, got, c.want)
		}
	}
}

func TestGradeDWORD(t *testing.T) {
	base := HardeningCheck{ID: "x"}
	if gradeDWORD(base, 1, true, []uint64{0}, HardenWarn).Status != HardenFail {
		t.Error("unsafe value must fail")
	}
	if gradeDWORD(base, 0, true, []uint64{0}, HardenWarn).Status != HardenPass {
		t.Error("safe value must pass")
	}
	if gradeDWORD(base, 0, false, []uint64{0}, HardenWarn).Status != HardenWarn {
		t.Error("absent value takes the missing grade")
	}
}

func TestGradeUFWAndFirewallProfile(t *testing.T) {
	if got := gradeUFW("ENABLED=yes\n", true).Status; got != HardenPass {
		t.Fatalf("enabled = %v", got)
	}
	if got := gradeUFW("ENABLED=no\n", true).Status; got != HardenFail {
		t.Fatalf("disabled = %v", got)
	}
	if got := gradeUFW("", false).Status; got != HardenUnknown {
		t.Fatalf("absent = %v", got)
	}
	cases := []struct {
		en, in uint64
		have   bool
		want   string
	}{{1, 1, true, HardenPass}, {1, 0, true, HardenWarn}, {0, 1, true, HardenFail}, {0, 0, false, HardenUnknown}}
	for _, c := range cases {
		if got := gradeFirewallProfile("x", "Public", c.en, c.in, c.have).Status; got != c.want {
			t.Errorf("%+v = %v", c, got)
		}
	}
}

func TestGradePacketFilter(t *testing.T) {
	cases := []struct{ pf, ipfw, want string }{
		{"Status: Enabled for 0 days 01:00:00\n", "", HardenPass},
		{"Status: Disabled\n", "1\n", HardenPass},
		{"Status: Disabled\n", "", HardenFail},
		{"", "", HardenUnknown},
	}
	for _, c := range cases {
		if got := gradePacketFilter(c.pf, c.ipfw).Status; got != c.want {
			t.Errorf("%q %q: %s, want %s", c.pf, c.ipfw, got, c.want)
		}
	}
}

func TestDropPassHints(t *testing.T) {
	got := dropPassHints([]HardeningCheck{{Status: HardenPass, Hint: "x"}, {Status: HardenFail, Hint: "y"}})
	if got[0].Hint != "" || got[1].Hint != "y" {
		t.Fatalf("hints = %+v", got)
	}
}
