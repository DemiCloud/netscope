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
		if got := gradeSMB1(c.text, c.have).Status; got != c.want {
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
