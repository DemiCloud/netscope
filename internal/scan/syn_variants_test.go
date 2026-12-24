package scan

import (
	"strings"
	"testing"
)

func TestSynVariantsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for i, v := range synVariants {
		if len(v.opts)%4 != 0 || len(v.opts) > 40 {
			t.Errorf("variant %d: option block is %d bytes", i, len(v.opts))
		}
		key := parseTCPOpts(v.opts) + "@" + string(rune(v.win))
		if seen[key] {
			t.Errorf("variant %d duplicates another", i)
		}
		seen[key] = true
		if _, ok := tsvalOf(v.opts); !ok {
			t.Errorf("variant %d: no timestamp, the clock series needs one", i)
		}
	}
	if got := stackKinds(parseTCPOpts(synVariants[0].opts)); got != "MSS SACK TS NOP WScale" {
		t.Errorf("variant 0 must stay the baseline, got %q", got)
	}
	if synVariants[0].win != 65535 {
		t.Errorf("variant 0 window = %d", synVariants[0].win)
	}
}

func TestVariantSummaryAndBaseline(t *testing.T) {
	rs := []synReply{
		{probe: 3, win: 8192, opts: "MSS(1460) NOP WScale(8)"},
		{probe: 1, win: 29200, opts: "MSS(1460) SACK TS NOP WScale(7)"},
	}
	want := "MSS SACK TS NOP WScale@29200 | - | MSS NOP WScale@8192 | - | - | -"
	if got := variantSummary(rs); got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	if f, ok := baselineReply(rs); !ok || f.win != 29200 {
		t.Errorf("baseline = %+v %v", f, ok)
	}
	// No variant-0 answer: the series must not be matched against the baseline.
	info := analyzeReplies(rs[:1], "raw")
	if info.WindowSize != 0 || info.Options != "" || info.Samples != 1 || !strings.HasPrefix(info.Variants, "- | - |") {
		t.Errorf("no-baseline info: %+v", info)
	}
	// Untagged replies (capture tier) keep the first-reply rule.
	if info := analyzeReplies([]synReply{{win: 100, opts: "MSS(1)"}}, "capture"); info.WindowSize != 100 || info.Variants != "" {
		t.Errorf("untagged info: %+v", info)
	}
}
