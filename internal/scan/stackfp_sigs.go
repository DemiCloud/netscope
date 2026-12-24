package scan

import "strings"

// Stack signatures: our own small rule set, not Nmap's database (NPSL).
// Scoring borrows Nmap's idea of weighted, independent tests: a rule votes for
// an OS when its structural tests hold, and bonus tests add to that weight.

const wStackWeak = 45 // unordered tcpinfo flags + window

// stackRule is one structural signature over the SYN-ACK of a host.
type stackRule struct {
	os     OSHint
	kinds  []string // accepted option-kind strings (see stackKinds); empty = skip the test
	ttl    []uint8  // accepted initial TTLs; empty = any
	notTTL []uint8  // rejected initial TTLs
	tier   string   // required tier; empty = any
	when   func(SYNProbeInfo) bool
	weight int
	bonus  []stackBonus
}

// stackBonus adds to a rule's weight when the IP ID class matches.
type stackBonus struct {
	ipid string
	add  int
}

// windowRule is the older initial-window heuristic, kept below the structural
// rules in weight.
type windowRule struct {
	os     OSHint
	win    uint16
	needTS bool
}

var stackRules = []stackRule{
	// Linux: kernel option order; modern kernels send IP ID 0 on DF segments.
	{os: OSLinux, kinds: []string{"MSS SACK TS NOP WScale", "MSS SACK NOP WScale"},
		notTTL: []uint8{128, 255}, weight: wStack, bonus: []stackBonus{{"zero", 5}}},
	// Windows: initial TTL is 128, so a 64 means the order is likely mimicked.
	{os: OSWindows, kinds: []string{"MSS NOP WScale NOP NOP SACK", "MSS NOP NOP SACK"},
		ttl: []uint8{64}, weight: wStack - 20},
	{os: OSWindows, kinds: []string{"MSS NOP WScale NOP NOP SACK", "MSS NOP NOP SACK"},
		notTTL: []uint8{64}, weight: wStack, bonus: []stackBonus{{"incr", 5}}},
	// macOS / BSD-derived: timestamps after the NOP pair, random IP ID.
	{os: OSMacOS, kinds: []string{"MSS NOP WScale NOP NOP TS SACK"},
		notTTL: []uint8{128}, weight: wStack - 5, bonus: []stackBonus{{"random", 5}}},

	// tcpinfo tier: option order is invisible, only flags and window remain.
	{os: OSWindows, tier: "tcpinfo", weight: wStackWeak,
		when: func(s SYNProbeInfo) bool { return s.Options == "" && s.SACK && !s.TS && s.WScale == 8 }},
	{os: OSLinux, tier: "tcpinfo", weight: wStackWeak,
		when: func(s SYNProbeInfo) bool {
			return s.Options == "" && s.SACK && s.TS && s.WScale == 7 && s.WindowSize != 65535
		}},
	{os: OSMacOS, tier: "tcpinfo", weight: wStackWeak,
		when: func(s SYNProbeInfo) bool {
			return s.Options == "" && s.SACK && s.TS && s.WindowSize == 65535 && s.WScale >= 0 && s.WScale < 7
		}},
}

var windowRules = []windowRule{
	{OSWindows, 64240, false},
	{OSLinux, 29200, false},
	{OSMacOS, 65535, true},
}

// score returns the vote weight when the rule holds for syn.
func (r stackRule) score(syn SYNProbeInfo, kinds string, init uint8) (int, bool) {
	if r.tier != "" && syn.Tier != r.tier {
		return 0, false
	}
	if len(r.kinds) > 0 && !containsStr(r.kinds, kinds) {
		return 0, false
	}
	if len(r.ttl) > 0 && !containsTTL(r.ttl, init) {
		return 0, false
	}
	if containsTTL(r.notTTL, init) {
		return 0, false
	}
	if r.when != nil && !r.when(syn) {
		return 0, false
	}
	w := r.weight
	for _, b := range r.bonus {
		if syn.IPID == b.ipid {
			w += b.add
		}
	}
	return w, true
}

func containsTTL(list []uint8, t uint8) bool {
	for _, v := range list {
		if v == t {
			return true
		}
	}
	return false
}

// stackVotes casts OS votes from a stack fingerprint.
func stackVotes(syn SYNProbeInfo, vote func(OSHint, int)) {
	if syn.WindowSize == 0 {
		return
	}
	init := initialTTL(syn.TTL)
	kinds := stackKinds(syn.Options)
	for _, r := range stackRules {
		if w, ok := r.score(syn, kinds, init); ok {
			vote(r.os, w)
		}
	}
	hasTS := strings.Contains(syn.Options, "TS")
	for _, r := range windowRules {
		if syn.WindowSize == r.win && (!r.needTS || hasTS) {
			vote(r.os, wSYN)
		}
	}
}
