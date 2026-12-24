package guidg

import (
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
)

// listenerNames are the passive listeners shown in the status bar, in order.
var listenerNames = [...]string{"mDNS", "SSDP", "WSD", "DHCP", "LLDP/CDP", "NDP"}

// listenerState is the status bar's passive listener display: a plain
// message, or per-listener on/off flags rendered with inactive ones struck.
type listenerState struct {
	msg string
	on  [len(listenerNames)]bool
}

// listenerMsg is a plain status message with no per-listener display.
func listenerMsg(s string) listenerState { return listenerState{msg: s} }

// listening is the state with mDNS, SSDP and WSD on and DHCP, LLDP/CDP and NDP as given.
func listening(dhcp, l2disc, ndp bool) listenerState {
	return listenerState{on: [len(listenerNames)]bool{true, true, true, dhcp, l2disc, ndp}}
}

func (l listenerState) runs() []ui.TextRun {
	if l.msg != "" {
		return []ui.TextRun{{Text: l.msg}}
	}
	lead := "Not listening: "
	for _, on := range l.on {
		if on {
			lead = "Listening: "
			break
		}
	}
	runs := []ui.TextRun{{Text: lead}}
	for i, n := range listenerNames {
		if i > 0 {
			runs = append(runs, ui.TextRun{Text: " \u00b7 "})
		}
		runs = append(runs, ui.TextRun{Text: n, Strike: !l.on[i]})
	}
	return runs
}

func (l listenerState) text() string {
	var b strings.Builder
	for _, r := range l.runs() {
		b.WriteString(r.Text)
	}
	return b.String()
}
