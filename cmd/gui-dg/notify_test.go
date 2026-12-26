package guidg

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/scan"
)

func TestNotifyCmdKeepsTextOutOfScripts(t *testing.T) {
	evil := `"; do shell script "x" --` + "\n$(whoami) <b>"
	for _, goos := range []string{"linux", "darwin", "windows"} {
		c := notifyCmd(context.Background(), goos, evil, evil)
		if c == nil {
			t.Fatalf("%s: no command", goos)
		}
		switch goos {
		case "darwin": // the AppleScript is fixed; the text is only argv
			for _, a := range c.Args[1:7] {
				if strings.Contains(a, "shell script") {
					t.Errorf("darwin script contains device text: %q", a)
				}
			}
		case "windows": // the script is fixed; the text is only environment
			joined := strings.Join(c.Args, " ")
			if strings.Contains(joined, "whoami") {
				t.Error("windows args contain device text")
			}
			var got bool
			for _, e := range c.Env {
				got = got || strings.HasPrefix(e, "NS_BODY=")
			}
			if !got {
				t.Error("windows env lacks NS_BODY")
			}
		case "linux":
			if c.Args[2] != "--" && c.Args[1] != "--" {
				t.Errorf("notify-send lacks -- guard: %v", c.Args)
			}
			if strings.Contains(c.Args[len(c.Args)-1], "<b>") {
				t.Error("body markup not escaped")
			}
		}
	}
	if notifyCmd(context.Background(), "plan9", "a", "b") != nil {
		t.Error("unknown OS should have no command")
	}
}

func TestCleanNotify(t *testing.T) {
	if got := cleanNotify("a\x00b\nc", 10); got != "a b c" {
		t.Errorf("control chars: %q", got)
	}
	if got := cleanNotify(strings.Repeat("é", 20), 5); got != "ééééé\u2026" {
		t.Errorf("truncate: %q", got)
	}
}

func TestNotifierFoldsBursts(t *testing.T) {
	var n notifier
	t0 := time.Now()
	if f, ok := n.take(t0); !ok || f != 0 {
		t.Fatalf("first: %d %v", f, ok)
	}
	for i := 1; i <= 2; i++ {
		if _, ok := n.take(t0.Add(time.Duration(i) * time.Second)); ok {
			t.Fatal("burst should be held")
		}
	}
	if f, ok := n.take(t0.Add(notifyMinGap)); !ok || f != 2 {
		t.Errorf("after gap: folded=%d ok=%v, want 2 true", f, ok)
	}
}

func TestNotifySettleHoldsEarlyToasts(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	w := &window{cfg: config.Default(), notes: notifier{start: start}}
	w.cfg.Notify.NewDevice = true
	ev := scan.HostEvent{Kind: scan.EventNewDevice, Time: start.Add(10 * time.Second)}
	w.notifyEvent(ev, start.Add(10*time.Second))
	if !w.notes.last.IsZero() {
		t.Fatal("toast raised inside the settle window")
	}
	late := start.Add(time.Duration(config.DefaultNotifySettle+5) * time.Second)
	ev.Time = late
	w.notifyEvent(ev, late)
	if w.notes.last.IsZero() {
		t.Fatal("toast held after the settle window")
	}
}
