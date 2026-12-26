package guidg

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/demicloud/netscope/internal/scan"
)

const (
	notifyMinGap = 10 * time.Second // toasts closer together are folded into the next one
	notifyMaxAge = 5 * time.Minute  // older events are replays, not arrivals
	notifyAppID  = `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`
)

// winToast shows a toast with the text taken from the environment, so the
// script itself never contains device-supplied text.
const winToast = `$t=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]::GetTemplateContent('ToastText02')
$n=$t.GetElementsByTagName('text')
[void]$n.Item(0).AppendChild($t.CreateTextNode($env:NS_TITLE))
[void]$n.Item(1).AppendChild($t.CreateTextNode($env:NS_BODY))
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:NS_APPID).Show([Windows.UI.Notifications.ToastNotification]::new($t))`

// notifyCmd builds the command that shows one OS notification, or nil on a
// system without a known mechanism. The text reaches the tool as arguments or
// environment variables, never spliced into a script, so a hostile hostname
// cannot inject code.
func notifyCmd(ctx context.Context, goos, title, body string) *exec.Cmd {
	title, body = cleanNotify(title, 80), cleanNotify(body, 240)
	switch goos {
	case "linux", "freebsd", "openbsd", "netbsd":
		// notify-send renders a small markup language in the body.
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
		return exec.CommandContext(ctx, "notify-send", "--app-name=NetScope", "--", title, esc.Replace(body))
	case "darwin":
		return exec.CommandContext(ctx, "osascript",
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
			"-e", "end run",
			"--", title, body)
	case "windows":
		u := utf16.Encode([]rune(winToast))
		b := make([]byte, 0, 2*len(u))
		for _, c := range u {
			b = append(b, byte(c), byte(c>>8))
		}
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
			"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
		cmd.Env = append(os.Environ(), "NS_TITLE="+title, "NS_BODY="+body, "NS_APPID="+notifyAppID)
		return cmd
	}
	return nil
}

// cleanNotify drops control characters and caps the length in runes.
func cleanNotify(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "\u2026"
	}
	return strings.TrimSpace(s)
}

// notifier spaces toasts out: arrivals inside notifyMinGap of the last toast
// are counted and reported by the next one instead of each popping up.
type notifier struct {
	last  time.Time
	held  int
	start time.Time // GUI start; the settle wait counts from here (zero: none)
}

// take reports whether a toast may show now and how many arrivals were folded
// into it.
func (n *notifier) take(now time.Time) (folded int, ok bool) {
	if !n.last.IsZero() && now.Sub(n.last) < notifyMinGap {
		n.held++
		return 0, false
	}
	n.last, folded, n.held = now, n.held, 0
	return folded, true
}

// notifyEvent raises an OS notification for a live new-device event when the
// user opted in. Replays (a sync or a history query) never notify.
func (w *window) notifyEvent(ev scan.HostEvent, now time.Time) {
	if !w.cfg.Notify.NewDevice || w.syncing || ev.Kind != scan.EventNewDevice {
		return
	}
	if d := now.Sub(ev.Time); d > notifyMaxAge || d < -notifyMaxAge {
		return
	}
	if !w.notes.start.IsZero() && now.Sub(w.notes.start) < time.Duration(w.cfg.Notify.Settle)*time.Second {
		return
	}
	folded, ok := w.notes.take(now)
	if !ok {
		return
	}
	body := strings.TrimSpace(strings.Join(nonEmpty(ev.IP, ev.Hostname, ev.Vendor, ev.MAC), "  "))
	if folded > 0 {
		body += "  (+" + strconv.Itoa(folded) + " more)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	cmd := notifyCmd(ctx, runtime.GOOS, "New device on the network", body)
	if cmd == nil {
		cancel()
		return
	}
	hideWindow(cmd)
	go func() {
		defer cancel()
		_ = cmd.Run() // a missing notifier is not worth surfacing
	}()
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, v := range s {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
