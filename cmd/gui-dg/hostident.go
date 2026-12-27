package guidg

import (
	"errors"
	"net"
	"sort"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// Manual host identity actions of the Hosts tab. The sensor decides which
// addresses are one device; these only ask it to overrule that decision.

// hostIdentityItems are the context-menu items for the single host ip, empty
// when the sensor cannot edit identities.
func (w *window) hostIdentityItems(ip string) []ui.MenuItem {
	if !w.svc.Has("host-identity") {
		return nil
	}
	return []ui.MenuItem{
		{Separator: true},
		{Label: "Same Device As...", Do: func() { w.mergeDialog(ip) }},
		{Label: "Separate From Its Device", Do: func() { w.svc.Send(cmdHostSeparate(ip)) }},
		{Label: "Back To Automatic", Do: func() { w.svc.Send(cmdHostClear(ip)) }},
	}
}

// parseMergeTarget checks that text names another host in the sensor's database.
func parseMergeTarget(db map[string]scan.HostRecord, self, text string) (string, error) {
	text = strings.TrimSpace(text)
	if net.ParseIP(text) == nil {
		return "", errors.New("enter an IP address")
	}
	if text == self {
		return "", errors.New("that is this host")
	}
	if _, ok := db[text]; !ok {
		return "", errors.New("the sensor does not know that host")
	}
	return text, nil
}

type mergeBody struct {
	ip      ui.Field
	err     string
	focused bool
}

func (b *mergeBody) Draw(c *ui.Canvas, r ui.Rect) {
	th := c.Theme()
	lh := c.LineHeight(13, false)
	if !b.focused {
		c.App().Focus(&b.ip)
		b.focused = true
	}
	c.Text("IP address of the other host", r.X, r.Y, 13, false, th.Muted)
	y := r.Y + lh + c.Px(2)
	b.ip.Draw(c, r.X, y, r.W)
	if b.err != "" {
		c.Text(b.err, r.X, y+c.Px(36), 13, false, th.Error)
	}
}
func (b *mergeBody) Event(ui.Event) bool { return false }

func (w *window) mergeDialog(ip string) {
	body := &mergeBody{}
	dlg := &ui.Dialog{Title: "Same device as " + ip, Body: body, BodySize: ui.Size{W: 420, H: 110}}
	submit := func() {
		to, err := parseMergeTarget(w.reg.db, ip, body.ip.Text)
		if err != nil {
			body.err = err.Error()
			return
		}
		w.svc.Send(cmdHostMerge(ip, to))
		dlg.Close()
	}
	body.ip.OnEnter = submit
	dlg.Right = []ui.DialogButton{
		{Label: "Cancel", Cancel: true},
		{Label: "Merge", Default: true, Keep: true, Do: submit},
	}
	dlg.Open(w.app)
}

// identityProps lists what the sensor knows about a host's device identity:
// the shared device ID, other addresses of the same device and why they were
// linked. It returns nil for a host the sensor has no record of.
func identityProps(db map[string]scan.HostRecord, ip string) [][2]string {
	r, ok := db[ip]
	if !ok || r.ID == "" {
		return nil
	}
	rows := [][2]string{{"Device ID", r.ID}}
	var others []string
	for k, o := range db {
		if k != ip && o.ID == r.ID {
			others = append(others, k)
		}
	}
	sort.Strings(others)
	if len(others) > 0 {
		rows = append(rows, [2]string{"Same device as", strings.Join(others, ", ")})
	}
	if len(r.Via) > 0 {
		rows = append(rows, [2]string{"Linked via", strings.Join(r.Via, ", ")})
	}
	if r.MaybeSame != "" && r.MaybeSame != r.ID {
		var maybe []string
		for k, o := range db {
			if o.ID == r.MaybeSame {
				maybe = append(maybe, k)
			}
		}
		sort.Strings(maybe)
		if len(maybe) > 0 {
			rows = append(rows, [2]string{"Maybe same as", strings.Join(maybe, ", ")})
		}
	}
	if r.Manual {
		rows = append(rows, [2]string{"Identity", "set by user"})
	}
	return rows
}
