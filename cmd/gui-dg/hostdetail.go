package guidg

import (
	"fmt"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

// hostProps lists one host's attributes for the detail dialog and report;
// empty values are omitted.
func hostProps(r scan.Result) [][2]string {
	h := toHostJSON(r)
	ports := make([]string, len(h.Ports))
	for i, p := range h.Ports {
		ports[i] = fmt.Sprint(p)
		if n := scan.WellKnownPortName(p); n != "" {
			ports[i] += " (" + n + ")"
		}
	}
	rows := [][2]string{
		{"IP", h.IP}, {"Status", h.Status}, {"Hostname", h.Hostname}, {"NetBIOS", r.NetBIOS},
		{"MAC", h.MAC}, {"Vendor", h.Vendor}, {"OS", h.OS}, {"Latency", h.Latency},
		{"Open ports", strings.Join(ports, ", ")}, {"Banners", h.Banner}, {"Services", h.Services},
	}
	if r.TTL > 0 {
		rows = append(rows, [2]string{"TTL", fmt.Sprint(r.TTL)})
	}
	out := rows[:0]
	for _, kv := range rows {
		if kv[1] != "" {
			out = append(out, kv)
		}
	}
	return out
}

// hostReport is the Copy Report text: the properties, one "Name: value" line each.
func hostReport(r scan.Result) string {
	var b strings.Builder
	for _, kv := range hostProps(r) {
		b.WriteString(kv[0] + ": " + kv[1] + "\n")
	}
	return b.String()
}

func (w *window) hostDetails(r scan.Result) {
	rows := hostProps(r)
	dlg := &ui.Dialog{Title: "Host " + r.IP.String(), Body: &tableBody{kvTable(w.app, rows)},
		BodySize: ui.Size{W: 560, H: 400},
		Left: []ui.DialogButton{
			{Label: "Copy Report", Keep: true, Do: func() { w.app.SetClipboard(hostReport(r)) }},
			{Label: "Copy JSON", Keep: true, Do: func() {
				if b, err := hostsJSON([]scan.Result{r}); err == nil {
					w.app.SetClipboard(string(b))
				}
			}},
		},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}
	dlg.Open(w.app)
}
