package guidg

import (
	"fmt"
	"strings"

	"github.com/demicloud/netscope/internal/scan"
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
		{"MAC", h.MAC}, {"Vendor", h.Vendor}, {"OS", h.OS}, {"Device", identText(r.Device.Class)},
		{"Manufacturer", identText(r.Device.Manufacturer)}, {"Model", identText(r.Device.Model)}, {"Latency", h.Latency},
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

// identText renders an identification field with its provenance.
func identText(f scan.IdentField) string {
	if f.Value == "" {
		return ""
	}
	return f.Value + " (" + strings.ToLower(provenanceLabel(f.Provenance)) + ")"
}
