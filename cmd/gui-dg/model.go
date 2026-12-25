package guidg

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

// Pure display/export logic, kept free of window state so it can be tested.

var (
	colGreen = ui.RGBA{R: 60, G: 180, B: 90, A: 255}
	colBlue  = ui.RGBA{R: 70, G: 130, B: 220, A: 255}
	colGray  = ui.RGBA{R: 128, G: 128, B: 128, A: 255}
	colRed   = ui.RGBA{R: 225, G: 85, B: 85, A: 255}
	colAmber = ui.RGBA{R: 225, G: 160, B: 40, A: 255}
	colDark  = ui.RGBA{R: 25, G: 25, B: 25, A: 255}
)

// Hosts tab columns, legacy order. hostKeys are the stable export keys.
var hostCols = []ui.Column{
	{Title: "●", Width: 40}, {Title: "IP Address", Width: 120}, {Title: "Hostname", Width: 170},
	{Title: "MAC", Width: 140}, {Title: "Vendor", Width: 160}, {Title: "OS", Width: 110}, {Title: "Type", Width: 120},
	{Title: "Latency", Width: 90, Align: ui.AlignRight}, {Title: "Ports", Width: 140}, {Title: "Banners / SNMP", Width: 240},
	{Title: "Services", Width: 200}, {Title: "Interface", Width: 100, Hidden: true},
}

const (
	hcStatus = iota
	hcIP
	hcHost
	hcMAC
	hcVendor
	hcOS
	hcType
	hcLatency
	hcPorts
	hcBanner
	hcServices
	hcInterface
)

type hostKind int

const (
	kindAlive hostKind = iota
	kindDead
	kindPending
)

func hostKindOf(r scan.Result) hostKind {
	switch {
	case r.Partial:
		return kindPending
	case r.Alive:
		return kindAlive
	}
	return kindDead
}

// hostStyle colours a hosts cell: dead rows are dimmed, and the status cell
// carries a green (alive), blue (discovering) or gray (dead) dot.
func hostStyle(r scan.Result, col int) ui.CellStyle {
	var s ui.CellStyle
	switch hostKindOf(r) {
	case kindDead:
		s.Fg = colGray
		if col == hcStatus {
			s.Dot = colGray
		}
	case kindPending:
		if col == hcStatus {
			s.Dot = colBlue
		}
	default:
		if col == hcStatus {
			s.Dot = colGreen
		}
	}
	return s
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func portsText(p []int, sep string) string {
	s := make([]string, len(p))
	for i, n := range p {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, sep)
}

func bannerText(r scan.Result) string {
	var parts []string
	for _, b := range []struct{ label, val string }{
		{"SSH", r.Banner.SSH}, {"HTTP", r.Banner.HTTP}, {"HTTPS", r.Banner.HTTPS},
		{"FTP", r.Banner.FTP}, {"SMTP", r.Banner.SMTP}, {"Telnet", r.Banner.Telnet},
	} {
		if b.val != "" {
			parts = append(parts, b.label+": "+b.val)
		}
	}
	if r.SNMP != nil {
		s := r.SNMP.SysDescr
		if r.SNMP.SysName != "" {
			s = r.SNMP.SysName + ": " + s
		}
		if s != "" {
			parts = append(parts, "SNMP: "+s)
		}
	}
	return strings.Join(parts, "  |  ")
}

func servicesText(r scan.Result) string {
	var s []string
	for _, v := range r.Services {
		name := v.Name
		if name == "" {
			name = v.Type
		}
		s = append(s, fmt.Sprintf("[%s] %s", v.Source, name))
	}
	return strings.Join(s, "; ")
}

func hostStatus(r scan.Result) string {
	switch hostKindOf(r) {
	case kindPending:
		return "discovering"
	case kindDead:
		return "dead"
	}
	return "alive"
}

// hostCell is the text of column col for r. Dead hosts show only status and IP.
func hostCell(r scan.Result, col int) string {
	switch col {
	case hcStatus:
		return hostStatus(r)
	case hcIP:
		return r.IP.String()
	}
	if !r.Alive {
		return ""
	}
	switch col {
	case hcHost:
		h := r.Hostname
		if h == "" && r.NetBIOS != "" {
			h = r.NetBIOS + " (NetBIOS)"
		}
		return dash(h)
	case hcMAC:
		if r.MAC == nil {
			return "—"
		}
		return r.MAC.String()
	case hcVendor:
		return dash(r.Vendor)
	case hcOS:
		return dash(string(r.OS))
	case hcType:
		return dash(deviceLabel(r.Device))
	case hcLatency:
		if r.Latency <= 0 {
			return "—"
		}
		return r.Latency.Round(time.Millisecond).String()
	case hcPorts:
		return dash(portsText(r.OpenPorts, ", "))
	case hcBanner:
		return dash(bannerText(r))
	case hcServices:
		return dash(servicesText(r))
	case hcInterface:
		return dash(r.Interface)
	}
	return ""
}

// ipLess orders dotted/colon IP strings numerically; non-IPs compare as text.
func ipLess(a, b string) bool {
	x, e1 := netip.ParseAddr(a)
	y, e2 := netip.ParseAddr(b)
	if e1 != nil || e2 != nil {
		return a < b
	}
	return x.Compare(y) < 0
}

func hostLess(col int, a, b scan.Result) bool {
	switch col {
	case hcStatus:
		return hostKindOf(a) < hostKindOf(b)
	case hcIP:
		return ipLess(a.IP.String(), b.IP.String())
	case hcLatency:
		if a.Latency == 0 || b.Latency == 0 {
			return a.Latency != 0 && b.Latency == 0 // unknown sorts last
		}
		return a.Latency < b.Latency
	case hcPorts:
		return len(a.OpenPorts) < len(b.OpenPorts)
	}
	return strings.ToLower(hostCell(a, col)) < strings.ToLower(hostCell(b, col))
}

// --- export ---

type hostJSON struct {
	Status       string `json:"status"`
	IP           string `json:"ip"`
	Hostname     string `json:"hostname"`
	MAC          string `json:"mac"`
	Vendor       string `json:"vendor"`
	OS           string `json:"os"`
	Device       string `json:"device,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Latency      string `json:"latency"`
	Ports        []int  `json:"ports"`
	Banner       string `json:"banner"`
	Services     string `json:"services"`
	Interface    string `json:"interface,omitempty"`
}

func toHostJSON(r scan.Result) hostJSON {
	h := hostJSON{Status: hostStatus(r), IP: r.IP.String(), Hostname: r.Hostname, Vendor: r.Vendor, Interface: r.Interface,
		OS: string(r.OS), Device: r.Device.Class.Value, Manufacturer: r.Device.Manufacturer.Value, Model: r.Device.Model.Value, Ports: append([]int{}, r.OpenPorts...), Banner: bannerText(r), Services: servicesText(r)}
	if h.Hostname == "" {
		h.Hostname = r.NetBIOS
	}
	if r.MAC != nil {
		h.MAC = r.MAC.String()
	}
	if r.Latency > 0 {
		h.Latency = r.Latency.Round(time.Millisecond).String()
	}
	return h
}

func hostsJSON(rs []scan.Result) ([]byte, error) {
	out := make([]hostJSON, len(rs))
	for i, r := range rs {
		out[i] = toHostJSON(r)
	}
	return json.MarshalIndent(out, "", "  ")
}

func hostsCSV(rs []scan.Result) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	head := make([]string, len(hostCols))
	for i, c := range hostCols {
		head[i] = c.Title
		if i == 0 {
			head[i] = "Status"
		}
	}
	_ = w.Write(head)
	for _, r := range rs {
		row := make([]string, len(hostCols))
		for i := range hostCols {
			row[i] = hostCell(r, i)
		}
		_ = w.Write(row)
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// --- broadcast decay ---

// fmtAge is a short relative age ("just now", "42s", "7m", "3h").
func fmtAge(t, now time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := now.Sub(t)
	switch {
	case d < 10*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh", int(d.Hours()))
}

// decayStyle tints a broadcast row by how long ago it was last seen:
// under 2m normal, then yellow (2-5m), orange (5-15m), red (15m+).
func decayStyle(age time.Duration) ui.CellStyle {
	var bg ui.RGBA
	switch {
	case age < 2*time.Minute:
		return ui.CellStyle{}
	case age < 5*time.Minute:
		bg = ui.RGBA{R: 255, G: 255, B: 200, A: 255}
	case age < 15*time.Minute:
		bg = ui.RGBA{R: 255, G: 216, B: 160, A: 255}
	default:
		bg = ui.RGBA{R: 255, G: 190, B: 190, A: 255}
	}
	return ui.CellStyle{Fg: colDark, Bg: bg}
}

// --- issues ---

type issueRow struct{ Severity, Category, Description, Address, Detail, Time string }

func (i issueRow) cells() []string {
	return []string{i.Severity, i.Category, i.Description, i.Address, i.Detail, i.Time}
}

// scanIssues derives the scan-based issues from the results and stats.
// TODO: ARP conflicts, stale ARP entries and MAC-flap history need the ARP
// table, which must come from the sensor service (arp-snapshot).
func scanIssues(rs []scan.Result, st scan.ScanStats, now time.Time) []issueRow {
	t := now.Format("15:04:05")
	var out []issueRow
	if st.ARPAnomalies > 0 {
		out = append(out, issueRow{"Warning", "ARP",
			fmt.Sprintf("ARP anomaly — same IP, different MACs during scan (%d observed)", st.ARPAnomalies), "", "", t})
	}
	if st.IfaceFlaps > 0 {
		out = append(out, issueRow{"Warning", "Interface",
			fmt.Sprintf("Network adapter flapped during scan (%d up/down cycles); results may be incomplete", st.IfaceFlaps), "", "", t})
	}
	for _, r := range rs {
		if !r.Alive {
			continue
		}
		ip := r.IP.String()
		for _, ps := range r.PortServices {
			port := fmt.Sprintf("port %d", ps.Port)
			if ps.Proto == "udp" {
				port += "/udp"
			}
			if ps.Details["tftp_open"] == "true" {
				out = append(out, issueRow{"Warning", "Security", "Unauthenticated TFTP — server returned data for a random filename", ip, port, t})
			}
			if ps.Details["smb1"] == "true" {
				out = append(out, issueRow{"Warning", "Security", "SMBv1 enabled — legacy insecure protocol", ip, port, t})
			}
			if ps.Details["mqtt_anon"] == "allowed" {
				out = append(out, issueRow{"Warning", "Security", "MQTT broker accepts anonymous connections", ip, port, t})
			}
			if f := ps.Details["tls_flags"]; f != "" {
				out = append(out, issueRow{"Warning", "Security", "TLS certificate: " + f, ip, port, t})
			}
			if ps.Details["dns_recursion"] == "true" {
				out = append(out, issueRow{"Info", "Security", "Open recursive DNS resolver", ip, port, t})
			}
		}
	}
	return out
}

func severityStyle(sev string) ui.CellStyle {
	switch sev {
	case "Error":
		return ui.CellStyle{Fg: colRed}
	case "Warning":
		return ui.CellStyle{Fg: colAmber}
	}
	return ui.CellStyle{}
}

// --- scan changes ---

// changesPlaceholder is the Changes tab's empty text; compared is whether a
// previous scan existed to compare against.
func changesPlaceholder(compared bool) string {
	if compared {
		return "No changes since the previous scan."
	}
	return "Run a second scan to see changes."
}

// changeRows turns a scan diff into Change | IP Address | Detail rows.
func changeRows(cs []scan.Change) [][]string {
	rows := make([][]string, 0, len(cs))
	for _, c := range cs {
		detail := c.Detail()
		switch c.Kind {
		case scan.ChangeNewHost:
			detail = "Host appeared"
		case scan.ChangeHostGone:
			detail = "Host no longer responding"
		}
		rows = append(rows, []string{string(c.Kind), c.IP.String(), detail})
	}
	return rows
}

// --- scan report ---

func reportRows(st scan.ScanStats, found int, dur time.Duration) [][]string {
	var pct float64
	if st.PacketsSent > 0 {
		pct = float64(st.RepliesReceived) / float64(st.PacketsSent) * 100
	}
	return [][]string{
		{"Reachability", "Hosts found", fmt.Sprint(found)},
		{"Reachability", "Response rate", fmt.Sprintf("%.1f%% (%d of %d replied)", pct, st.RepliesReceived, st.PacketsSent)},
		{"Reachability", "Average latency", fmt.Sprintf("%.2f ms", st.AvgLatencyMS())},
		{"Reachability", "Timeouts", fmt.Sprint(st.Timeouts)},
		{"Identity", "Hosts without PTR", fmt.Sprint(st.DNSFailures)},
		{"Identity", "ARP anomalies", fmt.Sprint(st.ARPAnomalies)},
		{"Scan", "Interface flaps", fmt.Sprint(st.IfaceFlaps)},
		{"Scan", "Duration", dur.Round(time.Millisecond).String()},
	}
}

// --- tab order ---

// moveItem moves s[from] to index to, shifting the rest.
func moveItem[T any](s []T, from, to int) {
	if from == to || from < 0 || to < 0 || from >= len(s) || to >= len(s) {
		return
	}
	v := s[from]
	if from < to {
		copy(s[from:], s[from+1:to+1])
	} else {
		copy(s[to+1:], s[to:from])
	}
	s[to] = v
}

// followSelected is where the selected tab ends up after moveItem(from, to).
func followSelected(sel, from, to int) int {
	switch {
	case sel == from:
		return to
	case from < sel && sel <= to:
		return sel - 1
	case to <= sel && sel < from:
		return sel + 1
	}
	return sel
}

// orderKeys arranges def by the saved order; unknown saved keys are dropped
// and keys missing from saved keep their default relative order at the end.
func orderKeys(def, saved []string) []string {
	in := map[string]bool{}
	for _, k := range def {
		in[k] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, k := range saved {
		if in[k] && !seen[k] {
			out, seen[k] = append(out, k), true
		}
	}
	for _, k := range def {
		if !seen[k] {
			out = append(out, k)
		}
	}
	return out
}

// customCommand expands a protocol_handlers template (%s is the IP) into
// a program and arguments.
func customCommand(tmpl, ip string) (string, []string) {
	f := strings.Fields(strings.ReplaceAll(tmpl, "%s", ip))
	if len(f) == 0 {
		return "", nil
	}
	return f[0], f[1:]
}

// deviceLabel is the grid text for a device's class; inferred values carry a
// trailing "?" so they are not mistaken for something the device announced.
func deviceLabel(d scan.DeviceIdentity) string {
	if d.Class.Value == "" {
		return ""
	}
	if d.Class.Provenance == scan.Inferred {
		return d.Class.Value + " ?"
	}
	return d.Class.Value
}
