package guidg

import (
	"os/exec"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/scan"
)

func (w *window) newHostsTable() *ui.Table {
	t := &ui.Table{Columns: hostCols, Placeholder: "No hosts yet. Enter a target and press Scan."}
	t.Len = func() int { return len(w.hosts) }
	t.Cell = func(r, c int) string { return hostCell(w.hosts[r], c) }
	t.Key = func(r int) string { return w.hosts[r].IP.String() }
	t.Chips = func(r, c int) []string {
		switch c {
		case hcPorts:
			return splitChips(hostCell(w.hosts[r], c), ", ")
		case hcServices:
			return splitChips(hostCell(w.hosts[r], c), "; ")
		}
		return nil
	}
	t.Style = func(r, c int) ui.CellStyle { return hostStyle(w.hosts[r], c) }
	t.Less = func(c, a, b int) bool { return hostLess(c, w.hosts[a], w.hosts[b]) }
	t.OnMenu = w.hostMenu
	t.OnActivate = func(row int) {
		if row >= 0 && row < len(w.hosts) {
			w.hostDetails(w.hosts[row])
		}
	}
	return t
}

// selectedHosts are the results of the selected rows, or of the row under
// the right click when it is not part of the selection.
func (w *window) selectedHosts(row int) []scan.Result {
	return pickRows(w.hosts, w.hostsTable.Selected(), row)
}

func hasPort(r scan.Result, ports ...int) bool {
	for _, p := range r.OpenPorts {
		for _, q := range ports {
			if p == q {
				return true
			}
		}
	}
	return false
}

func (w *window) hostMenu(row int) []ui.MenuItem {
	if row < 0 || row >= len(w.hosts) {
		return nil
	}
	sel := w.selectedHosts(row)
	copyAs := ui.MenuItem{Label: "Copy as", Sub: []ui.MenuItem{
		{Label: "TSV", Do: func() { w.app.SetClipboard(rowsTSV(shownTitles(w.hostsTable), w.hostsTable.Rows(true))) }},
		{Label: "CSV", Do: func() { w.app.SetClipboard(rowsCSV(shownTitles(w.hostsTable), w.hostsTable.Rows(true))) }},
		{Label: "JSON", Do: func() {
			if b, err := hostsJSON(sel); err == nil {
				w.app.SetClipboard(string(b))
			}
		}},
	}}
	if len(sel) != 1 {
		return []ui.MenuItem{copyAs}
	}
	r := sel[0]
	ip := r.IP.String()
	conn := func(label, proto string, ports ...int) ui.MenuItem {
		return ui.MenuItem{Label: label, Disabled: !hasPort(r, ports...), Do: func() { w.connect(ip, proto) }}
	}
	open := []ui.MenuItem{
		{Label: "Host Details...", Do: func() { w.hostDetails(r) }},
		{Separator: true},
		{Label: "Port Scan...", Disabled: !w.svc.Has("port-scan"), Do: func() { w.openPortScan(w.svc, ip) }},
		{Label: "Probe...", Disabled: !w.svc.Has("probe"), Do: func() { w.openProbe(w.svc, ip) }},
		{Label: "Traceroute...", Disabled: !w.svc.Has("traceroute"), Do: func() { w.openTraceroute(w.svc, ip) }},
		{Separator: true},
		{Label: "Connect", Disabled: !r.Alive, Sub: []ui.MenuItem{
			conn("HTTP", "http", 80, 8080, 8000, 8008),
			conn("HTTPS", "https", 443, 8443),
			conn("SSH", "ssh", 22),
			conn("RDP", "rdp", 3389),
			conn("Telnet", "telnet", 23),
			conn("FTP", "ftp", 21),
			conn("SMB", "smb", 445),
		}},
		{Separator: true},
		{Label: "Ping once", Do: func() { w.ping(ip, false) }},
		{Label: "Ping -t", Do: func() { w.ping(ip, true) }},
	}
	tail := []ui.MenuItem{
		{Separator: true},
		{Label: "Copy IP", Do: func() { w.app.SetClipboard(ip) }},
		{Label: "Copy Report", Do: func() { w.app.SetClipboard(hostReport(r)) }},
		copyAs,
	}
	if w.svc != w.local {
		// These run on this computer, not on the sensor that found the host.
		return append([]ui.MenuItem{{Label: "Open from this computer", Sub: open}}, tail...)
	}
	return append(open, append([]ui.MenuItem{{Separator: true}}, tail[1:]...)...)
}

func (w *window) ping(ip string, continuous bool) {
	name, args := pingCmd(ip, continuous)
	if err := ui.RunInTerminal(name, args...); err != nil {
		w.app.Toast("Ping failed: " + err.Error())
	}
}

// connect opens ip with proto; a protocol_handlers entry in the config wins.
func (w *window) connect(ip, proto string) {
	if tmpl := w.cfg.Scan.ProtocolHandlers[proto]; tmpl != "" {
		if name, args := customCommand(tmpl, ip); name != "" {
			if err := exec.Command(name, args...).Start(); err != nil {
				w.app.Toast("Connect failed: " + err.Error())
			}
			return
		}
	}
	var err error
	switch proto {
	case "http", "https":
		err = ui.Open(proto + "://" + ip)
	case "ssh":
		err = ui.RunInTerminal("ssh", ip)
	case "telnet":
		err = ui.RunInTerminal("telnet", ip)
	case "rdp":
		openRDP(ip)
	case "ftp":
		err = ui.Open("ftp://" + ip)
	case "smb":
		err = ui.Open(smbTarget(ip))
	}
	if err != nil {
		w.app.Toast("Connect failed: " + err.Error())
	}
}

// selectedIP is the IP of the first selected host row, or "".
func (w *window) selectedIP() string {
	if rows := w.selectedHosts(-1); len(rows) > 0 {
		return rows[0].IP.String()
	}
	return ""
}
