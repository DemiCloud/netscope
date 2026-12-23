package guidg

import (
	"strconv"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

// statusInfo is a snapshot of the active sensor and session for the Sensor
// Status dialog.
type statusInfo struct {
	Name       string
	Remote     bool
	Via        string // transport of a remote sensor ("SSH"); empty for local
	Daemon     bool
	Running    bool
	Elevated   bool
	Info       scan.ServiceMsg
	Listener   listenerState
	ProxyOn    bool
	Hosts      int
	GUIVersion string
}

// statusText renders the snapshot as "Label: value" lines in blank-line
// separated groups. Lines with an empty value are omitted.
func statusText(in statusInfo) string {
	var groups []string
	add := func(pairs ...[2]string) {
		var b strings.Builder
		for _, p := range pairs {
			if p[1] == "" {
				continue
			}
			b.WriteString(p[0] + ": " + p[1] + "\n")
		}
		if b.Len() > 0 {
			groups = append(groups, strings.TrimRight(b.String(), "\n"))
		}
	}

	kind, transport := "local", "child process"
	if in.Daemon {
		transport = "daemon"
	}
	if in.Remote {
		kind, transport = "remote", in.Via
	}
	state, priv := "starting", "User"
	if in.Running {
		state = "running"
	}
	if in.Elevated {
		priv = "Elevated"
	}
	add([2]string{"Sensor", in.Name}, [2]string{"Kind", kind}, [2]string{"Transport", transport},
		[2]string{"State", state}, [2]string{"Privilege", priv})

	i := in.Info
	proto := ""
	if i.ProtoVersion != 0 {
		proto = strconv.Itoa(i.ProtoVersion)
	}
	osArch := strings.TrimSpace(i.OS + " " + i.Arch)
	if i.OS != "" && i.Arch != "" {
		osArch = i.OS + "/" + i.Arch
	}
	changes := "no"
	if i.HostChangesAllowed {
		changes = "yes"
	}
	add([2]string{"Sensor version", i.AppVersion}, [2]string{"Protocol", proto},
		[2]string{"Hostname", i.Hostname}, [2]string{"OS/Arch", osArch},
		[2]string{"Sensor ID", i.SensorID}, [2]string{"Capabilities", strings.Join(i.Capabilities, ", ")},
		[2]string{"Host changes allowed", changes})

	var ls [][2]string
	for n, name := range listenerNames {
		v := "not listening"
		if in.Listener.on[n] {
			v = "listening"
		}
		ls = append(ls, [2]string{name, v})
	}
	ls = append(ls, [2]string{"Listener", in.Listener.msg})
	if in.ProxyOn {
		ls = append(ls, [2]string{"Proxy mode", "on (multicast listeners are not routable over SOCKS5)"})
	}
	add(ls...)

	add([2]string{"Hosts this session", strconv.Itoa(in.Hosts)}, [2]string{"GUI version", in.GUIVersion})
	return strings.Join(groups, "\n\n")
}

// openStatus shows a read-only snapshot of the active sensor.
func (w *window) openStatus() {
	text := statusText(statusInfo{
		Name:       w.svc.Label,
		Remote:     w.svc != w.local,
		Via:        w.svc.Via,
		Daemon:     w.svc.IsDaemon(),
		Running:    w.svc.Running(),
		Elevated:   w.svc.Elevated(),
		Info:       w.svc.Info(),
		Listener:   w.listener,
		ProxyOn:    w.proxyOn,
		Hosts:      len(w.hosts),
		GUIVersion: w.version,
	})
	lines := strings.Split(text, "\n")
	dlg := &ui.Dialog{
		Title:    "Sensor Status",
		Body:     &textBody{lines: lines},
		BodySize: ui.Size{W: 480, H: int32(16*len(lines) + 20)},
	}
	dlg.Left = []ui.DialogButton{{Label: "Copy to Clipboard", Keep: true, Do: func() { w.app.SetClipboard(text) }}}
	dlg.Right = []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}
	dlg.Open(w.app)
}
