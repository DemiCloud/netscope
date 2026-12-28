package netinfo

import (
	"net"
	"sort"
	"strings"
)

// Hardening check statuses.
const (
	HardenPass    = "pass"
	HardenWarn    = "warn"
	HardenFail    = "fail"
	HardenUnknown = "unknown" // the setting could not be read
)

// HardeningCheck is one item of the local host's security posture.
type HardeningCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"` // what was read
	Hint   string `json:"hint,omitempty"`   // one-line remediation
}

// HardeningChecks reads the local host's settings and grades them. The set of
// checks depends on the OS; every OS has the listening-services check.
func HardeningChecks() []HardeningCheck {
	return dropPassHints(append(platformHardening(), gradeExposure(ReadSockets())))
}

// dropPassHints clears the remediation of checks that need none.
func dropPassHints(checks []HardeningCheck) []HardeningCheck {
	for i := range checks {
		if checks[i].Status == HardenPass {
			checks[i].Hint = ""
		}
	}
	return checks
}

// riskyPorts are legacy or high-value remote-access services that should not
// listen on a non-loopback address without a reason.
var riskyPorts = map[uint16]string{
	21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
	512: "rexec", 513: "rlogin", 514: "rsh", 3389: "RDP", 5900: "VNC", 5985: "WinRM",
}

// gradeExposure warns about risky services listening beyond loopback.
func gradeExposure(socks []SocketEntry) HardeningCheck {
	c := HardeningCheck{ID: "exposed-services", Title: "Risky services listening",
		Hint: "Stop the service or bind it to loopback or firewall it"}
	seen := map[uint16]bool{}
	var names []string
	listening := 0
	for _, e := range socks {
		if e.State != "LISTEN" {
			continue
		}
		listening++
		if ip := net.ParseIP(e.LocalAddr); ip != nil && ip.IsLoopback() {
			continue
		}
		if n, ok := riskyPorts[e.LocalPort]; ok && !seen[e.LocalPort] {
			seen[e.LocalPort] = true
			names = append(names, n+" ("+utoa(uint64(e.LocalPort))+")")
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		c.Status, c.Detail = HardenWarn, strings.Join(names, ", ")
		return c
	}
	c.Status, c.Detail = HardenPass, utoa(uint64(listening))+" TCP listeners, none risky"
	return c
}

// gradeDWORD grades a numeric setting: found says whether it was present,
// safe lists the values that pass, and missingPass is the grade when the
// setting is absent (the OS default decides).
func gradeDWORD(c HardeningCheck, v uint64, found bool, safe []uint64, missing string) HardeningCheck {
	if !found {
		c.Status = missing
		c.Detail = "not set (OS default applies)"
		return c
	}
	c.Status = HardenFail
	for _, s := range safe {
		if v == s {
			c.Status = HardenPass
		}
	}
	c.Detail = "value " + utoa(v)
	return c
}

func utoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// gradeFirewallProfile grades one firewall profile from its enable flag and
// default inbound action (1 = block, 0 = allow); have is false when unreadable.
func gradeFirewallProfile(id, name string, enabled, inbound uint64, have bool) HardeningCheck {
	c := HardeningCheck{ID: id, Title: "Firewall: " + name + " profile",
		Hint: "Turn the " + name + " profile on and set its default inbound action to Block"}
	switch {
	case !have:
		c.Status, c.Detail = HardenUnknown, "not readable"
	case enabled != 1:
		c.Status, c.Detail = HardenFail, "firewall off"
	case inbound == 0:
		c.Status, c.Detail = HardenWarn, "on, default inbound action is Allow"
	default:
		c.Status, c.Detail = HardenPass, "on, default inbound action is Block"
	}
	return c
}
