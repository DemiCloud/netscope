//go:build !windows

package netinfo

import "strings"

// confValue returns the last "key=value" / "key = value" assignment of key in
// ini-style text, ignoring comments and section headers; ok is false when absent.
func confValue(text, key string) (string, bool) {
	val, found := "", false
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln[0] == '#' || ln[0] == ';' || ln[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			val, found = strings.TrimSpace(v), true
		}
	}
	return val, found
}

// gradeLLMNR grades systemd-resolved's LLMNR setting from resolved.conf text.
func gradeLLMNR(text string, have bool) HardeningCheck {
	c := HardeningCheck{ID: "llmnr", Title: "LLMNR",
		Hint: "Set LLMNR=no in /etc/systemd/resolved.conf"}
	if !have {
		c.Status, c.Detail = HardenUnknown, "systemd-resolved not configured"
		return c
	}
	v, _ := confValue(text, "LLMNR")
	switch strings.ToLower(v) {
	case "no", "false", "0":
		c.Status, c.Detail = HardenPass, "LLMNR="+v
	case "resolve":
		c.Status, c.Detail = HardenPass, "LLMNR=resolve (responder off)"
	case "":
		c.Status, c.Detail = HardenWarn, "not set (resolved defaults to yes)"
	default:
		c.Status, c.Detail = HardenWarn, "LLMNR="+v
	}
	return c
}

// gradeSMB1 grades Samba's minimum protocol from smb.conf text.
func gradeSMB1(text string, have bool, path string) HardeningCheck {
	c := HardeningCheck{ID: "smb1", Title: "SMBv1 server",
		Hint: "Set server min protocol = SMB2 in " + path}
	if !have {
		c.Status, c.Detail = HardenPass, "Samba not installed"
		return c
	}
	v, ok := confValue(text, "server min protocol")
	if !ok {
		v, ok = confValue(text, "min protocol")
	}
	switch up := strings.ToUpper(v); {
	case !ok:
		c.Status, c.Detail = HardenPass, "not set (modern Samba defaults to SMB2 or later)"
	case up == "NT1" || up == "LANMAN1" || up == "LANMAN2" || up == "CORE" || up == "COREPLUS":
		c.Status, c.Detail = HardenFail, "server min protocol = "+v
	default:
		c.Status, c.Detail = HardenPass, "server min protocol = "+v
	}
	return c
}

// gradeUFW grades Uncomplicated Firewall from /etc/ufw/ufw.conf text.
func gradeUFW(text string, have bool) HardeningCheck {
	c := HardeningCheck{ID: "fw-ufw", Title: "Firewall (ufw)",
		Hint: "Enable it: ufw enable"}
	if !have {
		c.Status, c.Detail = HardenUnknown, "no ufw configuration (nftables or firewalld need root to inspect)"
		return c
	}
	if v, _ := confValue(text, "ENABLED"); strings.EqualFold(v, "yes") {
		c.Status, c.Detail = HardenPass, "ufw enabled"
	} else {
		c.Status, c.Detail = HardenFail, "ufw installed but not enabled"
	}
	return c
}

// gradePacketFilter grades FreeBSD's firewalls from "pfctl -s info" output
// (empty when unreadable) and the net.inet.ip.fw.enable sysctl (ipfw).
func gradePacketFilter(pfInfo, ipfwEnable string) HardeningCheck {
	c := HardeningCheck{ID: "fw-pf", Title: "Firewall (pf / ipfw)",
		Hint: "Enable a firewall: service pf enable && service pf start"}
	switch {
	case strings.Contains(pfInfo, "Status: Enabled"):
		c.Status, c.Detail = HardenPass, "pf enabled"
	case strings.TrimSpace(ipfwEnable) == "1":
		c.Status, c.Detail = HardenPass, "ipfw enabled"
	case strings.Contains(pfInfo, "Status: Disabled"):
		c.Status, c.Detail = HardenFail, "pf is disabled and ipfw is not active"
	default:
		c.Status, c.Detail = HardenUnknown, "pf state not readable (needs root)"
	}
	return c
}
