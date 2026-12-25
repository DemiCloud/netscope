//go:build !windows

package netinfo

import (
	"os"
	"strings"
)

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
func gradeSMB1(text string, have bool) HardeningCheck {
	c := HardeningCheck{ID: "smb1", Title: "SMBv1 server",
		Hint: "Set server min protocol = SMB2 in /etc/samba/smb.conf"}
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

func platformHardening() []HardeningCheck {
	uf, uerr := os.ReadFile("/etc/ufw/ufw.conf")
	rt, rerr := os.ReadFile("/etc/systemd/resolved.conf")
	sm, serr := os.ReadFile("/etc/samba/smb.conf")
	return []HardeningCheck{
		gradeLLMNR(string(rt), rerr == nil),
		gradeSMB1(string(sm), serr == nil),
		gradeUFW(string(uf), uerr == nil),
	}
}
