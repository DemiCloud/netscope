package netinfo

import "os"

func platformHardening() []HardeningCheck {
	uf, uerr := os.ReadFile("/etc/ufw/ufw.conf")
	rt, rerr := os.ReadFile("/etc/systemd/resolved.conf")
	sm, serr := os.ReadFile("/etc/samba/smb.conf")
	return []HardeningCheck{
		gradeLLMNR(string(rt), rerr == nil),
		gradeSMB1(string(sm), serr == nil, "/etc/samba/smb.conf"),
		gradeUFW(string(uf), uerr == nil),
	}
}
