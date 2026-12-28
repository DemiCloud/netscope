package netinfo

import "os"

func platformHardening() []HardeningCheck {
	const smbConf = "/usr/local/etc/smb4.conf"
	sm, serr := os.ReadFile(smbConf)
	pf, perr := runCmd("/sbin/pfctl", "-s", "info")
	if perr != nil {
		pf = nil
	}
	fw, ferr := runCmd("/sbin/sysctl", "-n", "net.inet.ip.fw.enable")
	if ferr != nil {
		fw = nil // ipfw is not loaded
	}
	return []HardeningCheck{
		gradeSMB1(string(sm), serr == nil, smbConf),
		gradePacketFilter(string(pf), string(fw)),
	}
}
