//go:build windows

package netinfo

import "golang.org/x/sys/windows/registry"

func regDWORD(root registry.Key, path, name string) (uint64, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return v, true
}

func platformHardening() []HardeningCheck {
	lm := registry.LOCAL_MACHINE
	var out []HardeningCheck

	v, ok := regDWORD(lm, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1")
	out = append(out, gradeDWORD(HardeningCheck{ID: "smb1", Title: "SMBv1 server",
		Hint: "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false"}, v, ok, []uint64{0}, HardenWarn))

	v, ok = regDWORD(lm, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast")
	out = append(out, gradeDWORD(HardeningCheck{ID: "llmnr", Title: "LLMNR",
		Hint: "Set the policy Turn off multicast name resolution to Enabled"}, v, ok, []uint64{0}, HardenWarn))

	v, ok = regDWORD(lm, `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`, "AllowInsecureGuestAuth")
	out = append(out, gradeDWORD(HardeningCheck{ID: "guest-auth", Title: "Insecure guest share logons",
		Hint: "Set AllowInsecureGuestAuth to 0"}, v, ok, []uint64{0}, HardenPass))

	v, ok = regDWORD(lm, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication")
	out = append(out, gradeDWORD(HardeningCheck{ID: "rdp-nla", Title: "RDP requires Network Level Authentication",
		Hint: "Set UserAuthentication to 1 (require NLA)"}, v, ok, []uint64{1}, HardenWarn))

	out = append(out, netbiosCheck())
	const fw = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
	for _, p := range []struct{ id, name, key string }{
		{"fw-domain", "Domain", "DomainProfile"},
		{"fw-private", "Private", "StandardProfile"},
		{"fw-public", "Public", "PublicProfile"},
	} {
		en, ok1 := regDWORD(lm, fw+p.key, "EnableFirewall")
		in, ok2 := regDWORD(lm, fw+p.key, "DefaultInboundAction")
		if ok1 && !ok2 {
			in, ok2 = 1, true // value absent means the default, Block
		}
		out = append(out, gradeFirewallProfile(p.id, p.name, en, in, ok1 && ok2))
	}
	return out
}

// netbiosCheck grades NetBIOS over TCP/IP: every NetBT interface key should
// have NetbiosOptions = 2 (disabled).
func netbiosCheck() HardeningCheck {
	c := HardeningCheck{ID: "netbios", Title: "NetBIOS over TCP/IP",
		Hint: "Disable NetBIOS over TCP/IP in each adapter's WINS settings"}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		c.Status, c.Detail = HardenUnknown, "NetBT interfaces not readable"
		return c
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	on := 0
	for _, n := range names {
		v, ok := regDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\`+n, "NetbiosOptions")
		if ok && v != 2 {
			on++
		}
	}
	if on > 0 {
		c.Status, c.Detail = HardenWarn, utoa(uint64(on))+" adapter(s) not set to disabled"
	} else {
		c.Status = HardenPass
	}
	return c
}
