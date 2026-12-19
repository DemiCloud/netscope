//go:build windows

package guidg

import (
	"os/exec"
	"syscall"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

const dhcpSupported = true

func dhcpCells(e *netinfo.DHCPEvent) []string {
	return []string{e.Time.Format("15:04:05"), e.Type.String(), e.ClientMAC, e.Hostname,
		e.ClientIP, e.RequestedIP, e.OfferedIP, e.ServerIP}
}

func pingCmd(ip string, continuous bool) (string, []string) {
	if continuous {
		return "ping", []string{"-t", ip}
	}
	return "ping", []string{ip}
}

func openRDP(ip string) { _ = exec.Command("mstsc.exe", "/v:"+ip).Start() }

func smbTarget(ip string) string { return `\\` + ip }
