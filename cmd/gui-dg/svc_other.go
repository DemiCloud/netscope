//go:build !windows

package guidg

import (
	"os/exec"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/netinfo"
)

func hideWindow(*exec.Cmd) {}

// dhcpSupported: passive DHCP capture is Windows-only.
const dhcpSupported = false

func dhcpCells(*netinfo.DHCPEvent) []string { return nil }

func pingCmd(ip string, continuous bool) (string, []string) {
	if continuous {
		return "ping", []string{ip}
	}
	return "ping", []string{"-c", "4", ip}
}

func openRDP(ip string) { _ = ui.RunInTerminal("xfreerdp", "/v:"+ip) }

func smbTarget(ip string) string { return "smb://" + ip }
