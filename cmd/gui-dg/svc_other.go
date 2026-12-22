//go:build !windows

package guidg

import (
	"os/exec"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/netinfo"
)

func hideWindow(*exec.Cmd) {}

// launchService starts the sensor subprocess. Elevation goes through
// netinfo.ElevateCommand (polkit, sudo or the macOS administrator prompt); when
// no helper exists the error carries netinfo.ElevationHint.
func launchService(exe string, args []string, elevated bool) error {
	cmd := exec.Command(exe, args...)
	if elevated {
		var err error
		if cmd, err = netinfo.ElevateCommand(exe, args); err != nil {
			return err
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func pingCmd(ip string, continuous bool) (string, []string) {
	if continuous {
		return "ping", []string{ip}
	}
	return "ping", []string{"-c", "4", ip}
}

func openRDP(ip string) { _ = ui.RunInTerminal("xfreerdp", "/v:"+ip) }

func smbTarget(ip string) string { return "smb://" + ip }
