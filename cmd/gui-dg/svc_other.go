//go:build !windows

package guidg

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/netinfo"
)

func hideWindow(*exec.Cmd) {}

// launchService starts the sensor subprocess. Elevation uses the OS's graphical
// privilege prompt: osascript on macOS, pkexec (polkit) elsewhere.
func launchService(exe string, args []string, elevated bool) error {
	var cmd *exec.Cmd
	switch {
	case !elevated:
		cmd = exec.Command(exe, args...)
	case runtime.GOOS == "darwin":
		q := shellQuote(exe)
		for _, a := range args {
			q += " " + shellQuote(a)
		}
		q = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(q)
		cmd = exec.Command("osascript", "-e",
			`do shell script "`+q+` > /dev/null 2>&1 &" with administrator privileges`)
	default:
		p, err := exec.LookPath("pkexec")
		if err != nil {
			return errors.New("pkexec not found; run net-scope as root to elevate the sensor")
		}
		cmd = exec.Command(p, append([]string{exe}, args...)...)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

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
