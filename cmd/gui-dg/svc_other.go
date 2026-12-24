//go:build !windows

package guidg

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
)

func hideWindow(*exec.Cmd) {}

// launchService starts the sensor subprocess. Elevation goes through
// netinfo.ElevateCommand (polkit, sudo or the macOS administrator prompt); when
// no helper exists the error carries netinfo.ElevationHint.
func launchService(exe string, args []string, elevated bool) error {
	cmd := exec.Command(exe, args...)
	if !elevated {
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
	cmd, err := netinfo.ElevateCommand(exe, args)
	if err != nil {
		return err
	}
	// A privilege helper must never prompt on, or write to, the terminal the
	// TUI is drawing on. In the GUI, drop the controlling terminal. In the TUI
	// the helper is `sudo -n`, which never prompts, and it must keep the
	// terminal so it sees the credentials prepareElevation cached for it.
	if !inTUI() {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// A refused elevation exits at once; report why instead of hanging.
	select {
	case err := <-done:
		msg := strings.TrimSpace(errOut.String())
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if err != nil {
			return fmt.Errorf("elevation failed: %s (%s)", msg, netinfo.ElevationHint(exe))
		}
	case <-time.After(2 * time.Second):
	}
	return nil
}

func inTUI() bool { return os.Getenv("DEMIGLASS_BACKEND") == "tui" }

// prepareElevation asks for the password before the sensor is relaunched. In
// the terminal UI there is no dialog, so sudo gets the terminal for a moment
// (`sudo -v` caches the credentials); the sensor then starts with `sudo -n`.
// Call it on the UI thread. It does nothing outside the TUI.
func prepareElevation(app *ui.App) error {
	if !inTUI() || os.Getenv("SUDO_ASKPASS") != "" || os.Geteuid() == 0 {
		return nil
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		return nil
	}
	return app.RunAttached("sudo", "-v")
}

// launchDaemon starts a long-lived sensor in its own session so it outlives
// this GUI process.
func launchDaemon(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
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
