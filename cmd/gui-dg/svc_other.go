//go:build !windows

package guidg

import (
	"bytes"
	"fmt"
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
	// No controlling terminal: a privilege helper must never prompt on, or
	// write to, the terminal the TUI is drawing on.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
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
