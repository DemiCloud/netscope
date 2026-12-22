//go:build windows

package guidg

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

var shellExecuteW = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")

// launchService starts the sensor subprocess; elevated goes through the UAC
// "runas" verb (hidden window), otherwise a plain hidden child process.
func launchService(exe string, args []string, elevated bool) error {
	if !elevated {
		cmd := exec.Command(exe, args...)
		hideWindow(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		go cmd.Wait()
		return nil
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	const swHide = 0
	r, _, _ := shellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)), 0, swHide)
	if r <= 32 {
		return errors.New("elevation declined or failed")
	}
	return nil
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
