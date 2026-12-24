//go:build !windows

package netinfo

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ElevateCommand returns a command that relaunches exe with args as root
// through the platform's privilege prompt: pkexec (polkit) on Linux/BSD when
// a graphical session is present, sudo -A when SUDO_ASKPASS is set, sudo -n
// (passwordless only) otherwise; osascript "with administrator privileges"
// on macOS. The caller starts it, e.g. as the replacement sensor service.
// Under the terminal UI (DEMIGLASS_BACKEND=tui) pkexec is not used.
func ElevateCommand(exe string, args []string) (*exec.Cmd, error) {
	if IsElevated() && os.Geteuid() == 0 {
		return nil, errors.New("already running as root")
	}
	have := func(s string) bool { _, err := exec.LookPath(s); return err == nil }
	// In the terminal UI a polkit prompt may fall back to a text agent that
	// writes to the terminal the UI is drawing on, so only a window system
	// the UI is really using counts.
	gui := (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") &&
		os.Getenv("DEMIGLASS_BACKEND") != "tui"
	switch {
	case runtime.GOOS == "darwin" && have("osascript"):
		return exec.Command("osascript", "-e", appleScriptAdmin(exe, args)), nil
	case gui && have("pkexec"):
		return exec.Command("pkexec", append([]string{exe}, args...)...), nil
	case os.Getenv("SUDO_ASKPASS") != "" && have("sudo"):
		return exec.Command("sudo", append([]string{"-A", "--", exe}, args...)...), nil
	case have("sudo"):
		return exec.Command("sudo", append([]string{"-n", "--", exe}, args...)...), nil
	}
	return nil, errors.New("no privilege helper found (pkexec/sudo); " + ElevationHint(exe))
}

// ElevationHint returns one line of guidance for granting raw-socket
// privileges without running as root.
func ElevationHint(exe string) string {
	if runtime.GOOS == "linux" {
		return "run as root, or: sudo setcap cap_net_raw,cap_net_admin+eip " + exe
	}
	return "run as root (sudo " + exe + ")"
}

// appleScriptAdmin builds `do shell script "..." with administrator
// privileges` for exe and args, quoting for both the shell and AppleScript.
func appleScriptAdmin(exe string, args []string) string {
	q := make([]string, 0, len(args)+1)
	for _, a := range append([]string{exe}, args...) {
		q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	sh := strings.Join(q, " ")
	sh = strings.ReplaceAll(sh, `\`, `\\`)
	sh = strings.ReplaceAll(sh, `"`, `\"`)
	return `do shell script "` + sh + `" with administrator privileges`
}
