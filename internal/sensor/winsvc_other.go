//go:build !windows

package sensor

import "errors"

// RunAsService reports false: only Windows has a service manager wrapper here.
func RunAsService(func(stop <-chan struct{}) error) (bool, error) { return false, nil }

// InstallService is Windows only.
func InstallService(exe, config string, extra ...string) error {
	return errors.New("sensor install is only available on Windows")
}

// RemoveService is Windows only.
func RemoveService() error { return errors.New("sensor uninstall is only available on Windows") }
