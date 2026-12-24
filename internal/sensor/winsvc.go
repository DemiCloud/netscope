package sensor

import "path/filepath"

// ServiceName is the Windows service name used by install, uninstall and run.
const ServiceName = "NetScopeSensor"

// ServiceArgs returns the arguments the Windows service manager launches the
// binary with. The socket is explicit because a service has no user profile
// for DefaultSocket to use, and an ssh login would not find it there.
func ServiceArgs(config, socket string, extra ...string) []string {
	a := []string{"sensor", "serve", "--socket", socket}
	if config != "" {
		a = append(a, "--config", config)
	}
	return append(a, extra...)
}

// ServiceSocket is the socket path used by an installed Windows service.
func ServiceSocket(programData string) string {
	return filepath.Join(programData, "net-scope", "sensor.sock")
}
