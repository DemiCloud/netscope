package sensor

import (
	"net"
	"path/filepath"
	"strings"
)

// DefaultPort is the mutual-TLS port used when the config names none.
const DefaultPort = "7443"

// WithDefaultPort adds DefaultPort to an address given without a port.
func WithDefaultPort(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), DefaultPort)
}

// dialable lists the addresses a client can use to reach a listener: its own
// address, or for a wildcard bind every non-loopback, non-link-local one.
func dialable(a net.Addr, local []net.Addr) []string {
	host, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return []string{a.String()}
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsUnspecified() {
		return []string{a.String()}
	}
	var v4, v6 []string
	for _, l := range local {
		n, ok := l.(*net.IPNet)
		if !ok || !n.IP.IsGlobalUnicast() {
			continue
		}
		if n.IP.To4() != nil {
			v4 = append(v4, net.JoinHostPort(n.IP.String(), port))
		} else {
			v6 = append(v6, net.JoinHostPort(n.IP.String(), port))
		}
	}
	if out := append(v4, v6...); len(out) > 0 {
		return out
	}
	return []string{a.String()}
}

// configHintPath is the file to add an authorized client to: the one in use,
// else where the daemon would look for one.
func configHintPath(path string) string {
	if p := ResolveConfigPath(path); p != "" {
		return p
	}
	if dir := portableDir(); dir != "" {
		return filepath.Join(dir, PortableConfigFile)
	}
	return SystemConfigPath()
}

// announce logs what a client needs to connect and who may: the sensor's
// fingerprint, the listening addresses (nil ln: none) and the trusted clients.
func announce(logf func(string, ...any), pin, configPath string, ln net.Addr, st *Store) {
	logf("sensor fingerprint: %q", FormatPin(pin))
	if ln == nil {
		logf("not listening on the network; to allow a remote client, add [[authorized_clients]] to %s and restart",
			configHintPath(configPath))
		return
	}
	local, _ := net.InterfaceAddrs()
	for _, a := range dialable(ln, local) {
		logf("listening on %s", a)
	}
	paired, err := st.Clients()
	if err != nil {
		logf("paired clients unreadable: %v", err)
	}
	all := append(append([]Client(nil), st.Authorized...), paired...)
	for _, c := range all {
		logf("trusts %q (%q)", c.Name, FormatPin(c.Pin))
	}
	if len(all) == 0 {
		logf("trusts no clients; add [[authorized_clients]] to %s and restart", configHintPath(configPath))
	}
}
