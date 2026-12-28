package netinfo

import (
	"os"
	"syscall"
)

// enrichInterfaceEntries adds the kernel's interface type, speed and counters,
// and the system resolver settings.
func enrichInterfaceEntries(entries []InterfaceEntry) {
	data := map[int]syscall.IfData{}
	if rib, err := syscall.RouteRIB(syscall.NET_RT_IFLIST, 0); err == nil {
		if msgs, err := syscall.ParseRoutingMessage(rib); err == nil {
			for _, m := range msgs {
				if im, ok := m.(*syscall.InterfaceMessage); ok {
					data[int(im.Header.Index)] = im.Header.Data
				}
			}
		}
	}
	body, _ := os.ReadFile("/etc/resolv.conf")
	servers, domain := parseResolvConf(string(body))

	for i := range entries {
		e := &entries[i]
		if e.Type == "loopback" {
			continue
		}
		if d, ok := data[e.Index]; ok {
			// The name wins where it is known: wlan(4) reports itself as Ethernet.
			if k := bsdIfKind(d.Type); k != "" && e.Type == "other" {
				e.Type = k
			}
			e.Speed = int64(d.Baudrate / 1_000_000)
			e.RXBytes, e.TXBytes = d.Ibytes, d.Obytes
			e.RXPackets, e.TXPackets = d.Ipackets, d.Opackets
			e.RXErrors, e.TXErrors = d.Ierrors, d.Oerrors
			e.RXDropped = d.Iqdrops
		}
		if len(e.Addrs4) > 0 {
			e.DNSServers, e.DNSSuffix = servers, domain
		}
	}
}
