//go:build freebsd

package netinfo

// ReadARPTableFull returns the kernel neighbour table (IPv4).
func ReadARPTableFull() []ARPResult { return arpEntries(readBSDRoutes()) }
