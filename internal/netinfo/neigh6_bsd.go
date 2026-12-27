//go:build freebsd || darwin

package netinfo

// ReadNeighborsV6 parses `ndp -an`.
func ReadNeighborsV6() []ARPResult {
	out, err := runCmd("ndp", "-an")
	if err != nil {
		return nil
	}
	return parseNdpAn(string(out), ifIndexByName)
}
