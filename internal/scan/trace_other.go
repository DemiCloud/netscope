//go:build !windows && !linux

package scan

// newTraceProber returns the raw-socket prober; macOS and the BSDs have no
// unprivileged way to read ICMP time-exceeded replies.
func newTraceProber() traceProber { return rawTraceProbe }
