//go:build !windows && !linux && !freebsd && !darwin

package netinfo

import "errors"

// ReadRouteTable returns nil on platforms other than Windows and Linux.
func ReadRouteTable() []RouteEntry { return nil }

// AddRouteEntry is not supported on this platform.
func AddRouteEntry(_ string) error {
	return errors.New("adding routes is not supported on this platform")
}

// DeleteRouteEntry is not supported on this platform.
func DeleteRouteEntry(_ string) error {
	return errors.New("route deletion is not supported on this platform")
}
