package sensor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

// StatusSocket is the read-only status socket that accompanies a sensor
// socket. It shares the sensor socket's directory and permissions.
func StatusSocket(socket string) string {
	if socket == "" {
		socket = DefaultSocket()
	}
	return socket + ".status"
}

// serveStatus answers each connection on path with one JSON SensorStatus line
// and closes it, until ctx is cancelled. It never attaches a client.
func serveStatus(ctx context.Context, path string, mode os.FileMode, hub *scan.Hub, logf func(string, ...any)) {
	if err := removeStale(path); err != nil {
		logf("status socket: %v", err)
		return
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		logf("status socket: %v", err)
		return
	}
	defer os.Remove(path)
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		logf("status socket: %v", err)
		return
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = json.NewEncoder(c).Encode(hub.Status())
		}()
	}
}

// QueryStatus asks the sensor on socket (default socket when empty) for its status.
func QueryStatus(socket string) (scan.SensorStatus, error) {
	var st scan.SensorStatus
	path := StatusSocket(socket)
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return st, fmt.Errorf("cannot reach sensor at %s (is `netscope sensor serve` running?): %w", path, err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewDecoder(c).Decode(&st); err != nil {
		return st, err
	}
	return st, nil
}
