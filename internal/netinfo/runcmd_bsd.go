//go:build freebsd || darwin

package netinfo

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// runCmd runs an external tool with a 10 s timeout and returns its combined
// output; a failure carries that output in the error.
func runCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, out)
	}
	return out, nil
}
