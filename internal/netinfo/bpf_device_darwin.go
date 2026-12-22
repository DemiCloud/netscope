//go:build darwin

package netinfo

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// macOS bpf_hdr carries a 32-bit bpf_timeval and records align to 4 bytes
// (BPF_ALIGNMENT is sizeof(int32_t)).
const (
	bpfTimevalSize = 8
	bpfWordSize    = 4
)

// openBPFDevice opens the first free /dev/bpfN node.
func openBPFDevice() (*os.File, error) {
	var lastErr error
	for i := 0; i < 256; i++ {
		f, err := os.OpenFile(fmt.Sprintf("/dev/bpf%d", i), os.O_RDWR, 0)
		if err == nil {
			return f, nil
		}
		lastErr = err
		if errors.Is(err, os.ErrNotExist) {
			break // ran past the last device
		}
		if !errors.Is(err, syscall.EBUSY) {
			break // permission denied etc. will not improve
		}
	}
	return nil, fmt.Errorf("open /dev/bpf: %w", lastErr)
}
