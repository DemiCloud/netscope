//go:build freebsd

package netinfo

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FreeBSD bpf_hdr carries a native struct timeval; records align to a long.
const (
	bpfTimevalSize = int(unsafe.Sizeof(unix.Timeval{}))
	bpfWordSize    = int(unsafe.Sizeof(uintptr(0)))
)

// openBPFDevice opens the cloning /dev/bpf node.
func openBPFDevice() (*os.File, error) {
	f, err := os.OpenFile("/dev/bpf", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/bpf: %w", err)
	}
	return f, nil
}
