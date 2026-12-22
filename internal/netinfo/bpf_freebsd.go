//go:build freebsd

package netinfo

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// BPFConn is an open Berkeley Packet Filter device bound to one Ethernet
// interface. It needs root (or access to /dev/bpf).
type BPFConn struct {
	f      *os.File
	buf    []byte
	queued [][]byte
}

func ioctlPtr(fd int, req uint, p unsafe.Pointer) error {
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(p)); e != 0 {
		return e
	}
	return nil
}

func ioctlInt(fd int, req uint, v int) error {
	x := uint32(v)
	return ioctlPtr(fd, req, unsafe.Pointer(&x))
}

// OpenBPF opens /dev/bpf, binds it to ifname, installs prog (nil accepts
// everything) and enables immediate mode. With promisc the interface is put
// in promiscuous mode for the lifetime of the handle. Reads time out every
// 500 ms so callers can poll for cancellation. Only Ethernet (DLT_EN10MB)
// interfaces are accepted.
func OpenBPF(ifname string, prog []bpf.RawInstruction, promisc bool) (*BPFConn, error) {
	f, err := os.OpenFile("/dev/bpf", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/bpf: %w", err)
	}
	fd := int(f.Fd())
	fail := func(what string, err error) (*BPFConn, error) {
		f.Close()
		return nil, fmt.Errorf("bpf %s: %w", what, err)
	}
	if len(ifname) >= 16 {
		return fail("ifname", errors.New("name too long"))
	}
	var ifr [32]byte // struct ifreq: 16-byte name + 16-byte union
	copy(ifr[:], ifname)
	if err := ioctlPtr(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr[0])); err != nil {
		return fail("BIOCSETIF "+ifname, err)
	}
	var dlt uint32
	if err := ioctlPtr(fd, unix.BIOCGDLT, unsafe.Pointer(&dlt)); err != nil {
		return fail("BIOCGDLT", err)
	}
	if dlt != unix.DLT_EN10MB {
		return fail(ifname, errors.New("not an Ethernet interface"))
	}
	if err := ioctlInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return fail("BIOCIMMEDIATE", err)
	}
	// Frames written to the device keep the source MAC we put in them.
	if err := ioctlInt(fd, unix.BIOCSHDRCMPLT, 1); err != nil {
		return fail("BIOCSHDRCMPLT", err)
	}
	tv := unix.Timeval{Usec: int64(500 * time.Millisecond / time.Microsecond)}
	if err := ioctlPtr(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return fail("BIOCSRTIMEOUT", err)
	}
	if len(prog) > 0 {
		insns := make([]unix.BpfInsn, len(prog))
		for i, r := range prog {
			insns[i] = unix.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
		}
		p := unix.BpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
		if err := ioctlPtr(fd, unix.BIOCSETF, unsafe.Pointer(&p)); err != nil {
			return fail("BIOCSETF", err)
		}
	}
	if promisc {
		if err := ioctlPtr(fd, unix.BIOCPROMISC, nil); err != nil {
			return fail("BIOCPROMISC", err)
		}
	}
	var blen uint32
	if err := ioctlPtr(fd, unix.BIOCGBLEN, unsafe.Pointer(&blen)); err != nil {
		return fail("BIOCGBLEN", err)
	}
	return &BPFConn{f: f, buf: make([]byte, blen)}, nil
}

// ReadFrame returns the next captured frame, or (nil, nil) when the read
// timeout expires with nothing captured. The slice is valid until the next
// call.
func (c *BPFConn) ReadFrame() ([]byte, error) {
	if len(c.queued) == 0 {
		n, err := c.f.Read(c.buf)
		if err != nil && !errors.Is(err, io.EOF) { // a timed-out read returns 0 bytes
			return nil, err
		}
		const tvSize, word = int(unsafe.Sizeof(unix.Timeval{})), int(unsafe.Sizeof(uintptr(0)))
		c.queued = bpfRecords(c.buf[:n], tvSize, word)
		if len(c.queued) == 0 {
			return nil, nil
		}
	}
	fr := c.queued[0]
	c.queued = c.queued[1:]
	return fr, nil
}

// WriteFrame sends a complete Ethernet frame.
func (c *BPFConn) WriteFrame(frame []byte) error {
	_, err := c.f.Write(frame)
	return err
}

// Close releases the device (and any promiscuous reference).
func (c *BPFConn) Close() error { return c.f.Close() }
