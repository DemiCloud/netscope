//go:build windows

package netinfo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
)

// Optional layer-2 capture through Npcap (or legacy WinPcap). wpcap.dll is
// loaded at run time with syscall.NewLazyDLL, so the binary needs no CGo and
// no Npcap at build or install time; PcapAvailable reports whether the
// driver's library could be loaded, and the sensor advertises the l2disc and
// ndp capabilities only then.

const (
	pcapIfLoopback = 0x1
	pcapErrbufSize = 256
	dltEN10MB      = 1
	pcapSnapLen    = 65535
	pcapTimeoutMs  = 500
)

// pcapIf mirrors struct pcap_if (pcap_if_t).
type pcapIf struct {
	next  *pcapIf
	name  *byte
	desc  *byte
	addrs uintptr
	flags uint32
}

// pcapPkthdr mirrors struct pcap_pkthdr with the 32-bit Windows struct timeval.
type pcapPkthdr struct {
	sec, usec int32
	caplen    uint32
	length    uint32
}

// pcapProgram mirrors struct bpf_program; bpf.RawInstruction has the layout of
// struct bpf_insn (u16 code, u8 jt, u8 jf, u32 k).
type pcapProgram struct {
	n     uint32
	insns *bpf.RawInstruction
}

var (
	pcapOnce sync.Once
	pcapOK   bool

	pcapFindAllDevs, pcapFreeAllDevs, pcapOpenLive *syscall.LazyProc
	pcapSetFilter, pcapNextEx, pcapClose, pcapDLT  *syscall.LazyProc
)

func pcapLoad() {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	dir := filepath.Join(root, "System32", "Npcap")

	// wpcap.dll depends on Packet.dll beside it; the Npcap folder is not on
	// the default search path, so add it for the duration of the load.
	setDir := syscall.NewLazyDLL("kernel32.dll").NewProc("SetDllDirectoryW")
	if p, err := syscall.UTF16PtrFromString(dir); err == nil {
		_, _, _ = setDir.Call(uintptr(unsafe.Pointer(p)))
	}
	defer func() { _, _, _ = setDir.Call(0) }()

	// Npcap's default (non-WinPcap-compatible) install lives in System32\Npcap;
	// WinPcap and the compatible mode install in System32 itself.
	dll := syscall.NewLazyDLL(filepath.Join(dir, "wpcap.dll"))
	if dll.Load() != nil {
		dll = syscall.NewLazyDLL("wpcap.dll")
		if dll.Load() != nil {
			return
		}
	}
	pcapFindAllDevs = dll.NewProc("pcap_findalldevs")
	pcapFreeAllDevs = dll.NewProc("pcap_freealldevs")
	pcapOpenLive = dll.NewProc("pcap_open_live")
	pcapSetFilter = dll.NewProc("pcap_setfilter")
	pcapNextEx = dll.NewProc("pcap_next_ex")
	pcapClose = dll.NewProc("pcap_close")
	pcapDLT = dll.NewProc("pcap_datalink")
	for _, p := range []*syscall.LazyProc{pcapFindAllDevs, pcapFreeAllDevs, pcapOpenLive, pcapSetFilter, pcapNextEx, pcapClose, pcapDLT} {
		if p.Find() != nil {
			return
		}
	}
	pcapOK = true
}

// PcapAvailable reports whether Npcap or WinPcap is installed and loadable.
func PcapAvailable() bool {
	pcapOnce.Do(pcapLoad)
	return pcapOK
}

func cString(p *byte) string {
	if p == nil {
		return ""
	}
	n := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(p), n)) != 0 {
		n++
	}
	return string(unsafe.Slice(p, n))
}

// pcapDeviceNames lists the capture devices that are not loopback.
func pcapDeviceNames() []string {
	var devs *pcapIf
	var errbuf [pcapErrbufSize]byte
	r, _, _ := pcapFindAllDevs.Call(uintptr(unsafe.Pointer(&devs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 || devs == nil {
		return nil
	}
	defer pcapFreeAllDevs.Call(uintptr(unsafe.Pointer(devs)))
	var names []string
	for d := devs; d != nil; d = d.next {
		if d.flags&pcapIfLoopback == 0 {
			if n := cString(d.name); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

// pcapOpen opens one device in promiscuous mode, keeping it only when it is an
// Ethernet link and the BPF program installs. It returns 0 on failure.
func pcapOpen(name string, prog []bpf.RawInstruction) uintptr {
	cname, err := syscall.BytePtrFromString(name)
	if err != nil {
		return 0
	}
	var errbuf [pcapErrbufSize]byte
	h, _, _ := pcapOpenLive.Call(uintptr(unsafe.Pointer(cname)), pcapSnapLen, 1, pcapTimeoutMs, uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return 0
	}
	if dlt, _, _ := pcapDLT.Call(h); int32(dlt) != dltEN10MB {
		pcapClose.Call(h)
		return 0
	}
	p := pcapProgram{n: uint32(len(prog)), insns: &prog[0]}
	r, _, _ := pcapSetFilter.Call(h, uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(prog)
	if int32(r) != 0 {
		pcapClose.Call(h)
		return 0
	}
	return h
}

// pcapCapture opens every non-loopback Ethernet adapter with prog and calls
// handle with each captured frame until ctx is cancelled. The frame is only
// valid during the call. It returns an error when Npcap is missing or no
// adapter could be opened.
func pcapCapture(ctx context.Context, what string, prog []bpf.RawInstruction, handle func(frame []byte)) error {
	if !PcapAvailable() {
		return errors.New(what + ": needs Npcap (wpcap.dll not found)")
	}
	var handles []uintptr
	for _, name := range pcapDeviceNames() {
		if h := pcapOpen(name, prog); h != 0 {
			handles = append(handles, h)
		}
	}
	if len(handles) == 0 {
		return errors.New(what + ": no capturable Ethernet adapter (is the Npcap driver running, and is this process elevated?)")
	}
	for _, h := range handles {
		go func(h uintptr) {
			defer pcapClose.Call(h)
			for ctx.Err() == nil {
				var hdr *pcapPkthdr
				var data *byte
				r, _, _ := pcapNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
				switch int32(r) {
				case 1:
					if hdr != nil && data != nil {
						handle(unsafe.Slice(data, hdr.caplen))
					}
				case 0:
					// read timeout; re-check ctx
				default:
					return
				}
			}
		}(h)
	}
	return nil
}
