package sensor

import (
	"fmt"
	"io"
	"net"
)

// AttachMarker is the first line `sensor attach` writes, so a client can skip
// shell banners or motd noise printed before it.
const AttachMarker = "NETSCOPE-ATTACH/1"

// Attach connects to the daemon's unix socket and bridges it to in/out
// (stdin/stdout when run over SSH). It returns when either side closes.
func Attach(socket string, in io.Reader, out io.Writer) error {
	if socket == "" {
		socket = DefaultSocket()
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return fmt.Errorf("cannot reach sensor at %s (is `net-scope sensor serve` running?): %w", socket, err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintln(out, AttachMarker); err != nil {
		return err
	}
	errc := make(chan error, 2)
	go func() { _, err := io.Copy(conn, in); errc <- err }()
	go func() { _, err := io.Copy(out, conn); errc <- err }()
	return <-errc
}
