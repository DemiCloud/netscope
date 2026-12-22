package sensor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Target describes how to reach a sensor over SSH. It holds no secrets:
// authentication is whatever the system ssh client does non-interactively
// (keys, ssh-agent, ~/.ssh/config). Host keys are always verified by ssh.
type Target struct {
	// SSH is "host", "user@host" or "ssh://user@host:port".
	SSH string
	// RemoteCommand is the net-scope binary on the sensor (default "net-scope").
	RemoteCommand string
	// RemoteSocket overrides the daemon socket path on the sensor.
	RemoteSocket string
}

var safeWord = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

const (
	markerMaxLines = 50
	markerTimeout  = 30 * time.Second
	stderrCap      = 4096
)

// ValidateHost rejects ssh destinations that could be parsed as options or
// smuggle extra arguments.
func ValidateHost(s string) error {
	if s == "" {
		return errors.New("ssh target is empty")
	}
	if strings.HasPrefix(s, "-") {
		return errors.New("ssh target must not start with '-'")
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("ssh target contains whitespace or control characters")
		}
	}
	return nil
}

// Args builds the ssh argument list (without the "ssh" program name).
func (t Target) Args() ([]string, error) {
	if err := ValidateHost(t.SSH); err != nil {
		return nil, err
	}
	dest, port := t.SSH, ""
	if strings.HasPrefix(dest, "ssh://") {
		u, err := url.Parse(dest)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("bad ssh target %q", t.SSH)
		}
		dest = u.Hostname()
		if u.User != nil {
			dest = u.User.Username() + "@" + dest
		}
		port = u.Port()
		if err := ValidateHost(dest); err != nil {
			return nil, err
		}
	}
	remote := t.RemoteCommand
	if remote == "" {
		remote = "net-scope"
	}
	if !safeWord.MatchString(remote) {
		return nil, fmt.Errorf("remote_command %q has unsupported characters", remote)
	}
	rc := remote + " sensor attach"
	if t.RemoteSocket != "" {
		if !safeWord.MatchString(t.RemoteSocket) {
			return nil, fmt.Errorf("remote_socket %q has unsupported characters", t.RemoteSocket)
		}
		rc += " --socket " + t.RemoteSocket
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}
	if port != "" {
		args = append(args, "-p", port)
	}
	return append(args, "--", dest, rc), nil
}

// DialSSH runs the system ssh client and returns a connection to the remote
// daemon once the attach marker is seen. The returned conn also has an
// Err() error method describing why ssh ended (its stderr).
func DialSSH(ctx context.Context, t Target) (net.Conn, error) {
	args, err := t.Args()
	if err != nil {
		return nil, err
	}
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return nil, errors.New("ssh client not found in PATH (install OpenSSH)")
	}
	return DialCommand(ctx, exec.Command(bin, args...))
}

// DialCommand starts cmd and treats its stdio as the connection once the
// attach marker line appears (other output before it is discarded).
func DialCommand(ctx context.Context, cmd *exec.Cmd) (net.Conn, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	eb := &tailBuf{}
	cmd.Stderr = eb
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &procConn{cmd: cmd, stdin: stdin, br: bufio.NewReaderSize(stdout, 64*1024), stderr: eb, done: make(chan struct{})}
	go func() { c.waitErr = cmd.Wait(); close(c.done) }()

	found := make(chan error, 1)
	go func() {
		for i := 0; i < markerMaxLines; i++ {
			line, err := c.br.ReadString('\n')
			if err != nil {
				found <- err
				return
			}
			if strings.TrimSpace(line) == AttachMarker {
				found <- nil
				return
			}
		}
		found <- errors.New("no attach marker from remote command")
	}()
	select {
	case err = <-found:
	case <-time.After(markerTimeout):
		err = errors.New("timed out waiting for sensor")
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		if d := c.Err(); d != nil {
			return nil, d
		}
		return nil, err
	}
	return c, nil
}

// procConn adapts a child process's stdio to net.Conn. Deadlines are not
// supported (they are no-ops); close the conn to abort I/O.
type procConn struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	br      *bufio.Reader
	stderr  *tailBuf
	done    chan struct{}
	waitErr error
	once    sync.Once
}

func (c *procConn) Read(p []byte) (int, error)  { return c.br.Read(p) }
func (c *procConn) Write(p []byte) (int, error) { return c.stdin.Write(p) }

func (c *procConn) Close() error {
	c.once.Do(func() {
		_ = c.stdin.Close()
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
	})
	return nil
}

// Err describes why the process ended, using its stderr. It waits briefly
// for the process to exit and returns nil if it is still running.
func (c *procConn) Err() error {
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		return nil
	}
	msg := strings.TrimSpace(c.stderr.String())
	switch {
	case msg != "":
		return errors.New(msg)
	case c.waitErr != nil:
		return c.waitErr
	}
	return nil
}

type procAddr struct{}

func (procAddr) Network() string { return "ssh" }
func (procAddr) String() string  { return "ssh" }

func (c *procConn) LocalAddr() net.Addr                { return procAddr{} }
func (c *procConn) RemoteAddr() net.Addr               { return procAddr{} }
func (c *procConn) SetDeadline(t time.Time) error      { return nil }
func (c *procConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *procConn) SetWriteDeadline(t time.Time) error { return nil }

// tailBuf keeps the last stderrCap bytes written to it.
type tailBuf struct {
	mu sync.Mutex
	b  []byte
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > stderrCap {
		t.b = t.b[len(t.b)-stderrCap:]
	}
	return len(p), nil
}

func (t *tailBuf) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.ToValidUTF8(t.b, nil))
}
