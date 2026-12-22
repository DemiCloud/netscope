package netinfo

import "testing"

const sockstatSample = `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS      STATE
root     sshd       811   4   tcp4   *:22                  *:*                  LISTEN
root     sshd       812   5   tcp4   192.0.2.1:22          192.0.2.50:51234     ESTABLISHED
root     sshd       811   6   tcp6   *:22                  *:*                  LISTEN
unbound  unbound    900   3   udp4   192.0.2.1:53          *:*
root     dhcpd      950   7   udp4   *:67                  *:*
root     Web Helper 999   8   tcp46  *:443                 *:*                  LISTEN
?        ?          ?     ?   tcp4   192.0.2.1:80          192.0.2.60:40000     FIN_WAIT_1
root     ntpd       700   20  udp6   fe80::1%em0:123       *:*
garbage line
root     sshd       811   9   stream /var/run/x
`

func TestParseSockstat(t *testing.T) {
	got := parseSockstat(sockstatSample)
	want := []SocketEntry{
		{Proto: "TCP", LocalAddr: "0.0.0.0", LocalPort: 22, State: "LISTEN", PID: 811, Process: "sshd"},
		{Proto: "TCP", LocalAddr: "192.0.2.1", LocalPort: 22, RemoteAddr: "192.0.2.50", RemotePort: 51234, State: "ESTABLISHED", PID: 812, Process: "sshd"},
		{Proto: "TCP6", LocalAddr: "::", LocalPort: 22, State: "LISTEN", PID: 811, Process: "sshd"},
		{Proto: "UDP", LocalAddr: "192.0.2.1", LocalPort: 53, PID: 900, Process: "unbound"},
		{Proto: "UDP", LocalAddr: "0.0.0.0", LocalPort: 67, PID: 950, Process: "dhcpd"},
		{Proto: "TCP6", LocalAddr: "::", LocalPort: 443, State: "LISTEN", PID: 999, Process: "Web Helper"},
		{Proto: "TCP", LocalAddr: "192.0.2.1", LocalPort: 80, RemoteAddr: "192.0.2.60", RemotePort: 40000, State: "FIN_WAIT1"},
		{Proto: "UDP6", LocalAddr: "fe80::1%em0", LocalPort: 123, PID: 700, Process: "ntpd"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
