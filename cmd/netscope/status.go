package main

import (
	"errors"
	"fmt"
	flag "github.com/spf13/pflag"
	"os"
	"time"

	"github.com/demicloud/netscope/internal/sensor"
)

const statusHelp = `Show the status of a running sensor.

Usage: netscope status [OPTIONS]

Options:
  --socket PATH  unix socket path
  -h, --help     show help
`

// runStatus implements `netscope status` and returns the exit code.
func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stdout, statusHelp) }
	socket := fs.String("socket", "", "unix socket path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "netscope:", err)
		return 2
	}
	st, err := sensor.QueryStatus(*socket)
	if err != nil {
		fmt.Fprintln(os.Stderr, "status:", err)
		return 1
	}
	elev := "no"
	if st.Elevated {
		elev = "yes"
	}
	client := "none"
	if st.Attached {
		client = "attached"
	}
	up := time.Since(time.Unix(st.StartedAt, 0)).Round(time.Second)
	fmt.Printf("sensor    %s (%s/%s)\n", st.Hostname, st.OS, st.Arch)
	fmt.Printf("version   %s (protocol %d)\n", st.AppVersion, st.ProtoVersion)
	fmt.Printf("uptime    %s\n", up)
	fmt.Printf("elevated  %s\n", elev)
	fmt.Printf("hosts     %d\n", st.Hosts)
	fmt.Printf("client    %s\n", client)
	return 0
}
