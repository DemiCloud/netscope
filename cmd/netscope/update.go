package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	flag "github.com/spf13/pflag"

	"github.com/demicloud/netscope/internal/update"
)

const updateHelp = `Check for a newer release.

Usage: netscope update [OPTIONS]

Options:
  -h, --help  show help
`

// runUpdate implements `netscope update` and returns the exit code. It only
// reports: installing is not ready yet.
func runUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stdout, updateHelp) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "netscope:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rel, err := (&update.Client{}).Latest(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	if !update.Newer(version, rel.Tag) {
		fmt.Printf("netscope %s is up to date\n", version)
		return 0
	}
	fmt.Printf("netscope %s is available (running %s): %s\n", rel.Tag, version, rel.URL)
	return 0
}
