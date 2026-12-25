package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	flag "github.com/spf13/pflag"

	"github.com/demicloud/netscope/internal/update"
)

const updateHelp = `Update netscope to the latest release.

Usage: netscope update [OPTIONS]

Options:
  --check     only report whether a newer release exists
  --unsigned  install on a checksum alone when no signing key is embedded
  -h, --help  show help
`

// runUpdate implements `netscope update` and returns the exit code.
func runUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stdout, updateHelp) }
	check := fs.Bool("check", false, "only report whether a newer release exists")
	unsigned := fs.Bool("unsigned", false, "install on a checksum alone when no signing key is embedded")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "netscope:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	c := &update.Client{PubKeys: update.TrustedKeys()}
	rel, err := c.Latest(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	if !update.Newer(version, rel.Tag) {
		fmt.Printf("netscope %s is up to date\n", version)
		return 0
	}
	fmt.Printf("netscope %s is available (running %s)\n", rel.Tag, version)
	if *check {
		return 0
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	if m := update.ManagedBy(exe); m != "" {
		fmt.Fprintf(os.Stderr, "update: %s is managed by %s; update it there\n", exe, m)
		return 1
	}
	if len(c.PubKeys) == 0 && !*unsigned {
		fmt.Fprintln(os.Stderr, "update: this build embeds no signing key, so a download is checked only against its release's own checksums (catches corruption, not a compromised release); re-run with --unsigned to accept that")
		return 1
	}
	tmp, err := os.MkdirTemp(filepath.Dir(exe), ".netscope-update-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	defer os.RemoveAll(tmp)
	path, err := c.Download(ctx, rel, runtime.GOOS, runtime.GOARCH, tmp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	if err := update.Replace(path, exe); err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		return 1
	}
	fmt.Printf("updated to %s; relaunch any running sensor\n", rel.Tag)
	return 0
}
