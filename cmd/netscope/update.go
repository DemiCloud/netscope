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
  -h, --help  show help
`

// runUpdate implements `netscope update` and returns the exit code.
func runUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stdout, updateHelp) }
	check := fs.Bool("check", false, "only report whether a newer release exists")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "netscope:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	c := &update.Client{}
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
