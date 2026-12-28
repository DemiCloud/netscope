package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	flag "github.com/spf13/pflag"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/sensor"
)

const sensorHelp = `Run or reach a long-lived sensor daemon.

Usage: netscope sensor COMMAND [OPTIONS]

Commands:
  serve        run the daemon
  attach       bridge stdin/stdout to a running daemon (for SSH)
  pair         print a one-time pairing string for TLS clients
  fingerprint  print the daemon's identity fingerprint
  clients      list paired clients, or revoke one
  install      install as a Windows service
  uninstall    remove the Windows service

Run 'netscope sensor COMMAND --help' for a command's options.
`

// sensorSub describes one sensor subcommand for its --help.
var sensorSub = map[string]struct{ desc, usage string }{
	"serve":       {"Run the sensor daemon.", "netscope sensor serve [OPTIONS]"},
	"attach":      {"Bridge stdin/stdout to a running daemon, for use over SSH.", "netscope sensor attach [OPTIONS]"},
	"pair":        {"Print a one-time pairing string for the TLS listener.", "netscope sensor pair [OPTIONS]"},
	"fingerprint": {"Print the daemon's identity fingerprint.", "netscope sensor fingerprint [OPTIONS]"},
	"clients":     {"List paired clients, or revoke one by name or fingerprint.", "netscope sensor clients [OPTIONS] [revoke NAME|FINGERPRINT]"},
	"install":     {"Install the sensor as a Windows service.", "netscope sensor install [OPTIONS]"},
	"uninstall":   {"Remove the Windows service.", "netscope sensor uninstall"},
}

// runSensor implements `netscope sensor serve|attach` and returns the exit code.
func runSensor(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, sensorHelp)
		return 2
	}
	if isHelpFlag(args[0]) || args[0] == "help" {
		fmt.Print(sensorHelp)
		return 0
	}
	sub, known := sensorSub[args[0]]
	if !known {
		fmt.Fprintf(os.Stderr, "netscope sensor: unknown command %q\n\n%s", args[0], sensorHelp)
		return 2
	}
	fs := flag.NewFlagSet("sensor "+args[0], flag.ContinueOnError)
	fs.SortFlags = false
	var out io.Writer = os.Stderr
	for _, a := range args[1:] {
		if isHelpFlag(a) {
			out = os.Stdout // asked-for help goes to stdout
		}
	}
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, "%s\n\nUsage: %s\n", sub.desc, sub.usage)
		if hasFlags(fs) {
			fmt.Fprintln(out, "\nOptions:")
			fs.PrintDefaults()
		}
	}
	socket := new(string)
	switch args[0] {
	case "serve", "attach":
		fs.StringVar(socket, "socket", "", "unix socket path")
	}
	switch args[0] {
	case "serve":
		cfgPath := fs.String("config", "", "daemon config file")
		tray := fs.Bool("tray", false, "show a tray icon (Launch GUI, Exit)")
		db := fs.Bool("database", false, "keep host history on disk")
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		cfg, err := sensor.LoadConfig(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		if *db {
			cfg.Database = true
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		serve := func(ctx context.Context) error {
			return sensor.Serve(ctx, sensor.ServeOptions{
				ConfigPath: *cfgPath,
				Socket:     *socket,
				Config:     cfg,
				AppVersion: version,
				Logf: func(f string, a ...any) {
					fmt.Fprintf(os.Stderr, "netscope sensor: "+f+"\n", a...)
				},
			})
		}
		isSvc, err := sensor.RunAsService(func(stop <-chan struct{}) error {
			c, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-stop; cancel() }()
			return serve(c)
		})
		if !isSvc && err == nil {
			if *tray {
				err = serveWithTray(ctx, stop, serve)
			} else {
				err = serve(ctx)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "attach":
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		if err := sensor.Attach(*socket, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "install":
		cfgPath := fs.String("config", "", "daemon config file")
		db := fs.Bool("database", false, "keep host history on disk")
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		var extra []string
		if *db {
			extra = append(extra, "--database")
		}
		exe, err := os.Executable()
		if err == nil {
			err = sensor.InstallService(exe, *cfgPath, extra...)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "uninstall":
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		if err := sensor.RemoveService(); err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "pair":
		cfgPath := fs.String("config", "", "daemon config file")
		host := fs.String("host", "", "address clients should dial")
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		return runPair(*cfgPath, *host)
	case "fingerprint":
		cfgPath := fs.String("config", "", "daemon config file")
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		return runFingerprint(*cfgPath)
	case "clients":
		cfgPath := fs.String("config", "", "daemon config file")
		if err := fs.Parse(args[1:]); err != nil {
			return parseExit(err)
		}
		return runClients(*cfgPath, fs.Args())
	}
	return 2
}

// hasFlags reports whether fs defines any flag.
func hasFlags(fs *flag.FlagSet) bool {
	any := false
	fs.VisitAll(func(*flag.Flag) { any = true })
	return any
}

// parseExit maps a flag parse error to an exit code: help is a success.
func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(os.Stderr, "netscope:", err)
	return 2
}

// runFingerprint prints the sensor's identity pin, creating the key on first use.
func runFingerprint(cfgPath string) int {
	cfg, err := sensor.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	_, key, err := cfg.OpenStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	pin, err := sensor.SPKIPin(&key.PublicKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	fmt.Println(sensor.FormatPin(pin))
	return 0
}

// runPair prints a one-time pairing string for the daemon's TLS listener.
func runPair(cfgPath, host string) int {
	cfg, err := sensor.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	if cfg.Listen == "" {
		fmt.Fprintln(os.Stderr, "sensor: no listen address configured; set listen = \"host:port\" in the daemon config first")
		return 1
	}
	st, key, err := cfg.OpenStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	pin, err := sensor.SPKIPin(&key.PublicKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	lh, port, _ := net.SplitHostPort(cfg.Listen)
	if host == "" {
		host = lh
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		fmt.Fprintln(os.Stderr, "sensor: listen address is a wildcard; pass --host with the address clients should dial")
		return 1
	}
	token, exp, err := st.NewToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	u := sensor.PairingURI{Addr: net.JoinHostPort(host, port), Pin: pin, Token: token}
	fmt.Println(u.String())
	fmt.Fprintf(os.Stderr, "single use, valid until %s\n", exp.Local().Format(time.TimeOnly))
	return 0
}

// runClients lists paired clients, or revokes one.
func runClients(cfgPath string, rest []string) int {
	cfg, err := sensor.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sensor:", err)
		return 1
	}
	st := cfg.NewStore()
	switch {
	case len(rest) == 0:
		l, err := st.Clients()
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		for _, c := range l {
			fmt.Printf("%s\t%s\t%s\n", c.Pin, c.Added.Local().Format("2006-01-02"), c.Name)
		}
		for _, c := range st.Authorized {
			fmt.Printf("%s\tconfig\t%s\n", c.Pin, c.Name)
		}
		return 0
	case len(rest) == 2 && rest[0] == "revoke":
		c, err := st.Revoke(rest[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		fmt.Printf("revoked %s (%s)\n", c.Name, c.Pin[:8])
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: netscope sensor clients [OPTIONS] [revoke NAME|FINGERPRINT]")
	return 2
}

// serveWithTray runs the daemon with a tray icon: Exit stops it. Without a tray
// or display it just serves.
func serveWithTray(ctx context.Context, stop context.CancelFunc, serve func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		err := serve(ctx)
		cancel() // a daemon that stopped or never started must not keep its tray icon
		errc <- err
	}()
	if guidg.RunTray(version, ctx.Done(), cancel) {
		cancel()
	}
	return <-errc
}
