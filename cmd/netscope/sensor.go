package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	guidg "github.com/demicloud/netscope/cmd/gui-dg"
	"github.com/demicloud/netscope/internal/sensor"
)

const sensorUsage = `netscope sensor: run or reach a long-lived sensor daemon
config: --config FILE, $NETSCOPE_CONFIG, or the system netscope/config.toml
usage: netscope sensor serve [--config FILE] [--socket PATH] [--tray] [--database]
       netscope sensor attach [--socket PATH]
       netscope sensor pair [--config FILE] [--host HOST]
       netscope sensor fingerprint [--config FILE]
       netscope sensor clients [--config FILE] [revoke NAME|PIN]
       netscope sensor install [--config FILE] [--database] | uninstall   (Windows service)
`

// runSensor implements `netscope sensor serve|attach` and returns the exit code.
func runSensor(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, sensorUsage)
		return 2
	}
	fs := flag.NewFlagSet("sensor "+args[0], flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, sensorUsage) }
	socket := fs.String("socket", "", "unix socket path")
	switch args[0] {
	case "serve":
		cfgPath := fs.String("config", "", "daemon config file")
		tray := fs.Bool("tray", false, "show a tray icon (Launch GUI, Exit)")
		db := fs.Bool("database", false, "keep host history on disk")
		if fs.Parse(args[1:]) != nil {
			return 2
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
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if err := sensor.Attach(*socket, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "install":
		cfgPath := fs.String("config", "", "daemon config file")
		db := fs.Bool("database", false, "keep host history on disk")
		if fs.Parse(args[1:]) != nil {
			return 2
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
		if err := sensor.RemoveService(); err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		return 0
	case "pair":
		cfgPath := fs.String("config", "", "daemon config file")
		host := fs.String("host", "", "address clients should dial")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		return runPair(*cfgPath, *host)
	case "fingerprint":
		cfgPath := fs.String("config", "", "daemon config file")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		return runFingerprint(*cfgPath)
	case "clients":
		cfgPath := fs.String("config", "", "daemon config file")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		return runClients(*cfgPath, fs.Args())
	}
	fmt.Fprint(os.Stderr, sensorUsage)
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
	fmt.Fprint(os.Stderr, sensorUsage)
	return 2
}

// serveWithTray runs the daemon with a tray icon: Exit stops it. Without a tray
// or display it just serves.
func serveWithTray(ctx context.Context, stop context.CancelFunc, serve func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx) }()
	if guidg.RunTray(version, ctx.Done(), cancel) {
		cancel()
	}
	return <-errc
}
