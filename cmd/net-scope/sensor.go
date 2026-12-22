package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/demicloud/net-scope/internal/sensor"
)

const sensorUsage = `net-scope sensor: run or reach a long-lived sensor daemon
usage: net-scope sensor serve [--config FILE] [--socket PATH]
       net-scope sensor attach [--socket PATH]
`

// runSensor implements `net-scope sensor serve|attach` and returns the exit code.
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
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		cfg, err := sensor.LoadConfig(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor:", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		err = sensor.Serve(ctx, sensor.ServeOptions{
			Socket:     *socket,
			Config:     cfg,
			AppVersion: version,
			Logf: func(f string, a ...any) {
				fmt.Fprintf(os.Stderr, "net-scope sensor: "+f+"\n", a...)
			},
		})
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
	}
	fmt.Fprint(os.Stderr, sensorUsage)
	return 2
}
