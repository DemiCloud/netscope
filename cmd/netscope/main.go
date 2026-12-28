package main

import (
	"fmt"
	"os"

	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/probes"
	"github.com/demicloud/netscope/internal/scan"
)

// version is injected at build time: -ldflags "-X main.version=x.y.z"
var version = "dev"

func main() {
	for _, m := range config.Migrate() {
		fmt.Fprintln(os.Stderr, m)
	}
	scan.InitVendorDB(config.DataDir())
	probes.Register() // populate the deep probe registry before any service connection
	run()             // platform-specific dispatch; defined in dispatch_windows.go / dispatch_other.go
}
