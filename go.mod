module github.com/demicloud/netscope

go 1.26.0

require (
	github.com/gosnmp/gosnmp v1.43.2
	github.com/grandcat/zeroconf v1.0.0
	github.com/mdlayher/arp v0.0.0-20220512170110-6706a2966875
	github.com/spf13/pflag v1.0.5
	golang.org/x/net v0.52.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/gdamore/encoding v1.0.1 // indirect
	github.com/gdamore/tcell/v2 v2.13.10 // indirect
	github.com/godbus/dbus/v5 v5.2.4 // indirect
	github.com/jezek/xgb v1.3.1 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e // indirect
	golang.org/x/image v0.49.0 // indirect
	golang.org/x/term v0.41.0 // indirect
)

require (
	github.com/DemiCloud/DemiBase v0.6.0
	github.com/DemiCloud/DemiGlass v0.0.0
	github.com/cenkalti/backoff v2.2.1+incompatible // indirect
	github.com/josharian/native v1.0.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.3.0 // indirect
	github.com/mdlayher/ethernet v0.0.0-20220221185849-529eae5b6118 // indirect
	github.com/mdlayher/packet v1.0.0 // indirect
	github.com/mdlayher/socket v0.2.1 // indirect
	github.com/miekg/dns v1.1.27 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	golang.org/x/crypto v0.49.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

// Temporary: pin x/sync to the locally-cached version until
// `go mod tidy` can be run with a stable network connection.
// Remove this replace block after running: go mod tidy
replace golang.org/x/sync => golang.org/x/sync v0.10.0

replace github.com/DemiCloud/DemiGlass => ../DemiGlass
