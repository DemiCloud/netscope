package scan

import (
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// flapPollInterval is how often the sensor samples interface state.
const flapPollInterval = 10 * time.Second

// flapTracker counts down→up transitions per adapter.
type flapTracker struct {
	mu    sync.Mutex
	state map[string]string
	flaps map[string]int
}

func newFlapTracker() *flapTracker {
	return &flapTracker{state: map[string]string{}, flaps: map[string]int{}}
}

// observe records one sample of interface states. A flap is an up→down→up
// cycle, counted when an adapter returns to "up" after being seen "down".
func (f *flapTracker) observe(entries []netinfo.InterfaceEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range entries {
		if e.Type == "loopback" {
			continue
		}
		if f.state[e.Name] == "down" && e.State == "up" {
			f.flaps[e.Name]++
		}
		f.state[e.Name] = e.State
	}
}

func (f *flapTracker) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.flaps[name]
}

func (f *flapTracker) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.flaps {
		n += c
	}
	return n
}

var (
	flaps     = newFlapTracker()
	flapsOnce sync.Once
)

// startFlapWatch begins background sampling once per process.
func startFlapWatch() {
	flapsOnce.Do(func() {
		flaps.observe(netinfo.ReadInterfaces())
		go func() {
			t := time.NewTicker(flapPollInterval)
			defer t.Stop()
			for range t.C {
				flaps.observe(netinfo.ReadInterfaces())
			}
		}()
	})
}
