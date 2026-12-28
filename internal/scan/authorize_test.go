package scan

import (
	"os"
	"regexp"
	"testing"
)

// Every command the session dispatcher handles must pass the policy check's
// allow-list, or it is rejected before reaching its handler.
func TestEveryHandledCommandIsKnown(t *testing.T) {
	src, err := os.ReadFile("session.go")
	if err != nil {
		t.Fatal(err)
	}
	cases := regexp.MustCompile(`(?m)^\t\tcase ("[^\n]*):\r?$`).FindAllSubmatch(src, -1)
	if len(cases) == 0 {
		t.Fatal("no command cases found in session.go")
	}
	name := regexp.MustCompile(`"([^"]+)"`)
	for _, c := range cases {
		for _, m := range name.FindAllSubmatch(c[1], -1) {
			cmd := string(m[1])
			if !knownCmds[cmd] && !hostChangeCmds[cmd] {
				t.Errorf("%q is handled but not allowed", cmd)
			}
		}
	}
}
