package sensor

import (
	"reflect"
	"testing"
)

func TestServiceArgs(t *testing.T) {
	got := ServiceArgs("c.toml", "s.sock")
	want := []string{"sensor", "serve", "--socket", "s.sock", "--config", "c.toml"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := ServiceArgs("", "s.sock"); len(got) != 4 {
		t.Fatalf("no config: got %v", got)
	}
}
