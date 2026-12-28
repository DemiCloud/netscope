package update

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	tests := []struct {
		cur, lat string
		want     bool
	}{
		{"v1.2.3", "v1.2.4", true},
		{"1.2.3", "v1.3.0", true},
		{"v1.2.3", "v1.2.3", false},
		{"v1.2.4", "v1.2.3", false},
		{"v1.10.0", "v1.9.0", false},
		{"v1.0.0-rc1", "v1.0.0", true},
		{"v1.0.0", "v1.0.0-rc1", false},
		{"v1.0.0-rc1", "v1.0.0-rc2", true},
		{"v1.0.0+a", "v1.0.0+b", false},
		{"dev", "v1.0.0", false},
		{"v1.0.0-3-gabc1234", "v1.0.0", false},
		{"v1.0.0-3-gabc1234-dirty", "v1.0.1", true},
		{"v1.0.0-rc1-3-gabc1234", "v1.0.0", true},
		{"v1.0.0", "garbage", false},
		{"", "v1.0.0", false},
	}
	for _, tc := range tests {
		if got := Newer(tc.cur, tc.lat); got != tc.want {
			t.Errorf("Newer(%q,%q)=%v want %v", tc.cur, tc.lat, got, tc.want)
		}
	}
}

func TestLatest(t *testing.T) {
	var ua, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, path = r.UserAgent(), r.URL.Path
		fmt.Fprint(w, `{"tag_name":"v1.5.0","html_url":"https://example.org/r"}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Repo: "o/r"}
	r, err := c.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Tag != "v1.5.0" || r.URL != "https://example.org/r" {
		t.Fatalf("bad release %+v", r)
	}
	if ua != "netscope-update" || path != "/repos/o/r/releases/latest" {
		t.Fatalf("ua=%q path=%q", ua, path)
	}
}

func TestLatestRejectsNonHTTPS(t *testing.T) {
	_, err := (&Client{BaseURL: "http://example.org"}).Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("err=%v", err)
	}
}
