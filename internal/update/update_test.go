package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		{"v1.0.0", "garbage", false},
		{"", "v1.0.0", false},
	}
	for _, tc := range tests {
		if got := Newer(tc.cur, tc.lat); got != tc.want {
			t.Errorf("Newer(%q,%q)=%v want %v", tc.cur, tc.lat, got, tc.want)
		}
	}
}

func TestAssetName(t *testing.T) {
	if AssetName("linux", "amd64") != "netscope_linux_amd64" || AssetName("windows", "amd64") != "netscope_windows_amd64.exe" {
		t.Fatal("bad asset name")
	}
}

type fixture struct {
	bin  []byte
	sums string
	sig  []byte
	pub  ed25519.PublicKey
}

func newFixture(t *testing.T, sumsFor func(bin []byte) string, withSig bool) (*fixture, *Release) {
	t.Helper()
	f := &fixture{bin: []byte("binary-content")}
	pub, priv, _ := ed25519.GenerateKey(nil)
	f.pub = pub
	f.sums = sumsFor(f.bin)
	f.sig = ed25519.Sign(priv, []byte(f.sums))
	mux := http.NewServeMux()
	mux.HandleFunc("/bin", func(w http.ResponseWriter, r *http.Request) { w.Write(f.bin) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(f.sums)) })
	mux.HandleFunc("/sig", func(w http.ResponseWriter, r *http.Request) { w.Write(f.sig) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rel := &Release{Tag: "v2.0.0", Assets: map[string]string{
		"netscope_linux_amd64": srv.URL + "/bin",
		"checksums.txt":        srv.URL + "/sums",
	}}
	if withSig {
		rel.Assets["checksums.txt.sig"] = srv.URL + "/sig"
	}
	return f, rel
}

func goodSums(bin []byte) string {
	h := sha256.Sum256(bin)
	return fmt.Sprintf("%s  netscope_linux_amd64\n%s  netscope_linux_amd64.cdx.json\n", hex.EncodeToString(h[:]), strings.Repeat("0", 64))
}

func TestLatest(t *testing.T) {
	var ua, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, path = r.UserAgent(), r.URL.Path
		fmt.Fprint(w, `{"tag_name":"v1.5.0","html_url":"https://example.org/r","assets":[{"name":"a","browser_download_url":"https://example.org/a"}]}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Repo: "o/r"}
	r, err := c.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Tag != "v1.5.0" || r.URL != "https://example.org/r" || r.Assets["a"] != "https://example.org/a" {
		t.Fatalf("bad release %+v", r)
	}
	if ua != "netscope-update" || path != "/repos/o/r/releases/latest" {
		t.Fatalf("ua=%q path=%q", ua, path)
	}
}

func TestDownload(t *testing.T) {
	tests := []struct {
		name    string
		sums    func([]byte) string
		sig     bool
		key     func(f *fixture) ed25519.PublicKey
		keys    func(f *fixture) []ed25519.PublicKey
		corrupt func(f *fixture)
		wantErr string
	}{
		{name: "ok no sig", sums: goodSums},
		{name: "ok signed", sums: goodSums, sig: true, key: func(f *fixture) ed25519.PublicKey { return f.pub }},
		{name: "mismatch", sums: func([]byte) string { return strings.Repeat("a", 64) + "  netscope_linux_amd64\n" }, wantErr: "mismatch"},
		{name: "missing line", sums: func([]byte) string { return strings.Repeat("a", 64) + "  other\n" }, wantErr: "no checksum"},
		{name: "sig required missing", sums: goodSums, key: func(f *fixture) ed25519.PublicKey { return f.pub }, wantErr: "checksums.txt.sig"},
		{name: "sig invalid", sums: goodSums, sig: true, key: func(f *fixture) ed25519.PublicKey { return f.pub },
			corrupt: func(f *fixture) { f.sig[0] ^= 1 }, wantErr: "signature"},
		{name: "second key verifies", sums: goodSums, sig: true, keys: func(f *fixture) []ed25519.PublicKey {
			p, _, _ := ed25519.GenerateKey(nil)
			return []ed25519.PublicKey{p, f.pub}
		}},
		{name: "sig wrong key", sums: goodSums, sig: true,
			key: func(f *fixture) ed25519.PublicKey { p, _, _ := ed25519.GenerateKey(nil); return p }, wantErr: "signature"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, rel := newFixture(t, tc.sums, tc.sig)
			if tc.corrupt != nil {
				tc.corrupt(f)
			}
			c := &Client{}
			if tc.key != nil {
				c.PubKeys = []ed25519.PublicKey{tc.key(f)}
			}
			if tc.keys != nil {
				c.PubKeys = tc.keys(f)
			}
			dir := t.TempDir()
			p, err := c.Download(context.Background(), rel, "linux", "amd64", dir)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 0 {
					t.Fatalf("leftover files %v", m)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(p)
			if string(b) != string(f.bin) {
				t.Fatal("content mismatch")
			}
			if st, _ := os.Stat(p); st.Mode().Perm() != 0o755 {
				t.Fatalf("mode %v", st.Mode())
			}
		})
	}
}

func TestDownloadRejectsNonHTTPS(t *testing.T) {
	rel := &Release{Tag: "v2", Assets: map[string]string{
		"netscope_linux_amd64": "http://example.org/bin",
		"checksums.txt":        "http://example.org/sums",
	}}
	_, err := (&Client{}).Download(context.Background(), rel, "linux", "amd64", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("err=%v", err)
	}
}

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	exe, nw := filepath.Join(dir, "netscope"), filepath.Join(dir, "new")
	os.WriteFile(exe, []byte("old"), 0o755)
	os.WriteFile(nw, []byte("new"), 0o755)
	if err := Replace(nw, exe); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
	CleanOld(exe)
	if _, err := os.Stat(exe + ".old"); err == nil {
		t.Fatal(".old not cleaned")
	}
}
