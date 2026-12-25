// Package update checks GitHub releases and downloads verified netscope binaries.
package update

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultBase = "https://api.github.com"
	defaultRepo = "DemiCloud/netscope"
	maxBinary   = 200 << 20
	maxSmall    = 1 << 20
)

// Release describes a published release.
type Release struct {
	Tag    string
	URL    string
	Assets map[string]string // asset name -> download URL
}

// Client talks to the GitHub releases API.
type Client struct {
	BaseURL string
	Repo    string
	HTTP    *http.Client
	PubKeys []ed25519.PublicKey // empty: signature not enforced; else any one must verify
}

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	// A redirect must not downgrade to plain http (GitHub redirects downloads
	// to its object store).
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("update: too many redirects")
		}
		return checkURL(req.URL.String())
	}}
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		return nil
	}
	return fmt.Errorf("update: refusing non-https URL %q", raw)
}

func (c *Client) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if err := checkURL(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "netscope-update")
	resp, err := c.httpc().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update: %s: HTTP %d", raw, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("update: %s exceeds %d bytes", raw, limit)
	}
	return b, nil
}

// Latest fetches the latest release.
func (c *Client) Latest(ctx context.Context) (*Release, error) {
	base, repo := c.BaseURL, c.Repo
	if base == "" {
		base = defaultBase
	}
	if repo == "" {
		repo = defaultRepo
	}
	b, err := c.get(ctx, strings.TrimRight(base, "/")+"/repos/"+repo+"/releases/latest", maxSmall)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Tag    string `json:"tag_name"`
		URL    string `json:"html_url"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw.Tag == "" {
		return nil, errors.New("update: release has no tag")
	}
	r := &Release{Tag: raw.Tag, URL: raw.URL, Assets: map[string]string{}}
	for _, a := range raw.Assets {
		r.Assets[a.Name] = a.URL
	}
	return r, nil
}

// AssetName returns the release asset name for a platform.
func AssetName(goos, goarch string) string {
	n := "netscope_" + goos + "_" + goarch
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

func checksumFor(sums []byte, name string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0]), true
		}
	}
	return "", false
}

// Download fetches and verifies the platform binary, writing it to a temp
// file in destDir (mode 0755) and returning its path.
func (c *Client) Download(ctx context.Context, rel *Release, goos, goarch, destDir string) (string, error) {
	name := AssetName(goos, goarch)
	binURL, ok := rel.Assets[name]
	if !ok {
		return "", fmt.Errorf("update: release %s has no asset %s", rel.Tag, name)
	}
	sumURL, ok := rel.Assets["checksums.txt"]
	if !ok {
		return "", errors.New("update: release has no checksums.txt")
	}
	sums, err := c.get(ctx, sumURL, maxSmall)
	if err != nil {
		return "", err
	}
	if len(c.PubKeys) > 0 {
		sigURL, ok := rel.Assets["checksums.txt.sig"]
		if !ok {
			return "", errors.New("update: release has no checksums.txt.sig")
		}
		sig, err := c.get(ctx, sigURL, maxSmall)
		if err != nil {
			return "", err
		}
		verified := false
		for _, k := range c.PubKeys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, sums, sig) {
				verified = true
				break
			}
		}
		if !verified {
			return "", errors.New("update: invalid checksums signature")
		}
	}
	want, ok := checksumFor(sums, name)
	if !ok {
		return "", fmt.Errorf("update: no checksum for %s", name)
	}
	bin, err := c.get(ctx, binURL, maxBinary)
	if err != nil {
		return "", err
	}
	got := sha256.Sum256(bin)
	if hex.EncodeToString(got[:]) != want {
		return "", errors.New("update: checksum mismatch")
	}
	f, err := os.CreateTemp(destDir, "netscope-update-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	_, werr := f.Write(bin)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(path, 0o755)
	}
	if werr != nil {
		os.Remove(path)
		return "", werr
	}
	return path, nil
}
