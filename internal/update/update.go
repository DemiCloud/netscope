// Package update checks GitHub for a newer netscope release.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultBase = "https://api.github.com"
	defaultRepo = "DemiCloud/netscope"
	maxSmall    = 1 << 20
)

// Release describes a published release.
type Release struct {
	Tag string
	URL string // release page
}

// Client talks to the GitHub releases API.
type Client struct {
	BaseURL string
	Repo    string
	HTTP    *http.Client
}

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	// A redirect must not downgrade to plain http.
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
		Tag string `json:"tag_name"`
		URL string `json:"html_url"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw.Tag == "" {
		return nil, errors.New("update: release has no tag")
	}
	return &Release{Tag: raw.Tag, URL: raw.URL}, nil
}
