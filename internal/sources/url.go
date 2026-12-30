package sources

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

// URLOptions configures authorized JS/HTTP URL scanning.
// TLS verification is ON by default (InsecureSkipVerify defaults to false).
type URLOptions struct {
	Timeout            time.Duration
	MaxBodyBytes       int64
	Headers            []string // "Name: Value"
	UserAgent          string
	InsecureSkipVerify bool // false by default
	HTTPClient         *http.Client
}

// FetchURLs fetches each authorized HTTP/HTTPS URL and streams its body into out.
func FetchURLs(ctx context.Context, urls []string, opts URLOptions, out chan<- engine.Target) error {
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 30 << 20
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}

	client := opts.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify,
		}
		client = &http.Client{
			Timeout:   opts.Timeout,
			Transport: tr,
		}
	}

	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid target URL %q", raw)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "*/*")
		for _, h := range opts.Headers {
			if k, v, ok := strings.Cut(h, ":"); ok {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}

		res, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("fetch %s: %w", raw, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, opts.MaxBodyBytes))
		res.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read %s: %w", raw, readErr)
		}
		if res.StatusCode >= 400 {
			return fmt.Errorf("fetch %s: HTTP %d", raw, res.StatusCode)
		}

		select {
		case out <- engine.Target{Path: raw, Data: body}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
