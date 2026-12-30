package sources

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

// URLOptions configures authorized JS/HTTP URL scanning.
// By default:
//   - TLS verification is ON (InsecureSkipVerify == false)
//   - Redirects are NOT followed (FollowRedirects == false)
//   - ONLY HTTP 200 OK responses are scanned (3xx, 404, 405, 403, 5xx skipped)
//   - Duplicate 200 response bodies are deduplicated by SHA-256 hash
//   - Requests run concurrently and individual failures never abort the list
type URLOptions struct {
	Timeout            time.Duration
	MaxBodyBytes       int64
	Concurrency        int
	Headers            []string // "Name: Value"
	UserAgent          string
	InsecureSkipVerify bool // false by default (TLS verify ON)
	FollowRedirects    bool // false by default (skip 3xx redirects)
	HTTPClient         *http.Client
}

// URLStats summarizes URL fetch outcomes and noise filtered before scanning.
type URLStats struct {
	Total            int
	Scanned200       int
	SkippedRedirect  int
	SkippedNon200    int
	SkippedMedia     int
	SkippedEmpty     int
	SkippedDuplicate int
	Errors           int
}

// String formats a concise single-line summary suitable for stderr logging.
func (s URLStats) String() string {
	return fmt.Sprintf(
		"[url] total=%d scanned_200=%d skipped_redirect=%d skipped_non200=%d skipped_duplicate=%d skipped_empty=%d skipped_media=%d errors=%d",
		s.Total, s.Scanned200, s.SkippedRedirect, s.SkippedNon200, s.SkippedDuplicate, s.SkippedEmpty, s.SkippedMedia, s.Errors,
	)
}

// FetchURLs fetches authorized HTTP/HTTPS URLs concurrently, strictly scanning
// only unique HTTP 200 OK responses (skipping redirects, 404/405/non-200 pages,
// empty bodies, binary media, and duplicate response bodies by SHA-256).
// Individual URL errors are counted in URLStats and do not abort remaining URLs.
func FetchURLs(ctx context.Context, urls []string, opts URLOptions, out chan<- engine.Target) (URLStats, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 30 << 20
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 12
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}

	// Clean & deduplicate input URL list while preserving order.
	cleanURLs := make([]string, 0, len(urls))
	seenURL := make(map[string]bool, len(urls))
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" || seenURL[raw] {
			continue
		}
		seenURL[raw] = true
		cleanURLs = append(cleanURLs, raw)
	}
	if len(cleanURLs) == 0 {
		return URLStats{}, nil
	}
	if concurrency > len(cleanURLs) {
		concurrency = len(cleanURLs)
	}

	client := buildURLClient(opts, concurrency)

	var (
		scanned200       atomic.Int64
		skippedRedirect  atomic.Int64
		skippedNon200    atomic.Int64
		skippedMedia     atomic.Int64
		skippedEmpty     atomic.Int64
		skippedDuplicate atomic.Int64
		errCount         atomic.Int64

		hashMu     sync.Mutex
		seenHashes = make(map[[32]byte]bool)
	)

	urlCh := make(chan string, concurrency*2)
	var wg sync.WaitGroup

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range urlCh {
				if ctx.Err() != nil {
					continue
				}
				u, err := url.Parse(raw)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					errCount.Add(1)
					continue
				}

				req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
				if err != nil {
					errCount.Add(1)
					continue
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
					errCount.Add(1)
					continue
				}

				// Strictly accept ONLY HTTP 200 OK; discard redirects (3xx) and
				// error/method pages (404, 405, 403, 5xx, etc.) without reading body.
				if res.StatusCode >= 300 && res.StatusCode < 400 {
					_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
					res.Body.Close()
					skippedRedirect.Add(1)
					continue
				}
				if res.StatusCode != http.StatusOK {
					_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
					res.Body.Close()
					skippedNon200.Add(1)
					continue
				}

				if isNonTextMediaContentType(res.Header.Get("Content-Type")) {
					res.Body.Close()
					skippedMedia.Add(1)
					continue
				}

				body, readErr := io.ReadAll(io.LimitReader(res.Body, opts.MaxBodyBytes))
				res.Body.Close()
				if readErr != nil {
					errCount.Add(1)
					continue
				}

				trimmed := bytes.TrimSpace(body)
				if len(trimmed) == 0 {
					skippedEmpty.Add(1)
					continue
				}

				// Deduplicate identical 200 response bodies (e.g. SPA fallback shells,
				// soft-404 pages, or duplicated bundles) by SHA-256 content hash.
				sum := sha256.Sum256(trimmed)
				hashMu.Lock()
				dup := seenHashes[sum]
				if !dup {
					seenHashes[sum] = true
				}
				hashMu.Unlock()
				if dup {
					skippedDuplicate.Add(1)
					continue
				}

				scanned200.Add(1)
				select {
				case out <- engine.Target{Path: raw, Data: body}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

feedLoop:
	for _, raw := range cleanURLs {
		select {
		case urlCh <- raw:
		case <-ctx.Done():
			break feedLoop
		}
	}
	close(urlCh)
	wg.Wait()

	stats := URLStats{
		Total:            len(cleanURLs),
		Scanned200:       int(scanned200.Load()),
		SkippedRedirect:  int(skippedRedirect.Load()),
		SkippedNon200:    int(skippedNon200.Load()),
		SkippedMedia:     int(skippedMedia.Load()),
		SkippedEmpty:     int(skippedEmpty.Load()),
		SkippedDuplicate: int(skippedDuplicate.Load()),
		Errors:           int(errCount.Load()),
	}
	if ctx.Err() != nil {
		return stats, ctx.Err()
	}
	return stats, nil
}

func buildURLClient(opts URLOptions, concurrency int) *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if opts.HTTPClient != nil {
		cp := *opts.HTTPClient
		if !opts.FollowRedirects {
			cp.CheckRedirect = noRedirect
		}
		return &cp
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = concurrency * 2
	tr.MaxIdleConnsPerHost = concurrency
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.InsecureSkipVerify,
	}

	c := &http.Client{
		Timeout:   opts.Timeout,
		Transport: tr,
	}
	if !opts.FollowRedirects {
		c.CheckRedirect = noRedirect
	}
	return c
}

func isNonTextMediaContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if ct == "" {
		return false
	}
	if strings.HasPrefix(ct, "image/") && !strings.Contains(ct, "svg") {
		return true
	}
	if strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "font/") {
		return true
	}
	switch ct {
	case "application/wasm", "application/zip", "application/gzip", "application/pdf",
		"application/x-font-woff", "application/font-woff", "application/font-woff2":
		return true
	}
	return false
}
