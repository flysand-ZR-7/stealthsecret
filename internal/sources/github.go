package sources

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

// GitHubRepo represents a repository returned by the GitHub REST API.
type GitHubRepo struct {
	FullName      string `json:"full_name"`
	CloneURL      string `json:"clone_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// GitHubOptions configures authenticated GitHub repository discovery & scanning.
type GitHubOptions struct {
	Token       string       // from GITHUB_TOKEN env (never logged)
	APIBaseURL  string       // defaults to https://api.github.com
	HTTPClient  *http.Client // optional override for testing
	IncludeFork bool
	MaxRetries  int
	// CloneAndScan overrides the default bare-clone + git-history scan (used in tests).
	CloneAndScan func(ctx context.Context, repo GitHubRepo, out chan<- engine.Target) error
}

// ListMyGitHubRepos fetches all repositories accessible to the authenticated
// user with full pagination and rate-limit backoff (Retry-After & X-RateLimit-Reset).
func ListMyGitHubRepos(ctx context.Context, opts GitHubOptions) ([]GitHubRepo, error) {
	tok := strings.TrimSpace(opts.Token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	if tok == "" {
		return nil, fmt.Errorf("GITHUB_TOKEN environment variable is required to list GitHub repositories")
	}

	baseURL := strings.TrimRight(opts.APIBaseURL, "/")
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 5
	}

	nextURL := baseURL + "/user/repos?affiliation=owner,collaborator&per_page=100&page=1"
	var all []GitHubRepo

	for nextURL != "" {
		if err := ctx.Err(); err != nil {
			return all, err
		}
		repos, next, err := fetchRepoPageWithBackoff(ctx, client, nextURL, tok, maxRetries)
		if err != nil {
			return all, err
		}
		all = append(all, repos...)
		nextURL = next
	}
	return all, nil
}

// ScanGitHubRepos lists all repos for the authenticated user and scans each
// repository's full git history using transient in-memory auth (never persisted).
func ScanGitHubRepos(ctx context.Context, opts GitHubOptions, ignore IgnoreFunc, out chan<- engine.Target) ([]GitHubRepo, error) {
	tok := strings.TrimSpace(opts.Token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	opts.Token = tok

	repos, err := ListMyGitHubRepos(ctx, opts)
	if err != nil {
		return nil, err
	}

	for _, repo := range repos {
		if err := ctx.Err(); err != nil {
			return repos, err
		}
		if opts.CloneAndScan != nil {
			if err := opts.CloneAndScan(ctx, repo, out); err != nil {
				return repos, err
			}
			continue
		}
		if err := cloneAndScanRepo(ctx, repo, tok, ignore, out); err != nil {
			return repos, fmt.Errorf("scan repo %s: %w", repo.FullName, err)
		}
	}
	return repos, nil
}

func cloneAndScanRepo(ctx context.Context, repo GitHubRepo, tok string, ignore IgnoreFunc, out chan<- engine.Target) error {
	tmpDir, err := os.MkdirTemp("", "stealthsecret-repo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	// Pass PAT strictly via transient HTTP Basic auth header so it is NEVER
	// stored in .git/config or temp directory metadata.
	b64 := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok))
	cmd := exec.CommandContext(ctx, "git",
		"-c", "http.https://github.com/.extraheader=AUTHORIZATION: basic "+b64,
		"clone", "--bare", "--quiet", repo.CloneURL, tmpDir,
	)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		// Redact any accidental credential echo.
		msg := strings.ReplaceAll(string(outBytes), tok, "***")
		return fmt.Errorf("git clone %s failed: %w (%s)", repo.FullName, err, strings.TrimSpace(msg))
	}

	// Prefix target file paths with repo.FullName/ for unambiguous reporting.
	repoCh := make(chan engine.Target, 32)
	errCh := make(chan error, 1)
	go func() {
		errCh <- ScanGitHistory(ctx, tmpDir, ignore, repoCh)
		close(repoCh)
	}()

	for t := range repoCh {
		t.Path = repo.FullName + "/" + t.Path
		select {
		case out <- t:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return <-errCh
}

func fetchRepoPageWithBackoff(ctx context.Context, client *http.Client, pageURL, tok string, maxRetries int) ([]GitHubRepo, string, error) {
	backoff := 2 * time.Second
	for attempt := 0; attempt <= maxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "stealthsecret")

		res, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}

		if res.StatusCode == http.StatusTooManyRequests ||
			(res.StatusCode == http.StatusForbidden && res.Header.Get("X-RateLimit-Remaining") == "0") {
			wait := computeRateLimitWait(res.Header, backoff)
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if attempt == maxRetries {
				return nil, "", fmt.Errorf("github API rate limit exceeded after %d retries", maxRetries)
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, "", ctx.Err()
			}
			backoff *= 2
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(res.Body, 10<<20))
		res.Body.Close()
		if readErr != nil {
			return nil, "", readErr
		}
		if res.StatusCode >= 400 {
			return nil, "", fmt.Errorf("github API HTTP %d", res.StatusCode)
		}

		var repos []GitHubRepo
		if err := json.Unmarshal(body, &repos); err != nil {
			return nil, "", fmt.Errorf("decode github repos: %w", err)
		}
		return repos, parseNextLink(res.Header.Get("Link")), nil
	}
	return nil, "", fmt.Errorf("github API retries exhausted")
}

func computeRateLimitWait(h http.Header, fallback time.Duration) time.Duration {
	if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	if reset := strings.TrimSpace(h.Get("X-RateLimit-Reset")); reset != "" {
		if unixTS, err := strconv.ParseInt(reset, 10, 64); err == nil {
			if d := time.Until(time.Unix(unixTS, 0)) + time.Second; d > 0 && d <= 2*time.Minute {
				return d
			}
		}
	}
	return fallback
}

// parseNextLink extracts the rel="next" URI from an RFC 8288 Link header
// without splitting on commas inside angle-bracketed URLs (e.g. affiliation=owner,collaborator).
func parseNextLink(linkHdr string) string {
	s := linkHdr
	for len(s) > 0 {
		lt := strings.IndexByte(s, '<')
		if lt < 0 {
			return ""
		}
		s = s[lt+1:]
		gt := strings.IndexByte(s, '>')
		if gt < 0 {
			return ""
		}
		uri := strings.TrimSpace(s[:gt])
		s = s[gt+1:]

		// Parameters for this link run until the next comma or end of header.
		params := s
		if comma := strings.IndexByte(s, ','); comma >= 0 {
			params = s[:comma]
			s = s[comma+1:]
		} else {
			s = ""
		}
		for _, p := range strings.Split(params, ";") {
			if strings.TrimSpace(p) == `rel="next"` {
				return uri
			}
		}
	}
	return ""
}
