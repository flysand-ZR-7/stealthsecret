package sources

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
)

func synth(parts ...string) string {
	return strings.Join(parts, "")
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestGitHistoryBranchesDeletedFilesAndStaged(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found")
	}
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	eng := engine.New(rs, engine.Config{Workers: 2})

	repo := t.TempDir()
	runGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "init")

	// Create a secondary branch with a secret, then delete that file in a follow-up commit!
	runGit(t, repo, "checkout", "-b", "feature/leak")
	deletedSecret := synth("gh", "p_", "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8c")
	leakFile := filepath.Join(repo, "old_secret.env")
	if err := os.WriteFile(leakFile, []byte("TOKEN="+deletedSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "old_secret.env")
	runGit(t, repo, "commit", "-m", "add secret")

	if err := os.Remove(leakFile); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "delete secret file")

	// Switch back to main and stage a new secret without committing.
	runGit(t, repo, "checkout", "main")
	stagedSecret := synth("AI", "za", "SyA9B8c7D6e5F4g3H2i1J0k9L8m7N6o5P4q")
	if err := os.WriteFile(filepath.Join(repo, "staged.js"), []byte(`const k = "`+stagedSecret+`";`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "staged.js")

	// 1. Scan full git history across all branches & deleted files.
	histCh := make(chan engine.Target, 16)
	errCh := make(chan error, 1)
	go func() {
		errCh <- ScanGitHistory(context.Background(), repo, nil, histCh)
		close(histCh)
	}()
	histMatches, err := eng.ScanTargets(context.Background(), histCh)
	if err != nil {
		t.Fatalf("ScanTargets(history): %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ScanGitHistory: %v", err)
	}

	foundDeleted := false
	for _, m := range histMatches {
		if m.SecretValue == deletedSecret && m.File == "old_secret.env" && m.Commit != "" && m.AuthorDate != "" {
			foundDeleted = true
			break
		}
	}
	if !foundDeleted {
		t.Fatalf("expected deleted secret from feature branch in git history, got %d matches", len(histMatches))
	}

	// 2. Scan staged changes only.
	stagedCh := make(chan engine.Target, 16)
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- ScanGitStaged(context.Background(), repo, nil, stagedCh)
		close(stagedCh)
	}()
	stagedMatches, err := eng.ScanTargets(context.Background(), stagedCh)
	if err != nil {
		t.Fatalf("ScanTargets(staged): %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("ScanGitStaged: %v", err)
	}
	foundStaged := false
	for _, m := range stagedMatches {
		if m.SecretValue == stagedSecret && m.File == "staged.js" && m.Commit == "staged" {
			foundStaged = true
			break
		}
	}
	if !foundStaged {
		t.Fatalf("expected staged secret match, got %d matches", len(stagedMatches))
	}
}

func TestGitHubPaginationAndRateLimitBackoff(t *testing.T) {
	var page1Attempts atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		page := r.URL.Query().Get("page")
		if page == "1" {
			if page1Attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<%s/user/repos?affiliation=owner,collaborator&per_page=100&page=2>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[{"full_name":"me/repo1","clone_url":"https://github.com/me/repo1.git"}]`)
			return
		}
		fmt.Fprint(w, `[{"full_name":"me/repo2","clone_url":"https://github.com/me/repo2.git"}]`)
	}))
	defer srv.Close()

	repos, err := ListMyGitHubRepos(context.Background(), GitHubOptions{
		Token:      "test-token",
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("ListMyGitHubRepos: %v", err)
	}
	if len(repos) != 2 || repos[0].FullName != "me/repo1" || repos[1].FullName != "me/repo2" {
		t.Fatalf("unexpected repos: %+v", repos)
	}
	if page1Attempts.Load() != 2 {
		t.Errorf("expected 1 retry after 429 rate-limit, got %d attempts", page1Attempts.Load())
	}
}

func TestFetchURLAndBurpXML(t *testing.T) {
	tok := synth("np", "m_", "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "const npmToken = %q;", tok)
	}))
	defer srv.Close()

	ch := make(chan engine.Target, 4)
	stats, err := FetchURLs(context.Background(), []string{srv.URL + "/bundle.js"}, URLOptions{}, ch)
	if err != nil {
		t.Fatalf("FetchURLs: %v", err)
	}
	close(ch)
	if stats.Scanned200 != 1 {
		t.Fatalf("expected Scanned200=1, got %+v", stats)
	}
	t1 := <-ch
	if !strings.Contains(string(t1.Data), tok) {
		t.Fatalf("FetchURLs did not return expected JS body")
	}

	// Test Burp XML base64 request & response extraction.
	burpSecret := synth("hf", "_", "aB9cD8eF7gH6iJ5kL4mN3oP2qR1sT0uV9w")
	reqB64 := base64.StdEncoding.EncodeToString([]byte("GET /api HTTP/1.1\r\nAuthorization: Bearer " + burpSecret + "\r\n\r\n"))
	resB64 := base64.StdEncoding.EncodeToString([]byte("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"))
	xmlBody := fmt.Sprintf(`<items><item><url>https://target.tld/api</url><request base64="true">%s</request><response base64="true">%s</response></item></items>`, reqB64, resB64)

	bCh := make(chan engine.Target, 4)
	if err := ParseBurpXMLReader(context.Background(), strings.NewReader(xmlBody), bCh); err != nil {
		t.Fatalf("ParseBurpXMLReader: %v", err)
	}
	close(bCh)
	var gotReq bool
	for tgt := range bCh {
		if strings.HasSuffix(tgt.Path, "#request") && strings.Contains(string(tgt.Data), burpSecret) {
			gotReq = true
		}
	}
	if !gotReq {
		t.Fatalf("expected Burp XML decoded request containing synthetic secret")
	}
}

func TestFetchURLsStrict200NoRedirectAndBodyDedup(t *testing.T) {
	uniqueBody := "const app = '" + synth("gh", "p_", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2") + "';"
	redirectSecret := "const redir = '" + synth("gh", "o_", "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8") + "';"
	errorSecret := "const errPage = '" + synth("np", "m_", "Qa1Ws2Ed3Rf4Tg5Yh6Uj7Ik8Ol9Pz0Mx1Nc2") + "';"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok-1.js", "/ok-duplicate.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, uniqueBody)
		case "/redir-301":
			http.Redirect(w, r, "/redir-target", http.StatusMovedPermanently)
		case "/redir-302":
			http.Redirect(w, r, "/redir-target", http.StatusFound)
		case "/redir-target":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, redirectSecret)
		case "/not-found":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, errorSecret)
		case "/method-not-allowed":
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, errorSecret)
		case "/logo.png":
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "PNGDATA")
		case "/empty":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "   \n\t  ")
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()

	urls := []string{
		srv.URL + "/ok-1.js",
		srv.URL + "/ok-duplicate.js", // identical 200 body -> deduped
		srv.URL + "/redir-301",       // 301 redirect -> skipped
		srv.URL + "/redir-302",       // 302 redirect -> skipped
		srv.URL + "/not-found",       // 404 -> skipped
		srv.URL + "/method-not-allowed", // 405 -> skipped
		srv.URL + "/logo.png",        // image/png -> skipped
		srv.URL + "/empty",           // empty 200 -> skipped
		"not-a-valid-url",            // invalid -> counted as error without aborting
	}

	ch := make(chan engine.Target, 16)
	stats, err := FetchURLs(context.Background(), urls, URLOptions{Concurrency: 4}, ch)
	close(ch)
	if err != nil {
		t.Fatalf("FetchURLs returned unexpected error: %v", err)
	}

	var emitted []engine.Target
	for tgt := range ch {
		emitted = append(emitted, tgt)
	}

	if len(emitted) != 1 {
		t.Fatalf("expected exactly 1 unique 200 target emitted, got %d (stats=%s)", len(emitted), stats.String())
	}
	if string(emitted[0].Data) != uniqueBody {
		t.Errorf("emitted unexpected body: %q", string(emitted[0].Data))
	}
	if stats.Scanned200 != 1 || stats.SkippedDuplicate != 1 || stats.SkippedRedirect != 2 ||
		stats.SkippedNon200 != 2 || stats.SkippedMedia != 1 || stats.SkippedEmpty != 1 || stats.Errors != 1 {
		t.Errorf("unexpected URLStats: %s", stats.String())
	}
}
