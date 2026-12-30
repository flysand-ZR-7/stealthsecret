package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICompileReport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"compile-report", "--pii", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("compile-report failed with code %d: %s", code, stderr.String())
	}

	var rep struct {
		SecretRulesTotal  int `json:"secret_rules_total"`
		SecretRulesHigh   int `json:"secret_rules_high"`
		SecretRulesLow    int `json:"secret_rules_low"`
		ExtraRulesTotal   int `json:"extra_rules_total"`
		PIIRulesTotal     int `json:"pii_rules_total"`
		RewrittenPIIRules []struct {
			Name string `json:"name"`
		} `json:"rewritten_pii_rules"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode compile-report JSON: %v", err)
	}
	if rep.SecretRulesTotal != 1610 || rep.SecretRulesHigh != 883 || rep.SecretRulesLow != 727 {
		t.Fatalf("unexpected secret counts: %+v", rep)
	}
	if rep.ExtraRulesTotal != 12 {
		t.Fatalf("expected 12 extra rules, got %d", rep.ExtraRulesTotal)
	}
	if rep.PIIRulesTotal != 144 {
		t.Fatalf("expected 144 PII rules, got %d", rep.PIIRulesTotal)
	}
	if len(rep.RewrittenPIIRules) != 6 {
		t.Fatalf("expected 6 rewritten PII rules, got %d", len(rep.RewrittenPIIRules))
	}
}

func TestCLIScanExitCodeRedactionAndBaseline(t *testing.T) {
	dir := t.TempDir()
	// Runtime-built synthetic secret (never raw literal in source).
	synTok := strings.Join([]string{"gh", "p_", "A9kM2pQ7xR4wN8zL5bC3dF6vH1jK0mP2qW9E"}, "")
	cfgFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(cfgFile, []byte("GITHUB_TOKEN="+synTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Scan should return exit code 1 and redact raw secret in JSON output.
	var stdout, stderr bytes.Buffer
	baselinePath := filepath.Join(dir, "baseline.json")
	code := run(context.Background(), []string{
		"scan", dir, "--format", "json", "--write-baseline", baselinePath,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 on secret finding, got %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), synTok) {
		t.Fatal("raw secret leaked into CLI JSON output!")
	}
	if !strings.Contains(stdout.String(), "ghp_...qW9E") {
		t.Fatalf("expected redacted token in output, got: %s", stdout.String())
	}

	// 2. Rescanning with the generated baseline should return exit code 0.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"scan", dir, "--format", "sarif", "--baseline", baselinePath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 when suppressed by baseline, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected valid SARIF output, got: %s", stdout.String())
	}
}

func TestCLIBenchAccuracyTargets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"bench", "--json", "--min-score", "50"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("bench failed with code %d: %s", code, stderr.String())
	}

	var sum benchSummary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatalf("decode bench JSON: %v", err)
	}
	t.Logf("Bench: TP=%d FP=%d FN=%d Precision=%.2f%% Recall=%.2f%% Section3Recall=%.2f%%",
		sum.TotalTP, sum.TotalFP, sum.TotalFN, sum.Precision*100, sum.Recall*100, sum.Section3Recall*100)
	if len(sum.FalsePositiveCases) > 0 {
		t.Logf("FPs: %v", sum.FalsePositiveCases)
	}
	if len(sum.FalseNegativeCases) > 0 {
		t.Logf("FNs: %v", sum.FalseNegativeCases)
	}

	if sum.Precision < 0.90 {
		t.Errorf("precision %.2f%% below 90%% target (FP cases: %v)", sum.Precision*100, sum.FalsePositiveCases)
	}
	if sum.Section3Recall < 0.95 {
		t.Errorf("section 3 recall %.2f%% below 95%% target (FN cases: %v)", sum.Section3Recall*100, sum.FalseNegativeCases)
	}
}

func TestCLIURLFileStdinStrict200AndDedup(t *testing.T) {
	realTok := strings.Join([]string{"gh", "p_", "M4nB5vC6xZ7lK8jH9gF0dS1aP2oI3uY4tR5e"}, "")
	ignoredTok := strings.Join([]string{"np", "m_", "Q1wE2rT3yU4iO5pA6sD7fG8hJ9kL0zX1cV2b"}, "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js", "/app-copy.js":
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "const token = %q;\n", realTok)
		case "/redirect":
			http.Redirect(w, r, "/hidden", http.StatusFound)
		case "/hidden":
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "const secret = %q;\n", ignoredTok)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "const secret = %q;\n", ignoredTok)
		case "/badmethod":
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprintf(w, "const secret = %q;\n", ignoredTok)
		}
	}))
	defer srv.Close()

	stdinList := strings.Join([]string{
		"# comment line",
		srv.URL + "/app.js",
		srv.URL + "/app-copy.js",
		srv.URL + "/redirect",
		srv.URL + "/missing",
		srv.URL + "/badmethod",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := runWithStdin(context.Background(), []string{
		"scan", "--url-file", "-", "--format", "json",
	}, strings.NewReader(stdinList), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 for 200 secret finding, got %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), realTok) || strings.Contains(stdout.String(), ignoredTok) {
		t.Fatal("raw secret leaked in JSON output!")
	}

	var rep struct {
		Count    int `json:"count"`
		Findings []struct {
			Rule string `json:"rule"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, stdout.String())
	}
	if rep.Count != 1 || rep.Findings[0].Rule != "github_token" {
		t.Fatalf("expected exactly 1 deduplicated HTTP 200 finding (github_token), got count=%d findings=%+v", rep.Count, rep.Findings)
	}
	if !strings.Contains(stderr.String(), "scanned_200=1 skipped_redirect=1 skipped_non200=2 skipped_duplicate=1") {
		t.Errorf("unexpected URL stats summary on stderr: %s", stderr.String())
	}
}
