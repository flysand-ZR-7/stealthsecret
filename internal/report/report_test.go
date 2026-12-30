package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flysand-ZR-7/stealthsecret/internal/score"
)

func TestRedactNeverExposesRawSecret(t *testing.T) {
	if got := Redact("12345678"); got != "********" {
		t.Errorf("short secret should be fully masked, got %q", got)
	}
	if got := Redact("1234567890"); got != "**********" {
		t.Errorf("10-char secret should be fully masked, got %q", got)
	}
	if got := Redact("abcdEFGH1234wxyz"); got != "abcd...wxyz" {
		t.Errorf("16-char secret = %q, want abcd...wxyz", got)
	}
}

func TestSecretIgnoreBaselineAndFormats(t *testing.T) {
	tmp := t.TempDir()
	igPath := filepath.Join(tmp, ".secretignore")
	if err := os.WriteFile(igPath, []byte("# comment\nvendor/\nrule:ignored_rule\nfp:deadbeef1111\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ig, err := LoadSecretIgnore(igPath)
	if err != nil {
		t.Fatalf("LoadSecretIgnore: %v", err)
	}

	rawTok := "SYNTH_SECRET_VALUE_9988776655"
	findings := []score.Finding{
		{Fingerprint: "fp_keep", Rule: "github_token", Severity: score.SeverityCritical, Score: 95, File: "app.go", Line: 12, Commit: "abc123456789", AuthorDate: "2026-12-30T00:00:00Z", RawSecret: rawTok},
		{Fingerprint: "fp_vendor", Rule: "github_token", Severity: score.SeverityCritical, Score: 95, File: "vendor/lib.go", Line: 3, RawSecret: rawTok},
		{Fingerprint: "fp_rule", Rule: "ignored_rule", Severity: score.SeverityHigh, Score: 80, File: "a.go", Line: 1, RawSecret: rawTok},
		{Fingerprint: "deadbeef1111", Rule: "openai_key", Severity: score.SeverityHigh, Score: 85, File: "b.go", Line: 2, RawSecret: rawTok},
		{Fingerprint: "fp_low", Rule: "generic", Severity: score.SeverityLow, Score: 35, File: "c.go", Line: 5, RawSecret: rawTok},
	}

	visible, actionable := Filter(findings, Options{MinScore: 50, Ignore: ig})
	if len(visible) != 1 || actionable != 1 || visible[0].Fingerprint != "fp_keep" {
		t.Fatalf("unexpected filtered findings: len=%d actionable=%d visible=%+v", len(visible), actionable, visible)
	}

	// Verify table, JSON, and SARIF NEVER emit the raw secret!
	for _, format := range []Format{FormatTable, FormatJSON, FormatSARIF} {
		var buf bytes.Buffer
		if err := Write(&buf, visible, Options{Format: format, Version: "1.0.0"}); err != nil {
			t.Fatalf("Write(%s): %v", format, err)
		}
		out := buf.String()
		if strings.Contains(out, rawTok) {
			t.Errorf("%s output leaked raw secret value!", format)
		}
		if !strings.Contains(out, "SYNT...6655") {
			t.Errorf("%s output missing redacted token, got:\n%s", format, out)
		}
		if format == FormatSARIF {
			var parsed sarifLog
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("invalid SARIF JSON: %v", err)
			}
			if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 1 {
				t.Errorf("unexpected SARIF structure: %+v", parsed)
			}
		}
	}

	// Verify baseline round-trip suppresses known finding.
	blPath := filepath.Join(tmp, "baseline.json")
	if err := SaveBaseline(blPath, visible); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	bl, err := LoadBaseline(blPath)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	vis2, act2 := Filter(findings, Options{MinScore: 50, Ignore: ig, Baseline: bl})
	if len(vis2) != 0 || act2 != 0 {
		t.Fatalf("expected baseline to suppress known finding, got len=%d act=%d", len(vis2), act2)
	}
}
