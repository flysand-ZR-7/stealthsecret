package score

import (
	"context"
	"strings"
	"testing"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
)

func synth(parts ...string) string {
	return strings.Join(parts, "")
}

func TestScoringPositivesPlaceholdersPublicAndTestPaths(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{IncludePII: true})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	eng := engine.New(rs, engine.Config{Workers: 2})
	sc := New(rs.SensitiveFields)

	realGH := synth("gh", "p_", "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW2xY4zA6")
	realAWS := synth("AK", "IA", "7X9Q2M4K8P3R5T6V7W8Z")
	fakeAWS := synth("AK", "IA", "IOSFODNN7EXAMPLE")
	fakeGH := synth("gh", "p_", strings.Repeat("x", 36))
	stripePub := synth("pk_", "live_", "a1b2c3d4e5f6g7h8i9j0k1l2")

	cases := []struct {
		name      string
		file      string
		content   string
		wantMin   int
		wantMax   int
		wantSev   Severity
		wantFound bool
	}{
		{
			name:      "real_github_token_in_env",
			file:      ".env",
			content:   "GITHUB_TOKEN=" + realGH + "\n",
			wantMin:   85,
			wantMax:   100,
			wantFound: true,
		},
		{
			name:      "distinctive_prefix_in_test_file_lowered_but_never_hidden",
			file:      "internal/auth/client_test.go",
			content:   `const k = "` + realAWS + `"` + "\n",
			wantMin:   55,
			wantMax:   85,
			wantFound: true,
		},
		{
			name:      "aws_example_placeholder_drops_below_threshold",
			file:      "docs/setup.md",
			content:   "AWS_ACCESS_KEY_ID=" + fakeAWS + "\n",
			wantMin:   0,
			wantMax:   49,
			wantFound: true,
		},
		{
			name:      "github_repeated_x_placeholder_drops_below_threshold",
			file:      "config.yaml",
			content:   "token: " + fakeGH + "\n",
			wantMin:   0,
			wantMax:   49,
			wantFound: true,
		},
		{
			name:      "stripe_publishable_key_is_info",
			file:      "frontend/checkout.js",
			content:   `const pk = "` + stripePub + `";` + "\n",
			wantMin:   0,
			wantMax:   25,
			wantSev:   SeverityInfo,
			wantFound: true,
		},
		{
			name:      "key_name_with_env_lookup_not_secret",
			file:      "main.go",
			content:   `db_password = os.Getenv("DB_PASSWORD")` + "\n",
			wantMin:   0,
			wantMax:   40,
			wantFound: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := eng.ScanBytes(context.Background(), engine.Target{Path: tc.file}, []byte(tc.content))
			if err != nil {
				t.Fatalf("ScanBytes: %v", err)
			}
			findings := sc.Process(raw)
			if tc.wantFound && len(findings) == 0 {
				t.Fatalf("expected finding for %s, got 0", tc.name)
			}
			top := findings[0]
			if top.Score < tc.wantMin || top.Score > tc.wantMax {
				t.Errorf("%s: score=%d (rule=%q reasons=%v), want [%d..%d]",
					tc.name, top.Score, top.Rule, top.Reasons, tc.wantMin, tc.wantMax)
			}
			if tc.wantSev != "" && top.Severity != tc.wantSev {
				t.Errorf("%s: severity=%q, want %q", tc.name, top.Severity, tc.wantSev)
			}
		})
	}
}

func TestOverlapMergeAndCrossCommitDedup(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	eng := engine.New(rs, engine.Config{Workers: 2})
	sc := New(rs.SensitiveFields)

	// GitHub PAT triggers BOTH rules/extra.yml (github_token) AND db/rules-stable.yml (Github - 2, Github Personal Access Token).
	tok := synth("gh", "p_", "Q8wE7rT6yU5iO4pA3sD2fG1hJ0kL9zX8cV7b")
	raw1, _ := eng.ScanBytes(context.Background(), engine.Target{Path: "deploy.sh", Commit: "aaa111"}, []byte("export TOKEN="+tok+"\n"))
	raw2, _ := eng.ScanBytes(context.Background(), engine.Target{Path: "deploy.sh", Commit: "bbb222"}, []byte("export TOKEN="+tok+"\n"))

	all := append(raw1, raw2...)
	if len(all) < 4 {
		t.Fatalf("expected multiple overlapping raw matches across commits, got %d", len(all))
	}

	findings := sc.Process(all)
	if len(findings) != 1 {
		t.Fatalf("expected 1 merged+deduplicated finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Rule != "github_token" {
		t.Errorf("expected most specific extra rule 'github_token', got %q", f.Rule)
	}
	if len(f.OtherRules) == 0 {
		t.Errorf("expected OtherRules to list secondary overlapping rules, got empty")
	}
	if f.CommitsSeen != 2 {
		t.Errorf("CommitsSeen = %d, want 2", f.CommitsSeen)
	}
}
