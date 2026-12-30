package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
	"github.com/flysand-ZR-7/stealthsecret/internal/score"
)

type corpusSample struct {
	Name          string
	File          string
	Content       string
	ExpectedRules []string // empty means negative sample (must produce 0 actionable findings)
	Section3      bool     // true for the 12 Section 3 extra rules
}

type ruleMetric struct {
	Rule      string  `json:"rule"`
	Section3  bool    `json:"section3"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
}

type perfResult struct {
	BytesScanned int64   `json:"bytes_scanned"`
	MBScanned    float64 `json:"mb_scanned"`
	ElapsedMs    int64   `json:"elapsed_ms"`
	Elapsed      string  `json:"elapsed"`
	MBPerSec     float64 `json:"mb_per_sec"`
	MatchesFound int     `json:"matches_found"`
	Workers      int     `json:"workers"`
	TargetMet    bool    `json:"under_2_minutes"`
}

type benchSummary struct {
	MinScore           int          `json:"min_score"`
	TotalSamples       int          `json:"total_samples"`
	PositiveSamples    int          `json:"positive_samples"`
	NegativeSamples    int          `json:"negative_samples"`
	TotalTP            int          `json:"total_tp"`
	TotalFP            int          `json:"total_fp"`
	TotalFN            int          `json:"total_fn"`
	Precision          float64      `json:"precision"`
	Recall             float64      `json:"recall"`
	Section3TP         int          `json:"section3_tp"`
	Section3FN         int          `json:"section3_fn"`
	Section3Recall     float64      `json:"section3_recall"`
	FalsePositiveCases []string     `json:"false_positive_cases,omitempty"`
	FalseNegativeCases []string     `json:"false_negative_cases,omitempty"`
	PerRule            []ruleMetric `json:"per_rule"`
	Perf100MB          *perfResult  `json:"perf_100mb,omitempty"`
}

var section3RuleSet = map[string]bool{
	"github_fine_grained":  true,
	"github_token":         true,
	"gitlab_pat":           true,
	"anthropic_key":        true,
	"openai_key":           true,
	"google_api_key":       true,
	"google_client_secret": true,
	"npm_token":            true,
	"huggingface_token":    true,
	"pypi_token":           true,
	"sendgrid_key":         true,
	"aws_secret_key":       true,
}

func runBench(ctx context.Context, w io.Writer, rs *rules.RuleSet, minScore int, asJSON bool, runPerf100MB bool, workers int) error {
	eng := engine.New(rs, engine.Config{
		Workers:      workers,
		DecodeBase64: true,
	})
	scorer := score.New(rs.SensitiveFields)

	samples := buildLabelledCorpus()
	summary := evaluateCorpus(ctx, eng, scorer, samples, minScore)

	if runPerf100MB {
		perf, err := runPerfBenchmark100MB(ctx, eng, scorer, workers)
		if err != nil {
			return err
		}
		summary.Perf100MB = perf
	}

	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}

	return writeBenchTable(w, summary)
}

func evaluateCorpus(ctx context.Context, eng *engine.Engine, scorer *score.Scorer, samples []corpusSample, minScore int) benchSummary {
	perRule := make(map[string]*ruleMetric)
	getMetric := func(ruleName string) *ruleMetric {
		m, ok := perRule[ruleName]
		if !ok {
			m = &ruleMetric{
				Rule:     ruleName,
				Section3: section3RuleSet[ruleName],
			}
			perRule[ruleName] = m
		}
		return m
	}

	// Ensure all 12 Section 3 rules always appear in per-rule output.
	for name := range section3RuleSet {
		getMetric(name)
	}

	summary := benchSummary{
		MinScore:     minScore,
		TotalSamples: len(samples),
	}

	for _, s := range samples {
		if len(s.ExpectedRules) > 0 {
			summary.PositiveSamples++
		} else {
			summary.NegativeSamples++
		}

		raw, _ := eng.ScanBytes(ctx, engine.Target{Path: s.File}, []byte(s.Content))
		findings := scorer.Process(raw)

		var actionable []score.Finding
		for _, f := range findings {
			if f.Score >= minScore && f.Severity != score.SeverityInfo {
				actionable = append(actionable, f)
			}
		}

		if len(s.ExpectedRules) == 0 {
			// Negative sample: any actionable finding is a false positive.
			for _, f := range actionable {
				summary.TotalFP++
				getMetric(f.Rule).FP++
				summary.FalsePositiveCases = append(summary.FalsePositiveCases,
					fmt.Sprintf("%s (%s) matched rule=%s score=%d", s.Name, s.File, f.Rule, f.Score))
			}
			continue
		}

		// Positive sample: match each expected rule against actionable findings
		// (allowing matching either primary Rule or merged OtherRules).
		usedFinding := make([]bool, len(actionable))
		for _, expRule := range s.ExpectedRules {
			matched := false
			for i, f := range actionable {
				if usedFinding[i] {
					continue
				}
				if findingMatchesRule(f, expRule) {
					usedFinding[i] = true
					matched = true
					break
				}
			}
			m := getMetric(expRule)
			if matched {
				m.TP++
				summary.TotalTP++
				if section3RuleSet[expRule] {
					summary.Section3TP++
				}
			} else {
				m.FN++
				summary.TotalFN++
				if section3RuleSet[expRule] {
					summary.Section3FN++
				}
				summary.FalseNegativeCases = append(summary.FalseNegativeCases,
					fmt.Sprintf("%s (%s) missed expected rule=%s", s.Name, s.File, expRule))
			}
		}

		// Any extra unmatched actionable finding on a positive sample is a false positive.
		for i, f := range actionable {
			if !usedFinding[i] {
				summary.TotalFP++
				getMetric(f.Rule).FP++
				summary.FalsePositiveCases = append(summary.FalsePositiveCases,
					fmt.Sprintf("%s (%s) unexpected extra match rule=%s score=%d", s.Name, s.File, f.Rule, f.Score))
			}
		}
	}

	if summary.TotalTP+summary.TotalFP > 0 {
		summary.Precision = float64(summary.TotalTP) / float64(summary.TotalTP+summary.TotalFP)
	}
	if summary.TotalTP+summary.TotalFN > 0 {
		summary.Recall = float64(summary.TotalTP) / float64(summary.TotalTP+summary.TotalFN)
	}
	if summary.Section3TP+summary.Section3FN > 0 {
		summary.Section3Recall = float64(summary.Section3TP) / float64(summary.Section3TP+summary.Section3FN)
	}

	rulesList := make([]ruleMetric, 0, len(perRule))
	for _, m := range perRule {
		if m.TP+m.FP > 0 {
			m.Precision = float64(m.TP) / float64(m.TP+m.FP)
		}
		if m.TP+m.FN > 0 {
			m.Recall = float64(m.TP) / float64(m.TP+m.FN)
		}
		rulesList = append(rulesList, *m)
	}
	sort.Slice(rulesList, func(i, j int) bool {
		if rulesList[i].Section3 != rulesList[j].Section3 {
			return rulesList[i].Section3
		}
		return rulesList[i].Rule < rulesList[j].Rule
	})
	summary.PerRule = rulesList
	return summary
}

func findingMatchesRule(f score.Finding, expected string) bool {
	if strings.EqualFold(f.Rule, expected) {
		return true
	}
	for _, o := range f.OtherRules {
		if strings.EqualFold(o, expected) {
			return true
		}
	}
	return false
}

func writeBenchTable(w io.Writer, s benchSummary) error {
	fmt.Fprintf(w, "stealthsecret — Precision & Recall Benchmark (min-score=%d)\n", s.MinScore)
	fmt.Fprintln(w, "============================================================")
	fmt.Fprintf(w, "Corpus samples : %d total (%d positive, %d negative)\n", s.TotalSamples, s.PositiveSamples, s.NegativeSamples)
	fmt.Fprintf(w, "Overall        : TP=%d  FP=%d  FN=%d  Precision=%.2f%%  Recall=%.2f%%\n",
		s.TotalTP, s.TotalFP, s.TotalFN, s.Precision*100, s.Recall*100)
	fmt.Fprintf(w, "Section 3 rules: TP=%d  FN=%d  Recall=%.2f%% (target >= 95.00%%)\n\n",
		s.Section3TP, s.Section3FN, s.Section3Recall*100)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tSEC3\tTP\tFP\tFN\tPRECISION\tRECALL")
	fmt.Fprintln(tw, "----\t----\t--\t--\t--\t---------\t------")
	for _, m := range s.PerRule {
		s3 := ""
		if m.Section3 {
			s3 = "yes"
		}
		precStr := "-"
		if m.TP+m.FP > 0 {
			precStr = fmt.Sprintf("%.1f%%", m.Precision*100)
		}
		recStr := "-"
		if m.TP+m.FN > 0 {
			recStr = fmt.Sprintf("%.1f%%", m.Recall*100)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\t%s\n",
			m.Rule, s3, m.TP, m.FP, m.FN, precStr, recStr)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(s.FalsePositiveCases) > 0 {
		fmt.Fprintln(w, "\nFalse Positives:")
		for _, fp := range s.FalsePositiveCases {
			fmt.Fprintln(w, "  - "+fp)
		}
	}
	if len(s.FalseNegativeCases) > 0 {
		fmt.Fprintln(w, "\nFalse Negatives:")
		for _, fn := range s.FalseNegativeCases {
			fmt.Fprintln(w, "  - "+fn)
		}
	}

	if s.Perf100MB != nil {
		p := s.Perf100MB
		fmt.Fprintln(w, "\n100 MB Source Throughput Benchmark")
		fmt.Fprintln(w, "----------------------------------")
		fmt.Fprintf(w, "Scanned    : %.2f MB (%d bytes) across %d workers\n", p.MBScanned, p.BytesScanned, p.Workers)
		fmt.Fprintf(w, "Elapsed    : %s (%.2f MB/s)\n", p.Elapsed, p.MBPerSec)
		fmt.Fprintf(w, "Findings   : %d seeded secrets detected\n", p.MatchesFound)
		fmt.Fprintf(w, "Target <2m : %v\n", p.TargetMet)
	}
	return nil
}

// buildLabelledCorpus creates a reproducible, runtime-assembled labelled test
// corpus covering all 12 Section 3 extra rules, core secrets-patterns-db rules,
// base64-encoded secrets, distinctive-prefix tokens in test paths, placeholders,
// near-misses, public-by-design values, lockfiles, minified assets, and normal code.
// All secret-shaped strings are constructed dynamically so no raw secret literals
// exist anywhere in source control.
func buildLabelledCorpus() []corpusSample {
	rng := rand.New(rand.NewSource(20260417))
	const (
		alnum   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		alnumU  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		alnumUS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
		alnumUD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
		b64Std  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+"
	)
	randStr := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}
	join := func(parts ...string) string { return strings.Join(parts, "") }

	// Runtime-assembled synthetic tokens for all 12 Section 3 rules.
	ghFine1 := join("github", "_pat_", randStr(alnumUS, 82))
	ghFine2 := join("github", "_pat_", randStr(alnumUS, 82))
	ghTokP := join("gh", "p_", randStr(alnum, 36))
	ghTokO := join("gh", "o_", randStr(alnum, 36))
	ghTokTest := join("gh", "s_", randStr(alnum, 36))
	glPat1 := join("gl", "pat-", randStr(alnumUD, 24))
	glPat2 := join("gl", "pat-", randStr(alnumUD, 22))
	anthAPI := join("sk-", "ant-", "api03-", randStr(alnumUD, 88))
	anthAdm := join("sk-", "ant-", "admin01-", randStr(alnumUD, 86))
	oaiProj := join("sk-", "proj-", randStr(alnumUD, 48))
	oaiSvc := join("sk-", "svcacct-", randStr(alnumUD, 46))
	oaiAdm := join("sk-", "admin-", randStr(alnumUD, 46))
	googAPI1 := join("AI", "za", randStr(alnumUD, 35))
	googAPI2 := join("AI", "za", randStr(alnumUD, 35))
	googSec1 := join("GOC", "SPX-", randStr(alnumUD, 28))
	googSec2 := join("GOC", "SPX-", randStr(alnumUD, 28))
	npmTok1 := join("np", "m_", randStr(alnum, 36))
	npmTok2 := join("np", "m_", randStr(alnum, 36))
	hfTok1 := join("h", "f_", randStr(alnum, 34))
	hfTok2 := join("h", "f_", randStr(alnum, 34))
	pypiTok1 := join("pypi-", "AgEIcHlwaS5vcmc", randStr(alnumUD, 54))
	pypiTok2 := join("pypi-", "AgEIcHlwaS5vcmc", randStr(alnumUD, 58))
	sgKey1 := join("S", "G.", randStr(alnumUD, 22), ".", randStr(alnumUD, 43))
	sgKey2 := join("S", "G.", randStr(alnumUD, 22), ".", randStr(alnumUD, 43))
	awsSec1 := randStr(b64Std, 40)
	awsSec2 := randStr(b64Std, 40)

	// Runtime-assembled synthetic tokens for core db/rules-stable.yml rules.
	awsKey := join("AK", "IA", randStr(alnumU, 16))
	stripeLive := join("sk_", "live_", randStr(alnum, 24))
	slackBot := join("xo", "xb-", "918273645123-", "827364519283-", randStr(alnum, 24))
	pemBlock := join("-----BEGIN ", "RSA PRIVATE KEY-----\n",
		randStr(b64Std, 64), "\n", randStr(b64Std, 64), "\n",
		"-----END ", "RSA PRIVATE KEY-----\n")
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user_9821","role":"admin","iat":1735689600}`))
	jwtTok := join(jwtHdr, ".", jwtPay, ".", randStr(alnumUD, 43))
	b64Hidden := base64.StdEncoding.EncodeToString([]byte("token=" + join("gh", "p_", randStr(alnum, 36))))

	// Public-by-design & placeholder synthetics.
	stripePub := join("pk_", "live_", randStr(alnum, 24))
	awsUserID := join("AI", "DA", randStr(alnumU, 16))
	ghPlaceholder := join("gh", "p_", "exampletoken", randStr(alnum, 24))
	ghRepeat := join("gh", "p_", strings.Repeat("x", 36))
	hfSeq := join("h", "f_", "1234567890123456789012345678901234")
	oaiPlaceholder := join("sk-", "proj-", "changeme_", strings.Repeat("a", 36))
	sgPlaceholder := join("S", "G.", "placeholder12345678901", ".", "dummy_", strings.Repeat("0", 37))
	awsExampleID := join("AK", "IA", "IOSFODNN7EXAMPLE")
	awsExampleSec := join("wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYEXAMPLEKEY")
	glZeros := join("gl", "pat-", strings.Repeat("0", 24))
	npmRepeat := join("np", "m_", strings.Repeat("a", 36))
	googPlaceholder := join("AI", "za", "SyDummyExamplePlaceholderKey0000000")
	googSecPlaceholder := join("GOC", "SPX-", "changeme_placeholder_1234567")

	return []corpusSample{
		// --- Section 3 Positive Samples (2+ per rule across varied files) ---
		{Name: "s3_github_fine_grained_env", File: ".env", Content: "GH_TOKEN=" + ghFine1 + "\n", ExpectedRules: []string{"github_fine_grained"}, Section3: true},
		{Name: "s3_github_fine_grained_go", File: "internal/ci/client.go", Content: "const token = \"" + ghFine2 + "\"\n", ExpectedRules: []string{"github_fine_grained"}, Section3: true},
		{Name: "s3_github_token_ghp", File: "scripts/release.sh", Content: "export GITHUB_TOKEN=\"" + ghTokP + "\"\n", ExpectedRules: []string{"github_token"}, Section3: true},
		{Name: "s3_github_token_gho", File: "config/auth.yaml", Content: "oauth_token: " + ghTokO + "\n", ExpectedRules: []string{"github_token"}, Section3: true},
		{Name: "s3_github_token_in_test_path", File: "pkg/api/client_test.go", Content: "func TestAuth() { tok := \"" + ghTokTest + "\" }\n", ExpectedRules: []string{"github_token"}, Section3: true},
		{Name: "s3_gitlab_pat_env", File: ".env", Content: "GITLAB_TOKEN=" + glPat1 + "\n", ExpectedRules: []string{"gitlab_pat"}, Section3: true},
		{Name: "s3_gitlab_pat_py", File: "deploy/sync.py", Content: "PRIVATE_TOKEN = '" + glPat2 + "'\n", ExpectedRules: []string{"gitlab_pat"}, Section3: true},
		{Name: "s3_anthropic_api03", File: "src/llm.ts", Content: "const apiKey = \"" + anthAPI + "\";\n", ExpectedRules: []string{"anthropic_key"}, Section3: true},
		{Name: "s3_anthropic_admin01", File: "config/settings.py", Content: "ANTHROPIC_ADMIN_KEY = \"" + anthAdm + "\"\n", ExpectedRules: []string{"anthropic_key"}, Section3: true},
		{Name: "s3_openai_proj", File: "backend/ai.go", Content: "openAIKey := \"" + oaiProj + "\"\n", ExpectedRules: []string{"openai_key"}, Section3: true},
		{Name: "s3_openai_svcacct", File: "config.json", Content: "{\"openai_key\": \"" + oaiSvc + "\"}\n", ExpectedRules: []string{"openai_key"}, Section3: true},
		{Name: "s3_openai_admin", File: ".env.prod", Content: "OPENAI_API_KEY=" + oaiAdm + "\n", ExpectedRules: []string{"openai_key"}, Section3: true},
		{Name: "s3_google_api_key_js", File: "web/maps.js", Content: "const mapsApiKey = \"" + googAPI1 + "\";\n", ExpectedRules: []string{"google_api_key"}, Section3: true},
		{Name: "s3_google_api_key_yaml", File: "config.yaml", Content: "firebase_api_key: " + googAPI2 + "\n", ExpectedRules: []string{"google_api_key"}, Section3: true},
		{Name: "s3_google_client_secret_json", File: "credentials.json", Content: "{\"client_secret\": \"" + googSec1 + "\"}\n", ExpectedRules: []string{"google_client_secret"}, Section3: true},
		{Name: "s3_google_client_secret_go", File: "auth/oauth.go", Content: "googleSecret := \"" + googSec2 + "\"\n", ExpectedRules: []string{"google_client_secret"}, Section3: true},
		{Name: "s3_npm_token_npmrc", File: ".npmrc", Content: "//registry.npmjs.org/:_authToken=" + npmTok1 + "\n", ExpectedRules: []string{"npm_token"}, Section3: true},
		{Name: "s3_npm_token_ci", File: "ci/publish.sh", Content: "NPM_TOKEN=\"" + npmTok2 + "\"\n", ExpectedRules: []string{"npm_token"}, Section3: true},
		{Name: "s3_huggingface_py", File: "ml/train.py", Content: "HF_TOKEN = \"" + hfTok1 + "\"\n", ExpectedRules: []string{"huggingface_token"}, Section3: true},
		{Name: "s3_huggingface_env", File: ".env", Content: "HUGGINGFACE_HUB_TOKEN=" + hfTok2 + "\n", ExpectedRules: []string{"huggingface_token"}, Section3: true},
		{Name: "s3_pypi_pypirc", File: ".pypirc", Content: "password = " + pypiTok1 + "\n", ExpectedRules: []string{"pypi_token"}, Section3: true},
		{Name: "s3_pypi_sh", File: "scripts/upload.sh", Content: "TWINE_PASSWORD=\"" + pypiTok2 + "\"\n", ExpectedRules: []string{"pypi_token"}, Section3: true},
		{Name: "s3_sendgrid_env", File: ".env", Content: "SENDGRID_API_KEY=" + sgKey1 + "\n", ExpectedRules: []string{"sendgrid_key"}, Section3: true},
		{Name: "s3_sendgrid_js", File: "services/mailer.js", Content: "sgMail.setApiKey('" + sgKey2 + "');\n", ExpectedRules: []string{"sendgrid_key"}, Section3: true},
		{Name: "s3_aws_secret_go", File: "cloud/s3.go", Content: "aws_secret_access_key = \"" + awsSec1 + "\"\n", ExpectedRules: []string{"aws_secret_key"}, Section3: true},
		{Name: "s3_aws_secret_py", File: "settings.py", Content: "AWS_SECRET_KEY = '" + awsSec2 + "'\n", ExpectedRules: []string{"aws_secret_key"}, Section3: true},

		// --- Additional Core Secret DB Positive Samples ---
		{Name: "db_aws_akia", File: "infra/deploy.go", Content: "accessKey := \"" + awsKey + "\"\n", ExpectedRules: []string{"AWS API Key"}},
		{Name: "db_stripe_live", File: "billing/charge.js", Content: "const stripeKey = '" + stripeLive + "';\n", ExpectedRules: []string{"Stripe"}},
		{Name: "db_slack_bot", File: "ops/notify.py", Content: "SLACK_BOT_TOKEN = \"" + slackBot + "\"\n", ExpectedRules: []string{"Slack"}},
		{Name: "db_pem_private_key", File: "certs/server.key", Content: pemBlock, ExpectedRules: []string{"Asymmetric Private Key"}},
		{Name: "db_auth0_jwt", File: "auth/session.go", Content: "auth0_token := \"" + jwtTok + "\"\n", ExpectedRules: []string{"Auth0managementapitoken"}},
		{Name: "b64_encoded_github_token", File: "deploy/bootstrap.sh", Content: "PAYLOAD=\"" + b64Hidden + "\"\n", ExpectedRules: []string{"github_token"}, Section3: true},

		// --- Negative Samples: Placeholders & Low-Entropy Dummies ---
		{Name: "neg_aws_doc_example_id", File: "README.md", Content: "export AWS_ACCESS_KEY_ID=" + awsExampleID + "\n"},
		{Name: "neg_aws_doc_example_secret", File: ".env.example", Content: "aws_secret_access_key = \"" + awsExampleSec + "\"\n"},
		{Name: "neg_github_placeholder", File: "config/dev.go", Content: "token := \"" + ghPlaceholder + "\"\n"},
		{Name: "neg_github_repeated_x", File: "config/dev.go", Content: "token := \"" + ghRepeat + "\"\n"},
		{Name: "neg_hf_sequential_digits", File: "ml/config.py", Content: "hf_token = \"" + hfSeq + "\"\n"},
		{Name: "neg_openai_placeholder", File: ".env.sample", Content: "OPENAI_API_KEY=" + oaiPlaceholder + "\n"},
		{Name: "neg_sendgrid_placeholder", File: "docs/email.md", Content: "SENDGRID_API_KEY=" + sgPlaceholder + "\n"},
		{Name: "neg_gitlab_zeros", File: "ci/example.yaml", Content: "token: " + glZeros + "\n"},
		{Name: "neg_npm_repeated", File: ".npmrc.example", Content: "_authToken=" + npmRepeat + "\n"},
		{Name: "neg_google_api_placeholder", File: "docs/maps.md", Content: "apiKey = \"" + googPlaceholder + "\"\n"},
		{Name: "neg_google_secret_placeholder", File: "config.example.json", Content: "{\"client_secret\": \"" + googSecPlaceholder + "\"}\n"},
		{Name: "neg_template_env_vars", File: "config.yaml", Content: "api_key: ${API_KEY}\npassword: <YOUR_PASSWORD>\naws_secret: {{AWS_SECRET}}\n"},

		// --- Negative Samples: Near-Misses (Invalid Prefix / Short Length) ---
		{Name: "neg_nearmiss_short_ghp", File: "src/app.go", Content: "tok := \"ghp_short12345\"\n"},
		{Name: "neg_nearmiss_bad_prefix_ghx", File: "src/app.go", Content: "tok := \"" + join("gh", "x_", randStr(alnum, 36)) + "\"\n"},
		{Name: "neg_nearmiss_short_google", File: "src/maps.js", Content: "k = \"AIzaShort12345\"\n"},
		{Name: "neg_nearmiss_short_openai", File: "src/ai.py", Content: "k = \"sk-proj-tooshort12345\"\n"},
		{Name: "neg_nearmiss_short_sendgrid", File: "src/mail.go", Content: "k := \"SG.short.key\"\n"},

		// --- Negative Samples: Public-by-Design (Must classify as info, NOT actionable) ---
		{Name: "neg_public_stripe_pk", File: "web/checkout.js", Content: "const stripe = Stripe('" + stripePub + "');\n"},
		{Name: "neg_public_google_oauth_client_id", File: "web/login.ts", Content: "const clientId = '123456789012-abc987def654.apps.googleusercontent.com';\n"},
		{Name: "neg_public_aws_arn_s3_elb", File: "infra/main.tf", Content: "bucket = \"s3://public-static-assets/images\"\nelb = \"app-12345.us-east-1.elb.amazonaws.com\"\narn = \"arn:aws:s3:::public-static-assets\"\n"},
		{Name: "neg_public_aws_aida", File: "infra/iam.json", Content: "{\"UserId\": \"" + awsUserID + "\"}\n"},
		{Name: "neg_public_ssh_rsa", File: "ops/authorized_keys", Content: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDExamplePublicKeyData user@host\n"},

		// --- Negative Samples: Lockfiles, Minified Assets, Normal Application Code ---
		{Name: "neg_package_lock_integrity", File: "package-lock.json", Content: "{\"packages\":{\"node_modules/lodash\":{\"integrity\":\"sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==\"}}}\n"},
		{Name: "neg_go_sum_hashes", File: "go.sum", Content: "golang.org/x/sys v0.20.0 h1:Od9JTbY02cm1f3430L9f5b5d8P6F6Q4w7k8s9V0x1y2=\n"},
		{Name: "neg_normal_go_code", File: "internal/http/server.go", Content: "func Handle(w http.ResponseWriter, r *http.Request) {\n\tauth := r.Header.Get(\"Authorization\")\n\tdbPass := os.Getenv(\"DB_PASSWORD\")\n\tclientSecret := cfg.ClientSecret\n\t_, _, _ = auth, dbPass, clientSecret\n}\n"},
		{Name: "neg_normal_js_code", File: "web/app.js", Content: "const apiBase = 'https://api.example.org/v2';\nconst bearerHeader = req.headers['authorization'];\nconst passwordField = document.querySelector('#password');\n"},
		{Name: "neg_normal_python_code", File: "app/db.py", Content: "import os\ndb_password = os.environ.get('DB_PASSWORD', '')\nstripe_enabled = True\n"},
		{Name: "neg_key_name_code_refs", File: "internal/config/loader.go", Content: "const (\n\tkeyAlgolia = \"algolia_api_key\"\n\tkeyAzure = \"azure_tenant\"\n\tkeyAWS = \"aws_access_key_id\"\n)\n"},
		{Name: "neg_bare_pem_mention", File: "internal/crypto/pem.go", Content: "// Check whether input starts with BEGIN PRIVATE KEY header\nif strings.Contains(hdr, \"BEGIN PRIVATE KEY\") { return true }\n"},
		{Name: "neg_base64_non_secret_json", File: "web/state.js", Content: "const initState = \"" + base64.StdEncoding.EncodeToString([]byte(`{"theme":"dark","locale":"en-US","featureFlags":["v2","search"]}`)) + "\";\n"},
		{Name: "neg_minified_js_hashes", File: "dist/app.min.js", Content: "(()=>{const e={chunk:\"a7f3c9d2e1b8475690f1a2b3c4d5e6f7\",integrity:\"sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC\"};console.log(e)})();\n"},
		{Name: "neg_uuid_and_git_sha", File: "deploy/release.json", Content: "{\"release_id\":\"550e8400-e29b-41d4-a716-446655440000\",\"commit\":\"e610f0b3a1c2d4e5f60718293a4b5c6d7e8f9a0b\"}\n"},
	}
}

func runPerfBenchmark100MB(ctx context.Context, eng *engine.Engine, scorer *score.Scorer, workers int) (*perfResult, error) {
	const totalBytes = 100 * 1024 * 1024 // 100 MiB
	const fileSize = 512 * 1024          // 512 KiB per realistic source file -> 200 files
	numFiles := totalBytes / fileSize

	// Realistic source code block (~1 KB repeated to build 512 KB files).
	codeBlock := []byte(`package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

// Handler serves authenticated customer dashboard metrics.
type Handler struct {
	endpoint string
	timeout  time.Duration
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	_ = ctx
	reqID := r.Header.Get("X-Request-ID")
	auth := os.Getenv("SERVICE_AUTH_TOKEN")
	_ = auth
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":     "ok",
		"request_id": reqID,
		"endpoint":   h.endpoint,
	})
}

func formatMetric(name string, value float64) string {
	return fmt.Sprintf("metric=%s value=%.4f", name, value)
}
`)

	var baseFile bytes.Buffer
	baseFile.Grow(fileSize)
	for baseFile.Len()+len(codeBlock) <= fileSize {
		baseFile.Write(codeBlock)
	}
	for baseFile.Len() < fileSize {
		baseFile.WriteByte('\n')
	}
	cleanBytes := baseFile.Bytes()

	// Seed 5 files with runtime-built synthetic secrets to ensure matching + scoring run too.
	seededBytes := append([]byte(nil), cleanBytes...)
	rng := rand.New(rand.NewSource(99))
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	randAlpha := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alnum[rng.Intn(len(alnum))]
		}
		return string(b)
	}
	seededToken := "\n// leaked: " + strings.Join([]string{"gh", "p_", randAlpha(36)}, "") + "\n"
	copy(seededBytes[fileSize/2:], []byte(seededToken))

	if workers <= 0 {
		workers = runtime.NumCPU()
	}

	targets := make(chan engine.Target, workers*4)
	start := time.Now()

	go func() {
		defer close(targets)
		for i := 0; i < numFiles; i++ {
			data := cleanBytes
			if i%40 == 0 {
				data = seededBytes
			}
			select {
			case targets <- engine.Target{
				Path: fmt.Sprintf("pkg/mod_%03d/handler.go", i),
				Data: data,
			}:
			case <-ctx.Done():
				return
			}
		}
	}()

	rawMatches, err := eng.ScanTargets(ctx, targets)
	if err != nil {
		return nil, err
	}
	scored := scorer.Process(rawMatches)
	elapsed := time.Since(start)

	actionable := 0
	for _, f := range scored {
		if f.Score >= 50 && f.Severity != score.SeverityInfo {
			actionable++
		}
	}

	mb := float64(totalBytes) / (1024 * 1024)
	mbPerSec := mb / elapsed.Seconds()
	return &perfResult{
		BytesScanned: totalBytes,
		MBScanned:    mb,
		ElapsedMs:    elapsed.Milliseconds(),
		Elapsed:      elapsed.Round(time.Millisecond).String(),
		MBPerSec:     mbPerSec,
		MatchesFound: actionable,
		Workers:      workers,
		TargetMet:    elapsed < 2*time.Minute,
	}, nil
}
