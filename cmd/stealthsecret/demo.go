package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
)

type demoEntry struct {
	Category string
	RuleName string
	Regex    string
	Line     string
	Note     string
}

func runDemoCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var writePath string
	fs.StringVar(&writePath, "write", "", "Write the synthetic fake-secrets demo file to this path (default: print to stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	content := buildDemoFakeSecretsFile()
	if writePath != "" {
		if err := os.WriteFile(writePath, []byte(content), 0o600); err != nil {
			fmt.Fprintf(stderr, "error writing demo file: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "Wrote synthetic fake-secrets demo file to %s (%d bytes)\n", writePath, len(content))
		return 0
	}
	fmt.Fprint(stdout, content)
	return 0
}

// buildDemoFakeSecretsFile deterministically assembles synthetic, non-live
// secret-shaped tokens at runtime (never raw literals in source control) paired
// with each rule name and regex so users can inspect and test stealthsecret safely.
func buildDemoFakeSecretsFile() string {
	rng := rand.New(rand.NewSource(20261230))
	const (
		alnum   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		alnumU  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		hexLow  = "0123456789abcdef"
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

	// All 12 Section 3 curated extra rules (rules/extra.yml)
	ghFine := join("github", "_pat_", randStr(alnumUS, 82))
	ghClassic := join("gh", "p_", randStr(alnum, 36))
	glPat := join("gl", "pat-", randStr(alnumUD, 24))
	anthKey := join("sk-", "ant-", "api03-", randStr(alnumUD, 86))
	oaiKey := join("sk-", "proj-", randStr(alnumUD, 48))
	googAPI := join("AI", "za", randStr(alnumUD, 35))
	googSec := join("GOC", "SPX-", randStr(alnumUD, 28))
	npmTok := join("np", "m_", randStr(alnum, 36))
	hfTok := join("h", "f_", randStr(alnum, 34))
	pypiTok := join("pypi-", "AgEIcHlwaS5vcmc", randStr(alnumUD, 54))
	sgKey := join("S", "G.", randStr(alnumUD, 22), ".", randStr(alnumUD, 43))
	awsSec := randStr(b64Std, 40)

	// Core db/rules-stable.yml high-signal rules
	awsAKIA := join("AK", "IA", randStr(alnumU, 16))
	stripeLive := join("sk_", "live_", randStr(alnum, 24))
	slackBot := join("xo", "xb-", "918273645123-", "827364519283-", randStr(alnum, 24))
	databricks := join("da", "pi", randStr(hexLow, 32))
	shopify := join("shp", "at_", randStr(hexLow, 32))
	pemBlock := join(
		"-----BEGIN ", "RSA PRIVATE KEY-----\n",
		randStr(b64Std, 64), "\n",
		randStr(b64Std, 64), "\n",
		"-----END ", "RSA PRIVATE KEY-----",
	)
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"demo_user","scope":"admin"}`))
	auth0JWT := join(jwtHdr, ".", jwtPay, ".", randStr(alnumUD, 43))

	// Single-pass Base64-encoded secret
	b64Inner := "token=" + join("gh", "o_", randStr(alnum, 36))
	b64Encoded := base64.StdEncoding.EncodeToString([]byte(b64Inner))

	// Accuracy-layer negatives (must be filtered out or downgraded to INFO)
	awsExample := join("AK", "IA", "IOSFODNN7EXAMPLE")
	ghPlaceholder := join("gh", "p_", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	stripePub := join("pk_", "live_", randStr("abcdefghijklmnopqrstuvwxyz0123456789", 24))

	entries := []demoEntry{
		// Section 3 Extra Rules
		{Category: "Section 3 (rules/extra.yml)", RuleName: "github_fine_grained", Regex: `github_pat_[A-Za-z0-9_]{82}`, Line: `GITHUB_FINE_TOKEN="` + ghFine + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "github_token", Regex: `gh[pousr]_[A-Za-z0-9]{36}`, Line: `GITHUB_TOKEN="` + ghClassic + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "gitlab_pat", Regex: `glpat-[A-Za-z0-9_-]{20,}`, Line: `GITLAB_TOKEN="` + glPat + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "anthropic_key", Regex: `sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,}`, Line: `ANTHROPIC_API_KEY="` + anthKey + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "openai_key", Regex: `sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}`, Line: `OPENAI_API_KEY="` + oaiKey + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "google_api_key", Regex: `AIza[0-9A-Za-z_-]{35}`, Line: `GOOGLE_MAPS_API_KEY="` + googAPI + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "google_client_secret", Regex: `GOCSPX-[A-Za-z0-9_-]{28}`, Line: `GOOGLE_CLIENT_SECRET="` + googSec + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "npm_token", Regex: `npm_[A-Za-z0-9]{36}`, Line: `NPM_AUTH_TOKEN="` + npmTok + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "huggingface_token", Regex: `hf_[A-Za-z0-9]{34}`, Line: `HF_TOKEN="` + hfTok + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "pypi_token", Regex: `pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`, Line: `PYPI_TOKEN="` + pypiTok + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "sendgrid_key", Regex: `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, Line: `SENDGRID_API_KEY="` + sgKey + `"`},
		{Category: "Section 3 (rules/extra.yml)", RuleName: "aws_secret_key", Regex: `(?i)aws.{0,20}secret.{0,20}['"][A-Za-z0-9/+=]{40}['"]`, Line: `aws_secret_access_key="` + awsSec + `"`},

		// Core db/rules-stable.yml Rules
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "AWS API Key", Regex: `AKIA[0-9A-Z]{16}`, Line: `AWS_ACCESS_KEY_ID="` + awsAKIA + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Stripe", Regex: `[rs]k_live_[a-zA-Z0-9]{20,30}`, Line: `STRIPE_SECRET_KEY="` + stripeLive + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Slack", Regex: `xox[baprs]-[0-9a-zA-Z-]{10,72}`, Line: `SLACK_BOT_TOKEN="` + slackBot + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Databricks", Regex: `dapi[a-f0-9]{32}\b`, Line: `DATABRICKS_TOKEN="` + databricks + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Shopify access token", Regex: `shpat_[a-fA-F0-9]{32}`, Line: `SHOPIFY_ACCESS_TOKEN="` + shopify + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Auth0managementapitoken", Regex: `(?:auth0).{0,40}\b(ey[a-zA-Z0-9._-]+)\b`, Line: `auth0_mgmt_jwt="` + auth0JWT + `"`},
		{Category: "Core DB (db/rules-stable.yml)", RuleName: "Asymmetric Private Key / Privatekey", Regex: `-----BEGIN ((EC|PGP|DSA|RSA|OPENSSH) )?PRIVATE KEY( BLOCK)?-----`, Line: pemBlock},
		{Category: "Base64 Decode & Rescan", RuleName: "github_token (inside Base64)", Regex: `gh[pousr]_[A-Za-z0-9]{36} (decoded once)`, Line: `ENCODED_BOOTSTRAP_CONFIG="` + b64Encoded + `"`},

		// Accuracy-Layer Noise Filters (Should be suppressed or INFO)
		{Category: "Suppressed Noise (Score < 50)", RuleName: "AWS example placeholder", Regex: `AKIA[0-9A-Z]{16}`, Line: `DOC_EXAMPLE_KEY="` + awsExample + `"`, Note: "Suppressed by placeholder penalty"},
		{Category: "Suppressed Noise (Score < 50)", RuleName: "Repeated-char placeholder", Regex: `gh[pousr]_[A-Za-z0-9]{36}`, Line: `DUMMY_TOKEN="` + ghPlaceholder + `"`, Note: "Suppressed by placeholder + low-entropy penalty"},
		{Category: "Public-by-Design (INFO only)", RuleName: "Stripe Public Live Key", Regex: `pk_live_[0-9a-zA-Z]{24}`, Line: `STRIPE_PUBLISHABLE_KEY="` + stripePub + `"`, Note: "Classified INFO (not an actionable secret)"},
	}

	var sb strings.Builder
	sb.WriteString("# =====================================================================\n")
	sb.WriteString("# stealthsecret — Synthetic Fake Secrets Demo File (100% NON-LIVE DATA)\n")
	sb.WriteString("# Generated dynamically by: stealthsecret demo\n")
	sb.WriteString("# Every entry lists its Rule Name, Regex Pattern, and Synthetic Value.\n")
	sb.WriteString("# =====================================================================\n\n")

	lastCat := ""
	for i, e := range entries {
		if e.Category != lastCat {
			if lastCat != "" {
				sb.WriteString("\n")
			}
			sb.WriteString(fmt.Sprintf("# --- %s ---\n", e.Category))
			lastCat = e.Category
		}
		sb.WriteString(fmt.Sprintf("# [%02d] Rule : %s\n", i+1, e.RuleName))
		sb.WriteString(fmt.Sprintf("#      Regex: %s\n", e.Regex))
		if e.Note != "" {
			sb.WriteString(fmt.Sprintf("#      Note : %s\n", e.Note))
		}
		sb.WriteString(e.Line + "\n\n")
	}
	return sb.String()
}
