// Package score implements the post-regex accuracy layer: 0-100 confidence
// scoring (distinctive prefixes, structure/checksum checks, sensitive-field
// context, file sensitivity, Shannon entropy, placeholders, test/lockfile/
// minified penalties, public-by-design -> info), overlapping hit merging,
// and cross-commit deduplication.
package score

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
)

// Severity classifies a scored finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding is a scored, merged, deduplicated secret or info finding.
// RawSecret is kept ONLY in memory for optional --verify and fingerprinting;
// report formatters redact it by default and never log raw values.
type Finding struct {
	Fingerprint string           `json:"fingerprint"`
	Rule        string           `json:"rule"`
	RuleSource  rules.RuleSource `json:"rule_source"`
	OtherRules  []string         `json:"other_rules,omitempty"`
	Severity    Severity         `json:"severity"`
	Score       int              `json:"score"`
	Reasons     []string         `json:"reasons,omitempty"`
	File        string           `json:"file"`
	Line        int              `json:"line"`
	StartOffset int64            `json:"start_offset"`
	EndOffset   int64            `json:"end_offset"`
	Commit      string           `json:"commit,omitempty"`
	Author      string           `json:"author,omitempty"`
	AuthorDate  string           `json:"author_date,omitempty"`
	CommitsSeen int              `json:"commits_seen,omitempty"`
	FromBase64  bool             `json:"from_base64,omitempty"`
	IsPII       bool             `json:"is_pii,omitempty"`
	IsPublic    bool             `json:"is_public,omitempty"`
	VerifyState string           `json:"verify_state,omitempty"`
	VerifyInfo  string           `json:"verify_info,omitempty"`
	RawSecret   string           `json:"-"` // never marshaled directly
	Redacted    string           `json:"secret"`

	// Internal sorting/merging helpers (unexported)
	distinctive bool
}

// Scorer evaluates raw engine matches using sensitive-fields context signals.
type Scorer struct {
	sensitiveFields map[string]bool
}

// New creates a Scorer backed by the loaded sensitive-fields context dictionary.
func New(sensitiveFields map[string]bool) *Scorer {
	if sensitiveFields == nil {
		sensitiveFields = make(map[string]bool)
	}
	return &Scorer{sensitiveFields: sensitiveFields}
}

// Distinctive provider prefixes that uniquely identify real credential formats.
var distinctivePrefixes = []string{
	"github_pat_",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"glpat-",
	"sk-ant-api03-", "sk-ant-admin01-",
	"sk-proj-", "sk-svcacct-", "sk-admin-",
	"AIza",
	"GOCSPX-",
	"npm_",
	"hf_",
	"pypi-AgEIcHlwaS5vcmc",
	"SG.",
	"AKIA", "ASIA", "ABIA", "ACCA",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"sk_live_", "rk_live_",
	"shpat_", "shpca_", "shppa_", "shpss_",
	"dp.pt.",
	"lin_api_",
	"phc_",
	"PMAK-",
	"xkeysib-",
	"FLWSECK-",
	"LTAI",
	"NRAA-", "NRRA-", "NRSP-", "NRII-", "NRIQ-",
	"sq0csp-", "sq0atp-",
	"ya29.",
	"EAACEdEose0cBA",
	"amzn.mws.",
	"da2-",
	"apify_api_",
	"aio_",
	"flb_live_",
	"fio-u-",
	"BBFF-",
	"rzp_live_",
	"https://hooks.slack.com/services/",
	"https://discord.com/api/webhooks/",
	"https://discordapp.com/api/webhooks/",
}

var (
	placeholderWords = []string{
		"example", "changeme", "change_me", "change-me", "placeholder",
		"dummy", "sample", "faketoken", "fakekey", "fake_key", "fake-key",
		"fake_secret", "fake-secret", "fake_token", "fake-token",
		"your_", "your-", "insert_", "replace_",
		"not_a_secret", "not-a-secret", "test_key", "testkey",
		"xxxx", "000000", "111111", "aaaaaa", "ffffff",
		"akiaiosfodnn7example",
		"wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
	}

	templateExprRe = regexp.MustCompile(`(\$\{[^}]+\}|\{\{[^}]+\}\}|<[A-Za-z0-9_.\- ]+>|%[sv]|os\.Getenv|process\.env|os\.environ|ENV\[)`)
	identTokenRe   = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_\-]{2,48}`)
	assignRHSRe    = regexp.MustCompile(`^\s*(?:['"]([^'"\r\n]{1,256})['"]|([^\s#,;)\]}'"]{1,256}))`)
	sriHashRe      = regexp.MustCompile(`(?i)\b(?:sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}|h1:[A-Za-z0-9+/=]{20,})\b`)
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`)
	awsSecretLine  = regexp.MustCompile(`['"]([A-Za-z0-9/+=]{40})['"]`)
)

// Process scores all raw matches, merges overlapping hits on the same value,
// and deduplicates identical findings across commits.
func (s *Scorer) Process(matches []engine.RawMatch) []Finding {
	if len(matches) == 0 {
		return nil
	}

	scored := make([]Finding, 0, len(matches))
	for _, m := range matches {
		f := s.ScoreOne(m)
		scored = append(scored, f)
	}

	merged := MergeOverlaps(scored)
	deduped := DeduplicateAcrossCommits(merged)
	sortFindings(deduped)
	return deduped
}

// ScoreOne evaluates a single RawMatch into a 0-100 scored Finding.
func (s *Scorer) ScoreOne(m engine.RawMatch) Finding {
	secretVal := m.SecretValue
	if secretVal == "" {
		secretVal = m.FullMatch
	}

	// For aws_secret_key (which matches `aws...secret...'<40chars>'`), isolate the 40-char value.
	if m.RuleName == "aws_secret_key" {
		if sub := awsSecretLine.FindStringSubmatch(m.FullMatch); len(sub) == 2 {
			secretVal = sub[1]
		}
	}

	// Handle key-name-only / assignment-prefix rules from rules-stable.yml (e.g. `db_password=`).
	isKeyOnlyRule, rhsVal, rhsIsCodeOrEmpty := inspectKeyOnlyAssignment(m)
	if isKeyOnlyRule && rhsVal != "" {
		secretVal = rhsVal
	}

	// 1. PII rules (--pii): always reported as info.
	if m.IsPII {
		sc := 25
		var reasons []string
		reasons = append(reasons, "pii-rule:info")
		if isLuhnValid(secretVal) {
			sc += 10
			reasons = append(reasons, "+luhn-valid")
		}
		if isTestOrDocPath(m.File) {
			sc -= 10
			reasons = append(reasons, "-test/doc-path")
		}
		sc = clamp(sc, 0, 35)
		return makeFinding(m, secretVal, sc, SeverityInfo, reasons, false, false)
	}

	// 2. Public-by-design values (Stripe pk_, OAuth client IDs, URLs, hostnames, admin paths): info, not secrets.
	if isPublicByDesign(m, secretVal) {
		return makeFinding(m, secretVal, 15, SeverityInfo, []string{"public-by-design:info"}, false, true)
	}

	// 3. Base score: high = 60, low = 25.
	score := 25
	var reasons []string
	if m.Confidence == "high" {
		score = 60
		reasons = append(reasons, "base:high(60)")
	} else {
		reasons = append(reasons, "base:low(25)")
	}

	// Extra high-signal curated rules get a small specificity boost.
	if m.RuleSource == rules.SourceExtra {
		score += 5
		reasons = append(reasons, "+extra-rule(5)")
	}

	// 4. Positive signals.
	prefix := matchedDistinctivePrefix(secretVal)
	hasDistinctive := prefix != ""
	if hasDistinctive {
		score += 25
		reasons = append(reasons, "+distinctive-prefix(25)")
	}

	// Structure / checksum bonuses (JWT, PEM block, SendGrid, AWS secret with aws context).
	if structBonus, structReason := checkStructure(m, secretVal); structBonus > 0 {
		score += structBonus
		reasons = append(reasons, structReason)
	}

	// Secret-like variable name nearby (using sensitive-fields-*.yml context signals).
	if s.hasSecretContextNearby(m.LineText, m.Context) {
		score += 10
		reasons = append(reasons, "+secret-var-context(10)")
	}

	// Sensitive file boost (.env, credentials, config, private key files).
	if isSensitiveFile(m.File) {
		score += 10
		reasons = append(reasons, "+sensitive-file(10)")
	}

	// 5. Negative signals.
	// Key-name-only rule with no real literal value on the RHS.
	if isKeyOnlyRule && rhsIsCodeOrEmpty {
		score -= 50
		reasons = append(reasons, "-no-literal-secret-value(50)")
	}

	// Bare "BEGIN PRIVATE KEY" prose/code mention without a full PEM header delimiter.
	if strings.HasPrefix(m.FullMatch, "BEGIN ") && !strings.Contains(m.LineText, "-----BEGIN ") {
		score -= 45
		reasons = append(reasons, "-bare-pem-mention(45)")
	}
	if m.RuleName == "Generic - 1701" && !(strings.Contains(m.LineText, "-----BEGIN ") && strings.Contains(m.LineText, "KEY-----")) {
		score -= 45
		reasons = append(reasons, "-incomplete-pem-header(45)")
	}

	// Placeholder check on both secret value and full match / line assignment.
	isPlaceholder := hasPlaceholder(secretVal, m.FullMatch, m.LineText)
	if isPlaceholder {
		score -= 65
		reasons = append(reasons, "-placeholder(65)")
	}

	// Shannon entropy check on the random payload (after stripping static prefix).
	veryLowEntropy := false
	if shouldCheckEntropy(m, secretVal) {
		payload := stripDistinctivePrefix(secretVal, prefix)
		ent := ShannonEntropy(payload)
		switch {
		case hasRepeatedRun(payload) || isSequentialASCII(payload):
			score -= 55
			veryLowEntropy = true
			reasons = append(reasons, "-repeated/sequential-token(55)")
		case ent < 2.6:
			score -= 50
			veryLowEntropy = true
			reasons = append(reasons, "-very-low-entropy(50)")
		case ent < 3.2:
			score -= 20
			reasons = append(reasons, "-low-entropy(20)")
		case !isPlaceholder && ent >= 3.8 && len(payload) >= 16 && !strings.ContainsAny(payload, " \t\r\n"):
			score += 5
			reasons = append(reasons, "+high-entropy(5)")
		}
	}

	// Lockfiles & integrity hashes.
	if isLockfile(m.File) {
		score -= 35
		reasons = append(reasons, "-lockfile(35)")
	}
	if sriHashRe.MatchString(m.LineText) || isMinifiedAsset(m.File) {
		score -= 25
		reasons = append(reasons, "-minified/integrity-hash(25)")
	}

	// Test / fixture / docs path penalty.
	// Spec invariant: a test path lowers the score but NEVER hides a distinctive-prefix match
	// (unless the value itself is an explicit placeholder or trivial low-entropy dummy).
	if isTestOrDocPath(m.File) {
		score -= 15
		reasons = append(reasons, "-test/fixture/doc-path(15)")
		if hasDistinctive && !isPlaceholder && !veryLowEntropy && score < 55 {
			score = 55
			reasons = append(reasons, "floor:distinctive-in-test(55)")
		}
	}

	// Explicit placeholders should never cross the default actionable threshold.
	if isPlaceholder && score > 35 {
		score = 35
	}

	score = clamp(score, 0, 100)
	sev := severityFromScore(score)
	return makeFinding(m, secretVal, score, sev, reasons, hasDistinctive, false)
}

func makeFinding(m engine.RawMatch, secretVal string, sc int, sev Severity, reasons []string, distinctive, isPublic bool) Finding {
	return Finding{
		Fingerprint: fingerprintValue(m.File, secretVal),
		Rule:        m.RuleName,
		RuleSource:  m.RuleSource,
		Severity:    sev,
		Score:       sc,
		Reasons:     reasons,
		File:        m.File,
		Line:        m.Line,
		StartOffset: m.StartOffset,
		EndOffset:   m.EndOffset,
		Commit:      m.Commit,
		Author:      m.Author,
		AuthorDate:  m.AuthorDate,
		CommitsSeen: 1,
		FromBase64:  m.FromBase64,
		IsPII:       m.IsPII,
		IsPublic:    isPublic,
		RawSecret:   secretVal,
		distinctive: distinctive,
	}
}

// MergeOverlaps combines overlapping matches within the same (file, commit) into
// a single finding, keeping the most specific rule and recording the others.
func MergeOverlaps(findings []Finding) []Finding {
	if len(findings) <= 1 {
		return findings
	}

	// Sort by (File, Commit, StartOffset, EndOffset desc).
	cp := append([]Finding(nil), findings...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].File != cp[j].File {
			return cp[i].File < cp[j].File
		}
		if cp[i].Commit != cp[j].Commit {
			return cp[i].Commit < cp[j].Commit
		}
		if cp[i].StartOffset != cp[j].StartOffset {
			return cp[i].StartOffset < cp[j].StartOffset
		}
		return cp[i].EndOffset > cp[j].EndOffset
	})

	var merged []Finding
	for _, f := range cp {
		mergedIdx := -1
		for i := len(merged) - 1; i >= 0; i-- {
			prev := &merged[i]
			if prev.File != f.File || prev.Commit != f.Commit {
				break
			}
			if spansOverlap(prev, &f) {
				mergedIdx = i
				break
			}
		}
		if mergedIdx < 0 {
			merged = append(merged, f)
			continue
		}

		cur := &merged[mergedIdx]
		if isMoreSpecific(f, *cur) {
			others := mergeRuleList(cur.OtherRules, cur.Rule, f.OtherRules, f.Rule)
			winner := f
			if cur.StartOffset < winner.StartOffset {
				winner.StartOffset = cur.StartOffset
			}
			if cur.EndOffset > winner.EndOffset {
				winner.EndOffset = cur.EndOffset
			}
			winner.OtherRules = others
			merged[mergedIdx] = winner
		} else {
			cur.OtherRules = mergeRuleList(cur.OtherRules, f.Rule, f.OtherRules, cur.Rule)
			if f.EndOffset > cur.EndOffset {
				cur.EndOffset = f.EndOffset
			}
		}
	}
	return merged
}

func spansOverlap(a, b *Finding) bool {
	if a.StartOffset < b.EndOffset && b.StartOffset < a.EndOffset {
		return true
	}
	if a.Line == b.Line && a.RawSecret != "" && b.RawSecret != "" {
		if a.RawSecret == b.RawSecret || strings.Contains(a.RawSecret, b.RawSecret) || strings.Contains(b.RawSecret, a.RawSecret) {
			return true
		}
	}
	return false
}

func isMoreSpecific(cand, cur Finding) bool {
	// Prefer real secrets over info-level public/PII hits.
	if (cand.Severity != SeverityInfo) != (cur.Severity != SeverityInfo) {
		return cand.Severity != SeverityInfo
	}
	// Prefer Section 3 extra rules when matching the exact same token.
	if (cand.RuleSource == rules.SourceExtra) != (cur.RuleSource == rules.SourceExtra) {
		return cand.RuleSource == rules.SourceExtra
	}
	// Prefer distinctive-prefix rules.
	if cand.distinctive != cur.distinctive {
		return cand.distinctive
	}
	// Prefer higher score.
	if cand.Score != cur.Score {
		return cand.Score > cur.Score
	}
	// Prefer longer secret value, then deterministic alphabetical rule name.
	if len(cand.RawSecret) != len(cur.RawSecret) {
		return len(cand.RawSecret) > len(cur.RawSecret)
	}
	return cand.Rule < cur.Rule
}

func mergeRuleList(existing []string, add string, more []string, excludePrimary string) []string {
	seen := make(map[string]bool)
	seen[excludePrimary] = true
	var out []string
	addIfNew := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, r := range existing {
		addIfNew(r)
	}
	addIfNew(add)
	for _, r := range more {
		addIfNew(r)
	}
	sort.Strings(out)
	return out
}

// DeduplicateAcrossCommits collapses identical (file, rawSecret) findings across
// git commits, retaining the first-seen commit metadata and counting occurrences.
func DeduplicateAcrossCommits(findings []Finding) []Finding {
	if len(findings) <= 1 {
		return findings
	}
	byKey := make(map[string]int, len(findings))
	var out []Finding
	for _, f := range findings {
		key := f.Fingerprint
		if idx, exists := byKey[key]; exists {
			existing := &out[idx]
			existing.CommitsSeen++
			if f.Score > existing.Score {
				commits := existing.CommitsSeen
				others := mergeRuleList(existing.OtherRules, existing.Rule, f.OtherRules, f.Rule)
				*existing = f
				existing.CommitsSeen = commits
				existing.OtherRules = others
			} else if f.Rule != existing.Rule {
				existing.OtherRules = mergeRuleList(existing.OtherRules, f.Rule, f.OtherRules, existing.Rule)
			}
			continue
		}
		byKey[key] = len(out)
		out = append(out, f)
	}
	return out
}

// ShannonEntropy computes Shannon entropy in bits per byte.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func matchedDistinctivePrefix(val string) string {
	if strings.HasPrefix(val, "-----BEGIN ") && strings.Contains(val, "PRIVATE KEY") {
		return "-----BEGIN PRIVATE KEY"
	}
	for _, pre := range distinctivePrefixes {
		if strings.HasPrefix(val, pre) {
			return pre
		}
	}
	return ""
}

func stripDistinctivePrefix(val, pre string) string {
	if pre != "" && strings.HasPrefix(val, pre) {
		return val[len(pre):]
	}
	return val
}

func checkStructure(m engine.RawMatch, val string) (int, string) {
	// Valid PEM block containing both BEGIN and END headers.
	if strings.Contains(m.FullMatch, "-----BEGIN ") && strings.Contains(m.FullMatch, "-----END ") {
		return 15, "+valid-pem-block(15)"
	}
	// Valid decodable JWT header (JSON containing alg or typ).
	if jwtMatch := jwtRe.FindString(val); jwtMatch != "" {
		if isValidJWTHeader(jwtMatch) {
			return 15, "+valid-jwt-header(15)"
		}
	}
	// Valid SendGrid 3-part format SG.<22>.<43>.
	if strings.HasPrefix(val, "SG.") {
		parts := strings.Split(val, ".")
		if len(parts) == 3 && len(parts[1]) >= 20 && len(parts[2]) >= 39 {
			return 10, "+valid-sendgrid-structure(10)"
		}
	}
	// Valid AWS secret access key assignment (`aws_secret_key` rule).
	if m.RuleName == "aws_secret_key" && len(val) == 40 {
		return 10, "+valid-aws-secret-length(10)"
	}
	return 0, ""
}

func isValidJWTHeader(tok string) bool {
	dot := strings.IndexByte(tok, '.')
	if dot <= 0 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok[:dot])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return false
	}
	_, hasAlg := hdr["alg"]
	_, hasTyp := hdr["typ"]
	return hasAlg || hasTyp
}

func isLuhnValid(s string) bool {
	var digits []int
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits = append(digits, int(s[i]-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// inspectKeyOnlyAssignment checks whether a rule matched only a variable name
// or assignment prefix (like `db_password=` or `algolia_api_key`) and inspects
// the RHS on the same line to distinguish real leaked literals from code/env refs.
func inspectKeyOnlyAssignment(m engine.RawMatch) (isKeyOnly bool, rhsVal string, rhsEmptyOrCode bool) {
	if m.RuleSource == rules.SourceExtra {
		return false, "", false
	}
	full := strings.TrimSpace(m.FullMatch)
	if full == "" {
		return false, "", false
	}
	if matchedDistinctivePrefix(full) != "" {
		return false, "", false
	}

	endsAssign := strings.HasSuffix(full, "=") || strings.HasSuffix(full, ":")
	if !endsAssign {
		// Only treat a bare identifier as a key-name-only rule when it looks like
		// a pure alphabetic snake_case / UPPER_SNAKE identifier (like `algolia_api_key`
		// or `aws_secret_access_key`) — never a mixed-case or digit-bearing secret token.
		if !isKeyNameIdentifier(full) {
			return false, "", false
		}
	}

	idx := strings.Index(m.LineText, m.FullMatch)
	if idx < 0 {
		return true, "", true
	}
	after := m.LineText[idx+len(m.FullMatch):]
	if !endsAssign {
		// Require an assignment delimiter (= or :) shortly after bare identifier.
		trimmed := strings.TrimLeft(after, " \t\"'")
		if !strings.HasPrefix(trimmed, "=") && !strings.HasPrefix(trimmed, ":") {
			return true, "", true
		}
		after = trimmed[1:]
	}

	trimmedAfter := strings.TrimSpace(after)
	if trimmedAfter == "" {
		return true, "", true
	}
	if templateExprRe.MatchString(trimmedAfter) {
		return true, "", true
	}

	sub := assignRHSRe.FindStringSubmatch(trimmedAfter)
	if len(sub) == 0 {
		return true, "", true
	}
	val := sub[1]
	if val == "" {
		val = sub[2]
	}
	low := strings.ToLower(strings.TrimSpace(val))
	switch low {
	case "", "null", "nil", "none", "true", "false", "undefined", "string", "int", "bool", "object", "{}", "[]":
		return true, "", true
	}
	// If unquoted and looks like a function call or variable reference (contains '(' or starts with '$'),
	// or looks like a code string-concatenation expression (` + var + `).
	if sub[1] == "" && (strings.Contains(val, "(") || strings.HasPrefix(val, "$") || strings.Contains(val, "env.")) {
		return true, "", true
	}
	if strings.Contains(val, " + ") || strings.Contains(val, "`") {
		return true, "", true
	}
	if len(val) < 8 {
		return true, val, true
	}
	return true, val, false
}

// isKeyNameIdentifier matches pure-letter snake_case / UPPER_SNAKE variable-name
// patterns (like `db_password`, `algolia_api_key`, `aws_secret_access_key`, `azure_tenant`)
// while excluding random tokens containing mixed case or digits.
func isKeyNameIdentifier(s string) bool {
	if len(s) < 3 || len(s) > 64 {
		return false
	}
	hasUpper, hasLower, hasSep := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c == '_':
			hasSep = true
		default:
			return false
		}
	}
	if !hasSep {
		return false
	}
	// Mixed upper + lower characters indicate a random credential token, not a key name.
	if hasUpper && hasLower {
		return false
	}
	return true
}

func isPublicByDesign(m engine.RawMatch, val string) bool {
	lowRule := strings.ToLower(m.RuleName)
	lowVal := strings.ToLower(val)

	// Stripe publishable keys.
	if strings.HasPrefix(val, "pk_live_") || strings.HasPrefix(val, "pk_test_") {
		return true
	}
	if strings.Contains(lowRule, "stripe public") || strings.Contains(lowRule, "publishable") || lowRule == "stripe_public" {
		return true
	}

	// OAuth / cloud client IDs and public identifiers.
	if strings.Contains(lowRule, "client id") || strings.HasSuffix(lowRule, "_client_id") ||
		strings.Contains(lowVal, ".apps.googleusercontent.com") || lowRule == "azure_tenant" {
		return true
	}
	// AWS IAM non-secret ID prefixes (AIDA = IAM user ID, AROA = role ID, ANPA = managed policy).
	if strings.HasPrefix(val, "AIDA") || strings.HasPrefix(val, "AROA") || strings.HasPrefix(val, "ANPA") {
		return true
	}

	// Public SSH keys.
	if lowVal == "ssh-rsa" || strings.HasPrefix(lowVal, "ssh-rsa ") || strings.HasPrefix(lowVal, "ssh-ed25519 ") {
		return true
	}

	// Public cloud URLs, hostnames, ARNs, buckets, admin/config metadata paths (not webhooks with secret tokens!).
	if strings.Contains(lowRule, "webhook") {
		return false
	}
	publicRuleHints := []string{
		"aws api gateway", "aws arn", "aws ec2", "aws elb", "aws elasticcache",
		"aws rds", "aws s3 bucket", "amazon sns topic", "firebase database detect",
		"trello url", "google calendar uri", "google_url",
		"artifactory - 2", "freshdesk - 2", "deputy - 1", "clickhelp - 1",
		"invoiceocean - 2", "kanban - 2", "mite - 2", "signalwire - 1",
		"mattermostpersonaltoken - 1", "webex - 1",
		"generic - 1707", "generic - 1708", "generic - 1765",
	}
	for _, h := range publicRuleHints {
		if lowRule == h || strings.HasPrefix(lowRule, h) {
			return true
		}
	}

	// Non-secret hostname/email/port/url/admin-path assignment rules.
	publicSuffixes := []string{
		"_host", "_hostname", "_port", "_email", "_email_addr", "_url", "_bucket",
		"_bucket_name", "_region", "_region_name", "_database", "_db",
		"node_env", "ci_server_name", "www_googleapis_com", "us_east_1_elb_amazonaws_com",
	}
	for _, suf := range publicSuffixes {
		if strings.HasSuffix(lowRule, suf) {
			// Unless the value itself is a URL with embedded user:pass@ credentials!
			if !strings.Contains(val, "://") || !strings.Contains(val, "@") {
				return true
			}
		}
	}
	return false
}

func (s *Scorer) hasSecretContextNearby(lineText, ctxText string) bool {
	combined := strings.ToLower(lineText + " " + ctxText)
	quick := []string{"secret", "token", "apikey", "api_key", "password", "passwd", "auth", "credential", "private_key", "access_key"}
	for _, q := range quick {
		if strings.Contains(combined, q) {
			return true
		}
	}
	if len(s.sensitiveFields) == 0 {
		return false
	}
	for _, tok := range identTokenRe.FindAllString(lineText, 16) {
		norm := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(tok))
		if s.sensitiveFields[norm] {
			return true
		}
	}
	return false
}

func hasPlaceholder(secretVal, fullMatch, lineText string) bool {
	lowSecret := strings.ToLower(secretVal)
	lowFull := strings.ToLower(fullMatch)
	for _, ph := range placeholderWords {
		if strings.Contains(lowSecret, ph) || strings.Contains(lowFull, ph) {
			return true
		}
	}
	if templateExprRe.MatchString(secretVal) || templateExprRe.MatchString(fullMatch) {
		return true
	}
	// Check if line explicitly labels the value as an example/placeholder in assignment.
	lowLine := strings.ToLower(lineText)
	if strings.Contains(lowLine, "placeholder") || strings.Contains(lowLine, "changeme") || strings.Contains(lowLine, "your_api_key") {
		return true
	}
	return false
}

func shouldCheckEntropy(m engine.RawMatch, val string) bool {
	if strings.Contains(val, "-----BEGIN ") {
		return false
	}
	if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") || strings.HasPrefix(val, "jdbc:") {
		return false
	}
	if len(val) < 10 {
		return false
	}
	return true
}

func hasRepeatedRun(s string) bool {
	if len(s) < 8 {
		return false
	}
	run := 1
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			run++
			if run >= 6 {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

func isSequentialASCII(s string) bool {
	if len(s) < 8 {
		return false
	}
	seq := 1
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1]+1 {
			seq++
			if seq >= 7 {
				return true
			}
		} else {
			seq = 1
		}
	}
	return false
}

func isSensitiveFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	low := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(base, ".example") || strings.Contains(base, ".sample") || strings.Contains(base, ".template") {
		return false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	exact := []string{
		".npmrc", ".pypirc", ".netrc", "credentials", "id_rsa", "id_ed25519", "id_dsa",
		"kubeconfig", "application.properties", "application.yml", "application.yaml",
		"secrets.yml", "secrets.yaml", "secrets.json", "config.json", "config.yml",
		"config.yaml", "settings.py", ".htpasswd", "terraform.tfvars",
	}
	for _, ex := range exact {
		if base == ex {
			return true
		}
	}
	if strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") ||
		strings.Contains(low, "/.aws/credentials") || strings.HasPrefix(base, "docker-compose") {
		return true
	}
	return false
}

func isTestOrDocPath(path string) bool {
	low := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(low)
	if strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".spec.ts") || strings.HasSuffix(base, ".md") ||
		strings.HasSuffix(base, ".rst") || strings.HasSuffix(base, ".txt") ||
		strings.HasPrefix(base, "test_") ||
		strings.Contains(base, ".example") || strings.Contains(base, ".sample") ||
		strings.Contains(base, ".template") {
		return true
	}
	padded := "/" + strings.TrimPrefix(low, "/")
	markers := []string{
		"/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
		"/fixture/", "/fixtures/", "/mock/", "/mocks/", "/testdata/",
		"/example/", "/examples/", "/doc/", "/docs/",
	}
	for _, m := range markers {
		if strings.Contains(padded, m) {
			return true
		}
	}
	return false
}

func isLockfile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	locks := map[string]bool{
		"package-lock.json": true,
		"yarn.lock":         true,
		"pnpm-lock.yaml":    true,
		"cargo.lock":        true,
		"go.sum":            true,
		"poetry.lock":       true,
		"composer.lock":     true,
		"gemfile.lock":      true,
		"pipfile.lock":      true,
		"npm-shrinkwrap.json": true,
	}
	return locks[base]
}

func isMinifiedAsset(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") ||
		strings.HasSuffix(base, ".bundle.js") || strings.HasSuffix(base, ".map")
}

func severityFromScore(sc int) Severity {
	switch {
	case sc >= 85:
		return SeverityCritical
	case sc >= 65:
		return SeverityHigh
	case sc >= 50:
		return SeverityMedium
	case sc >= 30:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func fingerprintValue(file, secret string) string {
	h := sha256.Sum256([]byte(filepath.ToSlash(file) + "\x00" + secret))
	return hex.EncodeToString(h[:12])
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Score != fs[j].Score {
			return fs[i].Score > fs[j].Score
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].Rule < fs[j].Rule
	})
}
