// Package rules loads secret, PII, extra, and sensitive-field YAML files from
// embedded assets or disk overrides, compiles all RE2 patterns once at startup,
// rewrites the 6 non-RE2 PII rules with Go boundary checks, extracts required
// Aho-Corasick prefilter literals, and produces a detailed CompileReport.
package rules

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	stealthsecret "github.com/flysand-ZR-7/stealthsecret"
)

// RuleSource indicates which YAML source a rule originated from.
type RuleSource string

const (
	SourceSecrets RuleSource = "rules-stable"
	SourcePII     RuleSource = "pii-stable"
	SourceExtra   RuleSource = "extra"
)

// Rule is a single compiled detection rule ready for the scanning engine.
type Rule struct {
	ID         int
	Name       string
	RegexRaw   string
	Compiled   *regexp.Regexp
	Confidence string     // "high" or "low"
	Source     RuleSource // rules-stable, pii-stable, extra
	IsPII      bool
	Rewritten  bool
	Boundary   BoundaryFunc // optional Go boundary check (for the 6 rewritten PII rules)
	Literals   []string     // lowercase required literals for Aho-Corasick prefilter
	AlwaysRun  bool         // true when no safe prefilter literal can be proven
}

// RewrittenEntry documents a PII rule whose PCRE lookaround was rewritten to Go code.
type RewrittenEntry struct {
	Name          string `json:"name"`
	OriginalRegex string `json:"original_regex"`
	RewrittenRE   string `json:"rewritten_regex"`
	Reason        string `json:"reason"`
}

// CompileReport summarizes every loaded rule source, counts, prefilter coverage,
// and every rewritten PII rule.
type CompileReport struct {
	SecretRulesTotal    int              `json:"secret_rules_total"`
	SecretRulesHigh     int              `json:"secret_rules_high"`
	SecretRulesLow      int              `json:"secret_rules_low"`
	ExtraRulesTotal     int              `json:"extra_rules_total"`
	PIIRulesTotal       int              `json:"pii_rules_total"`
	PIIEnabled          bool             `json:"pii_enabled"`
	SensitiveFieldCount int              `json:"sensitive_field_count"`
	TotalCompiled       int              `json:"total_compiled"`
	PrefilteredRules    int              `json:"prefiltered_rules"`
	AlwaysRunRules      int              `json:"always_run_rules"`
	RewrittenPIIRules   []RewrittenEntry `json:"rewritten_pii_rules"`
}

// String formats a human-readable summary of the CompileReport.
func (r CompileReport) String() string {
	var sb strings.Builder
	sb.WriteString("stealthsecret — Rule Compile Report\n")
	sb.WriteString("====================================\n")
	sb.WriteString(fmt.Sprintf("db/rules-stable.yml     : %d rules (%d high, %d low)\n",
		r.SecretRulesTotal, r.SecretRulesHigh, r.SecretRulesLow))
	sb.WriteString(fmt.Sprintf("rules/extra.yml         : %d rules (all high)\n", r.ExtraRulesTotal))
	if r.PIIEnabled {
		sb.WriteString(fmt.Sprintf("db/pii-stable.yml       : %d rules (info severity; %d rewritten for RE2)\n",
			r.PIIRulesTotal, len(r.RewrittenPIIRules)))
	} else {
		sb.WriteString("db/pii-stable.yml       : disabled (pass --pii to enable)\n")
	}
	sb.WriteString(fmt.Sprintf("sensitive-fields-*.yml  : %d unique context field signals\n", r.SensitiveFieldCount))
	sb.WriteString(fmt.Sprintf("Total compiled (RE2)    : %d (%d Aho-Corasick prefiltered, %d always-run)\n",
		r.TotalCompiled, r.PrefilteredRules, r.AlwaysRunRules))
	if len(r.RewrittenPIIRules) > 0 {
		sb.WriteString("\nRewritten non-RE2 PII rules (boundary checks in Go):\n")
		for i, rw := range r.RewrittenPIIRules {
			sb.WriteString(fmt.Sprintf("  %d. %s — %s\n", i+1, rw.Name, rw.Reason))
		}
	}
	return sb.String()
}

// RuleSet holds all compiled rules, sensitive context field names, and compile stats.
type RuleSet struct {
	Rules           []Rule
	SensitiveFields map[string]bool
	Report          CompileReport
}

// LoadOptions configures where rules are read from and whether PII rules are enabled.
type LoadOptions struct {
	DBDir      string // optional override directory containing rules-stable.yml, pii-stable.yml, sensitive-fields-*.yml
	RulesDir   string // optional override directory containing extra.yml
	IncludePII bool   // --pii flag
}

// Load reads all pattern files, compiles every rule under Go RE2 (failing loudly
// on any rule that fails to compile), rewrites the 6 known non-RE2 PII rules with
// Go boundary predicates, and extracts required Aho-Corasick literals.
func Load(opts LoadOptions) (*RuleSet, error) {
	rs := &RuleSet{
		SensitiveFields: make(map[string]bool),
		Report: CompileReport{
			PIIEnabled: opts.IncludePII,
		},
	}

	// 1. Load db/rules-stable.yml (1610 secret rules).
	secretBytes, err := readDBFile(opts.DBDir, "rules-stable.yml")
	if err != nil {
		return nil, fmt.Errorf("load db/rules-stable.yml: %w", err)
	}
	secretRaw, err := ParsePatternsYAML(secretBytes, "db/rules-stable.yml")
	if err != nil {
		return nil, fmt.Errorf("parse db/rules-stable.yml: %w", err)
	}
	for _, rp := range secretRaw {
		rule, err := compileRule(len(rs.Rules), rp, SourceSecrets, false)
		if err != nil {
			return nil, fmt.Errorf("compile db/rules-stable.yml rule %q (line %d): %w", rp.Name, rp.Line, err)
		}
		rs.Rules = append(rs.Rules, rule)
		rs.Report.SecretRulesTotal++
		if rule.Confidence == "high" {
			rs.Report.SecretRulesHigh++
		} else {
			rs.Report.SecretRulesLow++
		}
	}

	// 2. Load rules/extra.yml (12 high-signal rules).
	extraBytes, err := readRulesFile(opts.RulesDir, "extra.yml")
	if err != nil {
		return nil, fmt.Errorf("load rules/extra.yml: %w", err)
	}
	extraRaw, err := ParsePatternsYAML(extraBytes, "rules/extra.yml")
	if err != nil {
		return nil, fmt.Errorf("parse rules/extra.yml: %w", err)
	}
	for _, rp := range extraRaw {
		rule, err := compileRule(len(rs.Rules), rp, SourceExtra, false)
		if err != nil {
			return nil, fmt.Errorf("compile rules/extra.yml rule %q (line %d): %w", rp.Name, rp.Line, err)
		}
		rs.Rules = append(rs.Rules, rule)
		rs.Report.ExtraRulesTotal++
	}

	// 3. Optionally load db/pii-stable.yml (144 PII rules, with 6 RE2 boundary rewrites).
	if opts.IncludePII {
		piiBytes, err := readDBFile(opts.DBDir, "pii-stable.yml")
		if err != nil {
			return nil, fmt.Errorf("load db/pii-stable.yml: %w", err)
		}
		piiRaw, err := ParsePatternsYAML(piiBytes, "db/pii-stable.yml")
		if err != nil {
			return nil, fmt.Errorf("parse db/pii-stable.yml: %w", err)
		}
		for _, rp := range piiRaw {
			rule, rwEntry, err := compilePIIRule(len(rs.Rules), rp)
			if err != nil {
				return nil, fmt.Errorf("compile db/pii-stable.yml rule %q (line %d): %w", rp.Name, rp.Line, err)
			}
			rs.Rules = append(rs.Rules, rule)
			rs.Report.PIIRulesTotal++
			if rwEntry != nil {
				rs.Report.RewrittenPIIRules = append(rs.Report.RewrittenPIIRules, *rwEntry)
			}
		}
	}

	// 4. Load db/sensitive-fields-*.yml as context signals only (never standalone findings).
	fieldFiles, err := listSensitiveFieldFiles(opts.DBDir)
	if err != nil {
		return nil, fmt.Errorf("list sensitive-fields-*.yml: %w", err)
	}
	for _, ff := range fieldFiles {
		data, err := readDBFile(opts.DBDir, ff)
		if err != nil {
			return nil, fmt.Errorf("load db/%s: %w", ff, err)
		}
		fields, err := ParseFieldsYAML(data, "db/"+ff)
		if err != nil {
			return nil, fmt.Errorf("parse db/%s: %w", ff, err)
		}
		for _, f := range fields {
			norm := normalizeFieldName(f)
			if len(norm) >= 3 {
				rs.SensitiveFields[norm] = true
			}
		}
	}
	rs.Report.SensitiveFieldCount = len(rs.SensitiveFields)

	// 5. Tally compile and Aho-Corasick prefilter statistics.
	rs.Report.TotalCompiled = len(rs.Rules)
	for _, r := range rs.Rules {
		if r.AlwaysRun {
			rs.Report.AlwaysRunRules++
		} else {
			rs.Report.PrefilteredRules++
		}
	}

	return rs, nil
}

func compileRule(id int, rp RawPattern, src RuleSource, isPII bool) (Rule, error) {
	conf := strings.ToLower(strings.TrimSpace(rp.Confidence))
	if conf != "high" && conf != "low" {
		return Rule{}, fmt.Errorf("invalid confidence %q (must be 'high' or 'low')", rp.Confidence)
	}
	// Do NOT wrap in ^...$ and do NOT add global (?i); honor inline (?i) natively.
	re, err := regexp.Compile(rp.Regex)
	if err != nil {
		return Rule{}, err
	}
	lits := ExtractRequiredLiterals(rp.Regex)
	return Rule{
		ID:         id,
		Name:       rp.Name,
		RegexRaw:   rp.Regex,
		Compiled:   re,
		Confidence: conf,
		Source:     src,
		IsPII:      isPII,
		Literals:   lits,
		AlwaysRun:  len(lits) == 0,
	}, nil
}

func compilePIIRule(id int, rp RawPattern) (Rule, *RewrittenEntry, error) {
	conf := strings.ToLower(strings.TrimSpace(rp.Confidence))
	if conf != "high" && conf != "low" {
		return Rule{}, nil, fmt.Errorf("invalid confidence %q (must be 'high' or 'low')", rp.Confidence)
	}

	// Try direct RE2 compilation first.
	re, err := regexp.Compile(rp.Regex)
	if err == nil {
		lits := ExtractRequiredLiterals(rp.Regex)
		return Rule{
			ID:         id,
			Name:       rp.Name,
			RegexRaw:   rp.Regex,
			Compiled:   re,
			Confidence: conf,
			Source:     SourcePII,
			IsPII:      true,
			Literals:   lits,
			AlwaysRun:  len(lits) == 0,
		}, nil, nil
	}

	// Check our explicit Go boundary-check rewrite table for the 6 non-RE2 PII rules.
	spec, ok := piiRE2Rewrites[rp.Name]
	if !ok {
		// Fail loudly on any unexpected uncompilable rule — never skip silently!
		return Rule{}, nil, fmt.Errorf("RE2 compile failed with no boundary rewrite: %w", err)
	}

	re, rwErr := regexp.Compile(spec.RewrittenRE)
	if rwErr != nil {
		return Rule{}, nil, fmt.Errorf("rewritten RE2 pattern failed to compile: %w", rwErr)
	}
	lits := ExtractRequiredLiterals(spec.RewrittenRE)
	rule := Rule{
		ID:         id,
		Name:       rp.Name,
		RegexRaw:   spec.RewrittenRE,
		Compiled:   re,
		Confidence: conf,
		Source:     SourcePII,
		IsPII:      true,
		Rewritten:  true,
		Boundary:   spec.Boundary,
		Literals:   lits,
		AlwaysRun:  len(lits) == 0,
	}
	entry := &RewrittenEntry{
		Name:          rp.Name,
		OriginalRegex: rp.Regex,
		RewrittenRE:   spec.RewrittenRE,
		Reason:        spec.Reason,
	}
	return rule, entry, nil
}

func readDBFile(overrideDir, name string) ([]byte, error) {
	if strings.TrimSpace(overrideDir) != "" {
		return os.ReadFile(filepath.Join(overrideDir, name))
	}
	return fs.ReadFile(stealthsecret.DefaultDBFS, "db/"+name)
}

func readRulesFile(overrideDir, name string) ([]byte, error) {
	if strings.TrimSpace(overrideDir) != "" {
		return os.ReadFile(filepath.Join(overrideDir, name))
	}
	return fs.ReadFile(stealthsecret.DefaultRulesFS, "rules/"+name)
}

func listSensitiveFieldFiles(overrideDir string) ([]string, error) {
	var names []string
	if strings.TrimSpace(overrideDir) != "" {
		entries, err := os.ReadDir(overrideDir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "sensitive-fields-") && strings.HasSuffix(e.Name(), ".yml") {
				names = append(names, e.Name())
			}
		}
	} else {
		entries, err := fs.ReadDir(stealthsecret.DefaultDBFS, "db")
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "sensitive-fields-") && strings.HasSuffix(e.Name(), ".yml") {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

func normalizeFieldName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	repl := strings.NewReplacer("-", "_", " ", "_")
	return repl.Replace(s)
}
