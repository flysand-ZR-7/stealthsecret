package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEmbeddedRuleCountsAndCompileReport(t *testing.T) {
	rs, err := Load(LoadOptions{IncludePII: true})
	if err != nil {
		t.Fatalf("Load(IncludePII=true): %v", err)
	}

	if rs.Report.SecretRulesTotal != 1610 {
		t.Errorf("SecretRulesTotal = %d, want 1610", rs.Report.SecretRulesTotal)
	}
	if rs.Report.SecretRulesHigh != 883 {
		t.Errorf("SecretRulesHigh = %d, want 883", rs.Report.SecretRulesHigh)
	}
	if rs.Report.SecretRulesLow != 727 {
		t.Errorf("SecretRulesLow = %d, want 727", rs.Report.SecretRulesLow)
	}
	if rs.Report.ExtraRulesTotal != 12 {
		t.Errorf("ExtraRulesTotal = %d, want 12", rs.Report.ExtraRulesTotal)
	}
	if rs.Report.PIIRulesTotal != 144 {
		t.Errorf("PIIRulesTotal = %d, want 144", rs.Report.PIIRulesTotal)
	}
	if len(rs.Report.RewrittenPIIRules) != 6 {
		t.Errorf("RewrittenPIIRules = %d, want 6 (%+v)", len(rs.Report.RewrittenPIIRules), rs.Report.RewrittenPIIRules)
	}
	if rs.Report.SensitiveFieldCount < 500 {
		t.Errorf("SensitiveFieldCount = %d, expected >= 500", rs.Report.SensitiveFieldCount)
	}
	if rs.Report.PrefilteredRules < 1500 {
		t.Errorf("PrefilteredRules = %d, expected high Aho-Corasick coverage (>=1500)", rs.Report.PrefilteredRules)
	}

	// Verify PII is NOT loaded when IncludePII is false.
	rsNoPII, err := Load(LoadOptions{IncludePII: false})
	if err != nil {
		t.Fatalf("Load(IncludePII=false): %v", err)
	}
	if rsNoPII.Report.PIIRulesTotal != 0 {
		t.Errorf("PIIRulesTotal without --pii = %d, want 0", rsNoPII.Report.PIIRulesTotal)
	}
	if rsNoPII.Report.TotalCompiled != 1622 {
		t.Errorf("TotalCompiled without --pii = %d, want 1622", rsNoPII.Report.TotalCompiled)
	}
}

func TestFailLoudOnInvalidRule(t *testing.T) {
	tmp := t.TempDir()
	badYAML := "patterns:\n  - pattern:\n      name: broken_rule\n      regex: '(?<!bad)abc'\n      confidence: high\n"
	if err := os.WriteFile(filepath.Join(tmp, "extra.yml"), []byte(badYAML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	_, err := Load(LoadOptions{RulesDir: tmp})
	if err == nil {
		t.Fatal("expected Load to fail loudly on uncompilable regex, got nil error")
	}
	if !strings.Contains(err.Error(), "broken_rule") {
		t.Errorf("expected error to name broken_rule, got: %v", err)
	}
}

func TestRewrittenPIIBoundaryChecks(t *testing.T) {
	rs, err := Load(LoadOptions{IncludePII: true})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	byName := make(map[string]Rule)
	for _, r := range rs.Rules {
		if r.IsPII {
			byName[r.Name] = r
		}
	}

	matchWithBoundary := func(name, text string) bool {
		r, ok := byName[name]
		if !ok {
			t.Fatalf("missing PII rule %q", name)
		}
		buf := []byte(text)
		locs := r.Compiled.FindAllIndex(buf, -1)
		for _, loc := range locs {
			if r.Boundary == nil || r.Boundary(buf, loc[0], loc[1]) {
				return true
			}
		}
		return false
	}

	// phones: reject embedded in longer digit sequence
	if !matchWithBoundary("phones", "call 415-555-2671 today") {
		t.Error("phones should match valid phone")
	}
	if matchWithBoundary("phones", "id=123415-555-267199") {
		t.Error("phones boundary should reject embedded digits")
	}

	// ssn - 3 & ssn_number: reject 000, 666, 00, 0000
	if !matchWithBoundary("ssn - 3", "ssn: 123-45-6789 end") {
		t.Error("ssn - 3 should match valid SSN")
	}
	if matchWithBoundary("ssn - 3", "ssn: 666-45-6789 end") || matchWithBoundary("ssn - 3", "ssn: 123-00-6789 end") {
		t.Error("ssn - 3 should reject invalid area/group")
	}
	if !matchWithBoundary("ssn_number", "123-45-6789") {
		t.Error("ssn_number should match valid SSN")
	}
	if matchWithBoundary("ssn_number", "333-45-6789") || matchWithBoundary("ssn_number", "123-45-0000") {
		t.Error("ssn_number should reject invalid area/serial")
	}

	// credit_cards: reject 17-digit number
	if !matchWithBoundary("credit_cards", "card=4111-1111-1111-1111 ") {
		t.Error("credit_cards should match 16 digits")
	}
	if matchWithBoundary("credit_cards", "41111111111111119") {
		t.Error("credit_cards boundary should reject trailing digit")
	}

	// btc_addresses: reject surrounded by base58 chars
	validBTC := "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
	if !matchWithBoundary("btc_addresses", "addr="+validBTC+" ") {
		t.Error("btc_addresses should match standalone BTC address")
	}
	if matchWithBoundary("btc_addresses", "X"+validBTC+"Y") {
		t.Error("btc_addresses boundary should reject embedded base58 token")
	}

	// street_addresses: require whitespace or EOF after match
	if !matchWithBoundary("street_addresses", "123 Main street\n") {
		t.Error("street_addresses should match before newline")
	}
}

func TestLiteralExtractionCaseSensitivityAndSoundness(t *testing.T) {
	cases := []struct {
		pattern string
		wantAny []string
	}{
		{`AKIA[0-9A-Z]{16}`, []string{"akia"}},
		{`gh[pousr]_[A-Za-z0-9]{36}`, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
		{`sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,}`, []string{"sk-ant-api03-", "sk-ant-admin01-"}},
		{`(?i)aws.{0,20}secret.{0,20}['"][A-Za-z0-9/+=]{40}['"]`, []string{"secret"}},
	}
	for _, tc := range cases {
		lits := ExtractRequiredLiterals(tc.pattern)
		if len(lits) == 0 {
			t.Errorf("ExtractRequiredLiterals(%q) returned empty", tc.pattern)
			continue
		}
		for _, w := range tc.wantAny {
			found := false
			for _, got := range lits {
				if got == w {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("ExtractRequiredLiterals(%q) = %v, missing %q", tc.pattern, lits, w)
			}
		}
	}
}
