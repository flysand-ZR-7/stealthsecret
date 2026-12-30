package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/flysand-ZR-7/stealthsecret/internal/score"
)

// Format selects the output serialization format.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// Options controls filtering and rendering of findings.
type Options struct {
	Format      Format
	Version     string
	MinScore    int
	IncludeInfo bool // include info-level findings (e.g. PII or public-by-design)
	Ignore      *IgnoreRules
	Baseline    *Baseline
}

// Filter applies .secretignore, baseline suppression, --min-score, and safe
// redaction, returning the displayable findings plus how many triggered failure
// (score >= MinScore and not info).
func Filter(findings []score.Finding, opts Options) (visible []score.Finding, actionableCount int) {
	for _, f := range findings {
		if opts.Ignore != nil && opts.Ignore.MatchFinding(f) {
			continue
		}
		if opts.Baseline != nil && opts.Baseline.Contains(f.Fingerprint) {
			continue
		}
		isActionable := f.Score >= opts.MinScore && f.Severity != score.SeverityInfo
		if !isActionable && !(opts.IncludeInfo && f.Severity == score.SeverityInfo) {
			continue
		}
		f.Redacted = Redact(f.RawSecret)
		f.RawSecret = "" // never pass raw secrets into renderers
		visible = append(visible, f)
		if isActionable {
			actionableCount++
		}
	}
	return visible, actionableCount
}

// Write emits already-filtered/redacted findings in table, JSON, or SARIF 2.1.0 format.
func Write(w io.Writer, findings []score.Finding, opts Options) error {
	// Defensive redaction guarantee in case caller invokes Write directly.
	safe := make([]score.Finding, len(findings))
	for i, f := range findings {
		if f.Redacted == "" && f.RawSecret != "" {
			f.Redacted = Redact(f.RawSecret)
		}
		f.RawSecret = ""
		safe[i] = f
	}

	switch opts.Format {
	case FormatJSON:
		return writeJSON(w, safe, opts)
	case FormatSARIF:
		return writeSARIF(w, safe, opts)
	default:
		return writeTable(w, safe)
	}
}

func writeTable(w io.Writer, findings []score.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings above threshold.")
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SCORE\tSEV\tRULE\tSECRET\tLOCATION\tCOMMIT\tDATE\tVERIFY")
	fmt.Fprintln(tw, "-----\t---\t----\t------\t--------\t------\t----\t------")
	for _, f := range findings {
		ruleCol := f.Rule
		if len(f.OtherRules) > 0 {
			ruleCol += fmt.Sprintf(" (+%d)", len(f.OtherRules))
		}
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		commit := f.Commit
		if len(commit) > 10 {
			commit = commit[:10]
		}
		if commit == "" {
			commit = "-"
		}
		date := f.AuthorDate
		if len(date) > 10 {
			date = date[:10]
		}
		if date == "" {
			date = "-"
		}
		ver := f.VerifyState
		if ver == "" {
			ver = "-"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			f.Score, strings.ToUpper(string(f.Severity)), ruleCol, f.Redacted, loc, commit, date, ver)
	}
	return tw.Flush()
}

type jsonReport struct {
	Tool     string          `json:"tool"`
	Version  string          `json:"version"`
	Count    int             `json:"count"`
	Findings []score.Finding `json:"findings"`
}

func writeJSON(w io.Writer, findings []score.Finding, opts Options) error {
	if findings == nil {
		findings = []score.Finding{}
	}
	rep := jsonReport{
		Tool:     "stealthsecret",
		Version:  opts.Version,
		Count:    len(findings),
		Findings: findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// SARIF 2.1.0 minimal schema structures (compatible with GitHub Code Scanning).
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessageText  `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func writeSARIF(w io.Writer, findings []score.Finding, opts Options) error {
	ruleSeen := make(map[string]bool)
	var sarifRules []sarifRule
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		if !ruleSeen[f.Rule] {
			ruleSeen[f.Rule] = true
			sarifRules = append(sarifRules, sarifRule{
				ID:               f.Rule,
				ShortDescription: sarifMessageText{Text: "Potential leaked secret matched by rule: " + f.Rule},
			})
		}

		msg := fmt.Sprintf("Secret candidate matched rule %q (score %d/100, redacted: %s)", f.Rule, f.Score, f.Redacted)
		if f.Commit != "" {
			msg += fmt.Sprintf(" in commit %s", f.Commit)
		}
		if f.VerifyState != "" {
			msg += fmt.Sprintf(" [verify: %s]", f.VerifyState)
		}

		line := f.Line
		if line < 1 {
			line = 1
		}
		props := map[string]any{
			"score":       f.Score,
			"severity":    f.Severity,
			"other_rules": f.OtherRules,
			"commit":      f.Commit,
			"author":      f.Author,
			"author_date": f.AuthorDate,
			"from_base64": f.FromBase64,
		}
		if f.VerifyState != "" {
			props["verify_state"] = f.VerifyState
		}

		results = append(results, sarifResult{
			RuleID:  f.Rule,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessageText{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": f.Fingerprint,
			},
			Properties: props,
		})
	}

	if sarifRules == nil {
		sarifRules = []sarifRule{}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "stealthsecret",
						Version:        opts.Version,
						InformationURI: "https://github.com/flysand-ZR-7/stealthsecret",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(sev score.Severity) string {
	switch sev {
	case score.SeverityCritical, score.SeverityHigh:
		return "error"
	case score.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
