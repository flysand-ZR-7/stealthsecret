package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/flysand-ZR-7/stealthsecret/internal/score"
)

// IgnoreRules holds path patterns, rule names, and fingerprints parsed from .secretignore.
type IgnoreRules struct {
	pathGlobs    []string
	dirPrefixes  []string
	rules        map[string]bool
	fingerprints map[string]bool
}

// LoadSecretIgnore parses a .secretignore file. Missing files return an empty
// IgnoreRules with nil error.
func LoadSecretIgnore(path string) (*IgnoreRules, error) {
	ir := &IgnoreRules{
		rules:        make(map[string]bool),
		fingerprints: make(map[string]bool),
	}
	if strings.TrimSpace(path) == "" {
		return ir, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ir, nil
		}
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		switch {
		case strings.HasPrefix(low, "rule:"):
			ir.rules[strings.ToLower(strings.TrimSpace(line[5:]))] = true
		case strings.HasPrefix(low, "fingerprint:"):
			ir.fingerprints[strings.ToLower(strings.TrimSpace(line[12:]))] = true
		case strings.HasPrefix(low, "fp:"):
			ir.fingerprints[strings.ToLower(strings.TrimSpace(line[3:]))] = true
		case strings.HasSuffix(line, "/"):
			ir.dirPrefixes = append(ir.dirPrefixes, filepath.ToSlash(strings.TrimPrefix(line, "./")))
		default:
			ir.pathGlobs = append(ir.pathGlobs, filepath.ToSlash(strings.TrimPrefix(line, "./")))
		}
	}
	return ir, sc.Err()
}

// MatchPath reports whether a relative file path should be skipped during scanning.
func (ir *IgnoreRules) MatchPath(relPath string) bool {
	if ir == nil {
		return false
	}
	p := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	for _, dp := range ir.dirPrefixes {
		if strings.HasPrefix(p, dp) || strings.Contains("/"+p, "/"+dp) {
			return true
		}
	}
	base := filepath.Base(p)
	for _, g := range ir.pathGlobs {
		if g == p || g == base {
			return true
		}
		if ok, _ := filepath.Match(g, p); ok {
			return true
		}
		if ok, _ := filepath.Match(g, base); ok {
			return true
		}
		if strings.HasPrefix(g, "**/") {
			sub := strings.TrimPrefix(g, "**/")
			if ok, _ := filepath.Match(sub, base); ok {
				return true
			}
			if strings.HasSuffix(p, "/"+sub) || p == sub {
				return true
			}
		}
	}
	return false
}

// MatchFinding reports whether a finding is ignored by path, rule, or fingerprint.
func (ir *IgnoreRules) MatchFinding(f score.Finding) bool {
	if ir == nil {
		return false
	}
	if ir.MatchPath(f.File) {
		return true
	}
	if ir.rules[strings.ToLower(f.Rule)] {
		return true
	}
	if ir.fingerprints[strings.ToLower(f.Fingerprint)] {
		return true
	}
	return false
}

// BaselineEntry records a known accepted finding fingerprint (never raw secrets).
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	File        string `json:"file"`
	Line        int    `json:"line"`
}

// Baseline is a JSON file of accepted findings to suppress on future runs.
type Baseline struct {
	Version int             `json:"version"`
	Entries []BaselineEntry `json:"entries"`
	byFP    map[string]bool
}

// LoadBaseline loads a baseline JSON file from disk.
func LoadBaseline(path string) (*Baseline, error) {
	b := &Baseline{Version: 1, byFP: make(map[string]bool)}
	if strings.TrimSpace(path) == "" {
		return b, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	b.byFP = make(map[string]bool, len(b.Entries))
	for _, e := range b.Entries {
		b.byFP[strings.ToLower(e.Fingerprint)] = true
	}
	return b, nil
}

// Contains reports whether a finding's fingerprint is present in the baseline.
func (b *Baseline) Contains(fp string) bool {
	if b == nil || len(b.byFP) == 0 {
		return false
	}
	return b.byFP[strings.ToLower(fp)]
}

// SaveBaseline writes current findings (fingerprints + metadata only, never raw secrets)
// to a JSON baseline file with 0600 permissions.
func SaveBaseline(path string, findings []score.Finding) error {
	b := Baseline{
		Version: 1,
		Entries: make([]BaselineEntry, 0, len(findings)),
	}
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		b.Entries = append(b.Entries, BaselineEntry{
			Fingerprint: f.Fingerprint,
			Rule:        f.Rule,
			File:        f.File,
			Line:        f.Line,
		})
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}
