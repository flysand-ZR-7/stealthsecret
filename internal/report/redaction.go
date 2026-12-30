// Package report handles secret redaction, .secretignore and baseline filtering,
// and formatting findings as terminal tables, JSON, or SARIF 2.1.0.
package report

import "strings"

// Redact masks a secret value by keeping only the first 4 and last 4 characters
// (`abcd...wxyz`). Values of 10 bytes or fewer (or multiline PEM headers) are
// fully masked so short secrets are never leaked.
func Redact(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	// Flatten newlines for single-line table/JSON/SARIF display.
	if strings.ContainsAny(s, "\r\n") {
		s = strings.ReplaceAll(s, "\r", "")
		firstLine, _, _ := strings.Cut(s, "\n")
		if strings.HasPrefix(firstLine, "-----BEGIN ") {
			return firstLine + " [REDACTED]"
		}
		s = strings.ReplaceAll(s, "\n", " ")
	}
	if len(s) <= 10 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + "..." + s[len(s)-4:]
}
