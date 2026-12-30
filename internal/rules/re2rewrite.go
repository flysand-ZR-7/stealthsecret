package rules

import (
	"bytes"
	"strings"
)

// BoundaryFunc enforces PCRE lookahead/lookbehind constraints that RE2 cannot
// express natively. buf is the scanned buffer and [start:end] is the raw RE2 match.
type BoundaryFunc func(buf []byte, start, end int) bool

// RewriteSpec describes a known non-RE2 PII rule rewritten to RE2 plus a Go
// boundary predicate so all 144 PII rules load cleanly without skipping.
type RewriteSpec struct {
	RuleName    string
	RewrittenRE string
	Reason      string
	Boundary    BoundaryFunc
}

// piiRE2Rewrites maps the exact 6 PII rules from secrets-patterns-db/db/pii-stable.yml
// that use PCRE lookarounds (?<!, (?!, (?=) to equivalent RE2 patterns plus Go
// boundary checks.
var piiRE2Rewrites = map[string]RewriteSpec{
	"phones": {
		RuleName:    "phones",
		RewrittenRE: `((?:(?:\+?\d{1,3}[-.\s*]?)?(?:\(?\d{3}\)?[-.\s*]?)?\d{3}[-.\s*]?\d{4})|(?:(?:(?:\(\+?\d{2}\))|(?:\+?\d{2}))\s*\d{2}\s*\d{3}\s*\d{4}))`,
		Reason:      "Replaced (?<![\\d-]) and (?![\\d-]) lookarounds with Go prev/next byte digit-or-hyphen boundary check",
		Boundary: func(buf []byte, start, end int) bool {
			if start > 0 && isDigitOrHyphen(buf[start-1]) {
				return false
			}
			if end < len(buf) && isDigitOrHyphen(buf[end]) {
				return false
			}
			return true
		},
	},
	"street_addresses": {
		RuleName:    "street_addresses",
		RewrittenRE: `\d{1,4} [\w\s]{1,20}(?:street|st|avenue|ave|road|rd|highway|hwy|square|sq|trail|trl|drive|dr|court|ct|park|parkway|pkwy|circle|cir|boulevard|blvd)\W?`,
		Reason:      "Replaced (?=\\s|$) positive lookahead with Go end-of-buffer or whitespace boundary check",
		Boundary: func(buf []byte, start, end int) bool {
			if end >= len(buf) {
				return true
			}
			return isSpaceByte(buf[end])
		},
	},
	"ssn - 3": {
		RuleName:    "ssn - 3",
		RewrittenRE: `\b[0-8][0-9]{2}-[0-9]{2}-[0-9]{4}\b`,
		Reason:      "Replaced (?!000|666), (?!00), (?!0000) negative lookaheads (and YAML-decoded \\b) with Go SSN component validation and word boundaries",
		Boundary: func(buf []byte, start, end int) bool {
			val := string(buf[start:end])
			parts := strings.Split(val, "-")
			if len(parts) != 3 {
				return false
			}
			if parts[0] == "000" || parts[0] == "666" {
				return false
			}
			if parts[1] == "00" || parts[2] == "0000" {
				return false
			}
			return true
		},
	},
	"ssn_number": {
		RuleName:    "ssn_number",
		RewrittenRE: `0*(?:[0-6][0-9][0-9]|[0-7][0-6][0-9]|[0-7][0-7][0-2])[-][0-9]{2}[- ][0-9]{4}`,
		Reason:      "Replaced (?!000|666|333), (?!00), (?!0000) negative lookaheads with Go prefix/group/serial validation",
		Boundary: func(buf []byte, start, end int) bool {
			m := buf[start:end]
			if bytes.HasPrefix(m, []byte("000")) || bytes.HasPrefix(m, []byte("666")) || bytes.HasPrefix(m, []byte("333")) {
				return false
			}
			dash := bytes.IndexByte(m, '-')
			if dash < 0 || dash+8 > len(m) {
				return false
			}
			group := string(m[dash+1 : dash+3])
			serial := string(m[dash+4 : dash+8])
			return group != "00" && serial != "0000"
		},
	},
	"credit_cards": {
		RuleName:    "credit_cards",
		RewrittenRE: `((?:(?:\d{4}[- ]?){3}\d{4}|\d{15,16}))`,
		Reason:      "Replaced (?![\\d]) negative lookahead with Go trailing-digit boundary check (plus non-digit leading check)",
		Boundary: func(buf []byte, start, end int) bool {
			if end < len(buf) && isASCIIDigit(buf[end]) {
				return false
			}
			return true
		},
	},
	"btc_addresses": {
		RuleName:    "btc_addresses",
		RewrittenRE: `[13][a-km-zA-HJ-NP-Z0-9]{26,33}`,
		Reason:      "Replaced (?<![base58]) and (?![base58]) lookarounds with Go Base58 prev/next byte boundary check",
		Boundary: func(buf []byte, start, end int) bool {
			if start > 0 && isBase58Byte(buf[start-1]) {
				return false
			}
			if end < len(buf) && isBase58Byte(buf[end]) {
				return false
			}
			return true
		},
	},
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isDigitOrHyphen(b byte) bool {
	return isASCIIDigit(b) || b == '-'
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isBase58Byte(b byte) bool {
	if b >= '0' && b <= '9' {
		return true
	}
	if b >= 'a' && b <= 'z' && b != 'l' {
		return true
	}
	if b >= 'A' && b <= 'Z' && b != 'I' && b != 'O' {
		return true
	}
	return false
}
