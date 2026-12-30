package rules

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// RawPattern mirrors the secrets-patterns-db YAML entry format:
//
//	patterns:
//	  - pattern:
//	      name: ...
//	      regex: ...
//	      confidence: high|low
type RawPattern struct {
	Name       string
	Regex      string
	Confidence string
	Line       int
}

// ParsePatternsYAML parses a secrets-patterns-db YAML document strictly without
// external dependencies, supporting single-quoted ('...'), double-quoted ("..."),
// plain scalars, and indented multiline folded continuations per YAML 1.2.
func ParsePatternsYAML(data []byte, sourceName string) ([]RawPattern, error) {
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	var out []RawPattern
	var cur *RawPattern
	inPatterns := false
	inPatternBlock := false
	fieldIndent := -1

	flush := func() error {
		if cur == nil {
			return nil
		}
		if cur.Name == "" || cur.Regex == "" || cur.Confidence == "" {
			return fmt.Errorf("%s:%d: incomplete pattern entry (name=%q, regex_len=%d, confidence=%q)",
				sourceName, cur.Line, cur.Name, len(cur.Regex), cur.Confidence)
		}
		out = append(out, *cur)
		cur = nil
		return nil
	}

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countIndent(raw)

		if !inPatterns {
			if trimmed == "patterns:" {
				inPatterns = true
				continue
			}
			return nil, fmt.Errorf("%s:%d: expected 'patterns:', got %q", sourceName, i+1, trimmed)
		}

		if strings.HasPrefix(trimmed, "- pattern:") {
			if err := flush(); err != nil {
				return nil, err
			}
			cur = &RawPattern{Line: i + 1}
			inPatternBlock = true
			fieldIndent = -1
			continue
		}

		if !inPatternBlock || cur == nil {
			return nil, fmt.Errorf("%s:%d: unexpected line outside '- pattern:' block: %q", sourceName, i+1, trimmed)
		}

		if fieldIndent < 0 {
			fieldIndent = indent
		}
		if indent != fieldIndent {
			return nil, fmt.Errorf("%s:%d: unexpected indentation %d (expected %d): %q", sourceName, i+1, indent, fieldIndent, trimmed)
		}

		key, rest, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected 'key: value', got %q", sourceName, i+1, trimmed)
		}
		key = strings.TrimSpace(key)
		rest = strings.TrimLeft(rest, " \t")

		// Collect indented continuation lines (YAML folded plain/quoted multiline scalars).
		var rawScalar string
		if rest == "" {
			var parts []string
			for i+1 < len(lines) {
				nextLine := lines[i+1]
				nextTrim := strings.TrimSpace(nextLine)
				if nextTrim == "" {
					break
				}
				if countIndent(nextLine) <= fieldIndent {
					break
				}
				i++
				parts = append(parts, nextTrim)
			}
			rawScalar = strings.Join(parts, " ")
		} else {
			// Check if a quoted scalar spans multiple lines before its closing quote.
			rawScalar = rest
			if len(rawScalar) > 0 && (rawScalar[0] == '\'' || rawScalar[0] == '"') {
				q := rawScalar[0]
				for !hasClosingQuote(rawScalar, q) && i+1 < len(lines) {
					nextLine := lines[i+1]
					if countIndent(nextLine) <= fieldIndent {
						break
					}
					i++
					rawScalar += " " + strings.TrimSpace(nextLine)
				}
			} else {
				// Plain scalar might continue on subsequent more-indented lines.
				for i+1 < len(lines) {
					nextLine := lines[i+1]
					nextTrim := strings.TrimSpace(nextLine)
					if nextTrim == "" || strings.HasPrefix(nextTrim, "#") {
						break
					}
					if countIndent(nextLine) <= fieldIndent {
						break
					}
					i++
					rawScalar += " " + nextTrim
				}
			}
		}

		val, err := parseYAMLScalar(rawScalar)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: key %q: %w", sourceName, i+1, key, err)
		}

		switch key {
		case "name":
			cur.Name = val
		case "regex":
			cur.Regex = val
		case "confidence":
			cur.Confidence = val
		default:
			// Ignore any unknown metadata keys gracefully.
		}
	}

	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseFieldsYAML parses a sensitive-fields-*.yml file (`fields: [ - ... ]`).
func ParseFieldsYAML(data []byte, sourceName string) ([]string, error) {
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	var out []string
	inFields := false
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !inFields {
			if trimmed == "fields:" {
				inFields = true
				continue
			}
			return nil, fmt.Errorf("%s:%d: expected 'fields:', got %q", sourceName, i+1, trimmed)
		}
		if !strings.HasPrefix(trimmed, "- ") && trimmed != "-" {
			return nil, fmt.Errorf("%s:%d: expected list item '- ...', got %q", sourceName, i+1, trimmed)
		}
		item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
		val, err := parseYAMLScalar(item)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", sourceName, i+1, err)
		}
		val = strings.TrimSpace(val)
		if val != "" {
			out = append(out, val)
		}
	}
	return out, nil
}

func countIndent(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

func hasClosingQuote(s string, q byte) bool {
	if len(s) < 2 {
		return false
	}
	if q == '\'' {
		// In YAML single-quoted strings, '' is an escaped quote.
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				// Closing quote found if nothing non-space/non-comment follows.
				rest := strings.TrimSpace(s[i+1:])
				return rest == "" || strings.HasPrefix(rest, "#")
			}
		}
		return false
	}
	// Double-quoted: respect backslash escapes.
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			rest := strings.TrimSpace(s[i+1:])
			return rest == "" || strings.HasPrefix(rest, "#")
		}
	}
	return false
}

func parseYAMLScalar(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if s[0] == '\'' {
		return parseSingleQuoted(s)
	}
	if s[0] == '"' {
		return parseDoubleQuoted(s)
	}
	return s, nil
}

func parseSingleQuoted(s string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		if s[i] == '\'' {
			if i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return b.String(), nil
		}
		b.WriteByte(s[i])
	}
	return "", fmt.Errorf("unterminated single-quoted YAML string: %q", s)
}

func parseDoubleQuoted(s string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			return b.String(), nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", fmt.Errorf("trailing backslash in double-quoted YAML string")
		}
		switch s[i] {
		case '0':
			b.WriteByte(0)
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 't', '\t':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'v':
			b.WriteByte('\v')
		case 'f':
			b.WriteByte('\f')
		case 'r':
			b.WriteByte('\r')
		case 'e':
			b.WriteByte(0x1b)
		case ' ':
			b.WriteByte(' ')
		case '"':
			b.WriteByte('"')
		case '/':
			b.WriteByte('/')
		case '\\':
			b.WriteByte('\\')
		case 'N':
			b.WriteRune('\u0085')
		case '_':
			b.WriteRune('\u00a0')
		case 'L':
			b.WriteRune('\u2028')
		case 'P':
			b.WriteRune('\u2029')
		case 'x':
			if i+2 >= len(s) {
				return "", fmt.Errorf("short \\x escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", fmt.Errorf("invalid \\x escape: %w", err)
			}
			b.WriteByte(byte(v))
			i += 2
		case 'u':
			if i+4 >= len(s) {
				return "", fmt.Errorf("short \\u escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
			if err != nil {
				return "", fmt.Errorf("invalid \\u escape: %w", err)
			}
			var tmp [4]byte
			n := utf8.EncodeRune(tmp[:], rune(v))
			b.Write(tmp[:n])
			i += 4
		case 'U':
			if i+8 >= len(s) {
				return "", fmt.Errorf("short \\U escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+9], 16, 32)
			if err != nil {
				return "", fmt.Errorf("invalid \\U escape: %w", err)
			}
			var tmp [4]byte
			n := utf8.EncodeRune(tmp[:], rune(v))
			b.Write(tmp[:n])
			i += 8
		default:
			// YAML 1.2 rejects unknown escapes, but keep literal fallback only if needed.
			return "", fmt.Errorf("unsupported YAML escape \\%c in %q", s[i], s)
		}
	}
	return "", fmt.Errorf("unterminated double-quoted YAML string: %q", s)
}
