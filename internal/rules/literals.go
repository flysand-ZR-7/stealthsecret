package rules

import (
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
)

const (
	maxAltLiterals   = 12
	maxConcatProduct = 12
	minLiteralLen    = 2
)

// litInfo holds sound required-literal analysis for a regexp/syntax AST node.
//
// Invariant (soundness):
//   - If required is non-empty, EVERY string matched by this AST node MUST
//     contain at least one literal in required (matched case-insensitively).
//   - If exact is non-empty, EVERY string matched by this AST node is EQUAL
//     to one of the strings in exact (case-insensitively).
type litInfo struct {
	required []string
	exact    []string
}

// ExtractRequiredLiterals parses pattern with regexp/syntax and returns a
// sound set of lowercase required literals for case-insensitive Aho-Corasick
// prefiltering. If no safe literal set (min length >= 2) can be proven, it
// returns nil (meaning the rule must always run).
func ExtractRequiredLiterals(pattern string) []string {
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	info := analyzeAST(ast)
	if len(info.required) == 0 {
		return nil
	}
	if !isSafeLiteralSet(info.required) {
		return nil
	}
	return dedupeSorted(info.required)
}

func analyzeAST(re *syntax.Regexp) litInfo {
	if re == nil {
		return litInfo{}
	}
	switch re.Op {
	case syntax.OpLiteral:
		s := strings.ToLower(string(re.Rune))
		if s == "" {
			return litInfo{exact: []string{""}}
		}
		return litInfo{required: []string{s}, exact: []string{s}}

	case syntax.OpCharClass:
		chars := foldCharClass(re.Rune, 6)
		if len(chars) == 0 {
			return litInfo{}
		}
		return litInfo{required: chars, exact: chars}

	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return analyzeAST(re.Sub[0])
		}
		return litInfo{}

	case syntax.OpEmptyMatch:
		return litInfo{exact: []string{""}}

	case syntax.OpQuest:
		if len(re.Sub) != 1 {
			return litInfo{}
		}
		sub := analyzeAST(re.Sub[0])
		if len(sub.exact) > 0 && len(sub.exact)+1 <= maxConcatProduct {
			ex := append([]string{""}, sub.exact...)
			return litInfo{exact: dedupeSorted(ex)}
		}
		return litInfo{}

	case syntax.OpStar:
		return litInfo{}

	case syntax.OpPlus:
		if len(re.Sub) != 1 {
			return litInfo{}
		}
		sub := analyzeAST(re.Sub[0])
		return litInfo{required: sub.required}

	case syntax.OpRepeat:
		if len(re.Sub) != 1 || re.Min <= 0 {
			if len(re.Sub) == 1 && re.Min == 0 && re.Max == 1 {
				sub := analyzeAST(re.Sub[0])
				if len(sub.exact) > 0 && len(sub.exact)+1 <= maxConcatProduct {
					ex := append([]string{""}, sub.exact...)
					return litInfo{exact: dedupeSorted(ex)}
				}
			}
			return litInfo{}
		}
		sub := analyzeAST(re.Sub[0])
		if len(sub.exact) == 1 && re.Min <= 8 && len(sub.exact[0]) > 0 {
			rep := strings.Repeat(sub.exact[0], re.Min)
			if re.Min == re.Max {
				return litInfo{required: []string{rep}, exact: []string{rep}}
			}
			return litInfo{required: []string{rep}}
		}
		return litInfo{required: sub.required}

	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return litInfo{}
		}
		var reqUnion []string
		var exactUnion []string
		allReq := true
		allExact := true
		for _, sub := range re.Sub {
			si := analyzeAST(sub)
			if len(si.required) == 0 {
				allReq = false
			} else if allReq {
				reqUnion = append(reqUnion, si.required...)
				if len(reqUnion) > maxAltLiterals*2 {
					allReq = false
				}
			}
			if len(si.exact) == 0 {
				allExact = false
			} else if allExact {
				exactUnion = append(exactUnion, si.exact...)
				if len(exactUnion) > maxConcatProduct*2 {
					allExact = false
				}
			}
		}
		var out litInfo
		if allReq {
			reqUnion = dedupeSorted(reqUnion)
			if len(reqUnion) > 0 && len(reqUnion) <= maxAltLiterals {
				out.required = reqUnion
			}
		}
		if allExact {
			exactUnion = dedupeSorted(exactUnion)
			if len(exactUnion) > 0 && len(exactUnion) <= maxConcatProduct {
				out.exact = exactUnion
			}
		}
		return out

	case syntax.OpConcat:
		var candidates [][]string
		curExact := []string{""}
		wholeExact := true

		flushExact := func() {
			if len(curExact) > 0 && !(len(curExact) == 1 && curExact[0] == "") {
				if !containsEmpty(curExact) {
					candidates = append(candidates, dedupeSorted(curExact))
				}
			}
			curExact = []string{""}
		}

		for _, sub := range re.Sub {
			// Zero-width assertions break contiguous exact strings without adding chars.
			if isZeroWidthOp(sub.Op) {
				flushExact()
				wholeExact = false
				continue
			}

			si := analyzeAST(sub)
			if len(si.required) > 0 {
				candidates = append(candidates, si.required)
			}

			if len(si.exact) > 0 && len(curExact)*len(si.exact) <= maxConcatProduct {
				curExact = crossConcat(curExact, si.exact)
			} else {
				flushExact()
				wholeExact = false
				// If sub itself starts a fresh exact run, seed curExact with it.
				if len(si.exact) > 0 && len(si.exact) <= maxConcatProduct {
					curExact = append([]string(nil), si.exact...)
				}
			}
		}

		var outExact []string
		if wholeExact && len(curExact) > 0 && !containsEmpty(curExact) {
			outExact = dedupeSorted(curExact)
		}
		flushExact()

		best := pickBestLiteralSet(candidates)
		return litInfo{required: best, exact: outExact}

	default:
		return litInfo{}
	}
}

func isZeroWidthOp(op syntax.Op) bool {
	switch op {
	case syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	default:
		return false
	}
}

// foldCharClass returns up to limit distinct lowercase ASCII strings matched by
// a syntax.OpCharClass rune pair slice [lo0, hi0, lo1, hi1, ...].
func foldCharClass(pairs []rune, limit int) []string {
	seen := make(map[rune]bool)
	var out []string
	for i := 0; i+1 < len(pairs); i += 2 {
		lo, hi := pairs[i], pairs[i+1]
		if hi-lo > int32(limit*3) {
			return nil
		}
		for r := lo; r <= hi; r++ {
			if r > 0x7F {
				return nil
			}
			lr := unicode.ToLower(r)
			if !seen[lr] {
				seen[lr] = true
				out = append(out, string(lr))
				if len(out) > limit {
					return nil
				}
			}
		}
	}
	return out
}

func crossConcat(a, b []string) []string {
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return dedupeSorted(out)
}

func containsEmpty(ss []string) bool {
	for _, s := range ss {
		if s == "" {
			return true
		}
	}
	return false
}

func isSafeLiteralSet(ss []string) bool {
	if len(ss) == 0 || len(ss) > maxAltLiterals {
		return false
	}
	for _, s := range ss {
		if len(s) < minLiteralLen {
			return false
		}
		// Require at least one printable non-space byte and avoid overly generic
		// pure-whitespace literals.
		if strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

func pickBestLiteralSet(candidates [][]string) []string {
	var best []string
	bestScore := -1
	for _, c := range candidates {
		c = dedupeSorted(c)
		if !isSafeLiteralSet(c) {
			continue
		}
		sc := scoreLiteralSet(c)
		if sc > bestScore {
			bestScore = sc
			best = c
		}
	}
	return best
}

func scoreLiteralSet(ss []string) int {
	minL := len(ss[0])
	hasAlpha := true
	for _, s := range ss {
		if len(s) < minL {
			minL = len(s)
		}
		if !hasAlphaOrUnderscore(s) {
			hasAlpha = false
		}
	}
	score := minL*12 - len(ss)*2
	if hasAlpha {
		score += 10
	}
	return score
}

func hasAlphaOrUnderscore(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			return true
		}
	}
	return false
}

func dedupeSorted(ss []string) []string {
	if len(ss) <= 1 {
		return ss
	}
	cp := append([]string(nil), ss...)
	sort.Strings(cp)
	out := cp[:0]
	for _, s := range cp {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
