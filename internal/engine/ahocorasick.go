// Package engine implements the high-throughput secret matching engine:
// a case-insensitive ASCII Aho-Corasick DFA prefilter, overlapping 64 KB / 8 KB
// chunked reader, binary file filtering, single-pass Base64 decode & rescan,
// offset deduplication, and bounded worker pool concurrency.
package engine

import "strings"

const acAlpha = 128

var lowerASCII [256]byte

func init() {
	for i := 0; i < 256; i++ {
		if i >= 'A' && i <= 'Z' {
			lowerASCII[i] = byte(i + ('a' - 'A'))
		} else {
			lowerASCII[i] = byte(i)
		}
	}
}

type acNode struct {
	next     [acAlpha]int32
	outStart int32
	outLen   int32
}

// AhoCorasick is an immutable, zero-allocation, case-insensitive ASCII DFA
// that identifies candidate rule IDs present in a byte slice in O(len(data)).
type AhoCorasick struct {
	nodes    []acNode
	outRules []int32
	numRules int
}

// BuildAhoCorasick compiles all lowercase ASCII literals into a full DFA
// (goto + failure transitions pre-merged) so scanning requires one table lookup
// per byte with no failure-link chasing. Any rule with a non-ASCII literal is
// returned in fallbackRules so the caller can mark it always-run.
func BuildAhoCorasick(numRules int, ruleLiterals [][]string) (ac *AhoCorasick, fallbackRules []int) {
	type buildNode struct {
		next [acAlpha]int32
		fail int32
		out  []int32
	}

	bnodes := make([]buildNode, 1, 2048)
	for c := 0; c < acAlpha; c++ {
		bnodes[0].next[c] = -1
	}

	newNode := func() int32 {
		id := int32(len(bnodes))
		var n buildNode
		for c := 0; c < acAlpha; c++ {
			n.next[c] = -1
		}
		bnodes = append(bnodes, n)
		return id
	}

	for ruleID, lits := range ruleLiterals {
		if len(lits) == 0 {
			fallbackRules = append(fallbackRules, ruleID)
			continue
		}
		asciiOK := true
		for _, lit := range lits {
			if len(lit) == 0 {
				asciiOK = false
				break
			}
			for i := 0; i < len(lit); i++ {
				if lit[i] >= acAlpha {
					asciiOK = false
					break
				}
			}
			if !asciiOK {
				break
			}
		}
		if !asciiOK {
			fallbackRules = append(fallbackRules, ruleID)
			continue
		}

		for _, lit := range lits {
			low := strings.ToLower(lit)
			cur := int32(0)
			for i := 0; i < len(low); i++ {
				ch := lowerASCII[low[i]]
				nxt := bnodes[cur].next[ch]
				if nxt < 0 {
					nxt = newNode()
					bnodes[cur].next[ch] = nxt
				}
				cur = nxt
			}
			bnodes[cur].out = append(bnodes[cur].out, int32(ruleID))
		}
	}

	// BFS to build failure links and complete DFA transition table.
	queue := make([]int32, 0, len(bnodes))
	for c := 0; c < acAlpha; c++ {
		nxt := bnodes[0].next[c]
		if nxt >= 0 {
			bnodes[nxt].fail = 0
			queue = append(queue, nxt)
		} else {
			bnodes[0].next[c] = 0
		}
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		f := bnodes[u].fail
		if len(bnodes[f].out) > 0 {
			bnodes[u].out = appendUniqueInt32(bnodes[u].out, bnodes[f].out)
		}
		for c := 0; c < acAlpha; c++ {
			v := bnodes[u].next[c]
			if v >= 0 {
				bnodes[v].fail = bnodes[f].next[c]
				queue = append(queue, v)
			} else {
				bnodes[u].next[c] = bnodes[f].next[c]
			}
		}
	}

	// Flatten outputs into a compact contiguous array for cache-friendly scanning.
	nodes := make([]acNode, len(bnodes))
	var outRules []int32
	for i := range bnodes {
		nodes[i].next = bnodes[i].next
		if len(bnodes[i].out) > 0 {
			nodes[i].outStart = int32(len(outRules))
			nodes[i].outLen = int32(len(bnodes[i].out))
			outRules = append(outRules, bnodes[i].out...)
		}
	}

	return &AhoCorasick{
		nodes:    nodes,
		outRules: outRules,
		numRules: numRules,
	}, fallbackRules
}

// MatchBits scans data case-insensitively and sets the bit for every candidate
// rule ID whose required literal appeared in data. hitBits must have length >=
// (numRules+63)/64 and should be cleared by the caller before reuse.
func (ac *AhoCorasick) MatchBits(data []byte, hitBits []uint64) {
	if ac == nil || len(ac.nodes) == 0 || len(data) == 0 {
		return
	}
	nodes := ac.nodes
	outRules := ac.outRules
	state := int32(0)

	for _, raw := range data {
		b := lowerASCII[raw]
		if b >= acAlpha {
			state = 0
			continue
		}
		state = nodes[state].next[b]
		n := &nodes[state]
		if n.outLen > 0 {
			end := n.outStart + n.outLen
			for j := n.outStart; j < end; j++ {
				id := outRules[j]
				hitBits[id>>6] |= 1 << (uint(id) & 63)
			}
		}
	}
}

func appendUniqueInt32(dst, src []int32) []int32 {
	if len(dst) == 0 {
		out := make([]int32, len(src))
		copy(out, src)
		return out
	}
	seen := make(map[int32]bool, len(dst)+len(src))
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range src {
		if !seen[v] {
			seen[v] = true
			dst = append(dst, v)
		}
	}
	return dst
}
