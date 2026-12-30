package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"regexp"
	"runtime"
	"sort"
	"sync"
	"unicode/utf8"

	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
)

const (
	// DefaultChunkSize is the overlapping read window (64 KB).
	DefaultChunkSize = 64 * 1024
	// DefaultOverlapSize ensures multiline keys and boundary tokens survive chunk splits (8 KB).
	DefaultOverlapSize = 8 * 1024
	// MaxBase64CandidatesPerChunk bounds base64 decode overhead on minified blobs.
	MaxBase64CandidatesPerChunk = 128
)

var base64CandidateRe = regexp.MustCompile(`(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})`)

// Target describes a single scannable unit (file, git diff hunk, JS URL, Burp item).
type Target struct {
	Path       string
	Commit     string
	Author     string
	AuthorDate string
	Data       []byte
	Reader     io.Reader // optional streaming source (used if Data == nil)
}

// RawMatch represents a pre-scoring match produced by the matching engine.
type RawMatch struct {
	RuleID      int
	RuleName    string
	RuleSource  rules.RuleSource
	Confidence  string
	IsPII       bool
	File        string
	Line        int
	StartOffset int64
	EndOffset   int64
	FullMatch   string
	SecretValue string
	LineText    string
	Context     string
	Commit      string
	Author      string
	AuthorDate  string
	FromBase64  bool
}

// Config configures the scanning engine.
type Config struct {
	Workers         int
	ChunkSize       int
	OverlapSize     int
	IncludeBinaries bool
	DecodeBase64    bool
	DisableAC       bool // diagnostic toggle for testing AC parity vs brute force
}

// Engine holds immutable compiled rules and the Aho-Corasick prefilter DFA.
type Engine struct {
	rs         *rules.RuleSet
	ac         *AhoCorasick
	alwaysRun  []int
	cfg        Config
	bitWords   int
	maskPool   sync.Pool
	chunkPool  sync.Pool
}

// New builds a concurrent Engine from a compiled RuleSet.
func New(rs *rules.RuleSet, cfg Config) *Engine {
	if cfg.Workers <= 0 {
		cfg.Workers = runtime.NumCPU()
		if cfg.Workers < 1 {
			cfg.Workers = 1
		}
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = DefaultChunkSize
	}
	if cfg.OverlapSize <= 0 || cfg.OverlapSize >= cfg.ChunkSize {
		cfg.OverlapSize = DefaultOverlapSize
		if cfg.OverlapSize >= cfg.ChunkSize {
			cfg.OverlapSize = cfg.ChunkSize / 4
		}
	}

	numRules := len(rs.Rules)
	lits := make([][]string, numRules)
	alwaysMap := make(map[int]bool)
	for i, r := range rs.Rules {
		if r.AlwaysRun || len(r.Literals) == 0 {
			alwaysMap[i] = true
			continue
		}
		lits[i] = r.Literals
	}

	ac, fallbacks := BuildAhoCorasick(numRules, lits)
	for _, id := range fallbacks {
		alwaysMap[id] = true
	}

	alwaysRun := make([]int, 0, len(alwaysMap))
	for id := range alwaysMap {
		alwaysRun = append(alwaysRun, id)
	}
	sort.Ints(alwaysRun)

	bitWords := (numRules + 63) / 64
	if bitWords < 1 {
		bitWords = 1
	}

	e := &Engine{
		rs:        rs,
		ac:        ac,
		alwaysRun: alwaysRun,
		cfg:       cfg,
		bitWords:  bitWords,
	}
	e.maskPool.New = func() any {
		return make([]uint64, bitWords)
	}
	e.chunkPool.New = func() any {
		return make([]byte, cfg.ChunkSize)
	}
	return e
}

// AlwaysRunCount reports how many rules run on every chunk without AC prefiltering.
func (e *Engine) AlwaysRunCount() int {
	return len(e.alwaysRun)
}

// ScanBytes scans an in-memory byte slice using the same overlapping chunking,
// binary skipping, base64 rescanning, and offset deduplication as ScanReader.
func (e *Engine) ScanBytes(ctx context.Context, t Target, data []byte) ([]RawMatch, error) {
	if len(data) == 0 {
		return nil, nil
	}
	return e.ScanReader(ctx, t, bytes.NewReader(data))
}

type dedupeKey struct {
	ruleID int
	start  int64
	end    int64
	b64    bool
}

// ScanReader streams r in overlapping chunks (default 64 KB with 8 KB overlap)
// so multiline PEM keys and chunk-edge secrets are never split or lost.
func (e *Engine) ScanReader(ctx context.Context, t Target, r io.Reader) ([]RawMatch, error) {
	buf := e.chunkPool.Get().([]byte)
	defer e.chunkPool.Put(buf)

	step := e.cfg.ChunkSize - e.cfg.OverlapSize
	var (
		matches     []RawMatch
		seen        = make(map[dedupeKey]bool)
		carryLen    = 0
		chunkOffset = int64(0)
		baseLine    = 1 // 1-based line number at chunkOffset
		firstChunk  = true
	)

	for {
		if err := ctx.Err(); err != nil {
			return matches, err
		}

		n, readErr := io.ReadFull(r, buf[carryLen:])
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return matches, readErr
		}
		totalLen := carryLen + n
		if totalLen == 0 {
			break
		}

		chunk := buf[:totalLen]

		if firstChunk {
			firstChunk = false
			if !e.cfg.IncludeBinaries && IsBinary(chunk) {
				return nil, nil
			}
		}

		chunkMatches := e.scanChunk(ctx, t, chunk, chunkOffset, baseLine, false)
		for _, m := range chunkMatches {
			k := dedupeKey{ruleID: m.RuleID, start: m.StartOffset, end: m.EndOffset, b64: m.FromBase64}
			if !seen[k] {
				seen[k] = true
				matches = append(matches, m)
			}
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}

		// Advance window by step bytes, keeping OverlapSize bytes at the front.
		advance := totalLen - e.cfg.OverlapSize
		if advance < 1 {
			advance = step
		}
		if advance > totalLen {
			advance = totalLen
		}
		baseLine += bytes.Count(chunk[:advance], []byte{'\n'})
		chunkOffset += int64(advance)
		carryLen = totalLen - advance
		copy(buf[:carryLen], chunk[advance:totalLen])
	}

	return matches, nil
}

// ScanTargets scans all targets emitted on targets using a bounded worker pool
// sized to cfg.Workers (default runtime.NumCPU()), respecting context cancellation.
func (e *Engine) ScanTargets(ctx context.Context, targets <-chan Target) ([]RawMatch, error) {
	workers := e.cfg.Workers
	workCh := make(chan Target, workers*4)

	var (
		mu       sync.Mutex
		all      []RawMatch
		firstErr error
		wg       sync.WaitGroup
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range workCh {
				if ctx.Err() != nil {
					continue
				}
				var (
					ms  []RawMatch
					err error
				)
				if t.Data != nil {
					ms, err = e.ScanBytes(ctx, t, t.Data)
				} else if t.Reader != nil {
					ms, err = e.ScanReader(ctx, t, t.Reader)
				}
				if err != nil && ctx.Err() == nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
				if len(ms) > 0 {
					mu.Lock()
					all = append(all, ms...)
					mu.Unlock()
				}
			}
		}()
	}

feedLoop:
	for {
		select {
		case <-ctx.Done():
			break feedLoop
		case t, ok := <-targets:
			if !ok {
				break feedLoop
			}
			select {
			case workCh <- t:
			case <-ctx.Done():
				break feedLoop
			}
		}
	}
	close(workCh)
	wg.Wait()

	if ctx.Err() != nil {
		return all, ctx.Err()
	}
	return all, firstErr
}

func (e *Engine) scanChunk(ctx context.Context, t Target, chunk []byte, chunkOffset int64, baseLine int, fromBase64 bool) []RawMatch {
	if len(chunk) == 0 || ctx.Err() != nil {
		return nil
	}

	var out []RawMatch

	if e.cfg.DisableAC {
		for id := range e.rs.Rules {
			out = e.runRule(t, chunk, chunkOffset, baseLine, fromBase64, id, out)
		}
	} else {
		hitBits := e.maskPool.Get().([]uint64)
		clear(hitBits)
		defer e.maskPool.Put(hitBits)

		e.ac.MatchBits(chunk, hitBits)
		for _, id := range e.alwaysRun {
			hitBits[id>>6] |= 1 << (uint(id) & 63)
		}

		for wordIdx, word := range hitBits {
			for word != 0 {
				bit := trailingZeros64(word)
				ruleID := wordIdx*64 + bit
				word &= word - 1
				if ruleID < len(e.rs.Rules) {
					out = e.runRule(t, chunk, chunkOffset, baseLine, fromBase64, ruleID, out)
				}
			}
		}
	}

	// Single-pass Base64 decode & rescan (never recurse on already-decoded data).
	if e.cfg.DecodeBase64 && !fromBase64 {
		out = e.scanBase64Once(ctx, t, chunk, chunkOffset, baseLine, out)
	}

	return out
}

func (e *Engine) runRule(t Target, chunk []byte, chunkOffset int64, baseLine int, fromBase64 bool, ruleID int, out []RawMatch) []RawMatch {
	r := &e.rs.Rules[ruleID]
	locs := r.Compiled.FindAllSubmatchIndex(chunk, -1)
	if len(locs) == 0 {
		return out
	}

	for _, loc := range locs {
		s, end := loc[0], loc[1]
		if s < 0 || end <= s {
			continue
		}
		if r.Boundary != nil && !r.Boundary(chunk, s, end) {
			continue
		}

		full := string(chunk[s:end])
		secretVal := extractPrimaryCapture(chunk, loc)
		lineNum := baseLine
		if !fromBase64 {
			lineNum = baseLine + bytes.Count(chunk[:s], []byte{'\n'})
		}
		lineText := extractLine(chunk, s, end)
		ctxText := extractContextWindow(chunk, s, end, 96)

		out = append(out, RawMatch{
			RuleID:      r.ID,
			RuleName:    r.Name,
			RuleSource:  r.Source,
			Confidence:  r.Confidence,
			IsPII:       r.IsPII,
			File:        t.Path,
			Line:        lineNum,
			StartOffset: chunkOffset + int64(s),
			EndOffset:   chunkOffset + int64(end),
			FullMatch:   full,
			SecretValue: secretVal,
			LineText:    lineText,
			Context:     ctxText,
			Commit:      t.Commit,
			Author:      t.Author,
			AuthorDate:  t.AuthorDate,
			FromBase64:  fromBase64,
		})
	}
	return out
}

// extractPrimaryCapture picks capture group 1 when the rule matched a leading
// context prefix (e.g. `(?:twilio).{0,40}\b([a-z0-9]{32})\b`), while preserving
// the full token when group 1 is only a prefix alternation like `(AKIA|ASIA)[A-Z0-9]{16}`.
func extractPrimaryCapture(chunk []byte, loc []int) string {
	fullStart, fullEnd := loc[0], loc[1]
	if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
		g1Start, g1End := loc[2], loc[3]
		if g1Start > fullStart && (g1End-g1Start) >= 6 {
			return string(chunk[g1Start:g1End])
		}
	}
	return string(chunk[fullStart:fullEnd])
}

func (e *Engine) scanBase64Once(ctx context.Context, t Target, chunk []byte, chunkOffset int64, baseLine int, out []RawMatch) []RawMatch {
	locs := base64CandidateRe.FindAllIndex(chunk, MaxBase64CandidatesPerChunk)
	for _, loc := range locs {
		if ctx.Err() != nil {
			break
		}
		cand := chunk[loc[0]:loc[1]]
		if len(cand) > 4096 {
			continue
		}
		// Skip tokens already looking like plain hex or pure lowercase identifiers.
		if isLikelyHexOrPlainWord(cand) {
			continue
		}
		decoded, ok := decodeBase64Flexible(cand)
		if !ok || len(decoded) < 12 || !isMostlyPrintableUTF8(decoded) {
			continue
		}
		lineNum := baseLine + bytes.Count(chunk[:loc[0]], []byte{'\n'})
		inner := e.scanChunk(ctx, t, decoded, chunkOffset+int64(loc[0]), lineNum, true)
		for i := range inner {
			// Anchor offset to the parent base64 span for stable deduplication.
			inner[i].StartOffset = chunkOffset + int64(loc[0])
			inner[i].EndOffset = chunkOffset + int64(loc[1])
			inner[i].Line = lineNum
		}
		out = append(out, inner...)
	}
	return out
}

func decodeBase64Flexible(b []byte) ([]byte, bool) {
	if bytes.ContainsAny(b, "-_") {
		if d, err := base64.RawURLEncoding.DecodeString(string(bytes.TrimRight(b, "="))); err == nil {
			return d, true
		}
		return nil, false
	}
	if len(b)%4 == 0 {
		if d, err := base64.StdEncoding.DecodeString(string(b)); err == nil {
			return d, true
		}
	}
	if d, err := base64.RawStdEncoding.DecodeString(string(bytes.TrimRight(b, "="))); err == nil {
		return d, true
	}
	return nil, false
}

func isLikelyHexOrPlainWord(b []byte) bool {
	hasUpper, hasLower, hasDigit, hasSym := false, false, false, false
	allHex := true
	for _, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if c > 'F' {
				allHex = false
			}
		case c >= 'a' && c <= 'z':
			hasLower = true
			if c > 'f' {
				allHex = false
			}
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSym = true
			allHex = false
		}
	}
	if allHex {
		return true
	}
	// Pure single-case word without digits or symbols is almost always an identifier.
	if !hasDigit && !hasSym && !(hasUpper && hasLower) {
		return true
	}
	return false
}

func isMostlyPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return bad*10 <= len(b)
}

// IsBinary reports whether sample appears to be binary (contains NUL byte or
// >30% non-text control bytes in the first 8 KB).
func IsBinary(sample []byte) bool {
	n := len(sample)
	if n == 0 {
		return false
	}
	if n > 8192 {
		n = 8192
	}
	nonText := 0
	for i := 0; i < n; i++ {
		c := sample[i]
		if c == 0 {
			return true
		}
		if c < 0x09 || (c > 0x0D && c < 0x20) || c == 0x7F {
			nonText++
		}
	}
	return nonText*10 > n*3
}

func extractLine(buf []byte, s, e int) string {
	ls := bytes.LastIndexByte(buf[:s], '\n')
	if ls < 0 {
		ls = 0
	} else {
		ls++
	}
	le := bytes.IndexByte(buf[e:], '\n')
	if le < 0 {
		le = len(buf)
	} else {
		le += e
	}
	// Cap very long minified lines around the match.
	if le-ls > 400 {
		start := s - 160
		if start < ls {
			start = ls
		}
		end := e + 160
		if end > le {
			end = le
		}
		return string(buf[start:end])
	}
	return string(buf[ls:le])
}

func extractContextWindow(buf []byte, s, e, radius int) string {
	start := s - radius
	if start < 0 {
		start = 0
	}
	end := e + radius
	if end > len(buf) {
		end = len(buf)
	}
	return string(buf[start:end])
}

func trailingZeros64(x uint64) int {
	if x == 0 {
		return 64
	}
	n := 0
	if x&0xFFFFFFFF == 0 {
		n += 32
		x >>= 32
	}
	if x&0xFFFF == 0 {
		n += 16
		x >>= 16
	}
	if x&0xFF == 0 {
		n += 8
		x >>= 8
	}
	if x&0xF == 0 {
		n += 4
		x >>= 4
	}
	if x&0x3 == 0 {
		n += 2
		x >>= 2
	}
	if x&0x1 == 0 {
		n++
	}
	return n
}
