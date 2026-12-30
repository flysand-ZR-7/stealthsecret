package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
)

func synth(parts ...string) string {
	return strings.Join(parts, "")
}

func TestACPrefilterParityWithBruteForce(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{IncludePII: false})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	// Build realistic synthetic sample containing diverse secrets at runtime.
	sample := strings.Join([]string{
		"const awsKey = \"" + synth("AK", "IA", "7X9Q2M4K8P3R5T6V7W8Z") + "\";",
		"const gh = \"" + synth("gh", "p_", "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW2xY4zA6") + "\";",
		"const ant = \"" + synth("sk-ant-", "api03-", strings.Repeat("Ab9Cd8Ef7G", 8)) + "\";",
		"const sg = \"" + synth("SG.", "AbCdEfGhIjKlMnOpQrStUv", ".", "1234567890aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456") + "\";",
		"const normalCode = \"hello world nothing secret here\";",
	}, "\n")

	engAC := New(rs, Config{Workers: 2, DecodeBase64: false, DisableAC: false})
	engBrute := New(rs, Config{Workers: 2, DecodeBase64: false, DisableAC: true})

	gotAC, err := engAC.ScanBytes(context.Background(), Target{Path: "app.js"}, []byte(sample))
	if err != nil {
		t.Fatalf("ScanBytes(AC): %v", err)
	}
	gotBrute, err := engBrute.ScanBytes(context.Background(), Target{Path: "app.js"}, []byte(sample))
	if err != nil {
		t.Fatalf("ScanBytes(Brute): %v", err)
	}

	// Every match found by brute force MUST be found by the AC-prefiltered engine (zero false negatives).
	acSet := make(map[string]bool, len(gotAC))
	for _, m := range gotAC {
		acSet[m.RuleName+"@"+m.FullMatch] = true
	}
	for _, m := range gotBrute {
		key := m.RuleName + "@" + m.FullMatch
		if !acSet[key] {
			t.Errorf("Aho-Corasick prefilter MISSED match found by brute force: rule=%q match=%q", m.RuleName, m.FullMatch)
		}
	}
	if len(gotAC) != len(gotBrute) {
		t.Errorf("AC matches=%d != brute matches=%d", len(gotAC), len(gotBrute))
	}
}

func TestOverlappingChunkBoundaryAndMultilineKey(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	// Place a synthetic token and a multiline PEM key straddling the 64 KB chunk boundary.
	var buf bytes.Buffer
	pad := bytes.Repeat([]byte("// padding line for chunk boundary test 0123456789\n"), 1280) // ~65 KB
	buf.Write(pad[:DefaultChunkSize-12])
	tok := synth("gh", "p_", "Zx9Cv8Bn7Mm6Lk5Jh4Gf3Ds2Ap1Oq0Wr9Et8")
	buf.WriteString(tok)
	buf.WriteString("\n")
	buf.WriteString(synth("-----BEGIN ", "RSA PRIVATE KEY-----\n"))
	buf.WriteString("MIIEpAIBAAKCAQEAv7FakeKeyMaterialForBoundaryTestOnly00000000000\n")
	buf.WriteString(synth("-----END ", "RSA PRIVATE KEY-----\n"))

	eng := New(rs, Config{Workers: 2, ChunkSize: DefaultChunkSize, OverlapSize: DefaultOverlapSize})
	ms, err := eng.ScanBytes(context.Background(), Target{Path: "boundary.pem"}, buf.Bytes())
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}

	var sawGH, sawPEM int
	for _, m := range ms {
		if m.RuleName == "github_token" && m.FullMatch == tok {
			sawGH++
		}
		if m.RuleName == "Privatekey" {
			sawPEM++
		}
	}
	if sawGH != 1 {
		t.Errorf("expected exactly 1 deduplicated github_token across chunk boundary, got %d", sawGH)
	}
	if sawPEM != 1 {
		t.Errorf("expected exactly 1 deduplicated multiline Privatekey across chunk boundary, got %d", sawPEM)
	}
}

func TestBinarySkipAndIncludeFlag(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	payload := append([]byte{0x7f, 'E', 'L', 'F', 0x00, 0x01, 0x02}, []byte(synth("AK", "IA", "8Z7Y6X5W4V3U2T1S9R8Q"))...)

	engSkip := New(rs, Config{Workers: 1, IncludeBinaries: false})
	ms, err := engSkip.ScanBytes(context.Background(), Target{Path: "bin.elf"}, payload)
	if err != nil || len(ms) != 0 {
		t.Fatalf("expected binary skipped, got len=%d err=%v", len(ms), err)
	}

	engInc := New(rs, Config{Workers: 1, IncludeBinaries: true})
	ms, err = engInc.ScanBytes(context.Background(), Target{Path: "bin.elf"}, payload)
	if err != nil || len(ms) == 0 {
		t.Fatalf("expected binary scanned with IncludeBinaries=true, got len=%d err=%v", len(ms), err)
	}
}

func TestBase64SinglePassDecodeAndRescan(t *testing.T) {
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	rawSecret := synth("gh", "p_", "Qw9Er8Ty7Ui6Op5As4Df3Gh2Jk1Lz0Xc9Vb8")
	encoded := base64.StdEncoding.EncodeToString([]byte("token=" + rawSecret))
	src := "const cfg = \"" + encoded + "\";"

	eng := New(rs, Config{Workers: 1, DecodeBase64: true})
	ms, err := eng.ScanBytes(context.Background(), Target{Path: "encoded.js"}, []byte(src))
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	found := false
	for _, m := range ms {
		if m.FromBase64 && m.RuleName == "github_token" && m.SecretValue == rawSecret {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected base64-decoded github_token match, got %d matches", len(ms))
	}
}

func BenchmarkScan10MB(b *testing.B) {
	rs, err := rules.Load(rules.LoadOptions{})
	if err != nil {
		b.Fatalf("rules.Load: %v", err)
	}
	eng := New(rs, Config{DecodeBase64: true})

	line := []byte("func handleRequest(ctx context.Context, userID string) error { return service.FetchProfile(ctx, userID) }\n")
	chunk10MB := bytes.Repeat(line, (10*1024*1024)/len(line))

	b.SetBytes(int64(len(chunk10MB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.ScanBytes(context.Background(), Target{Path: "bench.go"}, chunk10MB); err != nil {
			b.Fatal(err)
		}
	}
}
