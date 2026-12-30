// Command stealthsecret is a single-binary high-accuracy secret scanner CLI.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
	"github.com/flysand-ZR-7/stealthsecret/internal/report"
	"github.com/flysand-ZR-7/stealthsecret/internal/rules"
	"github.com/flysand-ZR-7/stealthsecret/internal/score"
	"github.com/flysand-ZR-7/stealthsecret/internal/sources"
	"github.com/flysand-ZR-7/stealthsecret/internal/verify"
)

const version = "1.0.0"

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := runWithStdin(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithStdin(ctx, args, strings.NewReader(""), stdout, stderr)
}

func runWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "stealthsecret %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "compile-report":
		return runCompileReportCmd(args[1:], stdout, stderr)
	case "bench":
		return runBenchCmd(ctx, args[1:], stdout, stderr)
	case "demo":
		return runDemoCmd(args[1:], stdout, stderr)
	case "scan":
		return runScanCmd(ctx, args[1:], stdin, stdout, stderr)
	default:
		// Treat unknown first token (flag or path) as implicit `scan`.
		return runScanCmd(ctx, args, stdin, stdout, stderr)
	}
}

func runCompileReportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compile-report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		includePII bool
		asJSON     bool
		dbDir      string
		rulesDir   string
	)
	fs.BoolVar(&includePII, "pii", false, "Include db/pii-stable.yml (144 PII rules, 6 RE2 boundary rewrites)")
	fs.BoolVar(&asJSON, "json", false, "Emit compile report as JSON")
	fs.StringVar(&dbDir, "db-dir", "", "Override embedded db/ directory from disk")
	fs.StringVar(&rulesDir, "rules-dir", "", "Override embedded rules/ directory from disk")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	rs, err := rules.Load(rules.LoadOptions{
		DBDir:      dbDir,
		RulesDir:   rulesDir,
		IncludePII: includePII,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rs.Report); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		return 0
	}

	fmt.Fprint(stdout, rs.Report.String())
	return 0
}

func runBenchCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		minScore   int
		asJSON     bool
		perf100MB  bool
		dbDir      string
		rulesDir   string
		workers    int
	)
	fs.IntVar(&minScore, "min-score", 50, "Minimum score threshold for actionable findings")
	fs.BoolVar(&asJSON, "json", false, "Emit benchmark report as JSON")
	fs.BoolVar(&perf100MB, "perf-100mb", false, "Also run the 100 MB source throughput benchmark")
	fs.StringVar(&dbDir, "db-dir", "", "Override embedded db/ directory from disk")
	fs.StringVar(&rulesDir, "rules-dir", "", "Override embedded rules/ directory from disk")
	fs.IntVar(&workers, "workers", runtime.NumCPU(), "Worker goroutines")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	rs, err := rules.Load(rules.LoadOptions{
		DBDir:      dbDir,
		RulesDir:   rulesDir,
		IncludePII: false,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if err := runBench(ctx, stdout, rs, minScore, asJSON, perf100MB, workers); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	return 0
}

func runScanCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	boolFlags := map[string]bool{
		"git": true, "staged": true, "github": true,
		"pii": true, "include-binaries": true, "no-base64": true,
		"verify": true, "include-info": true, "insecure": true,
		"follow-redirects": true,
		"h": true, "help": true,
	}
	reordered := reorderFlags(args, boolFlags)

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		scanGit         bool
		scanStaged      bool
		scanGitHub      bool
		urls            multiStringFlag
		urlFile         string
		burpFile        string
		headers         multiStringFlag
		insecureTLS     bool
		followRedirects bool
		urlConcurrency  int
		httpTimeout     time.Duration
		includePII      bool
		includeBinaries bool
		noBase64        bool
		doVerify        bool
		minScore        int
		includeInfo     bool
		formatStr       string
		outputFile      string
		ignorePath      string
		baselinePath    string
		writeBaseline   string
		dbDir           string
		rulesDir        string
		workers         int
	)

	fs.BoolVar(&scanGit, "git", false, "Scan full git history (all branches and deleted files via git log -p --all)")
	fs.BoolVar(&scanStaged, "staged", false, "Scan staged git changes (git diff --cached, for pre-commit)")
	fs.BoolVar(&scanGitHub, "github", false, "Scan all accessible repositories via GitHub API using GITHUB_TOKEN")
	fs.Var(&urls, "url", "Authorized JS/HTTP URL to scan (repeatable or comma-separated; HTTP 200 only)")
	fs.StringVar(&urlFile, "url-file", "", "File of authorized URLs to scan (one per line, or '-' for stdin; HTTP 200 only)")
	fs.StringVar(&burpFile, "burp", "", "Burp Suite XML export file to scan")
	fs.Var(&headers, "H", "Custom HTTP header for --url (repeatable, 'Name: Value')")
	fs.BoolVar(&insecureTLS, "insecure", false, "Skip TLS certificate verification for --url (TLS verify is ON by default)")
	fs.BoolVar(&followRedirects, "follow-redirects", false, "Follow HTTP 3xx redirects when fetching URLs (OFF by default; 200 only)")
	fs.IntVar(&urlConcurrency, "url-concurrency", 12, "Concurrent HTTP fetchers for --url / --url-file")
	fs.DurationVar(&httpTimeout, "timeout", 20*time.Second, "HTTP timeout for URL fetching")
	fs.BoolVar(&includePII, "pii", false, "Enable db/pii-stable.yml (144 PII rules, reported as info)")
	fs.BoolVar(&includeBinaries, "include-binaries", false, "Scan binary files instead of skipping them")
	fs.BoolVar(&noBase64, "no-base64", false, "Disable single-pass Base64 decoding and rescanning")
	fs.BoolVar(&doVerify, "verify", false, "Verify supported credentials with one read-only identity call (OFF by default)")
	fs.IntVar(&minScore, "min-score", 50, "Minimum score (0-100) for actionable findings and exit code 1")
	fs.BoolVar(&includeInfo, "include-info", false, "Include info-severity findings (PII and public-by-design) in output")
	fs.StringVar(&formatStr, "format", "table", "Output format: table, json, sarif")
	fs.StringVar(&outputFile, "o", "", "Write report to file path instead of stdout")
	fs.StringVar(&outputFile, "output", "", "Write report to file path instead of stdout")
	fs.StringVar(&ignorePath, "ignore", "", "Path to .secretignore (auto-loads .secretignore in target/cwd if omitted)")
	fs.StringVar(&baselinePath, "baseline", "", "Baseline JSON file of accepted fingerprints to suppress")
	fs.StringVar(&writeBaseline, "write-baseline", "", "Write actionable finding fingerprints to a baseline JSON file")
	fs.StringVar(&dbDir, "db-dir", "", "Override embedded db/ directory from disk")
	fs.StringVar(&rulesDir, "rules-dir", "", "Override embedded rules/ directory from disk")
	fs.IntVar(&workers, "workers", runtime.NumCPU(), "Worker goroutines")

	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	fmtType, err := parseFormat(formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if minScore < 0 || minScore > 100 {
		fmt.Fprintf(stderr, "error: --min-score must be between 0 and 100\n")
		return 2
	}

	// Collect URL inputs (supports --url-file - for stdin piping).
	targetURLs, err := collectURLs(urls, urlFile, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	paths := fs.Args()
	hasExplicitSource := scanGit || scanStaged || scanGitHub || len(urls) > 0 || urlFile != "" || burpFile != ""
	if !hasExplicitSource && len(paths) == 0 {
		paths = []string{"."}
	}

	// Load .secretignore.
	effectiveIgnore := ignorePath
	if effectiveIgnore == "" {
		effectiveIgnore = discoverSecretIgnore(paths)
	}
	ignoreRules, err := report.LoadSecretIgnore(effectiveIgnore)
	if err != nil {
		fmt.Fprintf(stderr, "error loading ignore file: %v\n", err)
		return 2
	}
	var ignoreFn sources.IgnoreFunc
	if ignoreRules != nil {
		ignoreFn = ignoreRules.MatchPath
	}

	// Load baseline if provided.
	baseline, err := report.LoadBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	// Load and compile all rules (fails loudly on any compile error).
	rs, err := rules.Load(rules.LoadOptions{
		DBDir:      dbDir,
		RulesDir:   rulesDir,
		IncludePII: includePII,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error loading rules: %v\n", err)
		return 2
	}

	eng := engine.New(rs, engine.Config{
		Workers:         workers,
		IncludeBinaries: includeBinaries,
		DecodeBase64:    !noBase64,
	})
	scorer := score.New(rs.SensitiveFields)

	// Producer goroutine streams all requested input sources into bounded targets channel.
	targets := make(chan engine.Target, maxInt(workers*4, 16))
	prodErrCh := make(chan error, 1)

	go func() {
		defer close(targets)
		var firstErr error
		recordErr := func(e error) {
			if e != nil && firstErr == nil {
				firstErr = e
			}
		}

		// Local path scan (unless user explicitly requested only git/staged/github/url/burp).
		if len(paths) > 0 && !scanGit && !scanStaged {
			for _, p := range paths {
				recordErr(sources.WalkLocal(ctx, p, ignoreFn, targets))
			}
		}

		// Full git history scan.
		if scanGit {
			gitDirs := paths
			if len(gitDirs) == 0 {
				gitDirs = []string{"."}
			}
			for _, d := range gitDirs {
				recordErr(sources.ScanGitHistory(ctx, d, ignoreFn, targets))
			}
		}

		// Staged git changes (pre-commit).
		if scanStaged {
			gitDirs := paths
			if len(gitDirs) == 0 {
				gitDirs = []string{"."}
			}
			for _, d := range gitDirs {
				recordErr(sources.ScanGitStaged(ctx, d, ignoreFn, targets))
			}
		}

		// All GitHub repos via API (GITHUB_TOKEN).
		if scanGitHub {
			_, err := sources.ScanGitHubRepos(ctx, sources.GitHubOptions{}, ignoreFn, targets)
			recordErr(err)
		}

		// Authorized JS/HTTP URLs (strict HTTP 200 only, no redirects, SHA-256 body dedup, TLS verify ON).
		if len(targetURLs) > 0 {
			stats, err := sources.FetchURLs(ctx, targetURLs, sources.URLOptions{
				Timeout:            httpTimeout,
				Concurrency:        urlConcurrency,
				Headers:            headers,
				InsecureSkipVerify: insecureTLS,
				FollowRedirects:    followRedirects,
			}, targets)
			fmt.Fprintln(stderr, stats.String())
			recordErr(err)
		}

		// Burp Suite XML export.
		if burpFile != "" {
			recordErr(sources.ParseBurpXML(ctx, burpFile, targets))
		}

		prodErrCh <- firstErr
	}()

	rawMatches, scanErr := eng.ScanTargets(ctx, targets)
	prodErr := <-prodErrCh
	if prodErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", prodErr)
		return 2
	}
	if scanErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", scanErr)
		return 2
	}

	findings := scorer.Process(rawMatches)

	// Optional read-only verification (--verify, OFF by default).
	// Runs BEFORE Filter strips RawSecret, and skips ignored/baselined hits.
	if doVerify {
		var toVerify []score.Finding
		indexMap := make([]int, 0, len(findings))
		for i, f := range findings {
			if ignoreRules != nil && ignoreRules.MatchFinding(f) {
				continue
			}
			if baseline != nil && baseline.Contains(f.Fingerprint) {
				continue
			}
			if f.Score >= minScore && f.Severity != score.SeverityInfo {
				toVerify = append(toVerify, f)
				indexMap = append(indexMap, i)
			}
		}
		if len(toVerify) > 0 {
			v := verify.New(nil, nil)
			v.VerifyAll(ctx, toVerify, minScore)
			for j, origIdx := range indexMap {
				findings[origIdx].VerifyState = toVerify[j].VerifyState
				findings[origIdx].VerifyInfo = toVerify[j].VerifyInfo
			}
		}
	}

	repOpts := report.Options{
		Format:      fmtType,
		Version:     version,
		MinScore:    minScore,
		IncludeInfo: includeInfo,
		Ignore:      ignoreRules,
		Baseline:    baseline,
	}

	visible, actionableCount := report.Filter(findings, repOpts)

	if writeBaseline != "" {
		var forBaseline []score.Finding
		for _, f := range visible {
			if f.Score >= minScore && f.Severity != score.SeverityInfo {
				forBaseline = append(forBaseline, f)
			}
		}
		if err := report.SaveBaseline(writeBaseline, forBaseline); err != nil {
			fmt.Fprintf(stderr, "error writing baseline: %v\n", err)
			return 2
		}
	}

	outWriter := stdout
	if outputFile != "" {
		f, err := os.Create(outputFile)
		if err != nil {
			fmt.Fprintf(stderr, "error creating output file: %v\n", err)
			return 2
		}
		defer f.Close()
		outWriter = f
	}

	if err := report.Write(outWriter, visible, repOpts); err != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return 2
	}

	if actionableCount > 0 {
		return 1
	}
	return 0
}

func parseFormat(s string) (report.Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "table":
		return report.FormatTable, nil
	case "json":
		return report.FormatJSON, nil
	case "sarif":
		return report.FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported --format %q (use table, json, or sarif)", s)
	}
}

func collectURLs(flagVals []string, filePath string, stdin io.Reader) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || strings.HasPrefix(u, "#") || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, raw := range flagVals {
		for _, part := range strings.Split(raw, ",") {
			add(part)
		}
	}
	if filePath != "" {
		var r io.Reader
		if filePath == "-" {
			r = stdin
		} else {
			f, err := os.Open(filePath)
			if err != nil {
				return nil, fmt.Errorf("open --url-file: %w", err)
			}
			defer f.Close()
			r = f
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			add(sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func discoverSecretIgnore(paths []string) string {
	for _, p := range paths {
		cand := filepath.Join(p, ".secretignore")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if info, err := os.Stat(".secretignore"); err == nil && !info.IsDir() {
		return ".secretignore"
	}
	return ""
}

// reorderFlags moves flags ahead of positional arguments so users can write
// either `stealthsecret scan --format json ./repo` or `stealthsecret scan ./repo --format json`.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagsPart = append(flagsPart, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `stealthsecret v%s — high-accuracy static-binary secret scanner

Usage:
  stealthsecret scan [flags] [path...]
  stealthsecret compile-report [--pii] [--json]
  stealthsecret bench [--min-score 50] [--perf-100mb] [--json]
  stealthsecret demo [--write fake_secrets.txt]
  stealthsecret version

Scan Inputs:
  [path...]               Scan local files and directories (default: .)
  --git                   Scan full git history across all branches & deleted files
  --staged                Scan staged git changes (git diff --cached, pre-commit)
  --github                Scan all repositories via GitHub API (uses GITHUB_TOKEN)
  --url <url>             Authorized JS/HTTP URL to scan (HTTP 200 only; no redirects; body-deduped)
  --url-file <path>       File of authorized URLs (one per line, or '-' for stdin; HTTP 200 only)
  --url-concurrency <n>   Concurrent HTTP fetchers for --url / --url-file (default: 12)
  --follow-redirects      Follow HTTP 3xx redirects (OFF by default; 3xx responses skipped)
  --burp <export.xml>     Scan Burp Suite XML export (requests & responses)
  -H <Name: Value>        Custom HTTP header for --url (repeatable)
  --insecure              Disable TLS cert verification for --url (default: verify ON)

Detection & Accuracy:
  --pii                   Enable 144 db/pii-stable.yml rules (reported as info)
  --include-binaries      Scan binary files instead of skipping them
  --no-base64             Disable single-pass Base64 decode & rescan
  --min-score <0-100>     Minimum score for actionable findings & exit 1 (default: 50)
  --include-info          Show info findings (PII & public-by-design) without failing
  --verify                Run one read-only identity check per supported credential (OFF by default)

Output & Suppression:
  --format <fmt>          Output format: table, json, sarif (default: table)
  -o, --output <file>     Write report to file instead of stdout
  --ignore <file>         Path to .secretignore file
  --baseline <file>       Suppress findings present in baseline JSON file
  --write-baseline <file> Save actionable finding fingerprints to baseline JSON file
  --db-dir <dir>          Override embedded db/ YAML directory
  --rules-dir <dir>       Override embedded rules/ YAML directory
  --workers <n>           Worker goroutines (default: NumCPU)

Exit codes:
  0  No actionable findings above --min-score
  1  One or more actionable findings detected
  2  Configuration, compile, or runtime error
`, version)
}
