# stealthsecret

`stealthsecret` is a single static-binary, zero-dependency Go (1.22+) secret scanner built for high-accuracy detection of leaked credentials across local directories, full Git commit history (including all branches and deleted files), staged pre-commit diffs, your own GitHub repositories, authorized JS/HTTP URLs, and Burp Suite XML exports.

> **Authorization notice:** Only scan repositories, URLs, and exports you own or have explicit authorization to test. Active credential verification (`--verify`) is **off by default** and executes at most one read-only identity request per supported provider without enumerating or modifying resources.

---

## Architecture & Highlights

1. **Verbatim Pattern Databases (`go:embed`, overridable via `--db-dir` / `--rules-dir`)**
   - `db/rules-stable.yml` from [`secrets-patterns-db`](https://github.com/mazen160/secrets-patterns-db) (CC BY-SA 4.0): all **1,610** secret rules (883 `high`, 727 `low`).
   - `rules/extra.yml`: **12** high-signal modern credential rules (GitHub fine-grained & classic tokens, GitLab PAT, Anthropic, OpenAI, Google API key & OAuth client secret, npm, Hugging Face, PyPI, SendGrid, AWS secret key).
   - `db/pii-stable.yml` (opt-in `--pii`): all **144** PII rules reported as `info`. All 6 PCRE-lookaround rules (`phones`, `street_addresses`, `ssn - 3`, `ssn_number`, `credit_cards`, `btc_addresses`) are translated cleanly to Go RE2 + Go boundary checks and listed in `compile-report`.
   - `db/sensitive-fields-*.yml`: context signals only (boost nearby matches; never standalone findings).
   - Fails loudly if any rule fails to compile — never skips silently.

2. **High-Throughput RE2 + Aho-Corasick Engine**
   - Standard Go `regexp` (RE2), compiled once at startup; preserves case-sensitivity for prefixes (`AKIA`, `AIza`, `SG.`) while honoring inline `(?i)`.
   - Zero-allocation case-insensitive ASCII Aho-Corasick DFA built from sound required literals extracted via `regexp/syntax`; rules with no provable safe literal automatically fall back to always-run.
   - Overlapping 64 KB chunks with 8 KB overlap so multiline PEM private keys and boundary-crossing tokens are never split; offset deduplication prevents duplicate hits.
   - Automatic binary skipping (overridable with `--include-binaries`), single-pass Base64 decoding & rescanning (disable with `--no-base64`), bounded worker pool sized to `runtime.NumCPU()`, and `context` cancellation.

3. **Post-Regex Accuracy & Scoring Layer (0–100)**
   - Base score: `high` = 60, `low` = 25.
   - Boosts: distinctive provider prefix (+25), curated extra rule (+5), valid structure/checksum (JWT header, PEM block, SendGrid structure, AWS secret length), sensitive variable context nearby (+10), sensitive file like `.env`/`.npmrc`/`.pypirc` (+10), high entropy (+5).
   - Penalties: placeholders & template expressions (`example`, `changeme`, `xxxx`, `${...}`, `<...>`), low/sequential/repeated Shannon entropy, lockfiles, SRI/minified hashes, and test/fixture/doc paths (which lower the score but **never hide** a real distinctive-prefix match).
   - Public-by-design values (Stripe `pk_`, OAuth client IDs, public AWS ARNs/S3/ELB/IAM IDs, `ssh-rsa`) are classified as `info`, not secrets.
   - Overlapping hits on the same span merge into one finding (retaining the most specific rule and listing others); identical secrets across commits are deduplicated.

4. **Safe Output & Suppression**
   - Formats: `table`, `json`, and `sarif` (SARIF 2.1.0 for GitHub Code Scanning).
   - Secrets are **always redacted by default** (first 4 + `...` + last 4 chars; fully masked if short); raw values are never logged.
   - Supports `.secretignore` (paths/globs, `rule:`, `fingerprint:`), JSON baseline files (`--write-baseline` / `--baseline`), `--min-score` (default `50`), and exit code `1` on actionable findings.

---

## Installation

### From Go
```bash
go install github.com/flysand-ZR-7/stealthsecret/cmd/stealthsecret@latest
```

### Build static binary from source
```bash
git clone https://github.com/flysand-ZR-7/stealthsecret.git
cd stealthsecret
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o stealthsecret ./cmd/stealthsecret
```

---

## Usage Examples

```bash
# Scan a local repository or folder
stealthsecret scan .

# Scan full Git history across all branches and deleted files
stealthsecret scan --git /path/to/repo

# Scan staged Git changes (pre-commit)
stealthsecret scan --staged

# Scan all your GitHub repositories (uses GITHUB_TOKEN from environment)
export GITHUB_TOKEN="your_token"
stealthsecret scan --github --format json -o github-findings.json

# Scan authorized JS/HTTP URLs (strict HTTP 200 only: skips redirects, 404/405/non-200, media & duplicate response bodies)
stealthsecret scan --url https://app.example.com/assets/main.js

# Scan a file of URLs concurrently (or pipe from stdin with `--url-file -`)
stealthsecret scan --url-file js_urls.txt --url-concurrency 16
cat js_urls.txt | stealthsecret scan --url-file - --format json -o findings.json

# Scan a Burp Suite XML export
stealthsecret scan --burp ./burp-export.xml --format sarif -o findings.sarif

# Inspect loaded rules, Aho-Corasick prefilter stats, and rewritten PII rules
stealthsecret compile-report --pii

# Run precision/recall corpus benchmark and 100 MB throughput benchmark
stealthsecret bench --min-score 50 --perf-100mb

# Create and apply a baseline (stores fingerprints only, never raw secrets)
stealthsecret scan . --write-baseline .stealthsecret-baseline.json
stealthsecret scan . --baseline .stealthsecret-baseline.json

# Optional read-only live verification (OFF by default; only for authorized creds)
stealthsecret scan . --verify
```

---

## GitHub Action & Pre-Commit Hook

### GitHub Action (`action.yml`)
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: flysand-ZR-7/stealthsecret@main
  with:
    path: '.'
    git-history: 'true'
    min-score: '50'
    format: 'sarif'
    output: 'stealthsecret.sarif'
```

### Pre-Commit Hook
With [pre-commit](https://pre-commit.com):
```yaml
repos:
  - repo: https://github.com/flysand-ZR-7/stealthsecret
    rev: main
    hooks:
      - id: stealthsecret
```
Or install the standalone Git hook:
```bash
cp scripts/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

---

## Project Layout

```text
stealthsecret/
├── cmd/stealthsecret/     # CLI entrypoint, bench harness, end-to-end tests
├── internal/
│   ├── rules/             # Pure-Go YAML parser, RE2 compiler, 6 PII boundary rewrites, literal extractor
│   ├── engine/            # Zero-alloc Aho-Corasick DFA, 64KB/8KB chunk scanner, Base64 rescan, worker pool
│   ├── score/             # 0-100 accuracy scorer, entropy, overlap merging, cross-commit dedup
│   ├── sources/           # Local walk, git history, git staged, GitHub API, URLs, Burp XML
│   ├── verify/            # Opt-in single read-only identity checks
│   └── report/            # Redaction, .secretignore, baselines, Table/JSON/SARIF 2.1.0
├── db/                    # Verbatim secrets-patterns-db YAML + CC BY-SA 4.0 LICENSE.md
├── rules/                 # Curated extra.yml (12 high-signal rules)
├── testdata/              # Safe non-secret fixtures
├── action.yml             # Reusable GitHub Action
├── .pre-commit-hooks.yaml # Pre-commit framework hook definition
└── scripts/pre-commit.sh  # Standalone Git pre-commit hook
```

---

## Verified CI Measurements (`ubuntu-latest`, Go 1.22, 4 vCPU)

Measured directly in GitHub Actions CI (`./stealthsecret compile-report --pii` and `./stealthsecret bench --min-score 50 --perf-100mb`):

- **Rule compilation:** 1,766 total RE2 rules (`1,610` `rules-stable.yml` [883 high, 727 low] + `12` `extra.yml` + `144` `pii-stable.yml` with 6 Go boundary rewrites) + `1,160` unique sensitive-field context signals.
- **Aho-Corasick prefilter coverage:** `1,697 / 1,766` rules prefiltered (`96.1%`), `69` always-run fallbacks (verified zero false negatives against brute-force RE2 in `TestACPrefilterParityWithBruteForce`).
- **Labelled corpus accuracy (`--min-score 50`, 64 samples: 32 positive, 32 negative):**
  - Overall Precision: **100.00%** (`TP=32, FP=0`, target ≥ 90%)
  - Overall Recall: **100.00%** (`TP=32, FN=0`)
  - Section 3 Extra Rules Recall (all 12 rules): **100.00%** (`TP=27, FN=0`, target ≥ 95%)
- **100 MB Source Throughput:** **15.61s** (`6.41 MB/s` across 4 workers; target < 2 minutes), detecting all 5 seeded synthetic secrets.
- **Quality checks:** `go vet ./...`, `go test -v -race ./...`, static binary build (`CGO_ENABLED=0`), and repository self-scan all pass.

---

## Attribution & License

- `stealthsecret` source code is licensed under the **MIT License** (`LICENSE`).
- Pattern files in `db/` are sourced verbatim from [`mazen160/secrets-patterns-db`](https://github.com/mazen160/secrets-patterns-db) under **CC BY-SA 4.0** (`db/LICENSE.md`, `ATTRIBUTION.md`).
