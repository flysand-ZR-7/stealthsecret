#!/usr/bin/env bash
# Standalone Git pre-commit hook for stealthsecret.
# Install: cp scripts/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
set -euo pipefail

if ! command -v stealthsecret >/dev/null 2>&1; then
  echo "[stealthsecret] binary not found in PATH. Install with:" >&2
  echo "  go install github.com/flysand-ZR-7/stealthsecret/cmd/stealthsecret@latest" >&2
  exit 1
fi

exec stealthsecret scan --staged --min-score "${STEALTHSECRET_MIN_SCORE:-50}"
