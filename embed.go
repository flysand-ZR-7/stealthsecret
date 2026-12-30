// Package stealthsecret embeds the default secrets-patterns-db pattern files
// and extra high-signal rules into the static binary while allowing runtime
// overrides from disk via CLI flags.
package stealthsecret

import "embed"

// DefaultDBFS contains the verbatim secrets-patterns-db YAML files and license.
//
//go:embed db/*.yml db/LICENSE.md
var DefaultDBFS embed.FS

// DefaultRulesFS contains the extra high-signal provider rules (rules/extra.yml).
//
//go:embed rules/*.yml
var DefaultRulesFS embed.FS
