# Attribution & Third-Party Licenses

## secrets-patterns-db
- **Source:** [mazen160/secrets-patterns-db](https://github.com/mazen160/secrets-patterns-db)
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) — verbatim license included at [`db/LICENSE.md`](db/LICENSE.md)
- **Files included verbatim:**
  - `db/rules-stable.yml` (1,610 secret detection patterns: 883 `high`, 727 `low`)
  - `db/pii-stable.yml` (144 PII detection patterns, opt-in via `--pii`, reported as `info`)
  - `db/sensitive-fields-full.yml` (context signal field names only)
  - `db/sensitive-fields-simple.yml` (context signal field names only)
- **Runtime compatibility note:** All 1,610 rules in `db/rules-stable.yml` compile natively under Go RE2. The 6 rules in `db/pii-stable.yml` that rely on PCRE lookarounds (`phones`, `street_addresses`, `ssn - 3`, `ssn_number`, `credit_cards`, `btc_addresses`) are preserved verbatim on disk and translated at load time into equivalent Go RE2 patterns plus Go boundary checks (reported in `stealthsecret compile-report --pii`).
