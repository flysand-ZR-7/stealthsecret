# Test Data

`testdata/` contains safe non-secret sample fixtures (such as `burp_sample.xml`).

All secret-shaped test vectors (positives, near-misses, placeholders, and the
labelled precision/recall benchmark corpus in `cmd/stealthsecret/bench.go` and
`internal/*/*_test.go`) are constructed synthetically at runtime so no real or
secret-shaped literals are ever committed to Git or flagged by GitHub Push
Protection.
