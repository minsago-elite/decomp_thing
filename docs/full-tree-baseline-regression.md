# Full-tree baseline regression gate

Use the JVM production entry point:

```sh
mkdir -m 0700 build/regression-scratch
./gradlew verifyFullTreeBaselineRegression --args='path/to/reviewed-manifest.json build/regression-scratch'
```

The version-1 manifest supplies **all three** subsystems (function, data, call). For each,
supply `accepted` and `current` bindings with `path` (relative to the manifest or absolute)
and `artifactSha256` (the exact report file digest). Function and call bindings also need
`truthIndexSha256` from their authenticated truth index publication. Supply an explicit
`allowances` object, normally empty. Each exception is keyed by the exact new mismatch
ID, with a nonblank `reason` and `reviewReference`. Review the manifest/allowances alongside
the accepted checkpoint; the gate trusts the reviewer to supply authentic bindings, not
candidate-generated hashes or claimed review references. Existing mismatch identities
cannot move shards or change their binding. Allowances cannot waive population, denominator,
excluded-population or metric checks, and never match by wildcard or threshold.

The gate prints a schema-versioned JSON result with a status and detail for every
subsystem, and exits nonzero on any failure (including invalid/missing input). This is a
comparison of bounded, canonical, digest-pinned reports; it does not replace the raw-input
validation or authorize recovered-model scoring.

The hosted LLVM oracle job currently runs the same production JVM entry point using its
installed distribution and committed small fixture manifests in
`oracle/fixtures/full-tree-baseline-regression/`. The script
`scripts/check-full-tree-baseline-regression.sh` requires an existing `installDist` and
verifies a passing pair, regression, shard disappearance, mismatch swap, excluded
population drift, denominator drift, a reviewed mismatch replacement, and a reviewed
mismatch that still regresses metrics. The function and data reports reuse frozen
test fixtures. The call report is a synthetic observability report; the fixture digests
are pinned in the manifests. These checks are not release-scale baseline qualification.
Replace the fixture-only CI gate with an additional real authenticated comparison once
the upstream full-tree measurement artifacts and accepted baselines are available
(#830 and #923).
