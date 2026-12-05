# Full-tree baseline regression gate

Use the JVM production entry point:

```sh
mkdir -m 0700 build/regression-scratch
./gradlew verifyFullTreeBaselineRegression --args='path/to/reviewed-manifest.json build/regression-scratch'
```

The version-1 manifest supplies **all three** subsystems (function, data, call). For each,
supply `accepted` and `current` bindings with `path` (relative to the manifest or absolute)
and `artifactSha256` (the exact report file digest). Function and call bindings also need
`truthIndexSha256` from their authenticated truth index publication. Data reports bind
their truth index in `dataTruthIndexSha256`; the gate requires equality across both reports. Supply an explicit
`allowances` object, normally empty. Each exception is keyed by the exact new mismatch
ID, with a nonblank `reason` and `reviewReference`. Review the manifest/allowances alongside
the accepted checkpoint; the gate trusts the reviewer to supply authentic bindings, not
candidate-generated hashes or claimed review references. Existing mismatch identities
cannot move shards or change their binding. Allowances cannot waive population, denominator,
excluded-population or metric checks (including increases in missing outcomes), and never match by wildcard or threshold.

The gate prints a schema-versioned JSON result with a status and detail for every
subsystem, and exits nonzero on any failure (including invalid/missing input). This is a
comparison of bounded, canonical, digest-pinned reports; it does not replace the raw-input
validation or authorize recovered-model scoring.

The hosted LLVM oracle job generates **new current reports** using the checked-out
production producers and deterministic test inputs, then compares those reports to
the committed, digest-pinned checkpoints in
`oracle/fixtures/full-tree-baseline-regression/producer-accepted.json`. The function and
data checkpoints are existing frozen producer outputs; the call checkpoint was independently
frozen from the cross-shard call-truth test fixture. None of the fresh current paths may alias
an accepted checkpoint. To reproduce the hosted step after building `installDist`:

```sh
current_root="$(mktemp -d "$PWD/build/baseline-regression-current.XXXXXX")"
./gradlew --no-daemon generateFullTreeBaselineRegressionFixtures --args="$current_root/reports"
bash scripts/check-full-tree-baseline-regression.sh "$current_root/reports"
```

The script also retains synthetic comparator negatives for regression, shard disappearance,
mismatch swap, excluded-population drift, denominator drift, a reviewed mismatch replacement,
and a reviewed mismatch that still regresses metrics. The synthetic call fixtures are separate
from the producer checkpoint. These checks are not release-scale baseline qualification.
Replace the fixture-only CI gate with an additional real authenticated comparison once
the upstream full-tree measurement artifacts and accepted baselines are available
(#830 and #923).
