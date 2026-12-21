# Authored call-pair assignment controls

These controls exercise #2155 and the pre-draw portion of #2137 criterion 2. The
[registration](../../../../docs/decisions/call-pair-corpus-v1.md) is pinned at
`22733cafcf563bec93ad347a1f2793a07da3c49a`. The document SHA-256 is
`fb6a638d9d152a363000d0e232c9aaf660e6a97fece287c69f25d13e2cdd5a02`.
The only signed input is the fixed round 42 from the public drand documentation.
It is checked in isolation. All phase observations, repository and comment
identities, witnesses, schedules, assignment seeds and candidate families in
the workflow are authored controls. The CLI reads the files shipped here and
writes to a fresh ignored directory. It accepts only the output directory.

## Source and dependency pins

- `quicknet-round-42.json` preserves the example's JSON bytes, including its
  ending LF. File SHA-256 is
  `c4219f2c6e1bc0144cf6a32252a235487c403dbc8c9afc3b053c295a31f5c5b9`.
  [Pinned drand HTTP documentation](https://github.com/drand/drand-docs/blob/fc0f31432d787b1c1593d0712cf3d7678f1cfc4d/docs/developer/06-HTTP-API.md#L30-L34)
- `quicknet-chain.json` transcribes the complete quicknet descriptor from the
  published client's source. File SHA-256 is
  `2234b07e594d8db9506626ada34de4aca12139cad883814ef20d9af2905c521f`.
  [Pinned descriptor](https://github.com/drand/drand-client/blob/ef8c9260294f8699b5e8c27a6b764f8f0d768bea/lib/defaults.ts#L20-L32)
- The direct dependency is exactly `drand-client@1.4.2`. The npm lock pins
  each transitive version, registry URL and distribution integrity. Its
  SHA-256 is
  `b262395d61f5b23bcd5bfc04401e74219a2a651a20ab950237b87a9f860b48ed`.
  Tarball SHA-256 is
  `81de34afba38520b461152bf032cfb5139bb6ced205bf9f50bc8216fdc394eef`.
  CommonJS entry SHA-256 is
  `45cb65d533cc7e8527e9bba92df875c066511c3d6286adc7fcb293f0d03c7566`.
  [Published npm release](https://registry.npmjs.org/drand-client/1.4.2)

The in-memory adapter compares the supplied descriptor to the full pin and
calls the client's public `fetchBeacon(client, expectedRound)` with explicit
round 42 and signature verification enabled. The v2 fixture contains a
signature and a round. The adapter supplies the client's randomness field
as SHA-256 of the decoded signature and rejects a supplied value that
disagrees. The report includes the untouched v2 JSON in Base64 and the verified
round and derived randomness. The client performs the signature check.
[Pinned public API](https://github.com/drand/drand-client/blob/ef8c9260294f8699b5e8c27a6b764f8f0d768bea/lib/index.ts#L57-L80)

## Replay on Linux x86-64

Run from the repository root with Python 3.12 on PATH. Use fresh install and
report directories and an unprivileged Linux host with user and network
namespaces enabled. The hosted test entry point is the Node command below,
with the pinned dependency installation prepared separately.

```bash
set -euo pipefail
mkdir -p build/tmp build/cache build/assignment-home build/assignment-npm-cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache" PYTHONDONTWRITEBYTECODE=1
export npm_config_cache="$PWD/build/assignment-npm-cache"
export npm_config_registry=https://registry.npmjs.org/
env HOME="$PWD/build/assignment-home" DECOMP_FRONTEND_NODE_DOWNLOAD_CACHE=1 \
  bash scripts/install-frontend-node.sh "$PWD/build/assignment-node"
export PATH="$PWD/build/assignment-node/bin:$PATH"

mkdir build/assignment-deps
cp oracle/call_pairs/assignment_controls/package{,-lock}.json build/assignment-deps/
env HOME="$PWD/build/assignment-home" npm ci --ignore-scripts --no-audit --no-fund \
  --prefix "$PWD/build/assignment-deps"
env HOME="$PWD/build/assignment-home" unshare -Urn -- npm ci --offline \
  --ignore-scripts --no-audit --no-fund --prefix "$PWD/build/assignment-deps"

mkdir build/assignment-evidence
for run in 1 2; do
  { time -p env HOME="$PWD/build/assignment-home" unshare -Urn -- \
      node --test --test-reporter=tap tests/oracle/test_call_pair_assignment_controls.cjs \
      > "build/assignment-evidence/tests-$run.tap"; } 2> "build/assignment-evidence/tests-$run.time"
  { time -p env HOME="$PWD/build/assignment-home" unshare -Urn -- \
      node oracle/call_pairs/assignment_controls/run-controls.cjs "build/assignment-run-$run"; \
    } 2> "build/assignment-evidence/controls-$run.time"
  { time -p unshare -Urn -- \
      python3 -B oracle/call_pairs/assignment_controls/audit-report.py "build/assignment-run-$run/report.json" \
      > "build/assignment-evidence/audit-$run.txt"; } 2> "build/assignment-evidence/audit-$run.time"
done
cmp build/assignment-run-1/report.json build/assignment-run-2/report.json
cmp build/assignment-evidence/audit-1.txt build/assignment-evidence/audit-2.txt
sha256sum build/assignment-run-{1,2}/report.json
python3 -B scripts/check-generic-leakage.py --json
git diff --check
git diff --check dc60898b3920ae34220690452557c9e84b689923
```

The deterministic report preserves the exact attempt bytes, terminal decisions,
full synthetic ranks, file identities and prior-attempt digests. The separate
Python check reconstructs manifests, checks the previous and chosen rounds
against the timestamp threshold, and computes membership and rank independently
from the retained files. The TAP reports include runtime measurements, so
their timing fields can vary. The fixed example and the published mock pilot
vector should yield round 42 and ordering B, A, C respectively. The authored
workflow should consume three simulated phases and reject a second submission
of the holdout. The isolated failures include incorrect rounds, substitution,
missing evidence, abandonment, elapsed deadlines and repeat submissions.

## Fixture assumptions

- The supplied phase inventory names its complete file set. Control data is
  encoded as UTF-8 canonical JSON with a final LF. The manifest lists the
  exact bytes of both independent in-memory files. The registered decision
  leaves the manifest schema open. These controls encode the version,
  registration, phase, ordered prior references and sorted file records.
  Each prior reference carries the previous receipt ID, manifest digest,
  scheduled round, phase, and hash of the exact retained attempt bytes.
- Each phase uses the same receipt checks on the authored repository and
  issue. The simulated current comment set represents a complete observation
  of that phase. The original receipt includes original body bytes and
  separately checked author, identity, context, visibility, creation and
  update metadata. The witness has a separate fixture identity and attests
  the hash of that receipt, with an observation time from creation through
  the last second before the round. The advance record covers the same
  commitment and scheduled round, and its creation time must fall in that
  same interval. Equal timestamps at creation represent events ordered
  within the same whole server second.
- A previous phase must have a consumed simulated outcome before the next
  commitment. At least 24 hours must elapse before the chosen round. The
  seven-day deadline includes its last whole second. The mock status models
  the terminal result of that one attempt. An explicit abandonment,
  unavailability, invalid result, early or late response, or invalid
  commitment records a terminal rejection. Each phase's first attempt,
  including a prematurely submitted one, occupies that phase's slot in this
  journal. A later submission can be recorded only as a rejection. Every
  attempt reserves identifiable scheduled, announced and response rounds
  and receipt IDs across phases, even when rejected before receipt checks.
  An advance time on the quicknet schedule reserves its round independently
  of any explicit round number. Off-schedule times are never rounded.
  Only consumed attempts enter the next manifest's prior commitments.
  Recheck derives these reservations again from the retained evidence.
  Unreadable evidence still occupies its phase but cannot supply identities.
- Screen rejection dispositions are separate authored observations applied
  inside the scheduled cap. An admitted fixture entry is eligible for the
  authored pilot frame. Membership and final language are fixture inputs.
  Representatives are recomputed by field order. The authored holdout
  freezes exactly the remaining pilot frame after removing all selected
  families and their members. Underfill is terminal.
- This journal detects disagreement within one supplied history. It cannot
  authenticate GitHub metadata, establish which public comment was first,
  attest witness independence, prove that events occurred at stated times,
  detect omissions from an entire supplied history, or enforce global
  uniqueness across journals. It carries no legal, release or custody
  authority. The report attests verification of the documentation example
  by the pinned client and replay of the authored controls within that scope.
