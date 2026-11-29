# Replayable GCC behavior mismatch ledger v1

`BehaviorRevisionMismatchLedgerV1Store` persists the behavior mismatches of a
reconstructed candidate across reruns and candidate source revisions. The
mechanism is program-neutral; `GccDriverBehaviorMismatchLedger` supplies the GCC
16.2.0 driver pins. It implements source requirement 2 of
[#54](https://github.com/minsago-elite/decomp_thing/issues/54), tracked as
[#717](https://github.com/minsago-elite/decomp_thing/issues/717).

A ledger is **integrity evidence only**. Every snapshot reports
`releaseEligible: false`, `scoringAuthority: false` and
`observationAuthority: "untrusted-caller-supplied"`. Candidate observations and
their source attribution are caller-supplied; retaining them does not
authenticate a candidate execution, a source or build archive, or a fidelity
decision. A ledger with no open mismatch does not make a candidate
release-eligible.

## One pure function

A snapshot is a pure function of two things:

1. the **archived inputs**, each authenticated by a SHA-256 pin before any
   value is used; and
2. the ordered **candidate observation documents**, retained byte for byte.

Writing derives that function for one more observation. Replay derives it again
from the archived inputs and the bytes retained in the snapshot, and requires
the result to equal the snapshot exactly. Editing a derived field, such as a
mismatch count or an event's attribution, breaks that comparison even if the
snapshot digest is recalculated. The observation itself is caller-supplied.
A replacement observation and a snapshot consistently regenerated from it can
replay under their new ledger digest. A verifier holding the original external
ledger digest rejects that substitution.

## Archived inputs

The GCC profile pins the retained `oracle/gcc/16.2.0` records that
`release-evidence-contract.json` already binds:

| Role | File | Use |
| --- | --- | --- |
| `behavior-corpus` | `behavior-corpus.json` | expected exit, streams and artifacts per case |
| `reference-report` | `behavior-corpus-evidence.json` | retained reference observation |
| `source-lock` | `source-lock.json` | digest-checked oracle source identity |
| `oracle-manifest` | `oracle-manifest.json` | digest-checked oracle artifact identity |
| `build-record` | `build-record.json` | digest-checked oracle build identity |

Expected values come only from the pinned corpus. The reference report must
bind that corpus and the corpus executable, list the same cases, and reproduce
every expected value under the same comparator that candidates use. A corpus or
stream that declares a normalization is refused: v1 compares raw bytes.

## Candidate observations

`oracle/behavior-revision-candidate-observations-v1.schema.json` describes one
run. It binds the corpus ID and digest and the reference report digest, and
carries the attribution of the candidate that was run:

- `candidate.sourceRevisionSha256`, the candidate source revision;
- `candidate.executable`, the byte length and SHA-256 of the executable; and
- `candidate.modules`, every module ID with its source revision SHA-256, sorted
  and unique.

It lists exactly the corpus cases in corpus order. A case is `observed` (exit
code, raw stdout and stderr triples, and exactly the corpus artifact paths),
`not-run`, or `infrastructure-failed` with a closed failure code. Blob triples
are recomputed, and observed sizes are bounded by the corpus limits. The format
has no field for a verdict, mismatch identity, owner or disposition.

`runId` names the run. Exactly repeated bytes are an idempotent retry; a rerun
of one revision is a new document with its own `runId`. A `runId` reused with
different bytes is refused, and so is a source revision presented with a module
revision set that differs from the one already retained for it. Every occurrence
of one executable SHA-256 must declare the same byte length across the lineage.

## Stable identity

```
mismatchId = prefix + sha256(domain \n profileId \n caseSet \n dimension \n module)
```

For GCC the prefix is `gcc-mismatch-`, the domain `decomp-gcc-mismatch-v1`, the
profile `gcc-16-2-0-driver-behavior` and the module `driver-release`. The
dimension is `execution`, `exit-code`, `stdout`, `stderr`, or
`artifact-presence:<path>`, `artifact-content:<path>` or `artifact-mode:<path>`.

The identity contains no candidate value: no source or module revision,
executable, run, observed byte or failure code. A mismatch therefore keeps one
identity across reruns and across revisions, and one execution identity spans
every not-run and infrastructure cause. The same rule over the case set
`all-required-cases` and dimension `candidate-observation` yields the identity
already retained in `docs/evidence/gcc-mismatch-persistence-2026-09-08.json`
for the pre-candidate blocker, so that record and every later per-case mismatch
share one scheme.

## What a snapshot records

Each event retains the exact observation bytes as canonical base64 with their
digest, the candidate attribution, the derived mismatches and a case summary.
Every mismatch carries its identity, case, kind, dimension, artifact path,
release module, and the expected and observed values (exit code, byte length
and SHA-256, presence, or mode).

`moduleChanges` compares each event's module revisions with the preceding
event: modules added, removed and revised (with both revisions) and the count
unchanged. An observed behavior mismatch belongs to the whole executable; the
ledger does not claim which module caused it. It records the exact revision set
the mismatch was observed under and exactly what changed since the previous
event.

`mismatchIndex` lists every identity ever retained with the event sequences and
candidate source revisions it occurred in. Its state is `open` when the latest
event has it and `absent-at-latest-event` otherwise. A later clean revision
never removes an earlier failure.

Each event binds the SHA-256 of the complete preceding snapshot.

## Publication and replay

Create an otherwise empty owner-only directory before calling `publish`. The
store creates no directory and starts no process. It takes the directory's
nonblocking exclusive lock and uses the existing descriptor-bound no-replace
publication primitive, as the LLVM ledger does. Snapshots are named
`ledger-0001.json`, `ledger-0002.json`, and so on. Holes, alien entries, a stale
predecessor and a competing descendant are refused, and an interrupted
publication recovers only the exact intended bytes. The directory owner must
exclude unrelated same-UID name mutation.

`replay(path, expectedLedgerSha256, profile, inputs)` needs an externally
retained digest of the snapshot and the archived inputs. It needs none of the
original observation files. Replay re-reads and re-authenticates the inputs, so
an archive whose expected values were rewritten is refused by its pin.

## Bounds

Defaults are 64 events, a 64 MiB snapshot, a 32 MiB observation document and
44 MiB of cumulative retained observation bytes. The observation bound admits a
complete worst-case GCC run under the corpus stream and artifact limits. Growth
past any bound fails the whole operation before publication; history is never
truncated. A lineage that reaches a bound cannot be extended in place.

## Evidence status

- **Implementation.** `GccDriverBehaviorMismatchLedgerTest` exercises identity
  stability across reruns and three candidate revisions, attribution and module
  deltas, byte-for-byte replay from a separate archive copy without the
  original observations, refusal of rewritten records and substituted inputs,
  execution and artifact dimensions, observation validation, publication
  guards and crash recovery. Its candidate observations are the retained
  reference observations restated and then changed per case.
- **Not qualified for production.** No authenticated reconstructed GCC
  candidate, archive identity or candidate observation exists yet. Those come
  from #50 and #51–#53; until then candidate attribution is exact but
  caller-declared. The ledger does not run GCC or any analysed binary.
- **Out of scope here.** Rendering the ledger in reports, CLI and GUI is #718.
  Consuming it in the release gate is #719.
