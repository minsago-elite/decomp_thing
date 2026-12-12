# GCC fidelity release-evidence contract slice

`oracle/gcc/16.2.0/release-evidence-contract.json` defines the bounded release
record for the checked GCC 16.2.0 inputs. It binds the signed source revision,
build record, toolchain image, ELF manifest, function oracle, and 14-case
behavior corpus by their existing SHA-256 values.

The record is deliberately `releaseEligible: false`. The checked behavior
report's 14 passed cases are reference observations; its preprocessing cases
use staged mock `cc1` tools, and there is no authenticated reconstructed
candidate comparison. The function oracle is an oracle input, not a production
structural score. Therefore the structural thresholds remain `unavailable`.

The production gates still missing are authenticated structural replay, an
accepted candidate source/build archive, every candidate behavior comparison,
and an independent repeated run. Retained real-tool reference observations
still require qualified candidate comparisons. Any missing,
stale, untrusted, failed, unresolved, or reference-only result blocks
eligibility.

When structural analysis is added, it must run through the application-bundled
Ghidra worker boundary and retain authenticated oracle provenance. This record
does not require `GHIDRA_HOME`, invoke an external `analyzeHeadless`, or allow
candidate observations to author oracle truth.

## Verifying an evidence directory

Call `GccDriverReleaseEvidenceV1.verify(profile, evidence, candidateRevision)`
from Kotlin with the versioned profile directory, the retained evidence directory,
and the candidate Git revision being considered. The result contains a sorted
state for each obligation, exact structural numerators and denominators when
available, and the verified build identity. Eligibility requires every check to
pass. A missing or changed profile root yields a single blocking profile state.

The verifier independently pins this contract and `release-admissions-v1.json`
and rehashes the six named checked inputs, the stripped oracle executable, the
call oracle, four versioned workflow inventories, and the #712 orchestration
identity contract.
The admissions index assigns one SHA-256 per independently qualified receipt.
A null entry means no receipt has been admitted for that role. All eight entries
are currently null. Supplying the reference report, a hash alongside a candidate
file, or a JSON acceptance flag cannot admit evidence.

The retained selected replay under `production-function-replay/` independently
records 3,269 exact starts and six surviving aliases for the stripped driver.
It supplies historical evidence for #689 and #690. The aggregate verifier also
requires the complete call population and the current archive binding before
those projections can fill its production slots.

Admission requires the upstream evidence owners to qualify provenance before a
digest enters the reviewed profile. For example, the population projection must
come from the authenticated bundled-worker replay with the reviewed oracle
exclusions. The build receipt must come from the accepted reconstruction
archive. Each run receipt must come from an independent clean build and isolated
execution of that candidate against the pinned case plan. Reference workflow
corpora require independently established real tool and produced-program
observations. These production qualifications belong to #719 and its dependencies.

### Receipt layout

Each receipt has a fixed filename `<role>.json` in the evidence directory.
The common fields are numeric `schemaVersion` (1), `role` (the filename stem),
and `contractSha256` (the digest of the checked contract). The following are
the complete additional fields.

| Role | Fields and interpretation |
| --- | --- |
| `candidate-build` | `revision`, `toolchainImageDigest`, integer `exitCode`, and `artifacts`. The latter maps `sourceArchive`, `modules`, `buildArchive`, and `executable` to the SHA-256 of `source.archive`, `module-revisions.json`, `build.archive`, and `candidate.executable`. The module file maps nonempty module IDs to exact Git revisions. The verifier reads all four nonempty files and requires exit zero. |
| `reference-populations` | `populations` contains arrays `functionStarts`, `survivingSymbols`, and `callEdges` of unique, scoreable identities. The verifier derives the required sets from the pinned function oracle and the independent oracle portion of the pinned call report. Each set must match exactly. Starts use canonical hexadecimal RVAs, symbols use `rva:name`, and edges use `callerRva>calleeRva`. |
| `candidate-populations` | `buildSha256` (the admitted build receipt digest) and the same `populations` structure for the complete recovered population. The verifier partitions the raw call edges by scoreable endpoints, reference membership, and per-caller negative evidence. It retains matched, missing, fabricated, unknown, and excluded edges and the pinned coverage gaps. |
| Each `mandatoryWorkflowGaps` ID | `cases` maps each mandatory ID to an immutable input `planSha256` and its complete `expected` observation. The case IDs, plan bindings, stream bytes, and artifact contents must reconcile with the independently pinned inventory. The admitted reference supplies the artifact modes. Their qualified IDs are prefixed with the workflow ID and a slash. |
| `run-1`, `run-2` | `buildSha256`, `operationId`, `buildOperationId`, `buildExitCode`, `executableSha256`, `executorImageDigest`, `workflowReferences` (workflow ID to admitted reference digest), and `cases` (qualified case ID to a closed object containing `planSha256` and `observed`). The two execution IDs and two clean build IDs must each be distinct. Both builds must exit zero and produce the bound executable. |

The exact set intersection supplies the numerator for each threshold. Precision
uses the recovered population and recall uses the reference population. Symbol
identity uses the full reference alias population. Decimal threshold comparisons
use exact arithmetic. The pinned function oracle contains 3,284 scoreable starts
and six surviving aliases. The independent portion of the call report contains
5,536 edges and caller coverage for every scoreable function. An unmatched
scoreable edge is fabricated only if the caller has complete emitted-call
coverage and zero unresolved site kinds. Any other unmatched scoreable edge
makes precision unproven. Empty scored or reference edge populations make
precision or recall unproven respectively. Every unproven check blocks release.

Each run covers 71 operations. In addition to the 14 base cases the verifier
requires 19 metadata and diagnostic cases, 12 preprocessing cases, eight
dependency cases, 14 driver orchestration cases, and the four linked-program
executions present in the orchestration inventory. Each plan digest is the
SHA-256 of the canonical JSON object with fields `inventorySha256`, `caseId`,
and `operation` (`driver` or `produced-program`). This selector binds the exact
invocation in the immutable inventory. Produced-program IDs append
`-produced-program` to their driver case ID. The verifier checks the observed
plan binding before comparing outputs.

The 14 driver orchestration cases require three authenticated observations of
the bound invocation in each run. The plain invocation supplies `exitCode`,
`stdout`, `stderr`, and `artifacts`. The `plan` object supplies the exit code
and raw stderr of `-###`. The `executedPhases` object supplies the exit code
and raw stderr of `-v`. The verifier extracts command lines and compares each
ordered argv and pipeline connection to the corresponding planned or verbose
invocation in the pinned #712 declarations. This includes the declared
verbosity arguments and the observed phase prefix for each failing case.
The verifier compares every transcript line against the bound reference.
In the verbose `compile-pipe` case, the assembler and compiler write to the
same stderr concurrently. The exact assembler version banner must appear
once after the assembler command and before the driver's `COMPILER_PATH`
footer. Within that window it can appear between compiler diagnostics. All
other lines retain their reference order. At command positions the verifier
checks indentation and decodes the argv declared by #712. Headings,
diagnostics and blank lines must match the reference after temporary-name
normalization.
An extra command or an ill-quoted command fails the mode.

For these 14 cases each candidate stream contains the raw `base64`, `bytes`
and `sha256`. After checking those bytes, the verifier applies the inventory's
`temporary-file-names` rule independently to each stream. A stem matching
`/tmp/cc[A-Za-z0-9]{6}` gets its first-seen number, and any original suffix
is preserved. The verifier first decodes quotes and escapes in command arguments. It rejects
reserved placeholders in both raw bytes and decoded argv. Only a complete
temporary path operand or option value receives a number in argv. The same
stem table spans all lines of one transcript and resets for the next stream.
The verifier compares normalized plain streams byte for byte and compares
artifact paths, presence, modes, and contents exactly. The separate four
produced-program observations and the base corpus retain exact stream comparison.

Receipt parsing uses strict bounded oracle JSON, with at most 4 MiB per receipt,
unique object keys, and exact field sets. Each supplemental corpus has at most
128 cases. Artifact access uses the bounded oracle file reader. Module
inventories have a 1 MiB limit and each archive or executable has a 64 MiB
limit in this version.
