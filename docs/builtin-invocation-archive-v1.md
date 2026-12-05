# Built-in invocation archive v1

`BuiltinInvocationArchiveDocument` captures a bounded portable terminal invocation artifact from an
invocation-bound receipt and its exact durable journal. It includes trusted workflow/task/prompt and
request/source/provider/model identities, the committed journal records, terminal outcome and usage,
candidate-change commitments, and shared captured filesystem/restoration/context audit commitments.
It contains no journal path, runtime endpoint, environment map or exception cause. The journal's
existing redaction applies to request/response payloads; path and callback identifiers in the new
metadata are commitments rather than plaintext.

Capture requires the active declared secrets. It refuses export when any committed journal record
does not already satisfy that policy (for example a prefix written under older, weaker rules), and
applies START's fail-closed identity check to archive-only identifiers (workflow, task ID and prompt
commitment) before serialization. It also scans the exact raw committed journal bytes and the exact
serialized archive bytes, failing closed on any declared spelling that serialization or record
separators would create. The runtime journal is never rewritten. The verifier accepts the
exact `[REDACTED]` string in place of a redacted integer tool argument, and skips only the length
bound of a string argument that contains the marker; type, enum and correlation checks still apply.

The loop now collects final captured changes and callback audits after cleanup and commits them in
TERMINAL. This includes staged edits from refused, cancelled and failed turns. Failed outcomes keep
an empty shared result-change digest while retaining their separate candidate changes. A candidate
is not promoted to accepted source by appearing in either collection. Checkpoints additionally retain
shared audit snapshots so a resumed journal keeps callback decisions from earlier segments. The new
checkpoint field is optional when reading older schema-2 states; missing historical audit evidence
is not supplied or invented during recovery.

Capture verifies the runtime journal against the receipt commitment before rendering. Independent
verification receives the expected workflow identities and journal commitment from a trusted caller;
it never chooses these from the artifact it is checking. It validates bounded strict JSON, complete
record inventory, canonical record bytes/length, sequence and hash chain, request identity, operation
pairing, terminal metadata, changes, audit schemas and usage. For a successful candidate transcript it
also rebuilds request/retry counts, usage totals, proposed/authorized tool calls, result correlation,
unique executed IDs and completion validation. Only the finite object/string/integer/enum/length/range
schema vocabulary used by current built-in tools is interpreted; archive-authored references, regexes
and other executable or unsupported schema extensions are rejected. Archive schema 2 additionally
reconciles reported and estimated input/output subtotals from MODEL_RESPONSE and MODEL_FAILURE
records against every checkpoint and the terminal receipt, including failed invocations. Schema 1
artifacts remain verifiable with their original aggregate-only accounting. Archives of resumed
schema-3 checkpoints preserve the original historical records, reconstruct their partitions from
per-response flags, and validate their aggregate before checking newer records.

The verifier performs no filesystem access or tool execution. The resulting immutable artifact can
be verified after its runtime journal is removed. Edits, missing/reordered/duplicate records, altered
receipt counters/changes/outcomes, substituted identities and cross-paired tool results fail. The
tool-result and schema-extension tests also rebuild a valid hash chain and supply its new commitment,
ensuring semantic verification adds checks beyond detecting an unchanged outer digest.

`candidateEvidenceComplete` means the terminal transcript is internally consistent, cleaned up and
free of indeterminate operations for a completed candidate turn. It is not factory provenance, a
compile/behavior result, accepted revision lineage or release qualification. Both the artifact's
`releaseQualified` and verified document's `releaseComplete` remain false. The current adapter handles
terminal journals; suspended checkpoints and damaged/torn journal prefixes remain private recovery
evidence and are not silently recast as terminal artifacts. Older terminal records lacking the new
final metadata cannot be exported through this version.

Seven archive tests cover portable verification/redaction, final failed/refused candidates, identity
substitution, terminal metadata changes, journal inventory/hash tamper, rehashed action/schema attacks
and parser/size/count bounds. The captured-resume integration test also verifies an archive retaining
the earlier segment's callback audit. Core v8 contains 115 cases: 109 passed locally, six live-terminal
skips, no failures/errors. Three shared ACP captured-filesystem cases also passed (118 combined,
112 passed, six skips):

```sh
./gradlew --offline test --tests 'decompengine.builtin.*' --tests 'decompengine.agent.*' \
  --tests 'decompengine.acp.AcpCapturedRepairFilesystemTest' --console=plain
```

#75/#77 remain open. The existing repair graph, project archive verifier and accepted-candidate
lineage still require ACP receipts. This document is the built-in producer/verifier needed for their
provider-neutral integration; it has not relaxed those gates. Factory provenance, immutable repair
history publication, project archive registration, compile/full retained-regression acceptance,
rollback lineage and comparative release evidence still require implementation and qualification.

Versioned tool observations additionally bind the registered tool name, call ID and schema
version. Verification checks every versioned result schema against a finite, non-executable
vocabulary and the known built-in contract, and validates successful text/JSON results against
it. Structured result redaction preserves JSON shape; only an exact redaction marker may
substitute for a masked integer, never a missing field or a container. Historical unversioned
tool records retain opaque-string verification and are not retrospectively assigned a schema.
