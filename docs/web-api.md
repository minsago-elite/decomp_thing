# Embedded workbench API and evidence contract

This is the D0.4 design contract for [#148](https://github.com/minsago-elite/decomp_thing/issues/148),
within [D0](https://github.com/minsago-elite/decomp_thing/milestone/26). It specifies implementation
work; it does not declare `/api/v1`, durable web attempts, event storage or Git support implemented.
Live scope remains in the owning GitHub issues. See [architecture](web-architecture.md),
[navigation](web-navigation.md), and [browser trust](web-trust.md).

The machine-readable boundary is [contract.schema.json](../contracts/web/v1/contract.schema.json).
Its representative success, error, request, event and report examples are synthetic contracts, not
execution or release evidence. Run `python3 contracts/web/v1/verify.py` using the existing
`fastjsonschema` development tool (`requirements/oracle-generation.txt`). The verifier checks
the positive and negative fixture manifest and selected cross-field invariants. D2 adds production
DTO/HTTP and generated TypeScript drift tests; fixture validation alone cannot prove those exist.

## Wire rules and compatibility

All paths below are relative to the configured `basePath`. The default is `/`; a configured prefix
must end in `/`. Construct URLs with this bootstrap value; never infer an origin or filesystem path
from report content. `/api/v1` is the major API namespace. JSON documents use UTF-8, camelCase,
`apiVersion: 1`, a `kind` discriminator and, for HTTP responses, a server-generated `requestId`.
Responses contain `data`; errors contain `error`. SSE event records have their own schema and
origin correlation ID and are independent of the connection's request ID. Every HTTP response
also carries `X-Request-ID`; that opaque ID contains no filename, token or user input.

`Accept: application/json` (or `*/*`) selects JSON; streams require `text/event-stream`. The
implemented raw exploration download responds as `application/octet-stream` and requires an
Accept range admitting that response type; its report descriptor still identifies the underlying
artifact as JSON. JSON mutation bodies require
`Content-Type: application/json`; upload requires `multipart/form-data` with exactly one `binary`
part. No request to `/api/**` receives SPA HTML, including unknown routes, malformed requests,
exceptions and unsupported methods. Unsupported methods return `405` plus `Allow`; unsupported
`Accept` returns `406`, and unsupported request content type returns `415`. `HEAD` support is
route-specific; permitted HEAD requests return the corresponding GET status and content headers
without a response body.
GET/HEAD never upload, queue, resume, cancel, accept, initialize Git, fetch or publish anything.

Request fixtures wrap the actual body as `{apiVersion, kind, data}` only to select the schema;
send `data` as the HTTP request body. Responses and event fixtures are the actual JSON wire shape.

The checked producer schema is intentionally closed: accidental fields, internal paths and enum
values fail verification. Readers may ignore additive response object fields within v1 after
validating all known fields, but must reject unknown request fields. New optional response fields
are compatible; removal, type/meaning changes and new required fields require a new major namespace.
An unknown response kind, enum, event type or producer report version renders an explicit
unsupported/unknown state; it never maps to success or accepted. Invalid JSON or known fields with
wrong types produce a decoder error, retain the previous snapshot as stale and disable dependent
mutations. Bootstrap negotiates supported API versions and UI/application build IDs. An incompatible
major produces a version recovery view; reloading cannot repeatedly replay a mutation.
An unsupported bootstrap contract clears private session/instance observations and displays an
explicit incompatible-version recovery message with a manual browser reload action. It offers
no retry that can replay a sign-in mutation. An unsupported logout response remains unconfirmed.

IDs are case-sensitive opaque strings. Clients must not parse their spelling or synthesize them.
The existing 32-character lowercase hexadecimal `Job.id` remains a valid `jobId`; migration must
preserve it. Strings called `sha256` are exactly 64 lowercase hexadecimal characters and describe
explicit bytes, not an unverified claim from the browser.

Every potentially 64-bit address, byte size, offset, count, sequence, token usage or duration is a
JSON string. Unsigned counts use canonical decimal `0|[1-9][0-9]*`, bounded to `2^64-1`; signed
quantities, when needed, use canonical signed decimal and an explicitly documented bound. Binary
addresses use `0x` followed by 1–16 lowercase hex digits with no redundant leading zero (except
`0x0`), preserving unsigned ELF values. Do not round-trip through JavaScript `Number` or a signed
Kotlin `Long` for `ULong` values. Compare counts with `BigInt` or validated decimal-string utilities.
Small, explicitly bounded page limits, HTTP status, line numbers and schema versions are numbers.
Finite confidence ratios remain numbers in `[0,1]` with their meaning and denominator displayed.
Binary payload snippets use lowercase hex, never implicit text decoding; strict UTF-8 text reads
report decoding failure and still allow a bounded byte view/download.


### Bootstrap build and listener identities

The current bootstrap producer reports `apiVersions`, `applicationBuildId`, `uiBuildId`,
configured upload/request/page limits, and explicit workflow capability states. Unavailable
workflow adapters remain unavailable; reading bootstrap does not launch a tool or workflow.
`applicationBuildId` identifies application bytes and `uiBuildId` identifies packaged UI bytes.
Neither identifies a running server. Runtime shows a mismatched page/server UI build and asks
for a reload; the decoder rejects an unsupported API major without replaying mutations.

`serverInstanceId` is an opaque, non-secret identity generated once per listener lifetime.
It remains stable across requests and browser sessions and changes when the server restarts,
including a restart of the same application/UI build on the same job store. It is not an
authorization token, durable job/run/revision identity, or proof that a tool is available.
The property is optional in the v1 schema so older servers remain compatible; absence means
unknown and is displayed as “Not reported”. Clients must not substitute a build hash for it.

Each successfully checked bootstrap publishes a fresh page-local session generation. Private
job, history, attempt/event and dashboard subtrees use that generation as their lifetime key,
so an intermediate checking render being coalesced cannot keep an old private cache or event
connection alive. A changed or unreported server instance also invalidates pending
instance-bound upload observations. Durable upload tickets retain their explicit reconciliation
path; the browser does not replay a mutation automatically. No identity enables workflow actions
or changes their separate capability/authorization gates.

### Unexpected internal API failures

The HTTP matrix exercises unexpected exceptions inside real v1/legacy request dispatchers,
including unknown v1 routes/majors and the shared versioned session/CSRF routes in legacy mode.
It requires `500 INTERNAL_ERROR`, JSON, no-store caching, matching opaque response/header IDs and
fixed messages without exception text or private values. A response already committed is closed;
the server does not attempt to append a second error envelope. Each scenario recovers through
a read under the original session, without changing stored job bytes, invoking a workflow or
replaying an ambiguous session mutation. This covers controller routing separately from the
direct error-renderer control; it does not establish live provider/tool behavior, complete
legacy sunset migration or production-release qualification.

## Resource and authority identities

| Identity | Meaning and lifetime | Must not be substituted with |
| --- | --- | --- |
| `jobId` | Persisted upload/library record, stable across restart and retries | Filename, binary path or content digest |
| `runId` | One explicit workflow attempt for one job; immutable workflow/input revision binding | Job status, agent session ID or retry count |
| `revisionId` | Immutable source snapshot registered to the job, with `sourceSha256` | Mutable current tree, Git branch, graph head pointer |
| `graphNodeId` | Canonical repair graph node carrying accepted/rejected/root status | Web run ID or source digest |
| `artifactId`, `fileId` | Server-issued identity resolved within a job and optional run/revision binding | Relative or absolute filesystem path |
| `cursor`, `sequence` | Durable stream position; cursor is opaque, sequence is a decimal string | Wall-clock ordering or an agent's per-invocation sequence |
| `repositoryId` | Managed repository registration, including its isolation policy | Remote URL or `.git` path |
| `worktreeId` | Registered source workspace plus repository association | Branch name or working directory |
| `operationId` | Durable Git operation, including cancellations and recovery | Request ID, current worker or Git process ID |
| `refId`, `objectId` | Server ref registration and full Git object identifier respectively | Display abbreviation, accepted revision or archive digest |

`revisionId` may identify a candidate as well as an accepted revision. Acceptance is a separate
verified relationship to canonical validation and publication evidence. Multiple graph nodes or Git
commits may contain identical source bytes. The registry records each relationship rather than
assuming a content hash identifies a workflow. If older records do not establish a run/revision
association, return null/unknown and show legacy evidence without inventing an association.

## HTTP route matrix

`J=/api/v1/jobs/{jobId}`, `R=J/runs/{runId}`, `V=J/revisions/{revisionId}` and
`G=J/repositories/{repositoryId}` abbreviate path prefixes, not literal routes. Every route uses
the local session boundary defined in the browser-trust document; session bootstrap is its sole
pre-session exception. A successful upload persists a job and never starts execution. Identical
bytes uploaded with a new idempotency key create a distinct job; content deduplication is an
internal storage optimization and must not merge identity, permissions or history.

| Method and route | Success document/status | Preconditions and ownership |
| --- | --- | --- |
| `POST /api/v1/session` | `200 session` | Single-use bootstrap token in body; same-origin/Host policy; #161 |
| `DELETE /api/v1/session` | `204` | Authorized CSRF-protected logout; #161 |
| `GET /api/v1/bootstrap` | `200 bootstrap` | Sanitized capabilities/readiness/build IDs/limits; #166 |
| `GET /api/v1/jobs` | `200 jobs` | Bounded cursor/filter query; #162 |
| `GET`, `HEAD /api/v1/recovery` | `200 recovery` | Private, bounded, display-only recovery-file summary; no query parameters |
| `GET`, `HEAD /api/v1/capacity` | `200 capacity` | Aggregate limits, occupancy and outcome counts; no query; #208/#591 |
| `GET /api/v1/support-export` | `200 supportExport` | Required query `scope=server` or `scope=job&jobId={jobId}`; explicitly scoped redacted diagnostic export; no default scope; audited; #177/#522 |
| `GET /api/v1/uploads/{uploadId}` | `200 uploadProgress` | Ephemeral session-bound transfer bytes and publication phase; #169 |
| `POST /api/v1/jobs` | `201 job`, `Location: J` | Multipart, upload limits, idempotency; #162 |
| `GET J` | `200 job`, ETag | Snapshot read; #159/#160 |
| `PATCH J` | `200 job`, strong ETag | Strict `jobOrganizationRequest` (only `label`, `archived`), session/Origin/CSRF, job If-Match and idempotency; changes no evidence; #510 |
| `DELETE J` | `202 operation`, `Location: J/operations/{operationId}` | Strict `jobDeletionRequest` (`confirmJobId`), session/Origin/CSRF, job If-Match, idempotency; refused with `409 RETENTION_PROTECTED` while protected; #507/#508 |
| `GET J/deletion-preview` | `200 jobDeletionPreview` | Read-only dry run: affected storage categories, protections, finality; #506/#511 |
| `GET J/operations/{operationId}` | `200 operation` | Durable `job.delete` audit/progress record, readable after the job is gone; #508 |
| `GET /api/v1/storage` | `200 storageSummary` | Read-only tolerant logical-byte accounting by category; #506 |
| `GET /api/v1/storage/maintenance-preview` | `200 maintenancePreview` | Read-only dry run of real maintenance; never writes or starts work; #506 |
| `GET J/runs`, `GET R` | `200 runs`, `200 run` | Bounded attempts or durable attempt snapshot; #160 |
| `GET R/progress-pin` | `200 progressPin`, strong run ETag | Current per-attempt journal pin; #172 |
| `PUT R/progress-pin` | `200 progressPin`, original result on keyed replay | Strict `progressPinRequest`, session/Origin/CSRF, run If-Match and idempotency; #172/#177 |
| `GET /api/v1/agent/preflight` | `200 agentPreflight` | Last explicit agent inspection result; never starts the agent; #493 |
| `POST /api/v1/agent/preflight` | `202 agentPreflight`, `409` while one runs | Strict `agentPreflightRequest` (`{"action":"inspect"}`), session/Origin/CSRF; starts one single-flight `preflight(WEB)`; #493 |
| `POST J/runs` | `202 run`, `Location: R` | `workflowStart` request, explicit option, server-approved limits, input policy and fresh readiness checks, job If-Match; #163/#478 |
| `POST R/cancel` | `202 run` or `200 run` if already terminal | Closed `workflowCancel` request, idempotent recorded intent, run If-Match; #163 |
| `POST R/recover` | `202 run`, `Location` of a new attempt | Closed `recover` request; explicit `retry` or capability-gated `resume`; run If-Match and idempotency; #486 |
| `GET R/controls` | `200 attemptControls`, strong run ETag | Read-only cancel/retry/resume eligibility with closed reasons; reserves nothing; #528/#529 |
| `GET R/snapshot` | `200 snapshot`, ETag | Run state and consistent event watermark; #174 |
| `GET R/queue-position` | `200 queuePosition` | Approximate sampled position of one queued attempt; no query, counts only; #530 |
| `GET R/logs/build` | `200 logRange` | Bounded redacted line range of the attempt's build log; `tail`/`fromLine`, `limit` ≤ 500, literal `search`; #523 |
| `GET R/logs/build/content` | `200 text/plain` attachment | The same redacted lines with a provenance header; no Range/conditional headers; #523 |
| `GET R/events` | `200 text/event-stream` | Resume with `Last-Event-ID` or `after`, never both; #174 |
| `GET R/events?transport=poll` | `200 events` | Same retention/cursor semantics, bounded page; #174 |
| `GET R/reports/{reportId}` | `200 report` | State may be missing/partial/unsupported/unknown; #165 |
| `GET R/source-catalog` | `200 sourceCatalog` | Bounded flat manifest metadata; selected durable job/run; #490 |
| `GET`, `HEAD R/reports/revision-validation` | `200 report` | Explicit graph and evidence-owner selection; checked normal summary and bounded case pages; #489, #543 |
| `GET`, `HEAD R/validation-history` | `200 validationHistory` | Bounded finalized-attempt, baseline and failed-operation history windows; see validation history discovery |
| `GET`, `HEAD R/revisions/{revisionId}/sources` | `200 revisionSources` | Bounded canonical input commitments for the selected persisted candidate; #490 |
| `GET`, `HEAD R/revisions/{revisionId}/source-directories/{directoryId}` | `200 revisionDirectory` | Lazy immediate children of canonical input prefixes; use `root` for the first directory; #188 |
| `GET`, `HEAD R/revisions/{revisionId}/source-files/{fileId}` | `200 revisionFile` | Recorded file metadata and opaque parent directory, without requesting its body; #188 |
| `GET`, `HEAD R/revisions/{revisionId}/source-files/{fileId}/chunk` | `200 sourceChunk` | Digest-verified bounded UTF-8 or hex ranges of a committed input; #490, #545 |
| `GET`, `HEAD R/revisions/{revisionId}/source-files/{fileId}/content` | `200 application/octet-stream` | Complete authorized input download, at most 8 MiB; #491, #545 |
| `GET`, `HEAD R/revisions/{revisionId}/functions` | `200 functionInventory` | Bounded, signed, filtered/sorted pages of the manifest-committed program model; explicit model/plan states; [program structure](web-program-structure.md); #534, #536 |
| `GET`, `HEAD R/revisions/{revisionId}/modules` | `200 moduleInventory` | Recorded totals/diagnostics and module pages; #535 |
| `GET`, `HEAD R/revisions/{revisionId}/modules/{moduleId}` | `200 moduleDetail` | One recorded module with owned-entity pages and revision source links; #535 |
| `GET`, `HEAD R/revisions/{revisionId}/{functions,globals,types}/{entityId}` | `200 entityDetail` | Bounded entity facts, cross-links and unrecorded fact families; optional `structureVersion` pin; #539, #540 |
| `GET J/revisions`, `GET V` | `200 revisions`, `200 revision` | Immutable source/acceptance bindings; #165/#199 |
| `GET V/sources`, `GET V/sources/{fileId}` | `200 files`, `200 file` | Bounded tree/page/read; #165/#188/#189 |
| `GET`, `HEAD R/revisions/{revisionId}/source-diff` | `200 sourceDiff` | Changed files against an explicit `baseRunId`/`baseRevisionId` of the same job, from recorded digests; #550 |
| `GET`, `HEAD R/revisions/{revisionId}/source-diff/file` | `200 sourceFileDiff` | One classified pair (`baseFileId` and/or `headFileId`), bounded hunk pages and explicit binary/oversize/budget states; #550 |
| `GET`, `HEAD R/revisions/{revisionId}/source-diff/patch` | `200 application/octet-stream` | Complete unified diff of one text comparison, no Range or conditional headers; #550 |
| `GET`, `HEAD R/revisions/{revisionId}/source-search` | `200 sourceSearch` | Explicit revision and query/byte/result/deadline bounds over canonical inputs; replaces the reserved `V/search`; #547, #548 |
| `GET`, `HEAD J/artifacts` | `200 artifacts` | Fixed attempt families; optional `runId`, with `revisionId` only together with `runId`; #551 |
| `GET`, `HEAD J/artifacts/{artifactId}` | `200 artifact` | One cataloged artifact descriptor; #551 |
| `GET`/`HEAD J/artifacts/{artifactId}/content` | `200`, `206`, `304` bytes | Digest-bound pinned stream, single byte range, strong ETag preconditions; #552 |
| `GET`, `HEAD R/revisions/{revisionId}/source-archive` | `200 sourceArchive` | Revision, recorded build, acceptance, archive digest, verification state and Git mapping before download; #554, #556 |
| `POST R/revisions/{revisionId}/archive-verifications` | `202 operation`, `Location` | Strict `archiveVerificationRequest` with the displayed digest, session/Origin/CSRF, `Idempotency-Key`; no binary execution; replaces the reserved `V/archive-verifications`; #555 |
| `GET`, `HEAD R/revisions/{revisionId}/archive-verifications/{operationId}` | `200 operation` | `archive.verify` operation state for this listener; #555 |
| `GET J/repositories` | `200 gitRepositories` | Capability-gated repository summary and latest 20 operations; implemented by #201 |
| `GET G`, `GET G/worktrees/{worktreeId}` | `200 gitWorkspace` | Capability-gated repository/worktree registry; implemented by #201 and #204 |
| `GET G/{status,history,diff,refs}` | `200 gitStatus`, `gitHistory`, `gitDiff`, `gitRefs` | Bounded, anchored pages; full object IDs; opaque file IDs; implemented by #202 |
| `GET G/worktrees` | `200 gitWorktrees` | Primary and linked work trees with owner and HEAD; implemented by #204 |
| `GET G/provenance/{objectId}`, `GET G/exports/{objectId}` | `200 gitProvenance`, `200 application/zip` | Exact-object provenance envelope and deterministic tree export; implemented by #205 |
| `GET G/{remotes,conflicts}` | Bounded typed Git read | Scoped worktree/ref/object IDs; #207/#210/#211 |
| `POST J/repositories` | `202 operation` | Strict `gitRepositoryInit`/`gitRepositoryAttach`, session/Origin/CSRF, job If-Match and idempotency; init/attach implemented by #201, clone #209 |
| `POST G/operations` | `202 operation` | Named action, selected file IDs, full guards, work-tree If-Match, idempotency; stage/unstage/commit by #203, branch/switch/worktree by #204, tag by #205, others #207–#212 |
| `GET G/operations/{operationId}` | `200 operation` | Durable outcome/recovery state; init/attach operations implemented by #201, others #209 |
| `POST G/operations/{operationId}/cancel` | `202 operation` or terminal `200` | Explicit cancellation, optimistic guard; #209 |

Schemas cover representative `session`, `bootstrap`, `job(s)`, `run`, `snapshot`, `events`,
`report`, `revision`, `artifact`, `gitWorkspace`, `operation`, errors and mutation requests.
The route matrix also reserves service-owned collection/detail DTOs (files, matches, refs, diffs
and metadata edits). Their owning issues must add exact bounded schemas and golden fixtures
before enabling those endpoints; this document does not claim those schemas or endpoints exist.
Optional PR publication remains a separately advertised #213 provider capability.

Collection defaults are 50 records, maximum 200. Invalid/out-of-range limits are `422`, not silently
clamped. Jobs default to `(createdAt DESC, jobId DESC)`; the opaque cursor binds the normalized
filter, sort, admission snapshot and last key. New inserts cannot appear midway through the same
snapshot or duplicate prior rows. Removed entries may be absent, and deletion is not repaired by
offset shifting. Expired snapshots return `410 CURSOR_EXPIRED` with guidance to refresh. Supported
job filters are bounded display-name search (256 characters), exact known status, inclusive
`createdAfter` and exclusive `createdBefore` RFC3339 instants, `sort=newest`
(default) or `sort=oldest` creation/identity ordering, and `archived=exclude` (default),
`all` or `only`. The search also matches a job's display label. Cursors cannot be reused across
resources, revisions or filters. Counts are optional and explicitly exact/estimated/unknown;
absence of a total never prevents page navigation.

### Route matrix qualification

`WebRouteMatrixTest` parses the table above and probes every documented method and route through
the real SPA listener. Foreign `Origin`, cross-site `Sec-Fetch-Site` and forwarding headers are
refused before route selection; private routes require a session and mutations the exact Origin,
JSON or multipart media type and CSRF token. A `405` lists every live method of the resource in
`Allow`, HEAD matches its GET status without a body, and wrong `Accept`, unknown queries and
out-of-range page limits are typed refusals. Every JSON body, including each error, validates
against `contract.schema.json`, and the route's success kind must be one the row names. Contract
request fixtures and malformed bodies are refused without changing stored bytes. A documented row
without a live matrix entry is reserved and must stay an authenticated `404 NOT_FOUND`; enabling it
requires adding its live methods and fixture outcome to the matrix. `verify.py` checks that every
success document named here is a schema kind or one of the reserved collection documents. Each
documented error status is produced by the matrix or owned by a named suite; `501` and `504` are
reserved and not emitted by the current producer, whose request deadline closes the exchange.

An exploration report whose file is missing, linked, nonregular, multiply named or over its byte
bound is an `unknown` report without an artifact descriptor, and its download is `404`. Browser
readable job artifacts and selected source inputs must have exactly one filesystem name.

## Errors, deadlines and concurrent mutations

The workflow-start transport accepts only the `workflowStart` data object (not
its fixture wrapper), bounded to 4096 bytes. It uses the shared local
session/Origin/JSON/CSRF mutation boundary before reading a body or job record.
It requires a canonical job target, no query, one strong job `If-Match`, one
16–128 character `Idempotency-Key`, and no other conditional headers. Both
identity fields must be present as bounded IDs or null; all four limit fields
must be canonical unsigned decimal strings. Duplicate keys, unknown fields,
invalid UTF-8, numeric JSON limits and arbitrary command/path fields are refused.
`launchSelection` is optional for legacy clients. When present it must contain
exactly the server-issued `capabilityId` and its `mode` (`tools`, `agent`, or
`evidence-only`); the server matches both against the selected workflow and
harness registration before admitting work. Run responses expose the recorded
selection, with `null` marking attempts that predate this field. Retry and
resume retain a recorded selection and are refused if that registration has
changed or disappeared. Idempotency binds the selection while old null-selection
receipts keep their original digest.

An admitted start returns `202 run`, its run `Location` and strong run ETag.
Replay returns the same retained run identity and current retained run state,
with `Idempotency-Replayed: true`, even after later work or a restart. It neither
requeues work nor promotes candidate output to acceptance. Key conflicts are
409, a fresh stale guard is 412, per-job active work is 409, admission capacity
is 429, and unavailable workflow/harness/limits are 503. Missing guards are 428;
invalid request values or unavailable accepted input are 422. Uncertain
publication returns a recovery failure without a success location. A scheduler
refusal that was durably recorded returns its failed run; another scheduling
exception requires reconciliation through the job and retained key.

The SPA server registers production durable adapters for exploration, agent
reconstruction, evidence-only reconstruction and repair; see
[production workflow adapters](#production-workflow-adapters-and-restart-reconciliation).
Admission rechecks the selected option's runtime prerequisites against a fresh
readiness snapshot after any keyed replay: a missing or undetermined
prerequisite returns `503 CAPABILITY_UNAVAILABLE` with its fixed reason message
and records nothing. The harness is an explicit choice: `harnessCapabilityId`
must name one registered option for the workflow (or null where the option has
none) and never falls back to another option. Limits must equal the advertised
defaults or, for options whose launch facts set `limitsAdjustable`, lower one or
more fields; a raised field returns 503. An input revision is refused with 422
`INPUT_REVISION_UNAVAILABLE` unless the option's `input` policy admits it, and an
option that requires a recorded revision returns 422 `INPUT_REVISION_REQUIRED`
when none is selected. Servers without registrations (the legacy UI and inert
embeddings) keep the existing 405 response without consuming a body. A retained
receipt keeps the route available for authenticated read-only replay after
registrations are removed; it does not enable fresh work.

The reserved cancellation transport has a closed `workflowCancel` data object:
exactly `{"action":"cancel"}`, bounded to 1024 bytes. The fixture wrapper is not
the HTTP body. Job/run identity comes from the canonical route, the optimistic
run guard from one strong `If-Match`, and replay identity from one 16–128 character
`Idempotency-Key`. No query, other conditional header, caller-selected actor,
command, path or execution target is accepted. The shared local
session/Origin/JSON/CSRF mutation policy must succeed before body consumption or
any service read. Duplicate keys, unknown fields and invalid UTF-8 are refused.

Cancellation returns the current retained `run`, its strong ETag and canonical
run `Location`. An originally nonterminal acknowledgement uses 202, even if a
queued task has already become cancelled by response time. An acknowledgement
recorded for an already terminal run uses 200. Replay preserves that original
status with `Idempotency-Replayed: true` and returns current run state without a
second signal or an old task version. The actor is derived only from the
authorized session; actor and receipt internals are not response fields. Neither
202 nor receipt replay asserts worker termination or promotes candidate output
to an accepted revision.

The cancellation handler now dispatches this route through
`WebJobMutationBoundary.authorizeCancellation`. The capability derives the actor
from the authorized session and calls the owned service coordinator; the HTTP
controller cannot select an actor or write storage directly. Fresh stale guards
return 412, conflicting retained intent 409, exhausted receipt capacity 429, and
unknown/foreign targets 404. Uncertain publication returns 503 without a success
location or signal. Running work without an owned task requires reconciliation.

`WebCancellationControllerTest` adds inert HTTP controls for queued/running
cancellation, concurrent replay, completion races, accepted-reference and
diagnostic preservation, guards, strict JSON, actor isolation, revocation,
capacity and publication faults. Service/storage restart coverage retains the
same listener's in-memory authorization service. It does not establish replay by
a new session after a full listener restart. These authored methods await their
own Actions qualification; browser and live model/binary runtime qualification
remain unfinished. Fresh starts on a server without registrations or retained
start receipts retain 405.

The recovery transport accepts only the closed `recover` data object (not its
fixture wrapper), bounded to 1024 bytes: `mode` is `retry` or `resume`, and
`expectedInputRevisionId` is the predecessor's recorded input revision or null for
the original upload. It uses the same shared session/Origin/JSON/CSRF boundary
before any body or service read, one strong run `If-Match`, one 16–128 character
`Idempotency-Key` and no query or other conditional header. Workflow, limits,
harness, checkpoint and paths are never caller fields; they come from the
trusted registration and the predecessor attempt.

Only the latest unsuccessful (failed, cancelled or interrupted) attempt can be
recovered, and only while its recorded input is the original upload or the
job's current accepted revision. A different expected input is 409
`INPUT_REVISION_CONFLICT`; an input that is no longer trusted evidence is 409
`INPUT_UNVERIFIED`, so recovery never silently starts from an unverified
workspace. `retry` always publishes a new queued attempt linked through
`previousRunId`, with `recovery.mode: retry` and no restored state. `resume`
requires the exact recorded harness identity and an adapter that can both
verify and consume a checkpoint. The successor records the admitted restoration
mode in `recovery.restores` (`agent-session` or `project-evidence`) and the
checkpoint digest. At dispatch the service rechecks both attempts, the digest
of the captured bytes, and the restoration mode. The continuation receives
a detached capture of at most 1 MiB. A changed checkpoint leaves the
successor `failed` with reason `refused` and no candidate. Replaying the
same command returns that successor. Unsupported or unsafe resume at admission is 409 with a specific code
(`RESUME_UNSUPPORTED`, `HARNESS_CHANGED`, `CHECKPOINT_MISSING`,
`CHECKPOINT_MISMATCH`, `CHECKPOINT_UNVERIFIED`, `WORKSPACE_UNVERIFIED`,
`SESSION_QUARANTINED`, `CLEANUP_UNVERIFIED`). A newer attempt is 409
`ATTEMPT_SUPERSEDED`, unfinished or completed predecessors 409
`ATTEMPT_ACTIVE`/`ATTEMPT_COMPLETED`, a stale run guard 412, a key reused for
different intent 409, admission capacity 429 and an unavailable workflow 503.

Success is `202 run` for the new attempt with its `Location` and ETag. The
recovery receipt shares the atomic attempt publication; its replay identity is
the predecessor, its version, the mode and the expected input, so a keyed replay
returns the same new attempt with `Idempotency-Replayed: true` before any
eligibility, capacity or capability check, and never schedules again. Without
registered workflows or retained keyed receipts the route answers 503
`CAPABILITY_UNAVAILABLE` without reading the body. Production adapters remain
unregistered, so packaged builds report retry and resume unavailable. The agent
reconstruction option declares the read-only `AgentSessionJournal` checkpoint
policy (#2018) but registers no continuation, so its resume is still
`RESUME_UNSUPPORTED`; live agent-session resume is pending B2 in
[#2020](https://github.com/minsago-elite/decomp_thing/issues/2020) (#68).

`GET R/controls` returns `attemptControls`: the run version and state, the
recorded input revision, `cancel`, `retry` and `resume` each with `available`
and a closed `reason`, the scope a resume would restore and any linked
`successorRunId`. It is computed from durable state and current owned work, is
private and read-only, and is not a reservation; each command re-checks its
guards. Browsers read it explicitly and never send a command on load or reload.

Errors carry `code`, safe `message`, `retryable`, optional field-level `details` and
`retryAfterMs`; the correlation ID connects to redacted server logs. A detail contains a JSON
pointer plus stable code/message and never the rejected value. Resource existence is disclosed
only after session authorization. EVENT_GAP additionally carries typed recovery metadata for
the selected resource and a fresh snapshot URL. Raw exceptions, commands, environment, paths and credentials
are never browser diagnostics.

| Status | Stable examples | Client action |
| --- | --- | --- |
| `400` | `MALFORMED_JSON`, `INVALID_CURSOR` | Fix syntax or reload cursor |
| `401` / `403` | `SESSION_REQUIRED`, `SESSION_EXPIRED`, `ORIGIN_DENIED`, `CSRF_DENIED` | Reauthenticate or correct deployment; no automatic mutation replay |
| `404` | `NOT_FOUND` | Keep selected identity visible and show missing resource |
| `405` / `406` / `415` | `METHOD_NOT_ALLOWED`, `NOT_ACCEPTABLE`, `UNSUPPORTED_MEDIA_TYPE` | Correct protocol |
| `409` | `ACTIVE_RUN`, `IDEMPOTENCY_CONFLICT`, `REF_CHANGED`, `WORKTREE_BUSY` | Refresh and require a reviewed new intent |
| `410` | `CURSOR_EXPIRED`, `EVENT_GAP`, `RESOURCE_GONE` | Reconcile snapshot or explain retention |
| `412` / `428` | `VERSION_CONFLICT`, `PRECONDITION_REQUIRED` | Refresh current state and guard |
| `413` / `422` | `BODY_TOO_LARGE`, `VALIDATION_FAILED`, `UNSUPPORTED_BINARY` | Show bounds or field errors |
| `429` | `QUOTA_EXCEEDED` | Honor `Retry-After` without duplicating work |
| `501` / `503` | `CAPABILITY_UNSUPPORTED`, `CAPABILITY_UNAVAILABLE`, `SERVER_DRAINING` | Explain reason and retain view |
| `500` / `504` | `INTERNAL_ERROR`, `DEADLINE_EXCEEDED` | Show request ID; reconcile uncertain mutation outcome |

An authorized streamed upload that reports a typed uncertain publication returns
`409 RECOVERY_REQUIRED` with `Location: <basePath>api/v1/jobs/<jobId>`. The existing
error envelope remains unchanged, with `retryable:false` and no `Retry-After`.
The location identifies the retained job for an authenticated read; it is not an
instruction to submit the upload again or an assertion that analysis completed.
Private filesystem causes and paths are withheld.

Until storage is reopened, the job read truthfully reports recovery is required.
The service also refuses further uploads. That separate
`503 RECOVERY_REQUIRED` refusal has no guessed job location. After explicit
restart/reconciliation, an upload with the same idempotency key and intent can
replay its retained publication receipt rather than create another job.

The server advertises stricter configured limits at bootstrap. Contract defaults are 30 seconds
for ordinary HTTP requests, 120 seconds for upload and 120 seconds download idle time; JSON bodies
are at most 1 MiB and complete upload requests at most 32 MiB. Stream source reads in at most
256 KiB chunks and log reads in at most 64 KiB chunks. Separate request admission, disk staging,
workflow queue, workers, event clients and output quotas prevent a long upload/run from blocking
status. Long workflows/Git operations return a durable identity within the admission deadline;
their independent execution/idle/byte limits are explicit in request/capabilities. Browser fetches
use AbortController when navigation becomes obsolete. Aborting a request or closing a tab is not
a workflow cancellation. Never report a disconnected stream as a failed run.

Every mutation except single-use session bootstrap/logout requires `Idempotency-Key` (opaque,
16–128 characters). Scope it to the authenticated principal, method and canonical target. Persist
key, normalized request digest (including preconditions and upload content digest), decision and
result identity atomically with admission, before execution. Repeating the exact request returns
the original status/identity with `Idempotency-Replayed: true`, even when its old If-Match guard
would now be stale; the key lookup precedes a fresh precondition evaluation. Reusing the key with
different intent gives `409 IDEMPOTENCY_CONFLICT`. Keys survive restart and remain for at least
24 hours after terminal operation state; resource retention preserves a tombstone through that
window. A browser never automatically retries an expired key or ambiguous non-idempotent request.
It resolves the known job/run/operation or refreshes before asking for a fresh explicit action.

Mutable resources return a strong ETag derived from an opaque `version`. `If-Match` is mandatory
on changes to an existing resource; missing and stale guards produce `428` and `412`. The server
checks authorization, guard, accepted input revision, queue admission and transition under the
same transaction/lock that records the action. One active source-mutating run per job/worktree is
the default. Returning `202` means the intent is durably admitted; `completed` means the operation
ended, and says nothing about validation or acceptance. Cancelling is a recorded intermediate
state until workers report cleanup; a completion race returns the authoritative terminal state.
Retry/resume create a distinct run referencing the previous attempt and preserve its evidence.
Restart marks abandoned active attempts interrupted and reconciles committed publication journals;
it never silently launches execution or duplicates accepted publication.

### Production workflow adapters and restart reconciliation

Each adapter reuses the CLI implementation: `explore` is wired to the existing
automatic explorer but production dispatch is disabled pending helper ownership
and cancellation qualification (#71); `reconstruct`
runs archival reconstruction with the bundled Ghidra analyzer and either the
configured agent harness (ACP or the deprecated legacy adapter selected by
`ACP_HARNESS`) or the explicit agent-free evidence-only profile, with no
credential-based fallback between them; `repair` copies the selected recorded
revision's retained source tree into the new attempt and runs the secure repair
runtime there, so the selected revision's evidence is never modified.

Every adapter runs its body on an owned child thread and enforces the attempt's
recorded limits: wall-clock time, idle time (no new output or agent progress),
the byte total of the attempt's own report directory and, where metered, agent
tool calls (identities are distinct within each agent invocation and summed across
invocations; a returned receipt reporting more calls raises the count). Limits are
checked again when a body finishes between samples. A breach or cancellation
interrupts the child, and the adapter does not return while that child thread is
alive. Exploration's angr and strings helpers still have an ownership gap: a
leader can fork a pipe-holding child and exit between descendant samples, leaving
cancellation blocked on an unobserved writer. Observed-descendant cleanup does
not fix this race. Production exploration is therefore refused at admission and
at direct adapter execution; the explicit inert test seam qualifies only executor
and service controls, not process cleanup. Breaches in enabled adapters record
`LIMIT_EXHAUSTED`; cancellation and shutdown keep their existing `CANCELLED` and
`PROCESS_INTERRUPTED` outcomes. Repair's tool-call ceiling is structural (five
iterations, each one agent invocation bounded at 256 tool calls), so its limits
are fixed. Usage records wall-clock time and, for agent reconstruction, tool
calls and any returned token counts. Report paths stay internal.

Reconstruction and repair record a candidate whenever a canonical source digest
exists: the schema-3 build contract's `sourceRevisionSha256`, or the repair
graph's published head. The revision identifier is derived from the digest, so
one identifier can never name different sources. A candidate is never
acceptance. Production repair acceptance publication is **disabled** pending a
qualified workflow-owned, bounded, read-only attestation of installed canonical
sources, retained blobs and receipt bodies, including binary/profile/corpus and
invocation bindings (#478). The recorded repair-history reader is diagnostic
metadata only and must never authorize acceptance, even for a recorded accepted
head or baseline. The explicit test-only publication seam exercises service/store
integration with inert graphs; it is not production acceptance evidence. The
service publication infrastructure rechecks the persisted candidate, versions and
that the attempt is still the latest before recording any trusted reference.

No production option registers a checkpoint continuation, so `POST R/recover` and
`GET R/controls` report resume as `RESUME_UNSUPPORTED`. Only agent reconstruction
declares a checkpoint policy: `AgentSessionCheckpointPolicy` reconciles each module
journal under the predecessor's `.decomp-agent-sessions` through
`AgentSessionJournal.inspect`. Inspection is bounded and read-only: it never locks,
quarantines or records a decision. A quarantined or failed-load session maps to
`SESSION_QUARANTINED`, unverified process cleanup to `CLEANUP_UNVERIFIED`, a
workspace that differs from the durable hashes to `WORKSPACE_UNVERIFIED`, a tampered
or misfiled journal to `CHECKPOINT_MISMATCH`, no completed conversation to
`CHECKPOINT_MISSING`, and completed, cleanup-verified journals to a verified
`agent-session` checkpoint. That checkpoint is an upper bound and is covered only by
fixture journals. Inspection reads descriptor-relative: ancestors are opened without
following links, entries are pinned and their type, permissions, link count and
lock inode are checked before any readable open, and each name is revalidated after
its read. A final bounded pass rechecks every journal's record, markers and directory
membership before `Verified` is returned. Its threat model: inspection is an advisory,
point-in-time, read-only check. The journal directory is private to its owner (same
uid), and the owner's publication protocol is trusted. A hostile same-uid process that
renames entries inside the owner's journal is out of scope, because it could already
rewrite anything there; for example, renaming the lock inode over `session.json`
between the alias check and the read could release the owner's lock, and the owner
protocol never does that. A verified result authorizes nothing by itself: any future
live resume ([#2020](https://github.com/minsago-elite/decomp_thing/issues/2020), B2)
must revalidate the journal under the owner's own lock before acting on it. Agent execution also stays fenced by module-compilation
containment. Live agent-session resume is pending B2 in
[#2020](https://github.com/minsago-elite/decomp_thing/issues/2020). An explicit retry starts a
fresh linked attempt with the predecessor's own option and recorded (possibly
lowered) limits; recovery never raises them. A new recovery command passes the same
runtime-prerequisite admission as a fresh start, including the bounded sandbox check
at submission, while a keyed replay stays read-only. A repair retry
re-resolves the predecessor's recorded input revision (accepted or completed
candidate) and copies its retained source afresh; if that revision is no longer
retained, retry is refused with `INPUT_UNVERIFIED`.

Startup recovery keeps its existing transitions and then reconciles. Queued
attempts become `interrupted` with no `startedAt`: they never executed. Active
attempts become `interrupted` with their `startedAt` and partial evidence. Neither
is resumed or re-executed. Completed production repair candidates remain
unpublished until qualified attestation exists; existing acceptances are never
repeated or replaced. Registered trusted publication adapters (currently inert
test controls) share the recovery operation's admitted inventory, aggregate read
and retention allowances, and cancellation checkpoints, including final mutation
rechecks. A limit or cancellation after recovery changes began retains outcome
uncertainty; an earlier durable acceptance is not rolled back or repeated.
Reconciliation never executes a binary, model or adapter body.

### Admission and overload

The following request-admission bounds are reported by `GET /api/v1/capacity` (`WebAdmissionLimits`).
They do **not** cap all accepted TCP connections: the JDK can accept silent sockets before submitting an executor
task, so neither the executor watchdog nor the listen backlog bounds those sockets. No accepted-connection count
cap is configured here; that part of #589 remains open, and capacity occupancy is not a socket count.

| Bound | Default | Enforcement |
| --- | --- | --- |
| HTTP workers / queued requests | 16 / 64 | Bounded executor (not a bound on pre-dispatch accepted sockets) |
| Overload responders | 2, no queue | Fixed `429 SERVER_BUSY` without routing, session or storage access |
| Listen backlog | 64 | Kernel accept queue |
| Header deadline | 10 s | From worker start through header parsing and header-limit/overload refusal cleanup; interruption aborts blocked socket-channel I/O even when response close is draining an unfinished body. Applies on the responder tier too; not to silent sockets before executor dispatch |
| Request deadline | 30 s (120 s for multipart uploads) | Schedules `exchange.close()`; does not interrupt the worker or guarantee recovery from blocked refusal cleanup (see below) |
| Header count / bytes | 100 / 32 KiB | `431 HEADERS_TOO_LARGE`, `Connection: close` |
| JSON response / request bodies | 1 MiB response; per-route request ceilings (1–4 KiB mutations) | Checked before serialization or parsing |
| Upload body | 32 MiB | `413 UPLOAD_TOO_LARGE` |
| Event streams | 16 total, 2 per session, 30 s lifetime | `429 STREAM_LIMIT`; streams hold no file descriptor between polls |

A request that finds every worker and queue slot taken is answered immediately with `429` and the fixed error code
`SERVER_BUSY` (`retryable: true`, `retryAfterMs: "30000"`, `Retry-After: 30`, `Cache-Control: no-store`,
`Connection: close`), in the same error envelope as every other denial. The 30-second guidance matches the configured
request deadline; it is retry guidance, not a guarantee that a worker or capacity will be available then. If the responder
pool is also busy, the connection is closed without a response; clients should treat a reset connection like `SERVER_BUSY`.
Response bodies are produced in memory before writing, so a slow reader holds no storage descriptor while its response
is written.

**Remaining request-deadline gap (#589):** requests that pass header admission disable the interrupting header watchdog
and rely on `exchange.close()` at the request deadline. An ordinary authorization or other routing refusal can block while
closing its response, because the JDK drains an incomplete fixed-length or chunked request body. If that drain is already
blocked, the later exchange close need not abort it; the worker and socket descriptor can remain occupied beyond the
request budget. This includes unauthenticated refusals with otherwise admissible headers. The interrupting cleanup bound
for early `431` header-limit and `429 SERVER_BUSY` refusals does not cover these ordinary refusals. Effective ordinary-refusal
cancellation and real-listener qualification with peers held open remain required under #589; do not infer unconditional
worker, staging or descriptor recovery from the configured request deadline or its closure counter.

`GET`/`HEAD /api/v1/capacity` (session, no query) returns `capacity`: the limits above, sampled worker/queue/responder/
stream occupancy, aggregate outcome counts for the listener lifetime (successful, client and server errors, closed
without response, overload responses and closures, header/request deadline closures, header-limit rejections) and
`failureReasons` counted by fixed public error code (unknown codes count as `UNCLASSIFIED`). It never contains a path,
query, header, body, job identity or exception text. The diagnostic log carries the same vocabulary: per-failure
`web-http-failure` lines, a rate-limited `web-overload` line when overload begins (at most once a minute) and a
`web-capacity-summary` line at shutdown. `headerDeadlineClosures` includes aborted header-limit and overload refusal
cleanup as well as unfinished header blocks. Refusal cleanup is checked with incomplete fixed-length and chunked bodies
while the client peers remain open; executor occupancy, peer EOF and Linux descriptor recovery are asserted.

### Shutdown and resource recovery

Stop publishes cancellation first, then closes the listener (new connections are refused) before it interrupts owned
workers, so no request can join work that is being stopped. Queued work is persisted as discarded and running work as
interrupted/failed (never complete); a worker that outlives the grace period keeps storage ownership until it exits,
and startup recovery marks any abandoned attempt `interrupted`. `WebResourceBaselineTest` repeats workload, slow-client
and shutdown cycles with fake workers and requires listener/worker/deadline threads, descriptors and upload staging to
return to the pre-server baseline (heap within 64 MiB); it records the measurements in
`build/reports/web-resource-baseline/measurements.json`.

## Bootstrap and capability truth

Bootstrap contains API/UI/application versions, `basePath`, readiness, sanitized runtime versions,
session expiry, an in-memory CSRF token, limits and
capabilities. Readiness distinguishes `ready`, `degraded`, `draining` and `unavailable`. Capabilities
have stable IDs, `supported`, `unavailable`, `unsupported` or `unknown` state, safe reason codes,
supported workflow names, configured bounds and (where applicable) harness contract version.
`supported` requires both an implemented route/service and satisfied runtime preflight. Configured
harness selection is not evidence that a session ran. Missing binaries/configuration produce
unavailable; unfinished built-in/ACP resume/permission/Git features remain unsupported or unknown.
Never enable controls from a fixture, environment variable name, endpoint guess or frontend flag.

The job's workflow availability view displays the contract version and execution
limits in that last authenticated capability report. Wall-clock and idle limits
retain their exact decimal millisecond values; output bytes and tool-call counts
also retain every decimal digit, including values above JavaScript's exact integer
range. Missing metadata is labelled not reported. A reported zero stays zero;
the view assigns it no unlimited or unsupported meaning. Reports without an
assigned workflow stay in the general capability section.

Workflow capabilities name one launchable option each (`workflow-explore-tools`,
`workflow-reconstruct-agent`, `workflow-reconstruct-evidence-only`,
`workflow-repair-agent`). Their `launch` object carries the server's launch
facts: the `harnessCapabilityId` a start must submit, the execution `mode`
(`tools`, `agent` or `evidence-only`), whether the option executes the uploaded
binary or contacts the configured agent, its required tools, its input-revision
policy (`none`, `accepted-optional` or `recorded-required`) and whether its
`limits` are adjustable. For a launch option, `limits` are the server-approved
defaults and, when adjustable, per-field ceilings. `agentContractVersion` is
reported exactly for options that contact an agent. `supported` means every
declared prerequisite (sandbox helpers, bundled Ghidra, a configured agent
harness, qualified exploration helper ownership and, for repair, a
production-qualified contained repair validator) was
established by the current readiness observation. Workflow prerequisites follow the
same passive rule as harness readiness: a page load reads configuration and file
metadata only (helper executability, bundled Ghidra presence) and launches no
helper. Otherwise-qualified options that execute the binary report `unknown` with
`SANDBOX_HELPER_UNCHECKED` ("checked when this workflow starts") unless a recent
explicit agent preflight already checked the helpers. Starting a workflow is itself
an explicit operator action: when the selected option needs the sandbox, its other
prerequisites hold and the helpers are unchecked, `POST J/runs` runs the same
bounded helper check (at most five seconds) before admission; a keyed replay still
returns its recorded run whatever the check reports. It needs no configured agent and no prior
preflight. A failed or timed-out check refuses the start, with
`503 CAPABILITY_UNAVAILABLE` and its fixed reason message; nothing is recorded.
Evidence-only reconstruction needs only Ghidra presence. Production exploration
reports `unavailable` / `EXPLORATION_HELPERS_UNQUALIFIED` when readiness facts are
present, even if sandbox inspection succeeded. It refuses fresh starts and retries
without recording a new attempt, skips the unnecessary helper probe, and refuses
direct execution before starting an engine or worker. No environment flag opens
this qualification gate. A missing readiness snapshot remains `unknown` and also
cannot authorize execution. Until the secure repair runtime's validator
qualification gate opens, repair reports
`REPAIR_VALIDATOR_UNQUALIFIED` and is refused at admission. A missing prerequisite
is `unavailable` with its fixed reason code, and a probe that did not finish makes
the option `unknown`. Workflows without a production adapter (`build`,
`validate`) are reported `unsupported` with `WORKFLOW_NOT_IMPLEMENTED`. Every
other capability has `launch: null`. `launch` is optional within v1: an older
producer omits it, and clients treat absence like null (no launch facts, no start
control). Launch facts describe adapters; admission
rechecks registration, limits, input and readiness.

These are report-level observations, separate from an individual attempt's
recorded limits and job-specific admission. Displaying them performs no new
request, preflight, provider selection or workflow action. Implementation-version,
deprecation, selection and full workflow qualification requirements remain open.

Runtime information uses allowlisted implementation/version/platform names and effective limit
values. It excludes absolute installations/worktrees, environment values, credential-bearing
URLs, agent resume secrets and raw process command lines. The session response carries a CSRF
token for in-memory use only; authenticated bootstrap restores it after reload. Cookies/session
policy belong to #161. API credentials and Git
credentials never enter bootstrap, normal responses, browser storage, query parameters or logs.

## Event journal and presentation mapping

The transport-neutral [agent contract](agent-execution-contract.md) and
`AgentExecutionEvent` remain the event source for agent activity. The web adapter does not create
an alternate agent protocol. Within a run the server assigns a durable monotonic decimal
`sequence` and opaque `cursor`; it separately records `agentInvocationId` and the source
`agentSequence` because source sequences can restart for a new invocation. Persist event and
state transition together (or reconcile from a transactional outbox) before delivery.

| Shared source | Web event type | Presentation boundary |
| --- | --- | --- |
| `AgentMessageEvent` | `agent.message` | message ID, role, bounded text delta and completed flag |
| `AgentPlanEvent` | `agent.plan` | bounded plan snapshot with IDs/descriptions/statuses |
| `AgentToolEvent` | `agent.tool` | tool ID/title/status; allowlisted redacted details, artifact ID for bounded output |
| `AgentPermissionEvent` | `agent.permission` | recorded decision, request ID and safe explanation; not a new authorization grant |
| `AgentFileChangeEvent` | `agent.fileChange` | registered file ID plus reported digests/kind/size; unaccepted until validation |
| `AgentExecutionResult` / `AgentFailure` | `agent.stopped` / `agent.failed` | exact stop/failure classification and available usage; completion is not acceptance |
| Durable run service | `run.state`, `evidence.available` | persisted state/version or newly registered evidence reference |
| Web transport | `retention.gap`, `snapshot.required` | recovery control; never agent execution evidence |

The representative `agent.message`, `run.state`, `evidence.available` and `retention.gap` schemas
exercise the wrapper. Other event variants require exact payload schemas before #174 enables them.
Tool messages and model output are plain untrusted text, not executable markup or actions.
`#69` owns acquisition and faithful mapping of ACP plans/messages/tools/progress;
`#79` owns shared harness selection/evidence parity. D4 owns the durable web journal, cursors,
redaction, bounds and browser reconciliation. This division does not mark unfinished #69/#79
features complete or permit a web adapter to bypass their policies.

Use `GET R/snapshot` first. It returns run state/version, known revision/acceptance references,
and `throughCursor` at one consistent journal watermark. Connect to `R/events` after that cursor.
For persisted records, SSE `id` is the cursor, `event` is the event type, and `data` is the JSON event document. At-least-once
delivery permits duplicates and disconnects at any byte; the client applies an event only once
per cursor, preserves increasing sequence order and refetches on an unexplained discontinuity.
Events at or before the snapshot watermark cannot regress state. Terminal events are reconciled
against the authoritative run snapshot before displaying final acceptance.

Retain at most 10,000 events or 16 MiB per run, whichever bound is hit first, and by default expire
terminal-run event records after 24 hours. Durable run/revision/evidence records outlive event
retention. A cursor older than retention returns `410 EVENT_GAP` before stream headers, or a
`retention.gap` control event if eviction happens after connection, then closes. A gap is not a
journal entry: its cursor/sequence are null, it has no SSE `id`, and it cannot advance the client's
durable position. Polling reports the gap as `410`, not an entry in a persisted event page. Include
`requestedCursor`, `oldestCursor`, `latestCursor` and an actionable snapshot URL. A transport
gap never fabricates missing tool output. Re-read the snapshot, mark unavailable history, and
resume from its watermark. Invalid or foreign cursors return `400 INVALID_CURSOR`.

Send heartbeat comments at 15-second intervals with no state meaning. Reconnect after 30 seconds
without bytes, with jittered exponential delays from 1 to 30 seconds. After three failed stream
attempts, poll `R/events?transport=poll&after=...&limit=...`; poll every 2 seconds while active,
backing off to 30 seconds on repeated failures and honoring `Retry-After`. Polling uses the same
event records, cursors, gaps and snapshot reconciliation. Stop active polling after a terminal
snapshot; refresh on explicit user action or focus if stale. Session expiry stops reconnection
and asks for reauthentication without replaying work. Each tab may subscribe independently
within advertised limits; tabs exchange only non-secret invalidation hints and do not own run state.

## Evidence and revision adapters

The browser reads typed presentation views and opaque references; it never parses paths from an
HTML fragment or decides acceptance from an unversioned report. Every report adapter returns its
own `adapterVersion`, declared producer format/version, source artifact digest, job/run/revision
binding, `state`, completeness, provenance limitations and explicit acceptance state. States are
`available`, `partial`, `missing`, `unsupported`, `unknown`, `invalid` or `incompatible`.
Missing is a known absent report; unknown means the association/meaning cannot be established.
Partial means available observations cover less than the declared scope. None implies pass.

Both implemented report adapters (`reports/exploration` and `reports/revision-validation`)
map the evidence conditions onto these states the same way, and withhold `summary` in every
state except `available`:

| Evidence condition | `state` | Exploration adapter | Revision-validation adapter |
| --- | --- | --- | --- |
| Unavailable: bytes missing, unreadable or changed during the bounded read | `unknown` | no captured report bytes | no normal receipt, or receipt bytes not captured |
| Incomplete: fewer observations than the declared scope | `partial` | absent producer fields, versioned failure records, a version-2 report without `state` | missing required scope, diff or identity evidence |
| Unsupported producer version | `unsupported` | well-typed `schema`/`schemaVersion` it does not support | unsupported producer schema |
| Corrupt or inconsistent bytes | `invalid` | malformed JSON, nesting deeper than 32, count/array mismatch, non-decimal counts, any present field of the wrong producer type, a mistyped `schema`/`schemaVersion`, a version-2 `state` other than `"complete"`, `"complete"` with missing fields, unknown version-2 fields | malformed or inconsistent receipt evidence |
| Structurally checked observations | `available` | exact counts with `authority: observations` | checked normal receipt and result |

`WebExplorationReportTest`, `WebExplorationPreparationReportTest`,
`RecordedRepairValidationDiagnosticTest` and `RecordedRepairValidationCasesTest` cover each row.

The exploration adapter recognizes success schema `decomp-exploration` version 2 by `schema` and
`schemaVersion` alone; `state` is a payload value of that version, not part of recognition:

- `state` absent: `partial`, even when every other field is present.
- `state: "complete"` with every field: `available` when the fields are consistent.
- `state: "complete"` with a missing field, or any other `state` value (another string, a number): `invalid`.
- A `schema` that is not a JSON string or a `schemaVersion` that is not a JSON integer: `invalid`,
  not `unsupported`. Only a well-typed declaration this adapter does not support is `unsupported`.
- A field outside the version-2 set: `invalid`, in partial and complete reports alike.

Every field a report carries must have the producer's JSON type, whether the report is complete
or partial, and in the legacy unversioned shape as well as version 2. A present but mistyped field
is `invalid`, never `partial`. For example: `angr` must be an object or `null`; counts are unsigned
decimal integers; flags are literal booleans; retained `stdinHex` is lowercase hexadecimal text.
Presence and cross-field consistency (for example `candidateCount` equal to the candidate list
length) are checked only when every field is present.

Version-2 rows are checked against the same rules as the SPA's retained-case reader
(`frontend/src/jobs/explorationCases.ts`), so a report classified `available` can always be opened
there:

- A candidate has exactly `id`, `source`, `args` and `stdinHex`. `id` and `source` are non-empty
  strings of at most 128 characters, `args` is an array of at most 256 strings, and `stdinHex` is
  lowercase hexadecimal. Candidate ids are distinct, and there are at most 1,000 candidates and
  64 distinct sources.
- An observation has exactly `candidateId`, `signature`, `exitCode`, `stdoutHex`, `stderrHex` and
  `networkIsolated`. `exitCode` is a JSON integer in the signed 32-bit range, `networkIsolated` is a
  literal boolean, both streams are lowercase hexadecimal, and `signature` equals
  `exitCode:stdoutHex:stderrHex`. Each candidate has at most one observation, and there are at most
  1,000 observations.
- These row rules apply to partial and complete reports. Only a complete report must also have
  every observation name a listed candidate, retained identities distinct from candidate ids, and
  at most 64 sources including the retained-regression source.

`WebExplorationReportTest` and `frontend/tests/exploration-cases.test.tsx` share one case list,
`src/test/resources/web/exploration-v2-agreement.json`. The SPA must accept exactly the complete
reports that the classifier marks `available`. The legacy unversioned shape keeps its tolerant row
handling: malformed candidate or observation rows there are shown as not reported.

The exploration classifier parses with the same nesting bound as the redacted report projection
(`WebReportProjection.MAXIMUM_REPORT_DEPTH`, 32 levels). A report nested more deeply is `invalid`
rather than `available`, so an available report cannot fail its JSON download for depth alone.

The default legacy `GET /jobs/{J}` page uses the same exploration-state classifier on one bounded
capture of the selected report. It distinguishes unknown, partial, unsupported and invalid data;
only `available` data shows summary metrics and candidate rows. A legacy page's `available` label
has the same limited meaning as the adapter state above: structure was checked, not acceptance or
behavioral equivalence. Summary metrics, including the baseline output-signature count, come from
the validated captured bytes. Candidate rows come only from the redacted report projection that
the JSON download serves. Candidates are paired with observations by their original identifiers,
because distinct identifiers can redact to the same text. Recorded standard output is decoded from
hexadecimal and the redaction policy is applied to the decoded text before it is clipped and
escaped. When the projection cannot supply rows, the page shows summary metrics and states that
candidate rows are withheld instead of showing an empty table. Downloading the report performs a
fresh bounded artifact read, separate from the capture used for classification. The legacy reconstruction-progress and repair-history
panels print recorded counts (completed/total units, attempted/maximum attempts, attempt index)
as their exact canonical decimal values and label an absent or malformed count as not reported,
never as zero.

`available` means the adapter verified the report's structure and bindings, not that the
reconstruction was accepted: `acceptance` stays `not-evaluated` unless an acceptance artifact
supplies it.

Sizes, counts and addresses keep their exact values on the wire and in the SPA. Unsigned
counts and byte sizes are canonical decimal strings, and the SPA prints them unchanged
(`formatExactBytes` adds only a unit label, never `Number` rounding). The legacy HTML page adds a
human-readable binary unit and preserves the exact decimal byte count in parentheses (for example,
`1.5 MiB (1572864 bytes)`; `KiB` uses 1,024 bytes and `MiB` uses 1,048,576 bytes). ELF entry addresses are
hexadecimal strings shown as sent. Timestamps keep their original fractional digits and
offset; the SPA only replaces `T` with a space and a trailing `Z` with ` UTC`. The exploration
confidence `score` is the one JSON number, a producer ratio in `[0, 1]`, shown as received in both
the SPA and legacy HTML (the optional legacy gauge uses a numeric value only for its visual scale).
The output-signature chart compares counters using `BigInt`. It calculates the approximate
bar width with `Number(added) / Number(total)`. The table, accessible description, report
summary and exported counts retain the original decimal strings.

The exploration and recorded revision-validation report contracts contain no address fields.
The job metadata contract carries the ELF entry address, and revision structure APIs describe
addresses within a selected revision. Validation stream totals use decimal strings. Preview
prefix and text lengths use bounded JSON integers, with at most 128 retained bytes per stream.
A validation case page contains at most 20 rows.

Each report carries its provenance: the `binding` (job, run, revision), `sourceArtifact`
digest descriptor, `producerSchemaVersion`, `adapterVersion` and `limitations`.

For exploration reports, `producerSchemaVersion` names a producer version only after the adapter
validated the bytes as that version. It is `1` for a valid version-1 failure record (`partial`).
It is `2` for a version-2 success report, both when the report is `available` and when it is
`partial` because `state` is absent. It is `null` for the legacy unversioned shape, and for every
`invalid`, `unsupported` and `unknown` result, including a malformed version-1 failure record or a
malformed version-2 report. The SPA accepts version 2 as `available` with a summary or `partial`
without one, and reads retained cases only from an `available` version-2 report.

An exploration confidence score reports observed input/output breadth and active isolation,
never universal equivalence. A graph root is an initial snapshot, not an accepted repair.
For graph-backed revision acceptance, canonical accepted nodes, validation evidence, agent receipt binding and source
digest must agree before `acceptance: accepted`. Fixture/generated labels and test-only
publication cannot become release acceptance. On digest/schema/binding mismatch, return invalid
or incompatible and disable dependent actions; do not overwrite source evidence with a repaired
presentation record. `SourceTree.kt` also records module checkpoint acceptance and each file's
`acceptedImplementation`; these concern declared module implementation scope, not final source-tree
acceptance. Show them with their scope and source digest. The representative accepted `revision`
schema deliberately covers the graph-backed authority; another producer's publication authority
requires an explicit adapter/schema extension with equivalent source/evidence binding before it
can publish final acceptance. Derived counts, summaries and compatibility projections do not acquire the
authority of their inputs. Raw artifacts retain their immutable bytes and explicit content type;
sanitized derivatives have separate identity, digest and provenance.

| DTO fields | Authoritative current source or explicit implementation owner |
| --- | --- |
| `workflowCancel.action` | Constant caller intent only. The route selects job/run, If-Match selects the run version, and the shared authorized session supplies the actor. No body field chooses an actor, command or execution target. HTTP integration remains owned by #485. |
| `progressPin.jobId/runId/version/pinned` | Selected durable `WorkflowAttempt` for GET; atomic `WorkflowPinAuditEntry` original result for PUT/replay. No actor, key digest or receipt internals are public. |
| `job.jobId`, display filename, timestamps | `Jobs.kt: Job.id/filename/createdAt/updatedAt`; never expose `binaryPath` |
| `job.sizeBytes`, `binary.*` | `Job.sizeBytes` to decimal string; `ElfMetadata` names/format and unsigned `entryPoint` to hex. V1 must not reuse lossy/signed `Job.toJson()` numerics |
| `job.version/status/latestRunId/acceptedRevisionId` | #160 durable adapter/registry. Legacy `Job.status` is only historical workflow status; it cannot establish an attempt or acceptance |
| `run.*`, recovery parent, lifecycle timestamps/version/limits/terminal reason | #160/#163 attempt records; no such durable current `Job` fields. Shared stop/usage/failure portions map to `AgentExecutionResult`, `AgentUsage`, `AgentFailure` when present |
| `revision.sourceSha256/graphNodeId/parent/acceptance` | `ModuleRevisionNode.sourceRevisionSha256/id/parentId/status`, `ModuleRevisionGraphSnapshot.headId`; `revisionId`/job/run registration and verified evidence references added by #165/#199 |
| `artifact.*`, report binding/source artifact/adapter/state/limitations | #164/#165 immutable artifact registry and bounded adapters; source content from registered reports. Current `JobStore.resolveArtifact()` path is not a public identity or verified snapshot |
| Exploration `candidateCount/expandedOutputSignatures/confidence` | `AutomaticExploration.kt: ExplorationReport.toJson()`, `ConfidenceScore`, observations. Current format is unversioned; adapter must validate the recognized legacy shape and declare producer version null |
| Validation summary `result/casesCompared/sourceSha256` | #165 adapter derives scoped result/count from `BehaviorComparisonReport`; binds the canonical node's `sourceRevisionSha256`. These are new presentation names, not fields parsed from `RepairEvidence.summary` |
| `report.acceptance`, validation status | Existing canonical graph/validation strategy and receipt authority, exposed by #165. No inference from `Job.status == complete`, source-tree existence or a confidence threshold |
| Source file provenance/digest/module acceptance | `SourceTree.kt: GeneratedFileEvidence`/module checkpoints, project `source_tree_manifest.json` and exact registered source snapshot; #165 obtains byte sizes from that snapshot. Manifest is a compatibility projection after canonical repair publication, see [revision authority](repair-revision-graph.md) |
| `sourceCatalog.*` | Fixed selected-run manifest/input capture; host-profile-validated `GeneratedFileEvidence` metadata only. Manifest SHA-256 is an observation version; file IDs are scoped HMAC identities, labels are display text, flags/digests are unverified declarations, and revision binding is null |
| `revisionSources.*` | Actual selected `WorkflowAttempt.candidate` plus schema-3 build-contract source inputs, cross-checked against the host-profile-validated manifest and canonical build/repair digest preimage. Sizes are exact descriptor commitments; source bodies and acceptance are not verified by this listing |
| `revisionDirectory.*` | Immediate-child grouping of those same canonical input commitments. Counts describe recorded input files; empty physical directories are not recorded, and directory IDs are opaque selectors within the selected candidate |
| `revisionFile.*` | One exact committed input declaration and server-derived parent selector. `contentVerification: "not-performed"` explicitly excludes selected-file body verification by this metadata read |
| `sourceChunk.*` | Captured input bytes match the selected candidate's canonical path/size/digest commitment and configured host declaration. Range and line fields describe those exact bytes; compiler results, graph acceptance and release authority remain separate |
| Event `agentInvocationId/agentSequence/type/payload` | Shared `AgentExecutionEvent` variants above; #69 stream mapping; #174 durable publication and redaction |
| Event cursor/sequence/time/gap, snapshot watermark; page cursor/version | New #174 journal and #162 snapshot pagination metadata, not existing agent timestamps or `JobStore.list()` offsets |
| Bootstrap capability/harness descriptors | `selectWebReconstructionStrategy`, `AcpHarnessProvenance` safe fields; #166 performs real readiness checks. The selection report explicitly does not prove execution |
| Bootstrap builds/basePath/limits/readiness; session data; HTTP IDs/errors | #151–#159/#161/#166/#208 configuration/build/session/controller authority; never raw environment or exception serialization |
| `gitWorkspace.*`, refs/object IDs/guards/mappings; Git `operation.*` | New managed Git records and isolated adapter in #200–#215; current job and repair graph have no Git registry |
| Request workflow/harness/input revision/limits or Git selections/guards | Untrusted user intent decoded under the schema; services validate current capability, authorized IDs, version and quotas before making a durable record |

This inventory covers every representative DTO family, including nested envelope/page/reference
fields; entries marked with an issue are required new server authority, not placeholders returned
as if established facts. Collection-specific fields added by implementation must extend this table.

## Git object and revision binding

The managed repository stores `repositoryId`, object format, opaque version and source-only policy.
A worktree stores `worktreeId`, registered repository, source candidate revision, HEAD object/ref
and its own version. Git object IDs are full lowercase hexadecimal opaque strings accompanied by
`objectFormat` (`sha1`, `sha256` or unknown); do not assume 40 characters, convert them to numbers,
or accept a display abbreviation for mutation. Ref names are display/input text under a validated
ref record, never filesystem or URL authority. Paths in diffs are registered source file identities
with escaped display names; shell fragments and command strings are not API requests.

Status/diff snapshots carry repository/worktree versions plus observed HEAD/ref object IDs.
Commit, stage, branch changes, integration and push require those versions and expected object
IDs under the same repository/worktree lock as execution. A changed ref or dirty source snapshot
requires `409 REF_CHANGED`/`WORKTREE_BUSY`, with a fresh review; no implicit overwrite/stash/reset.
The adapter's `statusDigest` is only a display-status fingerprint of bounded porcelain output and
HEAD, not either version, a content digest or an optimistic-concurrency/provenance guard. Further
edits to an already-untracked or modified file, non-HEAD ref changes and edits beyond the output
bound may leave it unchanged. Mutation services must separately bind a content-sensitive snapshot
and revalidate it under their execution lock; truncated display status cannot establish that guard.
Push names the remote/ref registration, exact local object and reviewed expected remote object
(`null` means expected absent). The server rechecks remote state and enforces the expected value
at the remote ref-update boundary; no unchecked force update. Automatic fetch, background push,
hook/filter/helper execution and implicit PR publication are outside navigation/read semantics.

A provenance mapping records `(repositoryId, objectId, revisionId, sourceSha256, archiveArtifactId)`
and separately the canonical acceptance evidence reference/state. Validate source digests against
the exact commit tree, then validate archive identity against those source bytes. A commit/tag is
not validation or acceptance. Imported commits, resolved conflicts and changed working trees are
new candidates and return through existing validation before becoming accepted revisions. A Git
operation records intent, guards, stage/outcome, safe diagnostics and recovery requirements. A
restart never silently repeats a remote write; reconcile the exact refs and durable intent before
offering an explicit recovery action. Credentials and raw transport diagnostics stay server-side.

### Managed repository identity mapping

Each identity below has one owner, and relationships are recorded, never inferred from equal
bytes, names or timestamps (#568). The server stores Git records under the job's private
storage. Paths never appear in a DTO.

| Relationship | Recorded by | Meaning and limits |
| --- | --- | --- |
| job → repository | Repository registration (`jobId`, `repositoryId`) | One managed repository per job source workspace, created only by an explicit init or attach operation |
| repository → worktree | Registration (`worktreeId`) | One registered work tree; neither branch name nor directory is its identity |
| worktree → run attempt, source revision | Registration (`runId`, `candidateRevisionId`) | The candidate snapshot the work tree was materialized from; `null` for an imported history |
| source revision → Git object ID | `gitMapping` | Created only by an explicit commit after the commit tree is checked against the revision's source bytes |
| Git object ID → archive digest | `gitMapping.sourceSha256`, `archiveArtifactId` | The archive is verified against the same source bytes, never against the object ID |
| revision → acceptance | `gitMapping.acceptance`, `acceptanceArtifactId` | Copied from canonical validation evidence only |

Object IDs are opaque lowercase hexadecimal strings whose length comes from the repository's
observed `objectFormat` (`git rev-parse --show-object-format`): 40 for SHA-1, 64 for SHA-256.
Unknown formats are readable but cannot be used for writes. `GitObjectFormat` is the only parser;
no code converts an ID to a number or accepts an abbreviation. HEAD is reported as
`headState`: `attached` (names an existing branch, with `headRefId` and `headObjectId`), `unborn`
(names a branch without a commit, so both IDs are `null`) or `detached` (an object without a
branch). `headRefName` is display text. No code path assumes a `master` or `main` branch; the
initial branch of a new repository is configured policy, and imported repositories keep their own.

A commit records source state. A commit, branch, tag or clean work tree never means build or
behavior validation, candidate selection or acceptance; `gitMapping.acceptance` comes from canonical
evidence alone. Every `gitWorkspace` reports `trackingPolicy: "source-only-v1"` (below).

### Source-only tracking policy

Managed repositories track reconstructed source, not job state (#569). The server writes the rules
below to the repository's private `info/exclude`. Nothing is added to the work tree, so source
bytes and file names stay exactly as the snapshot recorded them. The top-level `build` output root
of a snapshot is not copied into the work tree, which matches the archive transport layout.

| Category | Excluded patterns |
| --- | --- |
| Original binaries | `/input.elf`, `*.elf`, `*.bin`, `*.exe`, `*.dll`, `*.so`, `*.so.*`, `*.dylib`, `*.a`, `*.lib`, `*.o`, `*.obj`, `*.out` |
| Credentials | `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ecdsa*`, `id_ed25519*`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `*.token`, `credentials.json` |
| Job databases and runtime state | `job.json`, `workflow-state.json`, `workflow-state.pending.json`, `*.sqlite`, `*.sqlite-journal`, `*.sqlite-wal`, `*.sqlite-shm`, `*.sqlite3`, `*.sqlite3-journal`, `*.sqlite3-wal`, `*.sqlite3-shm`, `*.db`, `*.db-journal`, `*.db-wal`, `*.db-shm`, `.upload-*/`, `.job-metadata-*`, `.git-runtime/` |
| Private transcripts | `/transcripts/`, `/sessions/`, `*.transcript`, `*.jsonl`, `*.ndjson` |
| Native build output | `/build/`, `/out/`, `cmake-build-*/`, `CMakeFiles/`, `CMakeCache.txt`, `cmake_install.cmake`, `build.ninja`, `.ninja_deps`, `.ninja_log`, `compile_commands.json`, `*.d`, `*.gcda`, `*.gcno` |
| Transient evidence | `/reports/`, `/evidence/`, `*.log`, `*.tmp`, `*.swp`, `/tmp/`, `/.tmp/` |

The patterns never match C/C++ sources, headers, CMake or Make descriptions, README files or
`source_tree_manifest.json`. `GitTrackingPolicy` holds the same list, and its tests check both
directions against real `git check-ignore` results.

`info/exclude` only makes excluded files look ignored. Git gives a `.gitignore` in source content
higher precedence, so a pattern such as `!secret.key` would re-include a credential. The policy is
therefore enforced on its own terms. `GitTrackingPolicy.excluded` evaluates paths with
`check-ignore --no-index` in a server-owned scratch repository whose only ignore source is the
policy, so no repository file can override it. Staging refuses any path it excludes.

### Server-owned Git adapter

The `decompengine.git` adapter uses the system `git` executable, not a library (#570). Git is an
optional runtime prerequisite. At startup the first absolute `git` on the server's `PATH`
is resolved to its real path and probed with `git version`. Versions older than 2.36.0
(needed for `GIT_CONFIG_GLOBAL` and repository ownership checks) are unsupported.
Bootstrap reports `runtime.gitVersion` as the bare numeric version, or `null` when none is
detected, plus `git` and `git-import` capabilities. `git` is `unavailable` with `GIT_NOT_FOUND`,
`GIT_VERSION_UNSUPPORTED` or `GIT_PROBE_FAILED`, and `supported` when the managed repository
routes below are served. The `git-import` capability is unavailable when no operator-configured
import root is present. Every Git endpoint answers `503 CAPABILITY_UNAVAILABLE` with that reason's message when
Git is unusable. The executable path never leaves the server. Process containment requires the
Linux x86-64/aarch64 LP64 runtime and glibc spawn extensions already used by the application;
if native containment is unavailable, the startup probe fails closed (`GIT_PROBE_FAILED`).

- **Argument safety.** Native `posix_spawn` receives a separate argv; no shell is involved. Callers
  name one allowlisted subcommand and its arguments. Only the runner adds global options
  (`--no-pager`, `--no-replace-objects`, `--literal-pathspecs` except for `check-ignore`, which
  takes plain names, `-c` overrides, `--git-dir`, `--work-tree`). Arguments are bounded and contain no NUL. Branch names pass a local syntax check
  and then `git check-ref-format refs/heads/<name>`, so a value can never be parsed as an option.
- **Bounds.** Each call has its own wall-clock limit (30 s by default) and stdout/stderr byte
  limits (1 MiB and 64 KiB). A fresh session/process group is established atomically at spawn.
  The adapter owns reaping and retains the unreaped leader until group cleanup, so descendants
  cannot become unowned merely by outliving their direct parent. Normal exit, timeout, overflow,
  truncation and interruption all kill the owned group **before** reaping; even children with
  closed output pipes are covered. Nonblocking capture uses no reader threads and shares the
  command deadline; failures get one additional five-second emergency cleanup budget. Stdin is
  `/dev/null`. Captured stderr stays server-side; public errors use fixed messages. This is
  control-plane cleanup for a trusted executable, not a hostile-code sandbox: a process deliberately
  escaping with `setsid`/`setpgid` needs separate cgroup containment. Imported helpers remain refused.
- **Environment.** The child receives a fresh environment: `PATH` (the executable's directory,
  `/usr/bin`, `/bin`), a server-owned `HOME` and `XDG_CONFIG_HOME`, `GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL` pointing to an empty server-owned file, `GIT_ATTR_NOSYSTEM=1`,
  `GIT_TERMINAL_PROMPT=0`, empty `GIT_ASKPASS`/`SSH_ASKPASS`, `GIT_NO_REPLACE_OBJECTS=1`,
  `GIT_OPTIONAL_LOCKS=0`, `GIT_PROTOCOL_FROM_USER=0`, `GIT_CEILING_DIRECTORIES` and a C/UTC locale.
  The runtime directories live in `<job store>/.git-runtime` and must be empty.
- **Command-line configuration.** These values outrank any repository configuration:
  `core.hooksPath` (an empty server-owned directory), `core.fsmonitor=false`,
  `core.untrackedCache=false`, empty `core.askPass` and `credential.helper`,
  `core.sshCommand=false`, `core.symlinks=false`, `core.autocrlf=false`, `core.protectNTFS`/`HFS`,
  empty `core.attributesFile`/`core.excludesFile`, `protocol.allow=never`, no submodule recursion
  (`submodule.recurse`, `fetch.recurseSubmodules`, `push.recurseSubmodules`), no automatic
  gc/maintenance, no signing, an empty `init.templateDir`, `safe.bareRepository=explicit` and
  `transfer.fsckObjects=true`. `safe.directory` is never set, so Git's ownership check stays strict.
- **Inert repository content.** Only configuration can name an executable: filter, diff and merge
  drivers, credential helpers, fsmonitor, pagers, aliases and includes. Before any command runs in
  a managed repository, its `config` is read with `git config --file … --no-includes` and must
  contain only server-written keys (`core.repositoryformatversion`, `core.filemode`,
  `core.bare=true`, `core.ignorecase`, `core.precomposeunicode`, `core.logallrefupdates`,
  `extensions.objectformat`, `user.*`). Otherwise the read fails with `REPOSITORY_CONFIG_UNTRUSTED`.
  Before config is read, the repository root and its ancestors must be non-linked directories;
  a no-follow metadata walk rejects links and special files, including linked `info`, nested refs
  and loose object storage. The walk is bounded to 100,000 entries and 20 seconds (exhaustion is
  `REPOSITORY_UNAVAILABLE`). The registered worktree root/ancestors must also be non-linked.
  These checks do not replace admission: D8.2 must select registered storage under a trusted
  managed root, isolate imported content (including shared writable inodes), validate the object
  graph and enforce ownership/locking against concurrent filesystem replacement. Inspection is
  not an arbitrary-host-path admission API or a race-safe source snapshot.
  Alternates, `commondir` and shallow files are `REPOSITORY_UNSUPPORTED`. Hooks never run because
  of the empty `core.hooksPath`. Attribute files can name a filter, but no driver exists. Built-in
  conversions need no driver (`text`/`eol` line endings, `ident`, `working-tree-encoding`), so
  every managed Git directory carries a server-owned `info/attributes`, which has the highest
  attribute precedence: `* -text !eol -crlf -ident -filter !working-tree-encoding`. The audit
  refuses a repository whose file differs, so checkout and status always see the exact blob bytes. Submodule paths stay empty gitlinks. No command fetches
  or contacts a remote. No exceptions exist yet. Any future hook, filter, submodule or helper
  support needs its own reviewed design and capability.
- **States.** A read reports `unborn`, `attached`, `detached`, `dirty` and the object format,
  without assuming a branch name. Symbolic HEAD must name a valid `refs/heads/...` branch;
  other namespaces are `REPOSITORY_UNSUPPORTED`, not attached or unborn branches. Ref display is
  bounded to 200 entries with explicit truncation; attached HEAD's matching ref is retained within
  that bound even if it sorts after the other refs. A missing or linked repository is `REPOSITORY_UNSUPPORTED`. A ref
  that does not resolve, or a non-commit HEAD, is `REPOSITORY_CORRUPT`. Bounded failures are
  `REPOSITORY_UNAVAILABLE`.

`GitAdapterTest` uses real temporary repositories under the Gradle temporary directory, including
paths with spaces and non-ASCII characters, SHA-1 and SHA-256 formats and a non-`main` branch. It
also uses fake executables for missing, old, slow, noisy and failing Git. Tripwire hooks,
fsmonitor and filter scripts show that nothing in repository content runs. This covers the
adapter boundary only.

### Managed repository initialization, import and recovery

`GET J/repositories`, `POST J/repositories`, `GET G` and `GET G/operations/{operationId}` are
served when the `git` capability is `supported` (#571-#573). Each of them returns `503
CAPABILITY_UNAVAILABLE` with the capability's reason message when Git is missing or too old.
They follow the shared session rules. A read discloses repository facts only after the job
resolves, and never runs a write, fetch or checkout. The POST uses the shared mutation boundary
(session, Origin, JSON and CSRF) before any body or service read. It also needs one strong job
`If-Match`, one 16-128 character `Idempotency-Key`, no query and a strict body of at most 2048
bytes:

- `{"action":"git.init","runId":…,"revisionId":…,"initialBranch":null|"name"}` copies the recorded
  `source-tree` snapshot of that attempt's candidate into a new work tree. `initialBranch` must
  pass `check-ref-format`; `null` selects the server's configured default branch.
- `{"action":"git.attach","sourceName":"name"}` imports one repository that the operator placed
  directly under the server's import root (`web --git-import-root <directory>`). The value is a
  single validated name, never a path. Without a configured root, `git-import` is `unavailable`
  (`GIT_IMPORT_UNCONFIGURED`) and the request is refused with 503.

An admitted request returns `202 operation`, a `Location` for `G/operations/{operationId}` and a
strong ETag. The operation is durably recorded as `queued` before any work starts. Replaying the
same key returns the original operation with `Idempotency-Replayed: true`, even with a stale
guard; the key lookup precedes the fresh job-version check. A key reused with a different body
is `409 IDEMPOTENCY_CONFLICT`. A stale job guard is `412`, and a missing one `428`. A job that
already has a repository is `409 REPOSITORY_EXISTS`, and one with a queued or running operation
is `409 WORKTREE_BUSY`. Exhausted capacity is `429`. An unknown run or revision, an invalid
branch or an import name with no admitted repository is `422`. A refused request creates no
operation record.

Initialization copies regular files byte for byte, preserving executable bits. It omits the
top-level `build` root and refuses links, special files and nested `.git` entries. Every file is
re-hashed on both sides after the copy. The managed Git directory is a bare repository with the
server's configuration: identity from configured policy, `user.useConfigOnly`, the source-only
`info/exclude` and nothing else. No file is staged and no commit is created, so the workspace
reads as an `unborn` branch with untracked files (`dirty: true`). Its `candidateRevisionId`
names the copied revision.

Import validates the admitted directory as data. A `.git` directory is a non-bare repository,
and `HEAD`/`objects`/`refs` at the top level is a bare one. A `.git` file or link, alternates,
`commondir`, a shallow file, format version above 1, or an extension other than `objectFormat`,
`worktreeConfig`, `noop` and `preciousObjects` (for example reftable or partial clone) gives
`REPOSITORY_UNSUPPORTED`. The repository configuration is read only with `git config --file …
--no-includes`. A fresh managed repository then receives the object store (without
`objects/info`), the branch and tag refs (loose and packed) and HEAD. Every branch or tag must be
a valid full ref name, such as `refs/tags/HEAD`; one that cannot be imported fails the import
instead of being dropped. Selected symbolic refs are resolved as bounded inert data (at most 16
steps), including targets in omitted namespaces, and stored as full object IDs; HEAD retains its
branch name. Cyclic or excessive symbolic chains give `REPOSITORY_UNSUPPORTED`.
Object copying pins every source ancestor with descriptor-relative no-follow directory opens.
The shared Linux filesystem boundary opens leaves with `O_PATH`, authenticates regular-file type
on the pinned descriptor, then reopens that exact inode with `O_NONBLOCK` for reading. A raced-in
FIFO cannot block an import waiting for a writer, and links cannot redirect reads. Copies stream
at most 512 MiB into newly created regular files (at most 100,000 object-store files and directories
combined). Unsupported native/default-filesystem/procfs boundaries fail closed as
`REPOSITORY_UNSUPPORTED`; there is no pathname-copy fallback. Imported HEAD, packed refs and
loose refs (including symbolic-ref targets) use the same pinned-ancestor, regular-type-authenticated
nonblocking read boundary, with their existing 4 KiB/4 MiB metadata limits and cancellation checks.
A metadata entry replaced by a link or special file is refused rather than blocking the worker.
Configuration, hooks, `info/`, the index, reflogs, remotes, notes, replace refs, worktrees, submodule repositories and
uncommitted working-tree changes are not copied. A full `git fsck` must succeed, which re-hashes
every object against its ID (integrity errors give `REPOSITORY_CORRUPT`). Verification runs with
a hard and soft 512 MiB process address-space ceiling, including mappings and inflation of
packed, dangling and historical objects, before checkout quotas run. This requires the server's
fixed `/usr/bin/prlimit` or `/bin/prlimit` utility; missing/unstartable containment fails closed as
`REPOSITORY_UNAVAILABLE`, never an unbounded retry. Fatal/resource exits give
`REPOSITORY_UNSUPPORTED` rather than claiming proven corruption. No core dump is allowed.
Before checkout, `ls-tree -r -t -l` of the HEAD tree must fit the work-tree quotas: 20,000 leaf
entries, 20,000 directories and 512 MiB of declared blob bytes. Tree paths count once per prefix;
inert gitlinks also count as directories. This bounds directory expansion as well as repeated or
highly compressed blobs before `read-tree` creates anything.
The HEAD commit is then checked out with `read-tree --reset -u` under the server configuration and
the neutral `info/attributes`. No hook, filter, fsmonitor or submodule recursion can run, and no
attribute conversion can rewrite bytes. Attached, detached and unborn HEADs
are preserved and reported as such, and SHA-256 repositories keep their format. Failed
validation becomes a `failed` operation with a fixed path-free message. The imported directory
itself is only read.

Each operation works in a private staging tree under the job's `git/staging/<operationId>`. The
registration record is written inside that tree before one atomic rename publishes it as
`git/repositories/<repositoryId>`, and an existing name is never replaced. Readers therefore see
either no repository or a complete one. Nothing is written under `reports/`, so a recorded or
accepted source snapshot cannot be overwritten. Startup prepares the private Git runtime and
reconciles retained jobs; explicit mutation admission can also reconcile a job before use.
GET routes never prepare runtime/storage or retry reconciliation. If startup recovery failed for
a retained job, reads return `503 STORAGE_UNAVAILABLE` without changing its records or staging;
only an explicit lifecycle recovery sweep or mutation admission may retry. Non-terminal records
are reconciled under those authorities. A published repository makes its operation
`completed`. Otherwise the staging tree is removed and the operation becomes `interrupted` with
`recoveryRequired: false`. If removal fails, it becomes `recovery-required` and the tree is kept
for inspection. Reconciliation never repeats work. Replaying the original key reports the
interrupted operation, and a new key starts a fresh, explicit initialization.

Shutdown interrupts the Git worker. Copy and cleanup loops stop at their next step, and Git
processes are killed. The listener releases store ownership only after the worker has actually
stopped. A worker that outlives the bounded wait keeps the store owned, so a replacement listener
cannot reconcile staging that is still being written.

`GET J/repositories` returns `gitRepositories`: the job's repository summary (at most one) and
its latest 20 operations. `GET G` returns `gitWorkspace` from a fresh bounded inspection. Its
`worktreeVersion` doubles as its ETag and changes with any observed status or HEAD change.
`repositoryVersion` changes with refs, and `refId` is stable per repository and ref name.
`mapping` stays `null` until an explicit commit records a validated source mapping (#203).

`ManagedGitRepositoriesTest` covers byte-exact initialization (spaces, non-ASCII names, executable
bits), the ignore policy against real `git status --ignored`, the absence of commits, replay and
conflicts, refused requests that leave no record, linked snapshots, and unusable Git. It also
covers every crash point (after the running record, after staging, before publication and after
publication), with recovery checked on a new instance. Import is checked on a hostile repository
whose filters, fsmonitor, hooks, hooksPath, includes and submodule never run, and whose bytes are
unchanged. Bare/detached, unborn, SHA-256, corrupt, alternates, gitfile, partial-clone, plain and
linked sources are checked as well. `WebGitControllerTest` covers the HTTP contract: bootstrap
capability states, guards, strict bodies, path-free responses and the unavailable answers. The
job page's minimal Git panel (`GitRepositoryPanel`) shows availability, the observed HEAD and a
single initialization action from the latest attempt's candidate. The full Git UI belongs to
#583.

### Bounded Git status, history, diffs and refs

`GET G/status`, `G/history`, `G/diff` and `G/refs` are capability-gated private reads (#574, #575).
They accept only their listed query parameters, each at most once. `limit` is 1-200 and defaults
to 50, and pages also stop early at a 256 KiB rendering budget. No read runs a hook, filter,
textconv, external diff tool or submodule command, and no read refreshes the index with a lock.
Every GitReads child also has a hard and soft 512 MiB address-space ceiling, including raw/numstat
comparisons, selected patches and object-size reads. Enforcement is fail-closed; a missing limiter
or an allocation failure returns an explicit repository-unavailable/corrupt error, never an
unbounded retry.

- `status` (`gitStatus`) parses `git status --porcelain=v2 -z --untracked-files=all
  --ignored=matching --find-renames` byte by byte. Each entry reports its `staged` and `unstaged`
  change (`added`, `modified`, `deleted`, `renamed`, `copied`, `type-changed` or `none`) and
  whether it is untracked, ignored (by the source-only policy), conflicted (with the exact
  conflict kind) or a submodule. Renames carry `originalPath`. `counts` covers the whole status.
  `notices` explain the current state and its available next steps: clean, dirty, unborn,
  detached, conflicted, busy (a queued or running operation) and incomplete (status output
  exceeded 4 MiB). The read itself stays usable in every one of those states. The cursor is bound to
  `worktreeVersion` plus all listed paths/states, including ignored entries; observable listing
  changes cause a later page to answer `409 REF_CHANGED`.
- `worktreeVersion` now digests HEAD plus every non-ignored status entry. That includes the
  entry's index blob and the work-tree file's size and modification time, so re-editing an
  already modified file or re-staging different content changes it. Native invalid-UTF-8 names
  are observed using their exact filesystem bytes, not their escaped display names. Observation
  errors other than a missing file fail explicitly rather than supplying a stable placeholder.
  Ignored files never change this version. This is a bounded read fingerprint, not a source-content
  identity: edits preserving size/mtime or beyond the status output bound may leave it unchanged.
- `history` (`gitHistory`) lists commits from an exact `start` object (default HEAD; an unborn
  branch has none). The output is NUL-delimited `git log` with full object IDs, all parents (merges
  included), author, timestamps and a 200-character subject with an explicit truncation flag.
  Parent arrays are never silently shortened. The raw history read (including its lookahead
  commit) is capped at 128 KiB; this also bounds any one parent list below the schema's 3200
  entries. Output above that bound returns `REPOSITORY_UNAVAILABLE`, not a partial parent list;
  a smaller page limit can help when multiple commits exhaust the bound.
  The cursor embeds the start object and offset, so a branch that moves after the first page
  cannot shift later pages. A history entry's `mapping` is non-null only for an explicitly
  recorded, validated commit-to-revision binding. A commit alone is never treated as a
  reconstruction revision.
- `diff` (`gitDiff`) compares `scope=staged` (index against HEAD, or against the empty tree on an
  unborn branch), `scope=unstaged` (work tree against the index) or `scope=commit&commit=<full id>`
  (against its first parent, or nothing for a root commit). Files come from `--raw -z --no-abbrev`
  and `--numstat -z` with rename detection. Each carries its change, old and new blob IDs and
  modes, line counts and a binary flag (`-` counts mean binary). The new blob's size comes from
  `cat-file --batch-check` without reading the content. `file=<fileId>` returns that file alone
  with a unified patch of at most 128 KiB, flagged `truncated` when cut. Binary files never
  render content. Text patches whose current or original path is invalid UTF-8 or exceeds the
  runner's 4,096 UTF-16-code-unit argument bound return `422 PATCH_UNAVAILABLE`; the exact listing
  identity and display entry remain available, including for trees never checked out at HEAD.
  Managed `info/attributes` restores automatic binary detection with `!diff`,
  overriding source-controlled forced-text/binary/driver attributes. The exact previous managed
  attributes layout is atomically upgraded on audit; unrecognized layouts are rejected without
  rewriting them. No source or index bytes change during that upgrade. Abbreviated object IDs
  are rejected with 422.
- `refs` (`gitRefs`) pages through branches and tags with exact and peeled object IDs, stable
  `refId`s and the branch HEAD currently names. Its cursor carries a digest of every ref listed
  before it. If a branch or tag is created, deleted or moved ahead of the offset, the page answers
  `409 REF_CHANGED` instead of repeating or skipping an entry.

A path has exactly one status entry. After `git rm --cached`, Git reports both a staged deletion
and an untracked record for the file, and these are merged into one entry with
`staged: "deleted"` and `untracked: true`. The patch for a selected file is the section that
belongs to its record:

- a type change keeps both its deletion and addition sections;
- an unresolved conflict returns Git's combined `diff --cc` section;
- a metadata-only rename or mode change is matched by its header, quoted as Git quotes unusual
  names.

If the bounded capture ends before the selected section (for example, an unrelated subtree
under a rename's former path fills the capture), the response reports `truncated: true`, even
if its selected text is empty. An incomplete source capture is never presented as complete.

Paths are display strings. Backslashes, control characters (newline, tab, escape and the like)
and invalid UTF-8 bytes are escaped, and `pathEscaped` marks any name whose display differs from
its bytes. Identity is the opaque `fileId`, derived from the exact bytes and the work tree, so
look-alike names never share an identity. `GitReadsTest` checks every status category, real merge
conflicts, unusual and invalid-UTF-8 names, anchored history pages across a merge and a moving
branch, renames, binary sizes, a large patch truncated within its bound, staged diffs on an unborn
branch, and paged peeled tags. `WebGitControllerTest` covers the HTTP shapes, cursors and
refusals.

### Staging and deliberate commits

`POST G/operations` accepts `git.stage`, `git.unstage` and `git.commit` (#576, #577). The body
holds the target `worktreeId`, the full `guards` taken from the reviewed status and the exact
`selectedFileIds`; a commit also carries its `message`. Bodies are strict JSON of at most 64 KiB
and never contain a path or pathspec. `If-Match` must name the guarded `worktreeVersion`, and an
`Idempotency-Key` is required. Keyed replay returns the original operation. The response is
`202 operation`, already terminal for most local actions, with the durable operation at
`Location`.

Routine work-tree operations never use up the job's operation quota. When an admission would
reach it, the oldest terminal work-tree records are retired, and the newest 63 stay replayable by
their keys. Retirement occurs only after the admission passes capacity and reviewed guards.
A bounded durable undo journal restores retired records on restart if the admission was not
committed; the record quota is unchanged throughout. Initialization, import and `recovery-required` records are never retired. If a retired key is sent again, it is admitted as a new request, and its guards refuse it unless the
reviewed state still holds.

After `git rm --cached`, a path is both staged for deletion and untracked, in one status entry.
Selecting that entry for `git.unstage` unstages the deletion, and selecting it for `git.stage`
stages the replacement. Its staged deletion remains protected by overlap checks: an untracked
replacement does not allow another selected path to silently unstage the deletion.

The server checks guards and selection at admission under the job lock. Mutation worktree
versions additionally bind bounded exact content/mode commitments for non-ignored status paths;
the metadata-only pagination fingerprint is not staging authorization. Status must be complete.
Stage/unstage acquire Git's `index.lock`, `HEAD.lock` and the symbolic HEAD's branch lock before
final validation. They mutate a private index and atomically publish it under those locks, so an
external Git writer cannot invalidate overlap checks between validation and mutation. Unstage
resets against the guarded parent object ID, not mutable `HEAD`. Stage captures selected file/link
bytes, verifies their reviewed commitments, and writes exact blob/index entries from the capture;
later worktree edits never supply unreviewed bytes to Git. Content reads share a 512 MiB bound and
fail closed on drift, unsupported entries or overflow; partial private mutations are not published.
Commits acquire `index.lock` and `HEAD.lock`, revalidate, and capture the reviewed index into a
private immutable tree. The commit uses that tree and the reviewed parent, never the later live index. Publication locks the
target ref, compares the reviewed HEAD under that lock, and atomically replaces the ref. Busy
writers or a changed parent are refused; no unreviewed index entries can enter the commit.
Because read-only status suppresses submodules, commit validation separately reads a bounded,
gitlink-inclusive index comparison at admission, execution and from the captured private index.
Any staged gitlink addition, pointer change, deletion or type change is refused with
`EXCLUDED_PATH`, even if it is absent from status and has not changed the status-derived guards.
Every addition or update in the captured index also passes the case-insensitive source-only tracking policy,
including entries staged by external Git writers. Removing an already tracked excluded file is allowed.
An incomplete index comparison fails closed with `STATUS_INCOMPLETE`.

| Refusal | Meaning |
| --- | --- |
| `409 REF_CHANGED` | `repositoryVersion`, HEAD or the guarded ref changed |
| `WORKTREE_BUSY` (operation failure) | Another Git writer holds the index, HEAD or target-ref lock; nothing is published |
| `409 WORKTREE_CHANGED` | The work tree or index changed (any status entry, index blob or file stat) |
| `409 SELECTION_CHANGED` | A selected file identity is no longer in the current status |
| `409 SELECTION_OVERLAP` | A pathspec would affect unselected descendants, staging a descendant would remove an unselected tracked ancestor, or unstaging a deletion/rename source would remove an unselected staged ancestor |
| `409 INDEX_CHANGED` | A commit's `selectedFileIds` differ from today's staged set; nothing is swept in or left out |
| `409 CONFLICTED`, `409 NOTHING_TO_COMMIT` | Unmerged paths exist, or nothing is staged |
| `422 EXCLUDED_PATH` | The file is excluded by the source-only policy (decided independently of any repository `.gitignore`), is a submodule, or has a non-UTF-8 name |
| `422 NOTHING_SELECTED`, `422 STATUS_INCOMPLETE` | A selected file has nothing to stage or unstage, or the status/index comparison was too large to review completely |
| `503 SIGNING_UNAVAILABLE` | Server policy requires signed commits, which no capability provides |

Staging writes exact captured blob/index entries for the selected paths. Unstaging resets against the reviewed parent
(or `rm --cached` on an unborn branch), so work-tree contents never change. A commit uses the
server's configured identity, passed as allowlisted author and committer variables. `write-tree`
uses an operation-private index, and `commit-tree --no-gpg-sign` creates the exact reviewed commit
without running commit hooks. The message is read verbatim from an operation-private file.
Managed files-backend ref publication does not append reflogs; history remains object-based.
Nothing is pushed. Bootstrap reports
`git-signing` as `unsupported`, so a signing requirement can never hang on a hidden prompt.

A successful commit returns its object ID as `resultObjectId`. It is mapped to the repository's
candidate revision only when its tree, compared by Git blob IDs computed from the recorded
snapshot, equals exactly the copied snapshot minus policy-excluded files. The complete captured
file manifest must match the manifest retained at initialization. SHA-256 commitments, sizes and
Git blob IDs come from the same bounded read of each file, so changed canonical inputs or added
undeclared files cannot borrow the original revision's identity. The mapping is stored
under the repository as `(repositoryId, objectId, revisionId, sourceSha256)` with the
work-tree's dirty state. `gitWorkspace.mapping` and history entries show it. `acceptance` is read
from the job's canonical accepted revision at view time, never stored and never changed by a
commit. Any other commit is a new candidate and stays unmapped. Mapping/inspection IO failure
also leaves the published commit successful with an explicit unconfirmed-mapping message; it
never turns that commit into an apparently uncommitted failure. Other post-publication failures
report `recovery-required`, retaining the exact published `resultObjectId` when known, rather
than reading a possibly later writer's HEAD as this operation's result.

After a restart, the registered repository layout/configuration audit and legacy migration must succeed
before workspace recovery may change retained evidence or reclaim locks. Stage and unstage operations
become `interrupted`: their index publication may have completed, so status must be re-read; they are never replayed. All mutation locks have private inode witnesses persisted
before the public lock names are linked, so owned locks can be reclaimed even with empty or
partial contents. A replacement inode is never reclaimed on the basis of matching contents when
a witness exists. Complete operation markers from older versions remain recoverable; legacy
partial locks without ownership proof are preserved.

A commit is `interrupted` when HEAD is still the reviewed parent and no unproven Git locks
remain. Otherwise it becomes `recovery-required`: `COMMIT_LOCKS_REQUIRE_REVIEW` means a remaining
index, HEAD or target-ref lock requires inspection of the repository and its writers. A moved
HEAD is included as `resultObjectId`, because the commit may or may not be the requested one.
Nothing is repeated automatically.

Job retention (#509): workspace mutation admission shares the job-deletion lock with repository
creation. The registered Git retention hold protects active operations, uncommitted work and
commits not contained by remote-tracking refs, regardless of whether a commit has a mapping.
Uninspectable repositories and stash state also retain storage.

`GitWorkspaceMutationsTest` covers:
- exact partial staging, unstaging on an unborn branch, a mapped commit with the server identity
  and verbatim message, and a second, unmapped commit;
- acceptance derived at read time;
- every refusal above, including a `.gitignore` negation that tries to re-include a credential;
- keyed replay and idempotency conflict;
- an external edit between admission and execution, which fails with `WORKTREE_CHANGED`;
- staging a descendant refuses an unselected tracked ancestor deletion, but succeeds after that
  deletion is explicitly staged;
- external index writers after capture, busy locks, parent CAS, detached parents in both object
  formats, and exact result identity when a later writer advances HEAD;
- snapshot file additions and mutation after capture, ordinary post-publication errors and
  optional mapping-write failure;
- restart before and after the commit, empty/partial owned lock recovery, external replacement
  preservation and conservative recovery status for unproven legacy locks.

`WebGitControllerTest` covers the HTTP guards, `If-Match` binding, strict bodies and the mapping
shown on the workspace and in history.

### Branches, linked work trees, tags and source exports

`POST G/operations` also accepts the actions below (#578, #579, #581). Each carries the reviewed
`guards` of its target work tree and the same `If-Match`, idempotency and two-phase recheck as
staging and committing.

| Action | Body fields | Effect and refusals |
| --- | --- | --- |
| `git.branch.create` | `name`, `startObjectId` | `update-ref refs/heads/<name> <id> ""` creates the branch only if absent (`409 BRANCH_EXISTS`); nothing is checked out |
| `git.switch` | `refId` with the branch's reviewed tip as `objectId`, or `objectId` alone for a detached switch | `switch --no-guess --no-recurse-submodules` (or `--detach`). A branch that moved since review is `REF_CHANGED`. The tip may be omitted only while the repository's refs fit the 200-ref observation that the guards cover. Refused with `409 WORKTREE_DIRTY` for staged or unstaged changes, `CONFLICTED`, or `ACTIVE_RUN` while a lease is held. Nothing is stashed or discarded, and untracked files are kept. Git's own refusal is `SWITCH_REFUSED`. The target tree must fit the checkout bound. |
| `git.branch.delete` | `refId`, `expectedObjectId` | `update-ref -d` with the expected tip. Refused with `BRANCH_CURRENT` when any work tree has it checked out, `REF_CHANGED` when it moved, or `BRANCH_UNMERGED` (with a count) when commits are reachable only from it. Never forced. |
| `git.tag` | `name`, `targetObjectId` | A lightweight tag with no timestamps, created only if absent (`409 TAG_EXISTS`); existing tags are never overwritten |
| `git.worktree.add` | `startObjectId`, `branchName` or null, `runId` or null | `git worktree add` under the repository's private `worktrees/<worktreeId>`. At most four linked work trees, a checkout-size bound, and an optional owning attempt that must belong to the job. The new identity is the operation's `worktreeId`. |
| `git.worktree.remove` | none | Removes a linked work tree. Refused with `WORKTREE_PRIMARY`, `ACTIVE_RUN` while its owner runs, `WORKTREE_DIRTY` for any uncommitted, untracked or ignored local file (Git would delete ignored files) or for files inside a submodule (gitlink) directory, or `WORKTREE_UNMERGED` for detached commits that no branch or tag reaches. Uses `git worktree remove` without `--force`. |

Leases: the primary work tree is leased to every active workflow attempt of the job, and a linked
work tree to the attempt that owns it. While a lease is held, switch and removal answer `409
ACTIVE_RUN`, so checkout never replaces files under a running worker. Workflow admission and
checkout/removal also share an atomic reservation: a new workflow start, retry or checkpoint
resume answers `409 WORKTREE_BUSY` while Git owns it. Replays of retained workflow commands
remain read-only and do not schedule another worker. At most one Git operation runs per job,
on a single executor.

A branch switch also holds the destination's common-repository Git ref lock through final
validation and checkout, so an external ref writer cannot substitute a new tip after the size
and identity checks. A busy destination is `WORKTREE_BUSY`; symbolic branch aliases are refused
as `SWITCH_REFUSED` because locking an alias would not pin its referent. Restart reclaims only
inode-witnessed owned locks and does not report a later external destination move as a completed
checkout of the reviewed object.

`GET G/worktrees` (`gitWorktrees`) lists the primary and linked work trees with HEAD, dirty state,
version and owner. `GET G/worktrees/{worktreeId}` returns that work tree's `gitWorkspace`.
`G/status`, `G/history` and `G/diff` accept `worktree=<id>`, and every mutation names its target
`worktreeId`. Each linked work tree has its own index and guards. Its administrative directory is
audited: it must point back to the common repository and carry no configuration, hooks or info
files of its own. Linked commits lock their private index and HEAD, but publish attached branch
refs in the common repository; detached commits update only their own HEAD. Commit recovery
checks the same private and shared lock locations and never deletes an unproven writer's lock.

Restart reconciliation compares each intent with the actual refs and never repeats it:

- A branch or tag that exists at the requested object is `completed`; an absent one is
  `interrupted`; one at a different object is `recovery-required` (`REF_CONFLICT`).
- A delete is `completed` when the ref is gone and `interrupted` otherwise.
- A switch is `completed` when HEAD is at the target and `interrupted` when HEAD is still at the
  reviewed state. Otherwise it is `recovery-required`, with the HEAD state named. A HEAD left on a
  branch that no longer exists is reported as `REF_DELETED` (unborn).
- A work-tree creation without its registration is removed again and becomes `interrupted`.
- A removal whose directory is gone is `completed`.

Reconciliation never touches recorded source snapshots.

`GET G/provenance/{objectId}` (`gitProvenance`) is the envelope for one exact commit. It carries
the object format, commit time and subject, the recorded revision mapping (with `acceptance`
derived at read time) and `worktreeDirtyAtCommit`. `refNames` lists the branches and tags that
currently name the commit, as display labels only. It also describes the deterministic export:
digest, size, file count, skipped non-file entries and its verification. Moving a branch or tag
changes only `refNames`; the object ID, mapping and export digest stay the same.

`GET G/exports/{objectId}` (`application/zip`) returns the deterministic source export of that
commit's tree (#582). It contains only the tree's regular files, in unsigned byte order of their
paths. Entries are stored uncompressed with a fixed 1980-01-02 DOS timestamp (1980-01-01 00:00 is the JDK's "before 1980" sentinel, which would add a time-zone-dependent extended timestamp) and no extra fields,
and there is no `.git`, reflog, configuration, commit message, author or timestamp. Equal trees
therefore export identical bytes whatever their commit metadata or work-tree state. Submodule
links and symbolic links are omitted and counted in `skippedEntries`. File modes are not
represented. The provenance envelope travels separately and is never inside the payload.

`GitSourceExports.verify` checks an export independently. It recomputes every entry's Git blob ID
from the archive bytes and compares the set with the commit tree; it needs no remote and trusts no
ref name. It verifies this deterministic STORED ZIP profile, not arbitrary ZIP variants: local
headers, the complete matching central directory and end record must reproduce exactly, with no
trailing bytes. Truncated directories and non-ZIP payloads fail even for an empty expected tree;
a complete empty ZIP succeeds. The reconstruction pipeline's own deterministic `source-tree.zip` is unchanged: it is
still built from recorded snapshots, and its packager still refuses any `.git` path. A Git
repository is never an input to it.

`GitBranchesWorktreesTest` covers:
- branch creation, refusals and dirty and leased switches, with untracked files kept;
- current-branch, moved-branch and unmerged deletes, and tag non-overwrite;
- linked work-tree containment, ownership, independent staging and committing, and every removal
  refusal and the quota;
- restart reconciliation, including a deleted branch left as an unborn HEAD and a half-created
  work tree that is cleaned up;
- byte-identical exports across commit metadata and dirty work, `.git` exclusion, fixed
  timestamps, tamper detection, and identity unchanged by moved refs.

`WebGitControllerTest` covers the HTTP endpoints and the downloaded export digest.

## Legacy compatibility

`GET /api/jobs/{id}` and JSON-requested POST `/jobs` success responses use an explicit
public projection: `id`, `filename`, `status`, `created_at`, `updated_at`, `size_bytes` and
`metadata`. The former persistence-derived `binary_path` and optional `status_message` fields
are removed for privacy: stored diagnostic text can contain host paths, environment values or
raw exceptions, including records predating redaction. No placeholder diagnostic is invented.
ELF metadata keeps its existing field names and numeric types, including signed/numeric
`entry_point`. Known limitation: `entry_point` is a signed 64-bit JSON integer, so an
address at or above 2^63 (for example `0xffffffff81000000`) is encoded as its negative
two's-complement value; the legacy job HTML instead shows `0x` plus lowercase hexadecimal.
Its five categorical strings must exactly match `ElfMetadataReader` output,
otherwise the historical job is unavailable with a fixed diagnostic. This legacy shape is not
a v1 DTO. Execution POSTs still redirect.
The persistence serializer and stored `job.json` format are unchanged.
The HTTP regression in `UploadServerTest` checks both responses, an old private diagnostic,
exact public keys, retained field values and byte-for-byte preservation of stored records.
Legacy job HTML also withholds persisted `status_message` prose and displays a fixed
explanation when details exist. The job status itself remains visible. Generic request/storage
exceptions and unsupported-upload exceptions no longer supply raw text to HTML error pages;
those paths use fixed public messages. Service/storage codes are allowlisted and select fixed
messages; unknown code text collapses to `JOB_STORAGE_UNAVAILABLE` rather than being copied.
This leaves stored diagnostic bytes and background redaction behavior unchanged. It is a
privacy change for DTO diagnostics, not a certification of report/source/artifact content.

Legacy `/api/*` failures always return JSON, including unknown routes. POST `/jobs`
returns JSON failures when the existing Accept switch selects `application/json`; HTML form
requests retain HTML errors. The legacy error envelope is `{requestId, error: {code, message}}`,
with the same opaque UUID in `X-Request-ID`, `Cache-Control: no-store` and a JSON content type.
It is separate from the v1 envelope. Messages are fixed public text and never copy request
paths, query strings, uploaded filenames, persisted diagnostics or exception messages.

| Legacy failure | Status | Code |
| --- | --- | --- |
| Unknown API route | 404 | `NOT_FOUND` |
| Unsupported method on a known legacy JSON read route | 405 | `METHOD_NOT_ALLOWED` |
| JSON excluded by Accept | 406 | `NOT_ACCEPTABLE` |
| Repeated or oversized Accept header | 400 | `INVALID_HEADER` |
| Missing job / attempt | 404 | `JOB_NOT_FOUND` / `RUN_NOT_FOUND` |
| Unavailable or damaged service storage | 503 | `JOB_STORAGE_UNAVAILABLE` |
| Missing, unreadable, malformed or oversized progress journal | 503 | `PROGRESS_UNAVAILABLE` |
| Invalid request arguments | 400 | `INVALID_REQUEST` |
| Unsupported uploaded ELF | 400 | `INVALID_UPLOAD` |
| Unexpected exception | 500 | `INTERNAL_ERROR` |

Legacy event reads and v1 progress reads now use the same fixed-path service operation,
which validates job/attempt ownership and applies the retained-descriptor artifact reader's
2 MiB ceiling. Legacy event reads no longer fabricate a zero-event snapshot when the journal
is missing. Malformed and oversized journals also return `PROGRESS_UNAVAILABLE`; an actual
persisted, valid zero-event journal still returns 200. Legacy event reads require the shared
local session policy, including revocation, before this service read; this is the same
LocalWebAccess boundary used by the versioned controller. The legacy payload still adds no
cursor replay or new event authority.

Legacy successful event JSON and initial HTML now share a closed metadata projection.
Raw `text`, plan `entries`, `path` and unknown fields are withheld. Message prose is withheld
for every role, including assistant and unknown roles, because the journal does not certify
public visibility. Existing supported scalar event metadata and numeric representations remain;
nested values and oversized labels are omitted. A positive `presentationOmittedFields` count
at the snapshot/event level reports excluded fields without disclosing names or values. A removed
`text` field sets `textOmitted: true`. These presentation counts are separate from journal queue
and retention drops; events, sequence positions and durable journal bytes are not removed.
The legacy view labels the visibility restriction and omitted fields, including during polling.
This projection does not certify every retained label as public. The v1 producer also withholds
`text`, `entries` and `path`, using its existing `omittedFieldCount` and `textOmitted` fields;
the SPA retains its activity-view restriction as well. See [the transport projection](web-progress-adapter.md#public-transport-projection).

The HTTP tests cover missing/unknown resources, invalid query/upload, damaged storage,
request-ID agreement, content type, cache policy and preservation of stored bytes. Unexpected
internal failures use the same response helper but are not fault-injected by that HTTP test.
The two legacy JSON read routes (`/api/jobs/J` and `/api/jobs/J/events`) accept GET and HEAD.
Other methods return 405 with `Allow: GET, HEAD` before storage reads. HEAD returns the same
status and content headers as GET without a response body. Unknown routes retain 404.
Both methods share v1's bounded Accept policy:
a missing header allows JSON; explicit JSON, `application/*` and `*/*` ranges are supported;
a more specific `q=0` exclusion overrides a broader wildcard. Nonmatching/malformed supported
ranges yield 406. Repeated Accept headers or a value over 512 characters yield 400. Errors
remain JSON even when the client excludes JSON. All these responses use no-store caching.
HTTP tests cover both route shapes, positive/negative media ranges, methods including HEAD,
header limits and unchanged records, including negotiation before damaged storage inspection.
The legacy upload now negotiates its two existing representations before reading the body:
explicitly admitted JSON (or `application/*` when HTML is not admitted) selects JSON, while an
absent or `*/*` Accept retains the HTML form flow. A more-specific JSON `q=0` exclusion falls back
to HTML when admitted; a request admitting neither representation returns 406. Repeated or
oversized Accept values return 400. Its multipart Content-Type and session boundary remain in
force. Full mutation-route migration and deprecation/successor links remain separate work.

D2/D13 preserve the non-sensitive legacy success fields through the first D-series release and
at least one subsequent minor release, while documenting removal of `binary_path`, applying the
same session/content boundary and making API failures JSON. Do not silently change old numeric
fields to strings; clients needing lossless values migrate to v1. Expose deprecation and successor
links and publish the actual sunset release/date before removal. The legacy-mode server does not
currently expose v1 job routes, so no successor link or sunset date is advertised prematurely.
Existing persisted `job.json`
files stay readable through a versioned, recoverable migration; public response changes do not
rewrite raw report bytes. Legacy URLs redirect/map per the navigation/parity contract and never
auto-start a workflow; the per-route outcomes, upgrade writes and rollback rules are in
[legacy migration](web-legacy-migration.md). Unsupported legacy automation dependencies receive a documented migration
error, not an empty success response.

The optional upload progress transport, state semantics and bounded retention are defined
in [Server-observed upload progress](web-upload-progress.md). Progress identities are
fresh per transfer and do not replace durable idempotency keys.

### Current D4 JSON polling implementation

The current retained-journal adapter implements `GET jobs/J/runs/R/snapshot`
and `GET jobs/J/runs/R/events?transport=poll&after=...&limit=...` under the v1 prefix.
The activity client uses this target polling spelling. The existing `cursor` parameter
remains an alias for `after`; specifying both, duplicates, unknown fields or a transport
other than `poll` is rejected. Omitting transport retains JSON polling compatibility.
`Last-Event-ID` is rejected on polling rather than silently losing its resume position.
Activity catches up a bounded polling page, then follows SSE with bounded reconnect and polling fallback. An explicit positive `Accept: text/event-stream`
on the same endpoint now selects SSE when `transport=poll` is absent. Snapshot `progress` metadata
makes queue/history omissions and retained-record counts explicit. Missing
journals fail with `PROGRESS_UNAVAILABLE`; replay gaps require a fresh snapshot
via `EVENT_GAP` with typed recovery metadata. See [the implemented boundary and qualification limits](web-progress-adapter.md).

### Current scheduler snapshot

Authenticated bootstrap responses now include optional `runtime.scheduler` for
aggregate web workflow executor telemetry: approximate active/queued counts,
configured limits, lifecycle, source and server sample time. Borrowed executors
report unavailable metrics without zero values. Runtime uses the session-time
snapshot; it neither polls these counts nor infers workflow availability from
capacity. See [scheduler summary and verification](web-scheduler-summary.md).

### Attempt queue position and stop reasons

`GET jobs/J/runs/R/queue-position` samples one attempt's place in this process's executor queue.
A queued attempt reports `position`/`ahead`, the total `queuedTasks` and busy/limit workers, always
with `approximate: true`: queued work can be cancelled or stopped, two workers start tasks
independently, and the queue is read separately from the attempt record. Other tasks are counted,
never identified. A started or terminal attempt reports `not-queued` with its state; a borrowed
executor or an attempt not found in the local queue reports `unavailable` with
`EXTERNAL_EXECUTOR`/`NOT_IN_LOCAL_QUEUE`. The sample is display-only, never admission authority.
The attempt view reads it on demand only while the attempt is queued.

Terminal reasons keep stop outcomes separate. `LIMIT_EXHAUSTED` is a used-up budget (tool calls,
output, tokens), `TIMED_OUT` a wall-clock or idle deadline, `CANCELLED` a recorded user request,
`FAILED` a workflow-reported failure, `INFRASTRUCTURE_FAILED` an adapter or executor submission that
could not produce any outcome, and `PROCESS_INTERRUPTED` a service stop or restart. Adapters may
report `FAILED`, `REFUSED`, `LIMIT_EXHAUSTED` or `TIMED_OUT`; only the service records
cancellation, infrastructure failure and interruption.

Reported attempt usage comes from the terminal receipt. The view gives its units, its source and
the receipt time (`endedAt`); the provider's own measurement time is not reported and stays
"Not reported", as does every missing counter. Limits name the configuration persisted at
`createdAt`. Live context-usage observations are coalesced for display only (one pending snapshot
per 100 ms window) and never change the acknowledged cursor or persisted evidence.

### Attempt build log ranges

`GET jobs/J/runs/R/logs/build` reads `reports/runs/R/source-tree/reports/build.log` (at most
8 MiB; larger logs report `oversized`, proven initial absence reports `missing`) and returns one contiguous range.
Unsafe, inaccessible or changed files fail with `503 JOB_STORAGE_UNAVAILABLE`, not a successful
`missing` range or a download 404. Only initial traversal ENOENT establishes absence; disappearance
or replacement after authorization fails the stable-descriptor read. Range selection is:
`tail=true` for the newest lines, `beforeLine=N` for the lines ending just before line N (both fill
their byte budget backward, so the range always ends at the final or requested line), or
`fromLine=N` (a position just past the end returns an empty, current range for following), `limit` 1–500 lines (default 200) and at most 256 KiB of text. The
range states `firstLine`, `lineCount`, `truncatedBefore`/`truncatedAfter` and `byteLimited`, with
`totalLines`, `totalBytes`, the recording's `sourceSha256`, the attempt state with its start/end
times and the server `readAt` time. Lines are decoded as UTF-8 with replacement (flagged), cut at
4,096 characters (flagged) and have C0/C1 controls and bidirectional overrides rewritten as visible
escapes (`\e`, `\uXXXX`), so terminal sequences and markup reach the browser only as text.

Redaction policy `web-log-v1` replaces the job store, home, temporary and working directories with
fixed labels and flags each changed line. Before root labeling, the shared `WebRedactionPolicy`
credential projection masks configured credential literals, quoted/unquoted credential assignments,
authorization/bearer syntax, URL credentials and known token formats. Multiline configured secrets
also register every nonempty line fragment, so PEM bodies remain protected by line-by-line capture
without changing source line numbers; unmaskably short fragments or literal-capacity overflow are
refused rather than partially protected. Generic private user/temporary paths are masked afterward. Redaction precedes control escaping, display truncation and whole-log
search, and the download uses that same capture. Unsupported credential configurations are refused,
not silently omitted. This is log-boundary adoption of #520's shared policy, not a claim that
listener-wide DTO/event/export integration is complete. The optional `search` is a literal substring of at most 128
characters, never a pattern; it scans the complete redacted, visibly escaped text of the bounded log
before the 4,096-character display cut and returns the match count and the first 200 line numbers.
A match beyond that cut is counted even though its text is not displayed in the range or download.
`GET .../logs/build/content` returns every line exactly as the ranges present them,
after a provenance header naming the job, attempt, attempt times, source digest, policy, redacted
line count and export time.

The attempt's Build log view keeps at most 2,000 lines, released from the far end as pages load,
and renders only rows near its viewport. Following polls for new lines every 3 s only after an
explicit Follow, stops as soon as the reader scrolls away or filters, and resumes only on request; it
is suspended while the tab is hidden or offline and ends with the attempt. Client filtering states
the loaded line range it covered. Whole-log search results and jumps are bound to the recording's
digest and invalidated on replacement. A replacement observed while following loads its bounded tail,
not the old recording's append cursor. Deliberate navigation supersedes pending reads; pausing or
scrolling away also invalidates in-flight follow reads so they cannot evict the paused window.
Leaving the view aborts reads, clears the follow timer and drops the buffer.

The packaged-browser CI job runs `check-packaged-web-browser.mjs --mode logs` against the
source-built distribution. Its inert terminal attempt has a 20,002-line hostile recording with
invalid UTF-8 and long lines. The journey checks nested direct/reload routes, real paging beyond
the buffer bound, deep-scroll filtering, literal search/jumps, range/download redaction parity,
mounted atomic replacement and twelve large-publication/SPA-unmount cycles. It records GC heap,
DOM node and listener samples in the sanitized archive-bound `report.json`; after warm-up, retained
heap must recover within 8 MiB, nodes within 200 and listeners within 20. No production timer or
HTTP response is mocked. Root and nested log shell routing also have HTTP/CSP regressions.
These are executable qualification requirements, not a hosted pass claim. Terminal authored
recordings do not qualify active-worker follow or complete #174/#178 long-session integration;
those acceptance gates remain open until the corresponding source-bound evidence exists.


## Current source catalog metadata

`GET /api/v1/jobs/{jobId}/runs/{runId}/source-catalog` requires the existing private
session and an exact durable attempt belonging to that job. It accepts only `limit`
(default 50, maximum 200) and `cursor`. It returns a flat, deterministic path-sorted
metadata page with opaque session/job/run/manifest-bound `fileId` values. `displayName`
is a portable relative display label; no endpoint accepts it as a filesystem selector.
`nextCursor` explicitly identifies more records, including when the response byte
ceiling admits fewer rows than the requested limit. A cursor from another session,
job, run or page size is rejected. A changed manifest expires a valid continuation
with `410 CURSOR_EXPIRED` and requires refreshing the first page.

The producer captures only the fixed source manifest and uploaded input through the
retained-descriptor read boundary, then rechecks their bytes, hashes and identities.
The manifest must use the same configured host profile allowlist as legacy source
evidence and bind to the uploaded input. Both readers receive one captured copy of
the server's configuration; the catalog does not restore excluded default profiles.
Metadata capture admits at most 25,000 files and a 16 MiB manifest; response items
have a separate 1,000,000-byte ceiling within the existing 1 MiB JSON response limit.
One catalog capture/page is admitted per controller at a time; concurrent catalog
reads receive `429 SOURCE_CATALOG_BUSY`. Each filesystem read retains the service's
lifecycle check and read lock, while manifest parsing runs outside the global job
lock. Admission is released on both success and failure. There is no retained
catalog cache, directory traversal or manifest-declared source file read. Missing,
malformed, unregistered or oversized metadata returns a fixed unavailable response;
changed capture or attempt identity returns a conflict without a partial page.

The `sourceCatalog` contract has `authority: "manifest-metadata"` and a null
`binding.revisionId`. `manifestSha256`/`page.snapshotVersion` identify the observed
manifest bytes. File hashes and the `declaredUtf8Text`/`declaredViewable` flags are
manifest declarations; this read does not verify source bodies, text encoding or
acceptance. It creates no immutable project revision or release relationship.
The planned revision-scoped source routes above remain separate work. Bootstrap's
source chunk limit reports the revision chunk reader's enforced 131,072-byte range ceiling.

In-memory controls exercise the 25,000-record capture/page workload, scoped cursor
refusal, byte-limited continuation and changed capture refusal. They do not qualify
HTTP/controller behavior, the source tree UI, 8 MiB source delivery, the 256 KiB line,
latency or memory budgets. Those remaining obligations stay open under #490/#188/#189.

## Candidate revision source input listings

`GET`/`HEAD /api/v1/jobs/{jobId}/runs/{runId}/revisions/{revisionId}/sources`
uses the private session boundary and accepts only `limit` and `cursor`. The selected
terminal attempt must contain that actual persisted candidate reference. The reader
never creates a revision ID from a manifest digest. Conflicting reuse of a revision
ID with a different source digest in another retained attempt returns a conflict.
Other attempts containing the same revision/digest retain their explicit run namespace.

The common metadata capture reads the fixed manifest, uploaded input and
`source-tree/reports/build_contract.json` through the retained-descriptor boundary.
Only build-contract schema 3 is supported. Its unique, sorted `sourceInputs`
must exactly match the manifest's host-declared `BUILD_INPUT` paths and file digests,
include a build definition, and reproduce the persisted candidate's source digest
using the existing `path.length:path:byteLength:fileSha256` plus newline preimage.
The build and repair producers use UTF-16 path length and exact decimal byte counts;
wire `sizeBytes` values remain decimal strings. The reader does not use the legacy
job-record digest as an ELF content digest. Manifest, descriptor and uploaded input
are rechecked, followed by the selected candidate/version and revision conflict checks.

Both metadata producers share one capture admission in the service. Parsing runs
outside the global job monitor; each read unit still checks service lifecycle and
namespace ownership. Each metadata document has a 16 MiB ceiling and the manifest
and canonical input set admit at most 25,000 records. Pages default to 50, admit at
most 200 rows and retain the separate 1,000,000-byte item ceiling. Signed continuations
bind the session, job, run, revision, page size and captured metadata version. A changed
version expires the cursor explicitly. No page cache or source body is retained.

`revisionSources` has non-null job/run/revision bindings and
`authority: "source-input-commitments"`. `sourceSha256` is the persisted canonical
commitment; `metadataVersion` identifies the observed manifest/descriptor pair.
File IDs are stable opaque values across sessions and listener restarts for the same
job/run/revision/source input set. They grant no access without the session boundary.
Display labels never become filesystem selectors. Viewability/encoding flags remain
host-profile declarations. This projection reports no compiler result, canonical graph
acceptance or release relationship, including when the stored attempt has an accepted
reference. Missing registration returns 404; inconsistent capture returns 409; missing,
malformed, unsupported or oversized metadata has a fixed unavailable response.

The existing v1 source listing, directory and file-metadata routes default to canonical
inputs only, retaining the original decimal-string `sizeBytes` semantics. A client may
explicitly opt into the broader representation by sending exactly one
`X-Decomp-Source-Inventory: manifest` header on those GET/HEAD routes. Duplicate or
unknown values are refused with 422. With this opt-in, every other manifest entry
(for the generated-C profiles: JSON reports and `UNRESOLVED.md`) is listed too, so
every recorded generated file is reachable. The SPA sends this header; older v1
servers ignore it and can still return their original input-only responses.

The additive `commitment` field is optional on existing v1 item shapes; omission means
`source-input` and still requires a decimal `sizeBytes`. `source-input` entries belong
to `sourceSha256`; negotiated `manifest-digest` entries are bound only by the manifest
digest (and so by `metadataVersion`), have `sizeBytes: null` because the manifest records
no size, and never change the source commitment. A manifest-only file-metadata selector
without negotiation returns 404 rather than changing an existing v1 field type.
The new diff routes include both kinds of entries without further negotiation.
Bodies use the same reader, digest check and 8 MiB ceiling; an oversized body returns
`SOURCE_FILE_TOO_LARGE`. Build logs and progress journals are attempt artifacts in the
artifact catalog, not source-tree entries. Canonical-input file and directory IDs retain
their original input-order identity even when manifest-only entries sort before them.
Manifest-only file selectors follow the canonical-input selector range, independently
of presentation ordering. A selector is always checked against its complete identity
digest, never used as a path. Saved input links and their metadata pins survive this
adapter coverage upgrade without changing the retained revision.
Accepted publication remains separate; bootstrap advertises the chunk reader's range ceiling. In-memory controls cover canonical
identity, conflicts, exact large sizes/Unicode, 25,000 commitments, paging and capture
admission. They do not establish the D0 physical source workload or delivery budgets.

### Lazy canonical input directories

`GET`/`HEAD jobs/J/runs/R/revisions/V/source-directories/root` returns a
`revisionDirectory` envelope through the same private read and metadata capture boundaries.
Only `limit` and `cursor` are accepted, with the same default 50, maximum 200 and
sub-MiB response ceiling. Each page groups immediate children of the selected prefix;
directories sort first, then files, each in UTF-16 label order. Selecting a directory
does not recursively fetch its children. Counts include every recorded file below the prefix.
`emptyDirectories: "not-recorded"` explicitly describes the file-only inventory;
an unknown directory returns `SOURCE_DIRECTORY_NOT_FOUND`, without asserting physical
absence. File/directory prefix collisions return a source revision conflict.

Directory IDs bind the job, run, revision, source commitment and canonical prefix.
They remain stable across sessions and listener restarts for that input set. File IDs
are identical to those in the flat revision source listing. Display labels are single
components and never become path selectors. A continuation also binds its directory
and page size; session mismatch is invalid, and changed metadata expires it explicitly.
Flat and directory continuations also bind the negotiated inventory mode: a cursor
cannot be transferred between the default input-only and manifest inventories.

The root has a null display label and parent. Other directories include a parent ID,
depth and breadcrumbs. Breadcrumbs retain the root and at most the last 31 components;
`omittedAncestors` counts intervening components. Parent IDs retain the complete
upward navigation chain even when breadcrumbs are shortened. Shared consumers reject
inconsistent ancestry, counts, duplicate identities, ordering and continuation bounds.
Pure captured-DTO controls cover 25,000 wide directories, deep Unicode/space paths,
stable IDs and cursor isolation. These controls do not qualify physical source reads,
HTTP/browser navigation, empty directory support, timing, memory or the full D0 workload.

### Bounded canonical input source reads

The `source-files/F/chunk` and `source-files/F/content` routes bind `F` to the same
opaque file ID returned by the revision input and directory listings. The private
GET/HEAD policy applies before capture. A display label or client path never selects
the source file. Preview requires the configured `VIEWABLE` role; complete download
requires `ARCHIVE_PAYLOAD`. Missing permission returns a fixed representation refusal.
These declarations are checked independently of a file's name or extension.

The reader holds the shared source capture admission through metadata and body reads.
It selects only the exact job/run `source-tree` namespace, using the existing pinned
regular-file descriptor reader and its ancestry/identity revalidation. Source project
paths use the host's normalized grammar, including deep paths; the generic report
artifact reader retains its separate limits. At most 8 MiB is captured for one input.
The byte count and actual SHA-256 must match the selected commitment. A second body
capture must match bytes and identity, followed by descriptor, manifest, input and
persisted candidate/version rechecks. No path, stream or mutable cached source body
is handed to a later request. Missing/unreadable data has an unavailable response;
changed observed data returns a conflict. This is captured-byte verification, not an
immutable archival registry or accepted graph publication.

Chunk queries accept canonical decimal `offset` (default 0), `maxBytes` (default
65,536; 4–131,072) and optional `metadataVersion`. Unknown/repeated keys are rejected
before capture. A changed requested metadata version expires explicitly. A UTF-8
offset must be at a character boundary; out-of-file or split-character offsets return
416. The emitted end is shortened when necessary to preserve a complete character.
Empty files have one empty complete representation; nonempty files reject an EOF-only
range. `offsetBytes`, `lengthBytes`, `sizeBytes` and `nextOffsetBytes` are exact decimal
strings. `completeFile` is true only for a response containing the entire original file.
Clients must retain the binding, file/source digests and metadata version when joining
ranges; a final range alone is not a complete-file copy.

Declared UTF-8 is validated without retaining a decoded whole-file string. Valid text
with lines at most 256 KiB before LF is returned unchanged as `representation: "utf8"`.
The line byte ceiling includes a CR before LF. CRLF, BOM, Unicode and markup-like text
are preserved. `firstLine` counts LF bytes before the offset plus one; `startsMidLine`
and `endsMidLine` explicitly describe partial lines, with EOF ending the final line.
This JSON text grants no HTML/Markdown execution or remote highlighting authority.
Declared binary content, malformed UTF-8 and overlong lines select `hex`, with a fixed
fallback reason and two lowercase digits per original byte. Text line fields are null
for hex. Both representations keep the response below 1 MiB and expose the complete
byte range and continuation explicitly. Shared consumers reject inconsistent byte
lengths, completeness, continuations and line metadata, including malformed surrogates.

The `content` route accepts an optional canonical `metadataVersion` commitment and returns the complete verified bytes as a
no-store, nosniff `application/octet-stream` attachment. The ASCII fallback filename
and encoded UTF-8 basename cannot insert header syntax; the response also carries a
sandbox/default-deny CSP. HEAD verifies the same captured file and returns its length
without a body. Range and conditional HTTP headers are explicitly unsupported on both
routes; bounded JSON offsets provide the chunk operation.

Each chunk currently verifies a complete bounded file before returning its range.
No timing, RSS, physical deep-path or actual HTTP/browser qualification is inferred
from captured-byte controls. General viewer qualification, all-manifest/log/report
families, local highlighting and full D0 physical budgets remain open. Bootstrap
source chunk advertising reports the enforced 131,072-byte range ceiling; it does not
qualify those gates.

### Explicit source download digest observation

Successful source `content` GET/HEAD responses now include
`X-Decomp-Content-Verification: committed-digest`, `X-Decomp-Source-SHA256`,
`X-Decomp-Metadata-Version`, `X-Decomp-File-ID` and `X-Decomp-Content-SHA256`. These headers describe
the same captured file that already passed complete size/digest and repeated
identity/metadata checks. The existing ARCHIVE_PAYLOAD authorization and 8 MiB
ceiling apply. No compiler, behavior or archive verifier is invoked by this read.

For a downloadable recorded input, the file detail page offers an explicit
digest check through the existing private attachment HEAD route. The normal
session transport enforces its existing deadline and cancellation, performs one
request without retries, and reads no response body. Only status 200, a bodyless
response, octet-stream/nosniff headers, exact byte length and matching source,
metadata and file digests can produce the transient matching-byte observation.
Unknown, missing, changed or combined integrity header values fail closed.
Bodyless HEAD denials carry `X-Decomp-Session-Error` only for status 401 with
the exact `SESSION_REQUIRED` or `SESSION_EXPIRED` codes. The client accepts this
signal only with a valid request identity, JSON/nosniff error headers and no body,
and preserves it for the existing generation-bound session invalidation observer.
Other statuses or missing, combined and unknown error codes grant no session signal.
Navigation, metadata refresh and session removal discard the observation and
cancel its read. Metadata reads still report `contentVerification: not-performed`;
they do not start this check. Bootstrap source-chunk advertising reports the
reader's range ceiling. A matching file digest is separate from compilation, behavioral validation,
archive verification and accepted reconstruction. The general snapshot artifact
catalog and its full family/verification requirements remain outstanding.

The new controls use only captured byte arrays, synthetic identities, DTOs and
injected string lookups. Actual source HTTP/browser qualification and physical
D0 time/memory/workload evidence remain unproved; no new actual context trial is
introduced by those controls.

### Bounded revision source search

`GET`/`HEAD jobs/J/runs/R/revisions/V/source-search` searches the canonical input set of
the same persisted candidate used by the revision source routes, through the same private
read policy and descriptor-pinned source reader. It never reads a path outside that input
set, another job or run, or a host location: candidates come only from the captured
manifest/build-contract snapshot, and display labels never select files.

The closed query grammar accepts `q` (required; 1–128 code points, nonblank, one line,
no C0/C1 controls), `match=text|symbol` (default `text`), `case=sensitive|insensitive`
(default `sensitive`), `directory` (an opaque directory ID from the directory listing,
default `root`), `path` (an optional literal substring of the recorded relative path, at
most 256 code points), `limit` (1–100 results, default 50) and `cursor`. Unknown,
repeated, malformed percent escapes or invalid UTF-8 values return `422`; an unknown
directory returns `SOURCE_DIRECTORY_NOT_FOUND`. `text` finds non-overlapping literal
occurrences within one line. `symbol` requires one C identifier and reports only
occurrences bounded by non-identifier ASCII characters. Insensitive comparison folds each
code point independently (`toLowerCase(toUpperCase(c))`), so matched text keeps the
query's code point count; the path filter uses the same case rule. Matches never span
an LF; a CR before LF is excluded from context.

Only inputs declared `VIEWABLE` and `UTF8_TEXT` within the 8 MiB reader ceiling are
read. `scope` partitions the files in the selected directory/path scope into searchable,
not-viewable, declared-binary and too-large counts. Each read body must match its
committed size and SHA-256; a mismatch refuses the page with `409
SOURCE_REVISION_CHANGED`. Bodies that fail the preview reader's UTF-8/256 KiB line rule
count as `progress.unsearchableText`; unreadable bodies count as
`progress.unavailableFiles`. Both counts describe the current page only;
`coverageGaps` carries the same two counts cumulatively from the first page through
signed continuations, so a final continued page cannot report complete coverage after an
earlier page skipped a file.

Each page reserves at most 32 MiB for body reads, including failures. Each read is bounded to its committed size
(with a one-byte minimum for empty files), plus one reserved overflow-detection byte. `progress.scannedBytes`
reports these reservations, not just successfully returned bytes. At least one eligible file fits each page. A page stops after
2,000 ms of elapsed work (checked between files, before every 256 lines or 64 KiB of
lines, and within matching after at most 256 candidate starts, each comparing at most
128 code points) and returns at most `limit` matches below a 900,000-byte item ceiling.
Matcher checks also observe thread interruption without clearing the interrupt flag.
A deadline continuation resumes at the first untested UTF-8 candidate boundary within
the line, rather than replaying its already searched prefix. `status: "partial"` with `stopReason` `result-limit`, `byte-limit` or
`deadline` always has a signed `nextCursor`; `status: "complete"` has neither and
`remainingFiles` is zero. `remainingFiles` counts searchable files not completely
checked, including a file the page stopped inside. No total match count is computed.
The cursor binds the session, job, run, revision, exact normalized query and limit,
captured metadata version, file position, byte offset and cumulative coverage gaps.
Encoded document queries are limited to 4,096 characters; the SPA refuses a search whose
encoded text and path filter exceed 3,200 characters, leaving room for any cursor, the limit
and the API path within the 4,096-character URL ceilings. Another session or query
returns `400 INVALID_CURSOR`; a changed metadata observation returns `410 CURSOR_EXPIRED`.
Every page performs a full revision source capture before and after its scan and
compares their metadata versions, then rechecks the persisted candidate.

Results include the opaque file ID, recorded label and SHA-256, 1-based LF line and
code point column, exact byte offset of the match and of its line, and at most 80 code
points of context on each side with explicit truncation flags. There is no persistent
or cached index (`index: "none"`): offsets always come from bytes verified against the
selected revision's commitments, so a replaced file cannot yield stale offsets. One
search is admitted at a time (`429 SOURCE_SEARCH_BUSY`), separately from metadata
capture admission. Client cancellation abandons the response; it does not guarantee
interruption of the server thread. The server's elapsed deadline and byte budget bound
the work it can continue after a disconnect; these are cooperative checkpoints, not a
hard wall-clock timeout on capture or I/O.

The SPA route `jobs/J/runs/R/revisions/V/source-search` keeps the query in its closed
document URL. Directory pages link to a search scoped to that directory. A search runs
only on explicit submission or continuation, and results link to
`source-files/F?sourceSha256=…&metadataVersion=…&byte=<line offset>&line=<line>`, so the
file view checks the same source and metadata commitments and opens that line. The
status area distinguishes complete matches, complete searches without matches, coverage
gaps from skipped or unreadable files, and incomplete pages (including incomplete pages
without matches) with their stop reason and a continuation control. Navigation,
refinement and session changes abort the current request and withhold late results.
Pure Kotlin controls compare results to independent byte-offset truth over Unicode,
CRLF and markup text, multi-megabyte files and paged continuations, and exercise the
deadline, byte budget, cursor binding and digest refusal; they do not measure physical
latency or memory on the D0 workload.

### Bounded revision source diffs

`GET`/`HEAD R/revisions/V/source-diff?baseRunId=B&baseRevisionId=W` compares the
selected candidate (the head) with another exact persisted candidate of the same job.
Both selections go through the same retained-candidate, metadata capture and conflict
checks as the listings; a base outside the job or an unregistered revision is a 404.
The closed query also admits `limit` (1–200, default 50) and a signed `cursor` bound to
the session, both revisions and the page size; a changed metadata version of either side
expires it (`410 CURSOR_EXPIRED`).

Classification uses recorded paths and digests only and reads no body
(`authority: "recorded-digests"`). A shared path with a different digest or content kind
is `modified`; paths only in the base or head are `removed` or `added`. A removed and an
added path with the same digest and content kind are paired, in path order, as `renamed`
(`renameDetection: "identical-digest"`); a moved file whose bytes also changed stays one
removal and one addition. `counts` covers all five states; only changed entries are
listed, ordered by head path (base path for removals). Each side repeats the listing's
opaque file ID, label, size or null, digest, declarations and commitment.

`source-diff/file` takes the base query plus `baseFileId` and/or `headFileId` naming one
classified entry (any other pair is `404 SOURCE_DIFF_ENTRY_NOT_FOUND`) and an optional
`hunk` offset. Renamed or unchanged entries report `identical`. Undeclared viewability
reports `not-viewable`; a declared binary side reports `binary` with `declared-binary`,
all without reading bodies. Otherwise both bodies go through the digest-checked source
reader under one comparison admission (`429 SOURCE_DIFF_BUSY`). Invalid UTF-8 or a line
over 256 KiB reports `binary` with that fallback reason. Sides over 1 MiB or 50,000
lines report `too-large`. A line diff with more than 2,000 edits, or longer than 2 s,
reports `budget-exceeded`. None of these states has hunks.

Text comparisons use a Myers line diff over LF-separated lines, where a missing final
newline is part of the last line's identity. Hunks have three context lines, merge when
at most six unchanged lines separate changes, and are split at 128 rows so every row stays
reachable. A page holds at most 20 hunks, 2,000 rows and 768 KiB of serialized UTF-8 lines
(including JSON escapes), and always at least one hunk. A 128-row hunk of 1,000-unit lines
stays below the 1 MiB response ceiling even when every unit escapes to six bytes. `nextHunk` continues it. Continued pages and the
patch may carry the observed `metadataVersion` and `baseMetadataVersion` pair (the SPA always
sends it); a changed side returns `410 CURSOR_EXPIRED` before any body read. An offset past the end is
`416 SOURCE_DIFF_RANGE_INVALID`. Each hunk reports exact 1-based starts and counts per
side and `unchangedBefore`; the response reports `unchangedAfter`, so omitted unchanged
ranges are counted. Line text is cut at 1,000 UTF-16 units without splitting a surrogate
pair, with `truncated` and the full `characters`. The final line reports a missing newline.

`source-diff/patch` (with the same pair, without `hunk`) returns the complete unified
diff of a text comparison as an inert `application/octet-stream` attachment named
`<file>.diff`, with `X-Decomp-Diff-Authority`, both source commitments and both metadata
versions. Patch filename fields end with a tab before the header newline so spaces and
date-like suffixes remain part of the filename rather than being read as timestamps.
Other representations are `409 SOURCE_DIFF_NOT_TEXT`, as is an added or removed
empty file: no line changes, so a unified diff cannot recreate it and `patchAvailable` is
false. In every case both complete files
remain available through their own content routes. Comparisons are presentation
evidence: they do not verify compilation, behavior or accepted reconstruction.

### Source archive status and explicit verification

The generated **source archive** (`source-tree.zip` of one attempt) is a ZIP of the reconstructed
source tree for independent extraction and rebuild. It is unrelated to the **application JAR**
that contains the server and this SPA; neither is ever substituted for the other.

`GET R/revisions/V/source-archive` reports, before any download:

- `binding`, `sourceSha256` and `metadataVersion` of the exact persisted candidate;
- `archive`: `present` with its observed SHA-256, size, catalog `artifactId` and digest-bound
  `contentHref` (the streamed artifact route), or `missing`/`too-large` (over the 64 MiB verifier
  limit) with no link;
- `build`: the reconstruction's recorded build contract digest and recorded executable digest and
  size (`recorded`), or `not-recorded`. The read never builds anything;
- `acceptance`: `accepted` only when the attempt's accepted revision is this revision;
- `git`: `{"state": "unavailable", "reason": "not-recorded"}` until the #205 provenance envelope
  records a commit. The `mapped` form carries the shared `gitMapping` and `dirty: true|false|null`.
  Repository metadata (`.git`) is never part of the archive payload; the verifier refuses it;
- `verification` with `authority: "archive-verifier"`.

`verification.state` is `verified` only when a completed `archive.verify` operation checked
exactly the current archive digest and revision metadata. That operation uses the existing
authoritative `WebArchiveEvidence` verifier. The ZIP must extract within its entry, size and depth
limits, and its payload must equal the current source tree with no `.git` component. The tree
files must match the manifest, and the recorded build contract must still match the retained
executable. In addition, the archive's own build contract must be the descriptor that binds this
candidate's source digest. Nothing is compiled or executed, so `verified` never means successful
compilation or behavioral fidelity.

The other states are `not-verified`, `running`, `failed` (with `failureCode`), `missing`,
`too-large` and `stale`. `stale` means a different archive file now replaces a verified one; its
`previousVerifiedSha256` is reported, and the label is never transferred. Using the old digest-bound download link returns
`409 ARTIFACT_CHANGED` and withholds the replacement bytes. If only the revision metadata changes while the archive bytes stay the same, the state returns to `not-verified` until the archive is checked again.

`POST R/revisions/V/archive-verifications` takes `{"archiveSha256": "<displayed digest>"}` under the
JSON mutation boundary (session, Origin, `X-CSRF-Token`) with a 16–128 character `Idempotency-Key`.
A current archive with a different digest is `409 ARCHIVE_CHANGED`; no archive is
`404 ARCHIVE_NOT_FOUND`. Every admitted key, including one deduplicated onto an in-flight verification, is bound to the operation it returned. A replayed key returns the original operation with
`Idempotency-Replayed: true`. The same key with another intent is `409 IDEMPOTENCY_CONFLICT`. A
verification already queued or running for the same archive and metadata is returned instead of
starting a second one. At most two run at once (`429 ARCHIVE_VERIFICATION_BUSY`), on one background
worker. The `202 operation` has `action: "archive.verify"` and null repository, worktree and result
object. Its `Location` names `archive-verifications/{operationId}`, which reports `queued`,
`running`, `completed` (verified), `failed` (with a fixed message) or `interrupted`.

Archive observation for status (including HEAD) and new verification keys shares artifact-read
admission with catalog, detail and download hashing: four global reads and two per session,
otherwise `429 DOWNLOAD_LIMIT`. The exchange's request deadline and thread interruption cancel
hashing between chunks; cancellation releases the pinned descriptor and read admission without
admitting a verification or binding its key. Operation reads and existing-key replay do not hash
the archive or consume this read capacity, so they remain available during saturation.

Operation records and verified labels live in memory for the listener lifetime, at most 256
records and 256 admitted request keys (including deduplicated aliases). When key capacity is full,
the oldest terminal operation and all its aliases are evicted together; if every retained operation
is still active, a new key receives `429 ARCHIVE_VERIFICATION_BUSY` until one finishes. Existing
keys still replay or conflict at capacity. After eviction, a key is no longer bound to the removed
operation. After a restart every archive reads as not verified until it is verified again.

The SPA shows this panel on the root directory of each revision. Status is read only after an
explicit action. The panel lists revision, recorded build, acceptance, digest, size and Git mapping
before the download link, which is labelled verified or not verified. Verifying is a separate button
that polls only its own operation (at most 120 one-second reads) and then rereads the status. A real
HTTP test packages a generated tree, verifies it and downloads the exact bytes. It extracts them with
an independent ZIP reader, rebuilds them to the recorded executable digest, and shows that truncated,
replaced, tree-mismatched and `.git`-carrying archives never receive the verified label.

## Attempt artifact catalog and streamed downloads

`GET`/`HEAD /api/v1/jobs/{jobId}/artifacts` lists the fixed artifact families retained for a
job's attempts through the private session read policy. The families are the exploration
report (`exploration.json`), progress journal (`agent-progress.json`), source manifest
(`source-tree/source_tree_manifest.json`), build contract (`source-tree/reports/build_contract.json`)
and source archive (`source-tree.zip`) under each attempt's own report namespace. Other
retained files are not cataloged. No request supplies a path: the catalog considers only
attempts in the job's durable snapshot and only these names, and entries never contain host
paths. `runId` restricts the catalog to one attempt; `revisionId` is accepted only together
with `runId`, must equal that attempt's persisted candidate revision, and restricts the
catalog to the revision-bound source families. Unknown attempts and mismatched revisions
return 404; other parameters, repeated keys and invalid limits return 422.

Each page inspects at most 200 candidates in attempt creation order and fixed family
order, returns at most `limit` (default 50, maximum 200) entries and reserves at most 512 MiB
of descriptor-pinned reads, including optional inventory captures and their repeated input
and metadata reads. Each read reserves its full declared size before hashing; failed reads
retain that reservation. A file larger than the whole 512 MiB page budget is counted in
`unavailableFiles` without reading its body (including the first file), allowing pagination
to advance. A smaller file that does not fit the remaining budget is deferred to the next
page. Absent files are not listed. Files that exist but cannot be read consistently are
also counted in `unavailableFiles`. Detail and content routes retain their 4 GiB artifact ceiling.
The signed cursor binds the session, job, filters, page size and an attempt-set version;
another session or filter returns `400 INVALID_CURSOR`, and a changed attempt set or
candidate revision returns `410 CURSOR_EXPIRED`.

Entries reuse the `artifact` DTO with `family` and `verification`. `sizeBytes` and `sha256`
are measured from the current bytes during the listing. No independently persisted digest
exists for these families, so every listed digest is a server observation and the catalog
never claims byte verification. `verification: "source-inventory-checked"` appears only for
the source manifest or build contract of a revision-bound attempt when the revision source
capture confirmed that the source inputs those files record reproduce the persisted
candidate's source commitment. That check does not cover their other bytes (formatting or
unrelated fields could differ under the same commitment). Every other entry is
`not-verified`: an available file with an observed digest. Inventory capture is attempted
only for manifests/build contracts, never archives. Unavailable captures are cached for
the request, including negative results. If the shared read budget cannot admit the entire
capture, the artifact remains `not-verified`; this does not claim corrupt source inputs.
Inventory reads share the exchange cancellation/deadline boundary and do not hold the job
service monitor during IO. Detail requests share their 4 GiB read budget with optional capture.
Neither state verifies compilation, behavior, archive contents or accepted reconstruction.
The artifact ID is `<family>_<job/run binding>_<sha256>`, so it is stable for the same bytes
and the existing exploration report descriptor names the same artifact. `GET`/`HEAD
J/artifacts/{artifactId}` re-hashes the current bytes: missing artifacts return 404 and
changed bytes return `409 ARTIFACT_CHANGED`.

`GET`/`HEAD J/artifacts/{artifactId}/content` accepts no query and returns an
`application/octet-stream` attachment whatever the listed media type, with
`Content-Disposition: attachment; filename="…"; filename*=UTF-8''…`, `no-store`, `nosniff`, frame
denial and the sandboxed inert CSP. Active content is therefore never served as trusted UI.
A first pinned pass must reproduce the ID's digest before any header is sent; otherwise
the response is 409. `ETag` is the strong `"<sha256>"` of the bytes actually served, with
`Accept-Ranges: bytes`. `X-Decomp-Artifact-ID` names the artifact, `X-Decomp-Content-SHA256`
repeats the served representation's digest, `X-Decomp-Artifact-SHA256` the stored artifact's
digest (the ID's commitment) and `X-Decomp-Content-Projection` is `verbatim` or `redacted`.

Server-produced report families (exploration report and progress journal) are never served raw.
Their first pass buffers the stored bytes within the redacted-report limit (64 MiB, the legacy
report ceiling; progress journals keep their 2 MiB journal read limit) under the shared download
admission and request cancellation, confirms the stored digest (`409 ARTIFACT_CHANGED` otherwise,
before any projection) and then serves the shared report projection the legacy report route also
uses: a progress journal is replayed to its display snapshot, and every report passes the
download redaction policy below. `ETag`, `Content-Length`, ranges, `If-Range`, `If-Match`,
`If-None-Match`, HEAD, 304 and 416 all refer to that projection; the stored digest is not a
validator for it. A report that needs no redaction is byte-identical, so its ETag equals the
stored digest. A report over its limit, or one that cannot be projected (for example a malformed
progress journal), returns the fixed non-retryable `409 ARTIFACT_PROJECTION_UNAVAILABLE` with no
artifact bytes; there is no raw fallback. Catalog and detail descriptors keep the stored
`sha256`/`sizeBytes` and name the served representation in `content.projection`: `verbatim`
(source manifest, build contract, source archive), `redacted` or `unavailable` (over the limit).
A `redacted` report can still be refused if its bytes cannot be projected. Source, manifest,
build-contract and archive content stays verbatim job content with an unchanged digest-bound stream. `If-None-Match` uses weak comparison and `If-Match` strong comparison. HEAD performs
the same verification and returns headers only. `If-None-Match` with the current ETag (or
`*`) returns 304; a non-matching `If-Match` returns 412. A single `bytes=a-b`, `bytes=a-` or
`bytes=-n` range returns 206 with `Content-Range`. An unsatisfiable range returns 416 with
`Content-Range: bytes */<size>`. Multiple ranges or malformed syntax are ignored and return
the complete 200 representation. `If-Range` honors a range only for the current strong ETag.
Date preconditions (`If-Modified-Since`, `If-Unmodified-Since`) are refused with
`400 UNSUPPORTED_HEADER`, because no modification time is part of the identity.

The body is streamed from a second pinned pass in 64 KiB chunks without retaining the file
in memory. The final chunk is withheld until that pass has also reproduced the digest and
unchanged file identity. If bytes change, the connection closes short of `Content-Length`,
so a browser never completes a different file under the listed digest. Each request is
bounded by the 30 s request deadline. While bytes flow, a download renews it in idle
intervals of `downloadIdleMs` (120 s), up to one hour. The server admits four concurrent
artifact reads across catalog, detail and content routes (GET and HEAD), at most two per
session (`429 DOWNLOAD_LIMIT`), preserving workers for lightweight status/control reads.
Admission is released on success, failure or cancellation. A client abort, stalled reader,
deadline or shutdown interrupt closes the exchange and releases descriptors and admission.
Authorization runs under the job service monitor, but streaming does not hold it, so
workflow publication, retention and deletion are never blocked by a reader. A deleted file
ends an in-progress download short of its length.

The attempt evidence view lists the catalog only after an explicit action. It can restrict
the list to the result revision, pages with explicit controls, shows exact size, SHA-256,
declared type and revision binding, states that no digest has been validated, and marks
entries whose source inventory was checked separately from other available files. Downloads use ordinary browser attachment links (`<a download>`),
never a whole-file JavaScript blob. JVM controls cover family selection, filters, cursor
binding and expiry, page budgets, verification and change refusal. A real-listener test
streams a 24 MiB archive with range, precondition, HEAD and change semantics. Other
real-listener tests abort and run concurrent downloads, checking that admission and file
descriptors are released, and change bytes during a 48 MiB stream to confirm the download
never completes. Physical D0 throughput and heap budgets are not measured.

## SPA workflow launch form

The job overview renders a start form from the last authenticated bootstrap. It lists
only capabilities with `launch` facts and exactly one workflow; every option shows its
reported state and reason, whether it runs the uploaded binary or contacts the configured
agent (with its contract version), and the tools it requires. An `unknown` option whose
reason is `SANDBOX_HELPER_UNCHECKED` can be chosen, with a note that the server checks the
helpers when the start is submitted; no preflight is asked for. Every other option that is
not `supported` stays visible but cannot be selected, and nothing is preselected: a harness or
evidence-only reconstruction is always an explicit choice, and evidence-only shows its
limitations. Settings start from the server-approved defaults. Adjustable limits accept
whole decimal values no larger than each default (positive for time and output, and an
idle limit no larger than the wall clock); fixed limits are read-only. Options whose input
policy is `recorded-required` load the job's attempt history once and offer the accepted
revision and completed candidates; the form never accepts a typed revision or path.

Before submitting, the form shows the exact body it will send (workflow, option,
harness capability, input revision and limits). Submitting sends one `POST J/runs` with
the job's strong `If-Match` and an `Idempotency-Key`. One unchanged intent (job version and
body) keeps one key, so pressing start again after a lost answer, a timeout, a 429 or an
uncertain 503 replays the same request instead of starting twice; a changed configuration,
a stale job (412), an active or conflicting attempt (409) or an unavailable option or
input (503 `CAPABILITY_UNAVAILABLE`, 422) uses a fresh key after review. Double activation
is ignored while a request is pending. A busy job (`queued` or `running`) disables the
form and links its active attempt. A successful answer must name the same job and workflow;
the form then opens the attempt, whose overview shows the recorded workflow, harness
capability, input revision and limits. The form never retries automatically.

## SPA recorded source navigation

The attempt page links a recorded result revision to
`jobs/J/runs/R/revisions/V/sources/root`. Directory links retain that exact selection
and an opaque directory ID; file links use
`jobs/J/runs/R/revisions/V/source-files/F`. The embedded shell admits these exact
GET/HEAD document routes and keeps its existing trailing-slash redirect policy.
The source API still verifies an actual retained candidate; a displayed result
reference alone does not establish source availability or accepted publication.

Each directory view requests one 50-entry metadata page. Expanding a directory or
opening the next page is explicit navigation; no recursive walk, body request or
download runs in the background. A continuation lives in the documented `cursor`
query so back/forward can restore the page within its valid session/snapshot.
Changed/expired continuations require first-page refresh. The rendered list contains
only the selected page, with an explicit count and next-page state. Breadcrumbs use
server selectors and show omitted ancestors; parent navigation retains the complete
chain. All display labels are escaped text with bidi isolation, separate from URLs.

Direct file links read `revisionFile` metadata through the same private bounded
transport. That endpoint accepts no query, resolves the opaque file ID, and returns
the recorded relative label, exact size/digest, host encoding/view/archive flags,
binding, metadata version and opaque parent ID. It neither requires body permissions
to explain an excluded entry nor requests the selected file's body. The UI labels
these as commitments, explains unsupported preview/download declarations and the
8 MiB reader limit, and offers an explicit authorized attachment link when applicable.
Bootstrap advertises the chunk reader's enforced 131,072-byte range ceiling, so the
explicit preview below is available; a zero report keeps text reads disabled. A capability from 1 to 3 bytes is also too small for the reader's
minimum UTF-8 range and remains disabled.

Source reads clear the previous selection before a different request can render,
check job/run/revision/resource bindings, abort on navigation/session replacement,
and withhold late callback results even if cancellation is ignored. Directory
continuations also retain the observed source/metadata identity across loaded pages.
Failures use fixed recovery copy plus a canonical reference ID, never raw diagnostics.
Authenticated state owns the views; expiry or logout removes their private metadata.

Directory pages link to `jobs/J/runs/R/revisions/V/source-diff`, which first asks for a
base revision. It reads the head attempt and the first 200 attempts of the job (plus the recorded
previous attempt when it is older), states whether older attempts exist, loads them only on request, offers
every other attempt with a result revision, and preselects the recorded parent: the
attempt whose revision is the head's `inputRevisionId`, otherwise its `previousRunId`.
The comparison address always carries `baseRunId` and `baseRevisionId`. The changed-file
list pages explicitly and pins both observed metadata versions across continuations.
`source-diff/file` renders one bounded hunk page as escaped text in labelled, focusable
regions, with per-side line numbers, text markers for added and removed rows, omitted
and truncated counts, explicit paging and the complete patch download. Links to both
sides open the exact historical file views pinned to the compared commitments, so a later
accepted revision never replaces them. A file ID that is not recorded in the selected
revision (for example, a file removed later) shows a fixed explanation with links to the
revision directory and the comparison chooser.

Route-level component tests cover these bindings, page bounds, opaque URLs, obsolete reads,
role/size/runtime explanations, every generated family (C, headers, Makefile, JSON reports,
Markdown, plain logs and binary hex), keyboard line-link navigation with focus return, and
worker termination when the viewer is left. HTTP tests over real generated trees cover
diffs, historical stability after a later acceptance and manifest-only entries. The
packaged-browser `--mode sources` journey drives the installed application by keyboard
through directories, previews, line links with reload, inert markup, the invalid-UTF-8 hex
fallback, JSON and Markdown manifest entries, the bundled highlight worker (its URL must be
the packaged `assets/highlight.worker-*.js`; it exits after one answer and is terminated
when the viewer is left while it is pending) and the parent comparison with its patch at
320 px. Physical D0 timing/memory/workload budgets remain open.

### Bounded source preview consumer

When a runtime reports at least four source-chunk bytes, a viewable input within the
8 MiB file ceiling offers an explicit preview button. Plain metadata navigation does
not start a body read. Direct range links use the closed document query
`?byte=O` or `?byte=O&line=L` on the exact job/run/revision/file route. Offsets are
canonical decimal bytes, not character indices; a linked line must match the
server's first LF-based line at that offset. Display labels never construct paths.
The private file-metadata endpoint still receives no query.

One request reads at most the lesser of the reported limit and 64 KiB. Every read
supplies the observed metadata version and checks job/run/revision/file, source
commitment, file size/digest, download declaration, exact offset and returned bound.
Foreign, changed, excessive or mismatched responses are withheld. Refresh and next
range are explicit; no prefetch, range accumulation or implicit retry occurs.
Selection/session changes abort and withhold late results through the existing
callback lifetime. The server still captures/verifies the complete bounded file for
each range; this UI does not reduce or qualify that physical work.

UTF-8 is escaped plain text, including Markdown and markup-like input. Invisible
controls, CR, BOM and bidi formatting are displayed as U+ markers, while original
LF positions and byte offsets identify line links. Tabs remain tabs. At most 200
line fragments or 16-byte hex rows are rendered at once, with explicit local row
paging and counts. Binary declarations, invalid UTF-8 and excessive line length
retain the server's named hex fallback; hex rows have byte offsets, not invented
text lines. Empty files retain line 1; a trailing LF does not invent an extra
zero-byte row/link beyond a nonempty file's readable offsets.

The copy button sends only the currently displayed UTF-8 rows' original string to
the clipboard: no line numbers, U+ marker substitutions or undisplayed ranges.
Its offset/length and partial-range status are explicit. Clipboard encoding or line
ending normalization remains possible; the complete authorized attachment is the
byte-preserving path. Hex fallback has no text-copy action. Source is never executed
or parsed as markup.

Local highlighting is an additional explicit action for C/C++, JSON and build
files. It sends only the current displayed rows to one packaged worker, with at
most 200 rows, 262144 UTF-16 units and 4096 output tokens. The one-second operation
timer requests termination on timeout; it is not a physical browser latency or
whole-operation CPU/RSS qualification. Completion, failure, view/range changes
and unmount detach callbacks, clear the owned timer and terminate the worker.
The worker also closes after its single response. Invalid, stale, excessive or
changed results leave the complete original display plain. Every accepted token
uses a closed presentation class and must concatenate to exactly its original row;
individual token boundaries cannot split Unicode surrogate pairs. Rendering uses
escaped text children, never HTML, styles or URLs supplied by the source.

Formatting has local syntax context only within the displayed rows. It changes
neither original copy data nor revision/byte/line identities and performs no
additional source read. Unsupported files and hex stay plain. The worker URL is a
static build reference emitted into the embedded hashed asset inventory, under the
existing self-only worker CSP. Page and worker module ownership share the same
production exclusions; the existing all-dist gzip budget also counts worker bytes.
No external rendering asset or new package is used.

Pure Node DTO/string controls cover the range, identity, representation, Unicode,
row and copy-span decisions, plus lexer/response and memory-only worker-owner
lifetime controls. Actual source HTTP/browser/clipboard/focus/keyboard,
packaged worker loading/termination and physical D0 workload/time/memory qualification remain
outstanding. The current zero bootstrap limit remains unchanged, so this consumer
does not activate previews against that report.

## Legacy session migration

Legacy pages, JSON routes and downloads now require the local session described in
`web-trust.md`. Use the CLI's `/login#bootstrap=…` handoff or exchange its token via
`POST /api/v1/session` with exact Origin and JSON content type. The response supplies the
session cookie and in-memory CSRF token. Legacy-only `GET /api/v1/session/csrf` restores the
same `session` envelope under the cookie on reload. It rejects query parameters, negotiates
JSON and is no-store. `DELETE /api/v1/session` requires cookie, exact Origin and CSRF.

Legacy upload/explore/reconstruct requests require `X-CSRF-Token` and the session cookie in
addition to exact Origin. Upload is multipart; explore/reconstruct are JSON POSTs. Browser
forms supply these through their session adapter. There is no automatic mutation retry.
This supersedes earlier descriptions of unauthenticated legacy routes; it does not change
their existing unversioned job/event payloads or add durable workflow capabilities.

## Current retained-journal SSE transport

An explicit `Accept: text/event-stream` selects SSE on `GET jobs/J/runs/R/events`.
Resume with one of `Last-Event-ID`, `after` or the retained `cursor` alias; mixed positions
are rejected. The response uses the same observational event documents and signed cursors
as polling: `id` is the cursor, `event` is `workflow.observation`, and `data` is the JSON
event. No cookie/CSRF/access credential appears in the URL. Wildcard/default requests remain
JSON, and explicit `transport=poll` continues to require an acceptable JSON response type.

The server authorizes before admission, each checked journal read and every frame/heartbeat.
Streams run outside the HTTP/workflow executors with at most 16 reservations globally and
two per session. There is no per-client event queue; each replay page retains its existing
200-record/sub-MiB ceiling. Connections have 30-second leases and heartbeat comments every
15 seconds. A disconnected idle client is detected on a write or at the lease deadline;
connection termination does not change workflow state. Admission failures use 429 and
Retry-After; clients can keep using bounded polling.

Before headers, polling and SSE return 410 `EVENT_GAP`. Its `error.recovery` contains the selected
jobId/runId, requestedCursor (nullable for an unanchored request), oldestCursor/latestCursor
(oldest null for empty retention; latest may carry an omission watermark) and a deployment-bound snapshotHref. These cursors describe
the same retained bytes that detected the gap. Recovery requires a fresh snapshot, not blind retry. After headers, loss of a non-null acknowledged
cursor produces a `retention.gap` control event with no SSE id, null cursor/sequence and
requested/oldest/latest positions plus snapshotHref, then closes. A missing journal, lost
session or other post-header failure closes the transport; it is not a workflow verdict.
If no cursor has ever existed, the connection closes and the subsequent initial request
reports the gap rather than inventing an anchor.

Activity uses SSE after bounded polling catch-up, with bounded reconnect and polling fallback.
Run state now stays locked during bounded journal capture, with locks released before HTTP delivery.
Controlled authenticated HTTP snapshot/replay and SSE eviction/resume checks now cover concurrent
cutover. Slow-socket qualification and timed retention remain outstanding under #174.

### Activity stages, correlation and private reasoning

The Activity view summarizes the retained page as stages. The attempt row comes from the
durable snapshot (`queued` waiting, `running`, `cancelling` blocked, `completed` accepted or
completed without acceptance, `cancelled`, `failed`/`interrupted` terminal failure). Task rows
group observations by `taskIdSha256` and keep the latest reported stage: analysis, planning
and agent work are running; policy, build and behavior checks plus provisional/compile-valid
results are validating; `unresolved` or a denied permission is blocked; `accepted`,
`rolled_back`, `completed`, `cancelled` and failure phases are final. Rows without a stage
(messages, tools, usage) keep the previous stage. Journal stages never establish acceptance.

A percentage is shown only for an authoritative, producer-declared total. Observed task counts
are not a denominator because tasks that have not started are invisible, so the view states
how many observed tasks reached a final stage and that no percentage is shown.

Correlation disclosures render on demand. The browser hashes the loaded attempt's own
identities (attempt, previous attempt, input and result revision) with SHA-256, the same plain
commitment the journal uses, and links only exact matches: a result revision to its source
browser and a workflow-run digest to the previous attempt. Every other reference states why
it is not linked (not recorded, not compared yet, no published task or session evidence page,
or no matching revision). A task digest can narrow the page filter instead.

Provider reasoning (`agent_thought_chunk`, role `thought`) is private. The journal records only
its position, role, completion and `textOmitted: true`; it never buffers, stores, measures or
commits to its text. Public projection also withholds `contentSha256`/`chunkCharacters` from
older thought records. The ACP client never requests reasoning and no workflow depends on it.

## Shared redaction, audit and support export

**Redaction (`web-redaction-v1`).** One policy (`WebRedactionPolicy`) is installed on the listener and applied
where bytes leave the server: every versioned JSON document (success and error envelopes), each live SSE frame
and polling page (so live and replayed events are identical), legacy JSON, the legacy exploration report download
and support exports. Legacy HTML receives redacted filename display metadata before rendering;
HTML, trusted scripts and committed source are not rewritten. Persisted failure prose is passed through the
same policy before it is stored, masking complete credential spans before subsystem redaction and truncation. It
replaces values of credential-named environment variables and long opaque configured values with `[redacted]`
(short generic environment values such as `1` or `development` are deliberately not treated as secrets, because
substituting them would corrupt public vocabulary). Nonempty credential-named environment values outside
8–4096 characters are an unsupported configuration: listener policy construction fails with a fixed, secret-free
error rather than silently excluding a known credential. This includes short passwords/tokens (1–7 characters);
empty optional values remain allowed. Redacted names and common bounded prose fields that expand beyond their
public field bound are withheld as a whole (`[redacted]`), never returned as over-limit DTO values.
The policy also replaces credential syntax (authorization headers, bearer tokens,
`password=`/`token=`-style assignments, URL user information and well-known token prefixes) and private host
paths (the storage root, home, temporary, working and Java directories plus the generic per-user and temporary
directory families) with `[private-path]`. Closed-syntax protocol fields (`*Id`, `*Cursor`, `*Token`, `*Sha256`,
`version` and similar) keep their exact bytes unless they contain a configured literal, so cursors and ETags stay
valid in fixed-contract DTOs only. Arbitrary JSON report downloads on the legacy route instead redact decoded
property names and credential-valued properties recursively, without routing, opaque-token or byte-preview field-name
exemptions. If property names collapse to the same redacted name, the containing object is withheld as `[redacted]`
rather than silently losing one property. A configured literal still present in JSON serialization punctuation causes
the whole download to be withheld as JSON `null`. A download is byte-identical when nothing needs redaction. Versioned artifact content
(`GET J/artifacts/{artifactId}/content`) applies the same report projection to the exploration report and progress
journal families, with validators over the projected bytes and the stored digest in `X-Decomp-Artifact-SHA256`;
source manifest, build contract and archive families remain verbatim digest-bound streams of the stored bytes. Committed job content (`sourceChunk`, the committed source-tree names in `revisionDirectory`, `revisionSources`, `revisionFile` and `sourceCatalog`, source-file downloads and the exact-byte
validation output previews in reports) is digest-bound user data, not server configuration, and is served verbatim under job authorization. Progress events
remain allowlisted projections: journal prose, paths, usage that was not reported and any agent reasoning are never
requested or displayed (the activity view shows "Not reported").

**Audit.** Every sensitive action is recorded durably in `<store>/.web-audit/` before the request thread
finishes, including refused and failed requests: `session.start`, `session.end`, `job.upload`, `job.update`,
`job.delete`, `run.start`, `run.cancel`, `run.recover`, `run.progress-pin`, `agent.preflight`,
`operator.auth-inspection` and `operator.auth-inspection-cancel` (legacy), `support.export`, and
`git.repository-mutate` for managed repository creation/attachment, and `revision.archive-verify` for
`POST J/runs/{runId}/revisions/{revisionId}/archive-verifications`. This Git mutation entry is
scoped to the validated job ID from `POST /api/v1/jobs/{jobId}/repositories`. Revision-bound actions also carry
`target.revisionId`: the revision the server confirmed in the operation `Location` it sent, otherwise (refusals,
or a configured-sensitive value) a `requested_revision_`-prefixed domain-separated SHA-256 commitment to the requested
route value. Managed `git.init` entries carry the requested source as `target.runId` and `target.revisionId` with the
same rule: the raw IDs once the server admitted the request (or replayed the operation it admitted), commitments for
refusals or configured-sensitive values. Run and revision commitments, like the `If-Match` commitment, are unkeyed
domain-separated SHA-256 hashes for correlating entries, not secrecy: anyone holding the log can confirm a guessed
value offline, so low-entropy IDs stay guessable. The field is additive and present only on revision-bound entries;
other entries keep their earlier shape. The idempotency key and request body are never recorded.

**Audit log compatibility.** Audit log v1 entries written by this version may contain a new action
(`revision.archive-verify`) and a new field (`target.revisionId`). An older version ignores `target.revisionId` on
actions it already knows, so those entries stay readable there without their revision target. It rejects any segment
that contains `revision.archive-verify`: it hides every entry in that segment from exports, reports the audit
incomplete, and refuses new appends whenever startup must read such a segment. This version reads segments that mix
older and newer entries and keeps appending to them, but no downgrade is supported. To downgrade after the first
`revision.archive-verify` write, stop the server and move the whole `<store>/.web-audit/` directory aside, keeping it
intact, before starting the older version. The older version then writes a separate, new audit log. To return to this
or a later version, stop the server, move the rollback-era `<store>/.web-audit/` aside as well (preserve it: it holds
the records written during the rollback), then restore the original directory. Both logs remain readable by this or a
later version; they are not merged automatically. An entry records a
sequence, time, the response request ID, the actor (`browser_session` with a domain-separated SHA-256 digest of the authorization-owned session
identity, or `unauthenticated`), the action, the target job/run, an `ifmatch_`-prefixed, domain-separated SHA-256
commitment to a bounded strong `If-Match` value (never the caller's header bytes), and the server version the
response reported, the outcome (`accepted`, `replayed`, `rejected` for 4xx, `failed` for 5xx) with its
status and public error code. Canonical server run IDs (`run_` plus 32 lowercase hexadecimal digits) keep their
identity; other requested run IDs become `requested_run_`-prefixed domain-separated commitments. Configured-sensitive
job IDs and result versions are omitted, and configured-sensitive run IDs are committed before append. Closed syntax
is not treated as proof that caller input is credential-free; raw cookies, CSRF tokens, filenames, request bodies
and host paths are never intentionally collected. Retention is two fsync'd segments of 2048 entries. Server-wide
`omittedEntries` counts the rotated prefix plus the returned-window omissions; for a job scope it counts only
known matching window omissions (rotated job membership is unknown). Rotation or window truncation sets
`complete:false`, including an empty job scope whose earlier membership is unknown. A torn final append is
discarded on reopen. Each append is preceded by an fsync'd intent flag; failed/interrupted appends leave sticky
loss evidence, so restart and later successful appends cannot strengthen the history to complete. The live
`unrecordedEntries` count is exact for observed failures; after reopening, sticky loss/uncertainty reports a
lower bound of one, not an invented exact count. This state file remains alongside the segments. Failures before
even the intent can be made durable (e.g. storage inaccessible) can only be reported by the live process.
Segment, recovery, rotation and intent operations use no-follow secure directory handles and reject parent
replacement; filesystem providers without secure handles report incomplete auditing instead of falling back to
unsafe path opens. Recording failures never throw into the request. Auditing never creates job storage: entries made before the store root exists (session exchanges and refused requests) are held in a bounded 256-entry buffer and written first, in order, once storage appears. Entries are sequenced in recording order, as each handler exits just after its response, so a client that reads the audit immediately after a response may not see that entry yet. New mutation routes are audited by adding their method and
route to `WebAuditRecorder.versionedAction`.

**Support export.** `GET /api/v1/support-export` requires an explicit scope: `scope=server` (runtime, limits,
capabilities, recovery inventory and the latest 100 audit entries) or `scope=job&jobId=…` (the job, its latest 50
attempts and that job's latest 100 audit entries). Any other parameter, a missing scope or a malformed job ID is
`400 VALIDATION_FAILED`; an unknown job is `404 NOT_FOUND`. The `supportExport` document records `redactionVersion`
and lists every `omittedSections` entry with a reason: `not-in-scope`, `unavailable` (a section that could not be
read; its state is unknown), or the sections never exported (`input-binary`, `source-content`, `artifact-content`,
`progress-events` as `job-content`; `environment`, `host-paths` as `private-configuration`; `credentials`,
`session-material` as `secret`; `agent-reasoning` as `not-recorded`). The Runtime view previews the document only on
an explicit request and downloads exactly the previewed bytes; it never issues a second request for the download.

## Artifact identity normalization and snapshot containment

Versioned routes accept only opaque, closed-syntax identities (`jobId`, `runId`, `artifactId`, `fileId`,
`directoryId`) and never a host path. Legacy routes that still name report files by URL path decode the raw path
exactly once, per segment, through `WebPublicIdentity`: RFC 3986 percent-decoding (`+` is a literal plus), strict
UTF-8, and the result must already be the canonical spelling. Empty, `.`/`..`, encoded or literal `/` and `\`, `:`
(drive and stream separators), NUL and other controls, Unicode format characters (including supplementary code points), non-NFC spellings, a `%` that
survives decoding (double encoding), Windows device names (`CON`, `NUL`, `COM1`...), trailing dots or spaces,
segments over 255 bytes and paths over 32 segments are refused with `400 INVALID_REQUEST`; an encoded separator that
changes the segment count is refused too.

Validation grants nothing by itself. Every report, input, source and archive read opens files through the
descriptor-pinned `JobStore` containment boundary (`readStableRegularFile`/`hashStableRegularFile`), which opens each
component without following links, reads only through the pinned descriptor and revalidates every binding after the
read. It has exactly three outcomes: the bytes of an unchanged admitted file; unavailable (missing, symbolic link,
special file or outside the namespace), served as a sanitized `404`; or changed during the read (concurrent
publication, replacement or deletion), served as `409 ARTIFACT_CHANGED`. Every descriptor is closed before either
refusal is returned. `JobStore.artifactReceipt` streams one file to a size/digest receipt scoped `observed-digest`
(the digest of the bytes observed now, not a committed digest); `sourceArchiveReceipts` requires two complete bounded
receipt passes with identical sizes, digests and identities, then revalidates the whole source-tree inventory. This
also detects persistent in-place writes to files whose first receipt has already completed, not just inode replacement.
Detected content, publication or deletion changes are conflicts, including growth beyond the per-file or aggregate
allowance during the second receipt pass; initially oversized input retains its budget refusal. These are observed
receipts, not an atomic filesystem snapshot or committed-revision proof. Archive verification consumes these streamed
receipts, so the source tree is no longer read into memory twice. Later rereads of admitted archive inputs (manifest,
build contract, executable, uploaded input and ZIP) also return `409 ARTIFACT_CHANGED` for unavailability, over-budget
growth or identity/digest mismatch, rather than treating a detected change as an initial missing/invalid request.
The v1 exploration report route preserves change conflicts as `409 ARTIFACT_CHANGED`;
an ordinary missing report still returns the unavailable-report projection.
The lexical path-returning `WebJobService.resolveArtifact` was removed.

## Agent preflight and harness readiness

`GET /api/v1/agent/preflight` returns `agentPreflight` with `status` (`idle`, `inspecting`, `ready`, `failed`, `cancelled`), an application-generated `inspectionId` and a fixed `reasonCode` (`AGENT_PREFLIGHT_FAILED` only). `POST` with the exact body `{"action":"inspect"}` starts one inspection and returns `202`; a second request while one runs returns `409 AGENT_PREFLIGHT_IN_PROGRESS`. The inspection runs the configured harness's `preflight(WEB)` (initialize negotiation, no session, no model prompt) and is cancelled when the server stops. Exception text, inventories and configuration are discarded and never appear in the response.

The schema ties the detail fields to the status: `idle` has neither an inspection id nor a reason; `inspecting`, `ready` and `cancelled` have an id and no reason; `failed` has an id and exactly `AGENT_PREFLIGHT_FAILED`. The typed client submits the `POST` with the CSRF token only: this action has no resource version, so `If-Match` and `Idempotency-Key` are refused rather than given an undefined meaning. Server shutdown cancels a running inspection and waits for its provider cleanup before returning.

The server rejects resource conditional headers and replay keys before inspection work. The typed
exception is confined to POST, the exact route and request/response kinds; upload-only options are
also refused. Other mutation guards remain unchanged. Each call performs one fetch. After ambiguous
transport failure, read the current status and require a fresh explicit operator action; do not
automatically replay the POST. Shutdown closes admission, publishes cancellation immediately and
waits for the owned callback cleanup while preserving the shutdown caller's interrupt status.

Passive bootstrap never starts an agent or a helper probe. It reads configuration, helper-file
metadata and bundled-Ghidra presence. Missing or invalid prerequisites remain unavailable; a valid
configuration with no fresh helper observation is `unknown` with reason
`SANDBOX_HELPER_UNCHECKED`. Use the explicit `POST /api/v1/agent/preflight` inspect action to check
the configured agent and, after successful agent initialization, the existing bounded helper
prerequisite. A `ready` agent-preflight result describes agent initialization; helper readiness is
reported separately by bootstrap.

Configuration metadata and explicit helper observations retain the original ten-second cache
lifetime. A helper observation can supply `supported` only while it is fresh and its configuration
identity and helper metadata match the current projection. Expiry returns to `unknown`; it never
automatically runs another inspection. Configuration/helper identities stay internal and never
appear in either public JSON document. The helper observation neither reads nor seeds the native
execution capability cache and grants no workflow or admission authority.

A failed inspection belonging to the current configuration demotes a configured harness to
`unavailable`/`AGENT_PREFLIGHT_FAILED`. A `ready` inspection for that same configuration can report
that the agent started, but a result for another configuration cannot make that claim. Missing,
running, cancelled or mismatched agent observations leave agent readiness unproven. These fields
do not establish that any job can start work; unavailable workflow adapters remain unavailable.

## Job organization, retention and deletion

Issues: [#172](https://github.com/minsago-elite/decomp_thing/issues/172) (#506–#509) and
[#173](https://github.com/minsago-elite/decomp_thing/issues/173) (#510–#512).

**Organization (`PATCH J`).** The body may contain only `label` (1–120 printable characters
without surrounding spaces, or `null` to clear) and `archived` (boolean); at least one is
required and anything else is refused before a write. The values live in a separate
`organization.json` beside `job.json`, so the uploaded input, `job.json`, workflow state and
every report keep their exact bytes and hashes. `job` responses gain optional `label` and
`archived` fields (older producers omit them). The public version includes them only once they
differ from the default, so unorganized jobs keep their previous version. A replay of the same
key and request returns the current job with `Idempotency-Replayed: true`; a different request
under the key is `409 IDEMPOTENCY_CONFLICT`, a stale guard `412`. Up to 64 receipts are kept per
job and a receipt younger than 24 hours is never evicted (`429 ORGANIZATION_RECEIPT_CAPACITY`).
Archiving only hides the job from the default `GET /jobs` view (`archived=exclude`); it is
unrelated to source-archive export and removes nothing.

**Retention policy.** Jobs are never deleted automatically (`automaticJobDeletion: false`).
Explicit deletion and every maintenance preview evaluate the same fixed protections under the
service monitor: a nonterminal attempt (`ACTIVE_ATTEMPT`), a worker that still owns the job
(`OWNED_WORKER`), completed output awaiting publication (`PUBLICATION_PENDING`), a pinned
progress journal (`PINNED_EVIDENCE`), an artifact or source download still being delivered
(`DOWNLOAD_IN_PROGRESS`, held by a per-request lease), an upload measuring storage
(`STORAGE_BUSY`), uncertain publication (`RECOVERY_REQUIRED`), and any registered
`JobRetentionHold`. The server registers the managed Git repositories as a hold (#509) with
source `git`. It reports these reasons:

- `GIT_OPERATION_ACTIVE`: a repository operation is queued or running and owns its staging and
  records.
- `GIT_UNCOMMITTED_CHANGES`: a managed work tree has uncommitted changes. A fresh
  initialization has no commit yet. While its work tree still holds exactly the recorded candidate
  source it was copied from, it contains no user work, so it does not hold deletion. Any added,
  modified or deleted file does hold it; `build/` output is excluded, as it is from the copy.
- `GIT_UNPUSHED_COMMITS`: a local branch/tag tip or detached HEAD is contained by no remote-tracking
  ref. A repository without remote-tracking refs retains all committed history: absence of a remote
  does not prove that work was pushed. An unchanged unborn initialization still has no commit to retain.
  Annotated tags are peeled for containment; uninspectable tag targets retain the repository conservatively.
- `GIT_STATE_UNAVAILABLE`: a repository could not be inspected, so it is retained.

Git admission takes the job service's lock before the Git service's lock, and deletion decides
under the same lock. A job whose deletion was admitted therefore refuses new Git work with `410`,
and an admitted Git operation is always visible to the next deletion check. A hold that throws fails closed
(`RETENTION_HOLD_UNAVAILABLE`). A refused `DELETE` is `409 RETENTION_PROTECTED` with one error
`details` entry (pointer `/protections/N`, protection code, recovery message) per reason.

These holds and admission locks cover retention and active-operation coordination only. They
are not a backup/restore protocol or qualification of managed Git history/worktree recovery.
The backup participation acceptance criterion in #509 and its parent #172 remains open until
implementation and backup/restore evidence are supplied; deletion protection alone does not
complete either issue.

**Deletion (`DELETE J`).** The body repeats the reviewed job identity
(`{"confirmJobId": "<jobId>"}`; a mismatch is `422`). The key lookup precedes all other checks,
so an exact replay returns the original operation (`Idempotency-Replayed: true`) even after the
job is gone. Order of effects: a durable intent record in `.job-deletions/<operationId>.json`;
an atomic no-replace rename of the job directory to `.job-deletions/<operationId>.removing`,
after which the job is absent from every listing and lookup; a descriptor-relative purge that
opens every entry with `O_NOFOLLOW`, unlinks symbolic and hard links as names without opening
their targets, and refuses mount crossings and foreign owners; and a terminal record. Retained
job-collection snapshots are retired so continuation cursors report expiry instead of showing
a deleted row. The purge has a five-second budget per request; an unfinished pass stays
`running` and resumes during periodic maintenance (SPA mode) or at the next startup, before any
request is admitted. If a process stopped after the intent but before the rename, startup marks
the operation `failed` (`INTERRUPTED_BEFORE_REMOVAL`) and the job is retained unchanged; nothing
is deleted that was not detached. Cleanup that meets an entry outside owned storage (a mount, or any descendant whose owner
differs from the job root) stops with `recoveryRequired: true`, preserves the remaining bytes and
keeps the tombstone, since the job was already detached. Only one purge pass runs per operation,
and maintenance rotates through pending operations so one failing purge cannot starve the rest.
A collection snapshot whose scan overlapped a deletion is discarded and collected again. Removed bytes are charged only after an unlink succeeds, so retries never inflate the audit
count. A keyed upload retry whose original job was deleted is refused with `410 RESOURCE_GONE`
before its body is read, rather than recreating storage behind the tombstone; upload again with
a new key. The maintenance preview checks its five-second and 64 MiB budgets before every
journal read and holds the service monitor only for that read.

The operation record keeps the job identity, a domain-separated session digest, request
digests, times, outcome and the removed byte/entry counts; it never keeps the filename, label,
binary facts or contents. Journal schema v2 also persists `removedCountsExact`. Reloaded
unfinished operations conservatively treat their saved counts as lower bounds: a purge may
have removed entries before its count update reached disk. Legacy v1 records are also treated
as lower bounds, including terminal records whose earlier recovery may have lost counts.
The completed public operation message explicitly says "at least" and "exact totals are
unknown after interrupted cleanup" in these cases; it never presents recovered zero counters
as exact totals. Completion and the deletion tombstone remain authoritative even when totals
are unknown. Uninterrupted v2 completion retains exact accounting across restart.
Up to 1024 records are retained and a record is evicted only once
it is older than 24 hours (`tombstoneRetentionMs`). While a record exists, reads of the job and
its children (`GET J`, runs, reports, progress, the event stream before headers) return
`410 RESOURCE_GONE`; afterwards they return `404`. There is no undo: `undoAvailable` is always
false and a deleted job cannot be restored by the server.

**Storage failures.** If the intent record or the rename fails (disk full, read-only, permission)
the response is `503 STORAGE_UNAVAILABLE` and the job and its metadata are unchanged. An
organization write uses temp file, fsync, atomic rename and directory fsync; a failure before
the rename is `503 STORAGE_UNAVAILABLE` with the previous record intact, and a failure after it
is `503 STORAGE_UNCONFIRMED` (refresh before editing again). Later deletion record updates that
fail leave the earlier valid record; resume re-derives the state from the detached directory.

**Accounting and dry run.** `GET /storage` scans the owned root with no-follow secure
directory streams (200,000 entries, five seconds) and reports logical regular-file bytes and
entry counts for `originalInputs`, `reports`, `sourceSnapshots`, `logs` (progress journals and
logs), `archives` (`*.zip`, `*.tar*`), `metadata`, `temporary` (staging, temp files, pending
purges) and `other`; an incomplete scan sets `complete: false` and its totals are lower bounds.
`GET /storage/maintenance-preview` lists what maintenance would really do now: terminal,
unpinned progress journals past the 24-hour threshold (bytes the replacement would reclaim,
computed with the same pure function maintenance uses) and pending deletion purges, plus the
protected jobs. It reads only; no journal, record or job is modified and no workflow starts.

**Browser.** These five kinds are decoded only by lazily loaded routes; the generator emits
their schema to `generated-schema-lazy.ts`, which those routes register with
`registerContractExtension`, and strips schema annotations from the runtime bundle. Another
tab is told about a deletion or organization edit through a deployment-scoped
`BroadcastChannel` hint that carries no job or session material; open job, attempt and
history views re-read and show the deletion, and the dashboard reads a fresh first page.

Verification: `WebJobLifecycleTest` (real HTTP): organization bytes/hashes unchanged, replay,
conflict, stale guard, archive filtering; strict body and authorization; read-only job
directory; active/pinned/download/hold protections and fail-closed holds; deletion with
escaping symbolic and hard links, tombstone `410`s, replay and audit record contents;
interrupted purge resumed after restart and a crash between intent and rename; complete and
partial unrecorded purges with accepted/running records and truthful operation messages;
disk-full and
read-only journals; storage categories and a dry run that leaves journal bytes unchanged.
Frontend: `job-lifecycle.test.tsx` and `job-deletion-reconciliation.test.tsx`. Repository
workspace holds and packaged-browser deletion journeys remain outstanding.

## Implemented progress-pin policy endpoint

`GET` and `PUT /api/v1/jobs/{jobId}/runs/{runId}/progress-pin` are available under the configured deployment prefix. This pin protects only the selected persisted progress journal. It does not pin the full job, source revisions, reports or downloaded evidence. A pinned journal does, however, prevent deletion of its whole job (`PINNED_EVIDENCE`); see [job organization, retention and deletion](#job-organization-retention-and-deletion). Unpinning neither resets the retention deadline nor restores removed history; SPA periodic progress maintenance is enabled by default; legacy mode keeps it disabled.

GET requires a local session and returns `{jobId, runId, version, pinned}` in a `progressPin` envelope, with an ETag for the current run version and `Cache-Control: no-store`. Conditional read headers are rejected. The `progressPinRequest` wire body for PUT is exactly `{pinned: boolean}`, at most 1024 bytes, with duplicate JSON keys and unknown fields rejected. Authorization precedes body parsing. PUT requires the existing same-origin JSON mutation policy, cookie session, CSRF token, one strong If-Match version and one 16–128 character idempotency key. Caller-supplied actors, query parameters and extra conditional headers are rejected.

Successful changes and no-ops use the durable receipts described in [pin audit/replay](web-pin-audit.md). An exact replay returns the original pin/version and ETag with `Idempotency-Replayed: true`; it may describe an earlier result than a subsequent GET. It never rolls current policy or an owned task backward. Reconcile with GET before a new action. Missing If-Match returns 428, stale fresh requests 412 VERSION_CONFLICT, reused keys with different intent 409 IDEMPOTENCY_CONFLICT, and protected receipt capacity 429 PIN_RECEIPT_CAPACITY. Uncertain publication returns an unavailable/recovery response, not success.

The generated `progressPin`/`progressPinRequest` contracts and the client's guarded `put` method support this endpoint. The client performs one request without automatically retrying ambiguous mutations. The authenticated attempt page now provides explicit read/pin/unpin controls with fresh-read reconciliation. Audit presentation and denied/failed-request audit coverage remain unfinished; successful policy receipts alone do not complete #177.

Private bootstrap now includes an optional `runtime.progressRetention` sample with enabled configuration, sample time, completed attempt checks, expired journals, failed checks and the last diagnostic code. Runtime displays this process-local sample from the last session check without launching another probe. The SPA `terminalEventRetentionMs` value is 86400000: the threshold for timed expiry, not a guarantee against earlier size/count eviction or a maximum scan delay. See [production retention](web-progress-adapter.md#spa-production-retention-and-sampled-status).


### Recorded repair validation case comparisons

The embedded repair-history view can inspect the selected canonical normal-validation
receipt using the existing checked artifact listing and request-wide byte allowance.
The source/corpus/proof bindings are checked before case projection. A closed ordered
sequence of one build scope and one reference/candidate pair per corpus input supplies
exact exit-code, standard-output and standard-error comparisons. Canonical base64 is
validated and compared without allocating another complete decoded output payload.
Before deriving outcomes, the selected case reader reuses the canonical pure sandbox
binding verifier. It recomputes the ordered field digest, rejects empty or duplicate
inventories, checks the contained-launch flags, and binds the nonempty command,
executable runtime manifests and single writable authority to each scope's records.
Self-consistent receipt hashes cannot replace those checks. These are retained-record
consistency checks and confer no execution or acceptance authority.
Matching ordinary nonzero exits remain matching comparisons; folded signal-like exits
cannot establish a runtime failure or crash cause.

Case identities use the same opaque corpus-bound identity as retained repair cases.
The table includes at most twenty rows and finite byte counts. Each compared output
stream has a preview of at most its first 128 bytes. Hexadecimal preserves every
retained prefix byte; escaped UTF-8 text is also shown when that prefix is valid.
An incomplete UTF-8 character at a truncated boundary stays in hexadecimal only;
malformed bytes are never replaced to manufacture a text preview. Backslashes,
line endings, tabs and control characters are escaped in text. Every preview states
its observed size, displayed byte count and whether it is complete or truncated.
Empty observed output stays distinct from unobserved case output. Comparison still
uses the entire retained byte sequence without normalization, so equal previews
cannot conceal a mismatch outside the prefix. Separate
`historyValidationPage` navigation retains the selected graph, report run and evidence
owner; pages beyond the captured count show an explicit out-of-range state and a
graph-bound return link. History and retained-case-reference pagination stay separate.

Empty scope evidence is unavailable. Missing, foreign, duplicated, misordered or
inconsistent scopes withhold case comparisons. Compile failure and compile-only
validation leave case pairs unobserved; neither becomes a skipped or successful run.
Fatal diagnostic phase/position identifies an enclosing producer operation and does
not prove that a child process started or completed. The normal case table does not
infer those fatal outcomes.

This is read-only presentation of retained evidence. It does not add execution or
acceptance authority. The versioned normal-operation report and case pages described
below do not complete fatal-case outcome production or source links
to the validated snapshot. Native actor attribution,
physical resource bounds, positive authentication and decompilation effectiveness
require their own evidence.

### Selected recorded validation reports and case pages

The private `GET`/`HEAD R/reports/revision-validation` route projects the existing v1
`report` contract from one selected recorded normal validation operation. Supply
`historyGraph=<64 lowercase hex digits>` and exactly one of
`historyEvidence=<attempt reference>` or `historyRunEvidence=<repair-run reference>`.
The latter selects that repair run's recorded baseline validation, not its latest
workflow outcome. Optional `historyPage` selects the same fixed20-owner history
window used by recorded inspection. Optional canonical `historyValidationPage` selects
one20-case comparison window independently of the history-owner window. Duplicate,
foreign, noncanonical and missing selection parameters are refused before capture.
Case-reference pagination does not apply to this endpoint.

The controller applies the existing session, method and JSON negotiation boundary.
Graph/owner selection precedes report inventory or payload work. Only the selected
normal primary and required derived diff are resolved through the existing checked
report inventory and descriptor-backed reader. Their captures share the existing
64 MiB recorded-evidence allowance; failed reads consume their reservation. One
capture/projection is admitted at a time. Both the captured graph digest and selected
durable attempt version are rechecked after reading; changes return an explicit409.
The common response writer retains the1 MiB JSON ceiling and private no-store headers.
These are application admission/byte bounds, not physical RSS or latency qualification.

`state` distinguishes unavailable bytes (`unknown`), unavailable required scopes or
diffs (`partial`), unsupported declared producer versions (`unsupported`) and corrupt
or inconsistent evidence (`invalid`). Their summary is null. A normal receipt
is not inferred from an owner alone: no normal receipt remains `unknown` with a null
producer version. A `partial` normal report identifies the supported producer schema.
A checked normal receipt can be `available`: compile failure reports `failed`, compile-only reports `unknown`,
and complete behavior comparisons report `passed` or `failed` from all retained paired
bytes. Exact completed-pair counts are decimal strings; the source digest and candidate
reference come from that operation's graph-bound proof. A report ID binds the selected
job, durable run, graph, evidence-owner kind/reference and primary digest. It cannot
silently name a later report or edited source. Out-of-range comparison windows return
an explicit400 after checking the captured scope population.

An available normal report includes optional v1 `validationCases`. Older reports
without this extension remain readable; an unavailable, incomplete, unsupported or
invalid report carries null case detail. Every page identifies its graph, owner kind
and reference, source and corpus digests, exact comparison policy, global input/match
counts, window/continuation numbers and stable case identities. At most20 rows retain
four128-byte output prefixes each. Exact byte counts remain decimal strings. Each
preview carries canonical hex, strict escaped UTF-8 when available, consumed/prefix
byte counts and a truncation flag. Identical truncated prefixes can still belong to
different full outputs. Compile-failed and compile-only rows retain null comparison,
byte-count and preview fields; they are not skipped or successful behavior executions.

The shared Python wire checks and SPA decoder enforce population/window/ordinal
consistency, source association, bounded preview geometry and canonical hex, exact
empty/unobserved distinctions, full-summary/page consistency and comparison flags.
When both prefixes cover complete streams their equality must match the recorded
comparison flag; truncated prefixes cannot decide full equality. These metadata
checks do not independently authenticate the receipt or certify native execution.

Every response has observation authority and `acceptance: "not-evaluated"`.
No accepted artifact, raw command, host path, credential, source-artifact download URL
or unverified fatal-case result is manufactured. A source commitment is not a navigable
validated-source snapshot. Fatal outcome production, bounded mismatch-centered diff
windows, validated-source navigation,
complete export and new physical HTTP/browser qualification remain required by their
original owners. Twenty-one API controls use authored DTOs and callbacks only; three
shared wire fixtures and three pure decoder controls cover the new protocol boundaries.
The original41 case-control bodies and actual execution fixtures are unchanged.
The new source awaits its own ordinary Actions and review.

### Validation history discovery and SPA selection

The private `GET`/`HEAD R/validation-history` response uses the closed v1
`validationHistory` envelope. An initial read needs no query. `historyGraph` pins a
continuation to the captured graph; canonical `historyPage` selects a fixed window
of at most 20 finalized attempts, 20 repair-run baselines, 20 recorded failed
operations from those repair runs, and one pending attempt on the
latest page. These are operation families within the selected durable run, not
additional jobs or runs to execute. All other selection parameters are refused.

The producer reads existing history metadata with graph and durable-attempt version
checks around the capture. It does not read a selected receipt or source body.
`hasReceipt` records metadata presence only. `canInspect` additionally requires
disclosed owner and candidate identities; withheld references cannot select evidence.
Each inspectable owner carries the source and corpus commitments of its own recorded
operation. An older receipt corpus can differ from the history's current corpus.
Absent and unavailable history remain distinct states with null graph, population
and navigation fields. Discovery and receipt projection share one admission slot.

The attempt SPA provides explicit history reads, operation selection and case-page
navigation. Each response must match the requested job, durable run, graph, owner,
candidate, source and selected receipt corpus. Case continuations also retain the
report identity. Obsolete reads are aborted on selection/context changes or unmount;
failed, denied and unverified reads clear the displayed evidence. There are no
automatic reads or retries in this panel. Output prefixes render as escaped text,
with exact byte-count strings, explicit truncation and absent/binary/empty distinctions.

Eight new metadata controls use DTOs and callbacks. Two shared discovery fixtures,
two decoder controls, eight in-memory fetch/JSDOM controls and one existing-session
route control cover this addition. These are authored component and protocol controls;
they do not establish physical browser/HTTP, authentication, native cleanup or ACP
decompilation effectiveness. The original acceptance scopes remain open until their
required evidence is available. This source still needs its own Actions and review.

### Selected failed-operation diagnostics

`R/reports/revision-validation?historyGraph=<digest>&historyFailureRun=<run>`
explicitly selects a repair run's recorded failure diagnostic. This selector cannot
be combined with an attempt or baseline selector. History discovery uses the distinct
`run-failure` owner kind and a finite `failureKind`; its candidate/source/corpus can
differ from that same run's baseline. Only the first diagnostic page is supported;
no case-page continuation or case comparison result is invented for a fatal receipt.

Normal and failed-operation capture share the existing checked inventory/target
resolver, descriptor-backed reader, 64 MiB request allowance, graph and durable-version
brackets, and single admission slot. The selected receipt and its required diagnostic
are separately byte/hash checked against the invocation-owned binding. Their source,
corpus, runtime, classification, candidate and invocation association must agree.
The disclosed input population is rederived against the selected historical corpus.
Missing primary bytes remain `unknown`; missing required diagnostics are `partial`;
unsupported declared versions and inconsistent evidence remain distinct refusals.

An available report carries optional closed `validationFailure` with
`authority: "producer-diagnostic"`, graph/owner/source/corpus bindings, finite reason
and enclosing phase, exact decimal input/count strings, optional one-based input
position and explicitly producer-reported cleanup. The report summary and
`validationCases` are null, and repair acceptance remains unevaluated. Timeout,
resource exhaustion, cancellation, unverified cleanup and other validation failures
retain their separate producer labels. A before-case or original/rebuilt operation
phase requires a position matching the reported completed prefix. Earlier phases
cannot claim completed case pairs. No raw exception, command, path or peer text is
returned.

These diagnostics identify an enclosing producer operation. They do not prove which
child process started or failed, actual process absence, independent cleanup, or
successful case comparisons. Per-case fatal outcome production, partial comparison
inspection, skipped/unsupported case evidence, bounded difference windows, source
navigation and complete export remain required in the original full scopes.

The SPA offers an explicit failure action, verifies the selected bindings and clears
unverified evidence. Eighteen added DTO/callback methods, four shared wire fixtures,
two decoder controls and four mocked-fetch/JSDOM controls cover this extension.
They do not add actual execution contexts or physical qualification. Own Actions,
generated drift verification and automatic review are still required.

### Validation source snapshot links

A checked normal case report or failed-operation diagnostic offers an explicit
source-resolution action. Repair-graph revision references and durable workflow
candidate references have separate namespaces. The action reads the selected
workflow run and its retained result candidate's root source metadata, then requires
its recomputed input-source commitment to equal the selected validation's source
SHA-256. It offers a source link only after that match. Missing retained candidates,
nonterminal runs, unavailable metadata and mismatched job/run/revision/source values
leave the source link unavailable. The reader does not substitute a different
workflow run or infer source from a display label.

A matched link carries the exact observed `sourceSha256` and `metadataVersion` in
the application URL. Directory pages, breadcrumbs, file links, refreshes and line/
range navigation preserve this pair. Both first-page and continued directory/file
responses must match it; changed observations clear the displayed source metadata.
Incomplete, repeated, malformed and foreign query fields are refused before reads.
A pin by itself does not request source text or enable the preview control. Bootstrap
source-chunk advertising reports the reader's range ceiling.

Metadata requests retain their existing API selectors and authorization. Explicit
source downloads and digest HEAD observations carry the captured `metadataVersion`
to the content endpoint. That optional query accepts one lowercase 64-digit digest;
other/repeated parameters are rejected. The existing checked capture compares the
metadata commitment before invoking any source-body callback. Legacy content reads
without the optional commitment remain supported. File identity, source SHA-256,
manifest roles, byte limits and digest/identity rechecks remain required.

The link identifies retained workflow source with the validation's exact source
commitment. It does not establish accepted reconstruction, independent file-content
verification, compiler/behavior equivalence or physical HTTP/browser qualification.
Historical repair revisions without corresponding retained workflow source remain
unavailable and still require the original full historical-source/retention scope.
Complete diagnostic locations, export and all other case/report families remain open.

Three added backend methods use authored metadata/bytes/callbacks only. Thirteen new
frontend controls cover pin parsing, route/range propagation, exact digest HEAD,
source resolution and in-memory session navigation without new actual execution
contexts. The original controller/native fixtures and source-chunk limits are
unchanged. This source awaits its own Actions and review.

### Retained validation receipt consistency

A normal selected validation result additionally checks the retained source inventory against the graph-bound source commitment and resource budget, and the canonical runtime configuration against its recorded digest, registered tool roles, normalized mounts and profile. Behavior comparisons recompute the original executable/input/exit/stdout/stderr observation digest across all cases and bind it to the selected durable repair run. Missing graph or reference metadata leaves the report partial; contradictory metadata is invalid. These checks also run when a caller selects a later case page.

Failed-operation reports recompute the retained source manifest and revision before attributing a diagnostic to the selected source. A failure before source capture, or a missing bound profile, leaves the report partial with no source-attributed failure detail. Such a report still provides neither per-case failure outcomes nor cleanup qualification.

Server-rendered history withholds case rows and output previews when required diff evidence or owner/candidate identity is unavailable or corrupt. Both the SPA decoder and Python wire verifier independently derive escaped text from the exact hexadecimal preview, including strict UTF-8, incomplete suffixes, BOM and control/format escaping. Partial selected validation reports cannot carry a result summary or case detail.

### Save a selected validation observation

The recorded-validation consumer offers an explicit JSON download only for an available observation bound to its selected job/run/revision, graph, owner, source and corpus. A normal export contains the currently inspected case page, including exact string counts, comparison flags and bounded previews. A failure export contains only the selected enclosing producer diagnostic, with no inferred case rows. The versioned export identifies its limited scope and preserves report identity; it is not a complete receipt, a full multi-page export, source content or an acceptance decision.

Export uses the already-read observation, rechecks the shared closed wire projection and presentation semantics, strips additive private fields, and imposes a 192 KiB UTF-8 limit before producing a JSON data download. It makes no additional request or execution admission. Loading another page, refreshing, a denied read or a changed attempt removes the prior download with its prior observation. This does not qualify actual browser/download behavior, full validation export or physical D0 resource limits.

### Navigate directly to recorded mismatch pages

Available normal case detail now reports optional nullable `firstMismatchPage`, `previousMismatchPage` and `nextMismatchPage`. The producer computes these across every input pair in the same fully checked receipt before exposing a page, retaining only three page numbers. Multiple differences on one page yield one destination; all-match, compile-only and compile-failed observations report nulls. Corrupt or missing required evidence still withholds all case detail and navigation. Ordinary page membership, counts, exact-byte comparisons, previews and source/corpus bindings are unchanged.

The SPA and server-rendered history offer explicit first/previous/next mismatch-page actions through the existing selected-evidence route. Actions retain the graph, owner and report identity, keep at most twenty surrounding cases on each page, and never execute validation. Both wire consumers reject incomplete navigation groups, invalid directions/windows and contradictions with reported or visible differences. Older v1 producers may omit the entire group and retain ordinary paging; missing metadata never means no differences. Selected-observation JSON exports preserve recognized navigation metadata. This is bounded inspection of normal comparisons, not classification of unseen fatal child outcomes or physical HTTP/browser/resource qualification.

Available behavior comparisons with at most 10,000 inputs also carry an optional nullable `comparisonIndex`. Its `referenceObservationsSha256` is the checked durable digest of the original binary, ordered input identities and complete reference exit/stdout/stderr observations. `mismatchBitmapHex` encodes one bit per input ordinal, least significant bit first within each byte, as canonical lowercase hexadecimal. Bit one means mismatch; zero means matched. The byte length is exactly `ceil(totalInputs / 8)` and unused high bits must be zero. The producer records these bits during the existing complete receipt scan and exposes them only after all source, sandbox, budget, output and reference checks succeed. The maximum additional bitmap is 1,250 bytes / 2,500 hexadecimal characters; no additional receipt read or validation run is needed.

Both consumers check bitmap bounds, padding, complete mismatch counts, each visible case and any reported mismatch-page destinations. Compile-only/failed, incomplete, corrupt and out-of-range observations cannot supply a comparison index. Populations above 10,000 and older adapters without the extension remain inspectable through ordinary case pages, with cross-attempt comparison unavailable rather than inferred. An index preserves the existing `exact-bytes-v1` policy and observation-only authority; it does not establish repair acceptance, independent execution/containment or equivalence.

The SPA can retain one explicitly selected observation as a comparison baseline and compare it to another already-read observation. Compatibility requires the same job, run, captured graph, retained corpus, input count, exact-byte policy and complete reference-observation digest. Different source revisions are expected; a different corpus, normalization policy or reference behavior yields an incompatible message, never new/resolved regression claims. Re-selecting the same owner is not a second observation. The complete indexed population is classified into new, persistent and resolved mismatches plus inputs matched in both observations. Case ordinals are meaningful only within that exact ordered corpus.

Comparison windows show at most twenty positions per category, with local paging and explicit links to the selected observation's ordinary case pages for stable IDs/previews. Pinning and comparison paging issue no requests. Swapping the two sides uses the existing read-only selected-evidence route with the original history page, graph, owner and report identity. A new history refresh, denied/invalid read or job/run/transport binding change removes the saved baseline; compatible history pagination can retain it. The download can contain the recognized full-corpus index alongside the selected case details, with an explicit limitation that unselected details/full outputs are absent. Authored DTO/JSDOM controls are separate from physical HTTP/browser/large-resource qualification.

Normal case inspection also applies the canonical retained-input shape and budget contract to the receipt itself. IDs must be unique, sorted, nonblank and NUL-free; arguments must be NUL-free. The complete input count, argument count and combined UTF-8 ID/argument plus decoded-stdin bytes must fit the selected graph budget, including inputs outside the visible page. The archive verifier and normal reader share this pure metadata check. Receipt and corpus hashes alone do not admit out-of-policy inputs. A violation withholds every comparison, summary and compact index; it does not execute a case or alter the separate enclosing-failure projection.

Normal case inspection shares the archive verifier's exact executable metadata policy: the closed field set, recorded binary digest, reference/candidate role, immutable mode 320, positive integer byte length and runtime manifest digest must agree before any case detail is exposed. Failed-operation details with retained source and graph context also validate the complete runtime configuration against its recorded digest, canonical shape, registered tool roles, normalized mounts and selected profile. Copying the bound runtime digest into an inconsistent receipt does not admit a producer diagnostic. These checks read retained metadata and do not launch a process or read executable bytes.

For failed operations, the producer's exact empty source-snapshot object means source capture did not complete. It is treated as unavailable, like a legacy null snapshot, and yields a partial report without source-attributed failure labels. Nonempty malformed snapshots remain invalid. Before exposing details for retained source, the reader also requires the exact graph/host behavior-budget evidence and checks that the source quota's mount commitment equals the runtime's normalized source mount. Coherently bound metadata preserves the existing finite enclosing-operation diagnostic; it does not establish case comparisons or cleanup.


### Optional job snapshot navigation metadata

The shared v1 page shape permits `currentCursor`, `previousCursor` and `pageNumber`. Job responses
from this server provide the complete triplet. `currentCursor` selects the returned page,
`previousCursor` is null only for page one, and `pageNumber` is a bounded one-based display value.
Clients treat cursor bytes as opaque and return them with the same filters and page limit.
Legacy responses may omit the entire triplet; partial or contradictory job metadata is rejected.

First pages, including empty results, have a signed zero-offset return cursor. All tokens retain
the existing session, normalized query, limit, HMAC and process-local expiry checks. Current and
previous tokens do not rescan storage or execute workflows. Snapshot count/byte/scan/admission
limits remain unchanged; invalid, expired and evicted cursors retain explicit error responses.


Server-produced report content is projected only after strict UTF-8/JSON validation. In addition to the
64 MiB exploration / 2 MiB progress byte ceilings, projection admits at most 32 container levels,
100,000 JSON value nodes and 1 MiB per decoded string; total decoded strings and encoded projection
must fit the family byte ceiling. Empty reports stay empty. Malformed, over-budget or unprojectable
reports are refused as `ARTIFACT_PROJECTION_UNAVAILABLE` before artifact validators or content bytes
are sent, on legacy and v1 routes. The stored artifact identity stays unchanged. These limits do not
apply to authorized committed source/manifests/contracts/archive content served verbatim.

Legacy generated build-log attachments under `source-tree/reports/build.log` use the same bounded, redacted visible lines as the v1 build-log range/content API. They replace malformed text and escape terminal controls, cap input at 8 MiB and one million lines, and refuse oversized logs with 413 `LOG_TOO_LARGE`. Their attachment body carries those lines without inventing v1 attempt/export provenance. Other generated diagnostics under `source-tree/reports/` use the report projection; the committed build contract and source files remain verbatim job content.

Legacy non-JSON report attachments (including HTML, SVG and Markdown) remain sandboxed attachments. They are strictly decoded as UTF-8 and redacted as text, without parsing them as JSON or passing malformed/binary bytes through. JSON-named reports and progress journals retain the bounded strict JSON projection.

Structure detail previews apply the listener redaction policy to each complete recorded text/string/boundary-evidence value before taking a bounded prefix. The preview character count and truncation flag describe that redacted display value; committed model, plan, revision digests and source-download bytes stay unchanged.
