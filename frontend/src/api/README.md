# Versioned client contract boundary

This is the frontend portion of [#159](https://github.com/minsago-elite/decomp_thing/issues/159).
It implements the representative schemas in [the shared v1 contract](../../../contracts/web/v1/contract.schema.json),
not every endpoint reserved by [the API design](../../../docs/web-api.md). It does not implement
HTTP controllers, durable jobs, event subscriptions, uploads, source reads or Git operations.

From `frontend/`, run `npm run api:generate` after an intentional shared schema change;
`npm run api:check` compares deterministic output without writing. Typecheck/build and the contract
test enforce drift checks. The frontend CI job explicitly runs the generator check and
`scripts/generate-web-api.test.mjs` in an isolated temporary copy: unchanged outputs pass,
schema or either generated TypeScript file changing fails without rewriting the file, and
an unsupported schema keyword fails closed. The generator accepts only its reviewed
draft-07 subset and fails on new keywords or unsupported forms. It emits TypeScript aliases and the runtime schema from the
same bytes, with their source hash. Runtime validation enforces string bounds, conditional
constraints and evidence relationships that structural TypeScript types cannot express.
No runtime validator package or environment lookup is added.

`decodeResponse(text, kind)` parses bounded JSON, checks the version/kind and known fields, then
returns a typed envelope. Unknown response object fields are discarded recursively, including
inside event variants. They never reach presentation state. Producer fixture checks use
`decodeContract(text, {mode: 'producer'})`, which rejects additional fields. Request encoding
always uses the closed producer schema; the fixture wrapper is removed before sending `data`.
Unknown kinds/event discriminators/adapter versions produce `unsupported_contract`; unknown enums
or other invalid known fields produce `invalid_response`. Neither result can become success or
accepted evidence. Callers retain the previous snapshot as stale and disable dependent mutations;
that state-management behavior belongs to each consuming feature.

The parser rejects duplicate keys, non-finite JSON numbers and malformed Unicode. Defaults cap
JSON at 1 MiB, nesting at 40, values at 50,000 and schema traversal at 250,000 steps. Configured
byte limits can only lower the default. Unsigned 64-bit quantities and addresses stay strings;
event ordering uses `BigInt`. The cross-field checks mirror the shared Python fixture verifier.
The representative report vocabulary recognizes adapter version 1, unversioned legacy exploration
and revision-validation producer version 2. A future producer version must gain reviewed adapter
support; an explicit unavailable/unsupported report may carry its version without a summary.
These client checks validate contract consistency, not the authenticity of execution or acceptance.

Run lifecycle semantics follow the durable store in single-attempt documents, history items and
progress snapshots. Terminal reasons must match their state; running and completed attempts need
a recorded start, while queued attempts have none. Cancelling, failed, cancelled and interrupted
attempts may have no start timestamp when termination precedes execution. The shared Python
verifier and frontend contract tests exercise all state/reason pairs and both start alternatives.

`createApiClient({basePath})` uses same-origin `/api/v1` URLs, credentials, JSON negotiation and
`X-Request-ID` correlation. It exposes typed `get`, `post`, `upload` and `deleteSession` calls. `get`/`post`
return the entire typed response envelope. HTTP errors expose `ApiClientError` with a local `code`,
optional HTTP `status`, bounded `requestId` and server `serverCode`; errors omit bodies, URLs,
server messages and tokens. Current mutation requests require explicit in-memory CSRF, an
idempotency key and a strong `If-Match` guard. Single-use session creation and logout are the
specified exceptions to the idempotency/ETag requirement; logout still requires CSRF.

The client performs one fetch per call, with no automatic retries. The default deadline is
30 seconds, configurable up to 120 seconds. It covers fetch and streamed response reads.
Callers pass an `AbortSignal` for obsolete navigation; aborting transport does not cancel a
workflow. Body reads enforce actual byte counts and strict UTF-8, release readers on failure,
and abort/cancel pending reads at the deadline. Redirects and arbitrary origins are rejected.
The client does not persist session material, generate mutation intent, or infer endpoint
capabilities from its available schema types.

`readArtifactText(artifact, {jobId, runId}, {signal})` reads one observed JSON artifact through
the existing private content endpoint. It checks exact attempt identity, raw-evidence role,
deployment/resource URL, the one-MiB ceiling, actual UTF-8 byte length and SHA-256 before
returning text. It shares the request deadline, cancellation, same-origin/no-redirect policy,
correlated error handling and session-failure observer. The hash identifies observed bytes;
it does not validate their claims. It never retries, persists bytes or submits a workflow.

The exploration case viewer uses that read only after a deliberate button press. It supports
the existing unversioned candidate/observation layout, bounded to 1,000 candidates, 256 arguments
per candidate and 64 reported sources. Duplicate/foreign observation identities, unsupported
record fields, invalid hex and inconsistent signatures are refused. Missing observations remain
explicitly missing. At most 20 case rows, 32 arguments of the selected case, 160 code points per
text preview and 128 bytes per binary preview are rendered; truncation and exact retained scope
are visible. Filters use reported source strings and never infer seed/regression provenance.
This producer does not record timeout/launch-failure categories, so the viewer leaves those
classifications unreported. Full outcome-contract and producer qualification remain required.

Exploration summaries label the fixed producer score as an uncalibrated breadth heuristic.
The accessible signature table names exit-code/stdout/stderr signatures and uses the reported
expanded distinct-signature count as the reference population for new signatures. Zero totals
and contradictory summary/heuristic-record totals, including totals larger than either the
reported input count or retained candidate count, make the combined denominator unavailable;
no percentage or program-coverage estimate is calculated. Original exact count strings remain
visible. The baseline signature count is absent from the summary adapter, and no branch,
statement, function or complete-behavior denominator is inferred. Report/job/attempt/revision
identities and the existing observed-artifact download remain attached to the same report.

The `recovery` response carries a bounded display-only recovery-file inventory from
private `GET /recovery`. Counts and observed bytes do not authorize cleanup or source
acceptance. Active multipart uploads return `503 RECOVERY_INSPECTION_BUSY`; the
dashboard clears prior counts and pauses inspection until an explicit refresh.
The decoder rejects contradictory completeness and combined candidate or
byte-budget overruns. The dashboard owns its independent entry/manual-refresh read,
aborts obsolete requests and treats missing or failed inspection as unknown state.

The [shared path helpers](../app/paths.ts) implement the frontend URL portion of
[#154](https://github.com/minsago-elite/decomp_thing/issues/154). `appPath` and `apiPath` normalize
the configured prefix, capped at the contract's 256 characters. `apiPath(basePath, route, query)`
takes a route relative to `/api/v1` and decoded query values. Query construction encodes values
once; an already encoded query in `route` is validated and preserved byte for byte. Mixing both
query forms, duplicate keys, malformed escapes, control characters, unsafe numbers and URLs over
4,096 characters is rejected. Resource path segments use the contract's case-sensitive opaque ID
grammar; encoded IDs, dot segments, trailing slashes and arbitrary origins are rejected.

`apiResourcePath` builds identity-bound event, snapshot and artifact-content links.
`validateResourceHref` checks a server link against the caller's configured prefix, resource kind
and exact IDs without rewriting it. Event links allow only one `after` cursor and known polling
options (`transport=poll`, optional `limit` 1–200); snapshot and content links allow no query.
The helper accepts root-relative resource URLs, matching the wire contract, so consumers do not
need to infer or trust an origin from response content. These functions construct and validate
URLs; they do not open a stream, start a download or establish an endpoint capability.

The API client passes its configured prefix into decoding. Standalone decoders default to `/`;
use `decodeContract(text, {basePath: '/nested/'})` or the fourth `decodeResponse` argument for a
nested deployment, including synthetic fixtures. Semantic checks enforce bootstrap prefix identity,
artifact content links (including artifacts nested in reports), and the matching job/run snapshot
link in retention-gap events. A schema-shaped link to another prefix or resource is a decoder
error. Cursors and identity strings are never converted to numbers or decoded recursively.

`tests/api-contract.test.ts` runs all shared positive/negative fixtures, drift and malformed input
checks. `tests/api-client.test.ts` uses in-process synthetic responses for headers, identity,
errors, cancellation, byte bounds and no-retry behavior. These are client tests; they do not replace
golden HTTP/server tests, packaged-browser checks or the remaining #159 endpoint surface.

`upload(file, settings)` sends one browser-owned multipart `binary` part and requires CSRF
and a caller-retained idempotency key. It rejects If-Match because it creates a resource.
The browser chooses the Content-Type boundary; response decoding, byte limits, redirect
rejection and cancellation use the same bounded transport. Only `201 job` confirms upload
publication. Upload views use a 120-second deadline, keep File bytes in memory, and retain one
bounded key/filename/size ticket in tab sessionStorage for explicit retries after reload. The view uses a fresh X-Upload-ID and polls the session-bound uploadProgress endpoint
for actual request bytes received, independently of its durable retry key. Unknown
Content-Length leaves the percentage indeterminate while preserving the byte count.

The job overview reads `workflowStartControls` from `GET J/start-controls` once per applied job
observation (#503). It is read-only and never probes. Controls naming another job version are stale. A new
start needs a settled read for the current version that admits the option. The summary, report row and start
form share one decision per option, and only revisions the read admits can be selected or sent. While a read
of the same version is in flight, its last facts stay visible but admit nothing. A reading, failed or stale
read admits nothing either. Without a current readiness observation the read reports `readinessObserved: false`
and runtime prerequisites as checked at start; the view says so rather than claiming them current. Each reason and known prerequisite code is explained from the copy catalogs.

Attempt controls read `attemptControls` from `GET R/controls` only on an explicit click. Cancel
(`workflowCancelRequest`) and recovery (`recoverRequest`) send that read's run version as If-Match
and a fresh request key. One bounded command (identities, version, key, expected input; no
credentials) is retained in tab sessionStorage before sending and cleared only after a definite
answer. Lost acknowledgements, uncertain publication and denied access keep it; reload offers an
explicit replay with the same key and body and never sends anything automatically. A cancel
response is reported by its current state, so a completion that won the race is not shown as
cancelled; retry and resume require a new attempt linked to the predecessor.

`createSseDecoder(basePath)` incrementally decodes the application's SSE frames. It yields
one validated WebEvent at a time and retains at most one bounded unfinished frame. It checks
UTF-8, line endings, event/cursor agreement and the shared contract, including deployment
paths on gap controls. A gap cannot inherit an event id. Unknown fields/comments consume the
frame budget; partial final records are discarded, and errors make the decoder terminal.
The stream consumer must still bind job/attempt identity, deduplicate cursors and own fetch
cancellation/reconnection. The activity UI is not yet connected to this decoder.

`createEventStream` opens one same-origin SSE connection for an explicit job/run, with an optional Last-Event-ID resume header. It yields validated events without collecting a client queue, checks selected identity, preserves bounded JSON HTTP error metadata and stops after a retention gap. Caller abort, early iterator return and a 45-second absolute deadline cancel the source; even a late fetch response is cancelled. EOF ends the connection without retry or acknowledgement. Callers own cursor advancement, duplicate/order checks, snapshot reconciliation and retry/fallback policy. Activity now catches up a bounded polling page and then consumes this stream, with explicit gap recovery and bounded reconnect/polling fallback.
