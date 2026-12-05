# Workbench delivery and measurement contract

This document specifies [#150](https://github.com/minsago-elite/decomp_thing/issues/150).
The [program issue](https://github.com/minsago-elite/decomp_thing/issues/144) and its
linked milestones/issues own live status. Numbers below are initial acceptance
budgets, not measured performance claims. The fixtures are synthetic and provide
no evidence about reconstruction quality, vulnerability behavior or model output.

## Independently deliverable slices

The embedded shell comprises D0, D1 and fixture/testing foundations from D12.
It must start from an archived distribution and expose a build identity without
requiring an analysis runtime. Local session, origin and content controls from D10
must precede private data or mutation API exposure. A preview shell does not
replace the legacy workbench before parity qualification.

Legacy parity comprises D2–D6 and the [PAR-01–PAR-17 cases](web-parity.md), with
required D10 controls and D11/D12 checks applied as each feature lands. The richer
workbench adds bounded structure/evidence exploration and D7 capability-aware
revision controls. Local Git parity is D8, qualified independently from remote
access. Remote synchronization is D9 with explicit credential/network boundaries;
optional GitHub integration has a provider-specific gate. Release hardening
integrates D10–D13 evidence without deferring earlier security or scale work.

| Milestone | Entry and primary D prerequisites | Concrete exit / gate owners | A/B/C dependencies |
| --- | --- | --- | --- |
| D0 | Delivered #24/#33 and current service/report contracts | Reviewed parity, architecture, route/state, schema/fixture, trust and budget specifications; #145–#150 | Read existing contracts, no unfinished phase gate |
| D1 | #146 architecture; #148/#149 for serving/proxy behavior | Locked build embeds complete assets in JAR and all distributions; clean/incremental/deterministic builds and relocated packaged serving; #151–#157 | Preserve existing native/BOOT/hosted-worker checks; no model/runtime capability needed to serve shell |
| D2 | #148/#149, local access #161 and containment #164 before private/mutating routes | Durable jobs/attempts, bounded APIs, concurrency/restart/upload/cancel/error contracts; #158–#166 #224 | Existing JobStore/workflow services; A/B/C action capabilities are feature-level |
| D3 | Embedded routes, jobs/upload/capability APIs | Packaged upload-to-job and deliberate workflow request, durable dashboard/lifecycle links; #167–#173 #225 | Live start only for provisioned supported workflow; upload/view have none |
| D4 | Durable attempts, #174 event retention contract, #177 redaction | Reconnect, gap reconciliation, bounded logs, truthful cancel/retry/usage across restart and tabs; #174–#181 #225 | #69 normalized agent events is feature-level; scheduler events work independently |
| D5 | Revision/evidence APIs and synthetic scale fixtures | Report/source authority links, bounded inventory/graphs, explicit unknown/excluded/mismatch states; #182–#187 #220 | Existing A-series producer/validator reports; missing report kinds remain unavailable |
| D6 | Immutable snapshot/artifact services, #164 containment | Lazy safe source/search/diff, streamed artifact download and exact verified archive identity; #188–#193 #225 | Existing #33 archival contract; no unfinished reconstruction phase required to inspect prior evidence |
| D7 | D2 capability/action APIs, D4 events, D6 revision evidence | Capability-based workflow/preflight, candidate review, authorized decisions and backend-validated lineage/rollback; #194–#199 #225 | #64/#65/#72 ACP and #76/#77/#79/#83 built-in are feature-level; unavailable operations disabled with reason |
| D8 | D2 identities, D6 snapshots, applicable D7 revision authority | Contained repositories, bounded status/history/diffs, deliberate staging/commits/worktrees and immutable provenance across restart/conflict; #200–#206 | Backend acceptance authority remains required for acceptance, but Git history itself requires no agent |
| D9 | Qualified D8 repository operations, #207 credential boundary | Explicit bounded clone/fetch/integrate/conflict/push/tag journeys and interruption recovery; #209–#212 #215 | Core Git has no A/B/C gate; optional GitHub #213 requires its own configured provider capability |
| D10 | #149; begin alongside D1/D2 | Verified sessions/origins/text/containment/redaction/quotas/retention; optional authenticated proxy separately qualified; #161 #164 #172 #176 #177 #208 #216 | Existing execution containment stays mandatory for live workflows; web tests use inert data |
| D11 | #147/#150 budgets applied from first UI, actual packaged fixtures | Keyboard/screen-reader/responsive/browser checks and recorded load/heap/list/log/graph budgets; #217–#222 #226 | None; use synthetic persisted datasets |
| D12 | D0 schemas, D1 build; expand as services/views land | Deterministic fixtures, component/API/browser/packaging/adverse-condition tests in required CI with artifacts; #214 #223–#227 | Preserve existing Kotlin/oracle/ACP gates; UI tests do not require live models/native analysis |
| D13 | Proven parity, D10/D11 acceptance, D12 required checks | Migration/rollback evidence, docs/notices/artifact provenance, legacy retirement and requirement-linked release report; #228–#233 | Resolve or explicitly document feature-level A/B/C deferrals; never present unsupported functionality as live |

This table summarizes dependencies; each issue's prerequisite links govern actual
sequencing. A milestone closes only after each criterion has linked current
evidence. Fixture success, a green unrelated gate, prose or dependency installation
cannot qualify a live feature. Deferring an A/B/C capability does not defer a
required D-series view or its truthful unavailable state.

## Reproducible workload

Run `node scripts/generate-web-scale-fixtures.mjs build/web-scale-a` from the
checkout with the pinned Node version in [architecture](web-architecture.md).
The output directory must be absent. Repeat into `build/web-scale-b` and compare
the two `fixture-manifest.json` files and declared payload SHA-256 values. Inputs
are an explicit profile in `contracts/web/scale-profile-v1.json`, fixed timestamps
and deterministic IDs; no random clock, external download, native analyzer,
provider or uploaded executable is used.

Run `node scripts/verify-web-scale-fixtures.mjs build/web-scale-a` to stream-check
the declared inventory, record counts, payload lengths and SHA-256 digests against
the checked-in profile. The required frontend CI job also runs
`node --test scripts/web-scale-fixtures.test.mjs`: it generates two complete
datasets in fresh temporary directories, compares their manifests and verified
payload summaries, checks representative records and sizes, and rejects an
existing output or corrupted payload. The temporary payloads are removed after
the test; only the generator, profile and small verification evidence are kept
in Git. This proves deterministic synthetic bytes, not API-schema compatibility,
real persisted source/Git adapters or production performance.

The generator emits 10,000 job records, 100,000 functions with addresses above the
JavaScript safe-integer boundary, 25,000 source-tree file records with deterministic
text content, an 8 MiB source file, a 256 KiB single line, 64 MiB of logs, 120,000
ordered events, and 10,000 history/2,000 changed-file/200 ref records. Source-tree
records carry complete virtual file contents; the #214 fixture adapter materializes
owned files only when testing JVM filesystem services. The large source/log files
are real byte payloads. #214 owns conversion into actual persisted jobs, API
schema-bound pages and managed Git repositories; the synthetic workload format
itself is not a production API or a claim that those adapters already exist.

Load profiles name the manifest hash, dataset shape, pagination settings,
retention settings and injected delays. Sustained streams replay event records at
100 events/s for 20 minutes, with a 1,000 events/s ten-second burst, periodic
disconnects and retention gaps. For Git transfer, #215 generates fixed object
payloads at 64/256/512 MiB plus a just-over-limit case in isolated temporary
repositories; no public remote is needed. Git history tests materialize 10,000
commits and 200 refs with fixed author/time/object format and compare logical
history/provenance, not incidental packfile bytes.

## Measurement profiles and budgets

Reference server/client: Linux x86-64, four logical CPU cores, 8 GiB RAM, local SSD,
JDK 21 and a dedicated browser process. CI records actual CPU model, core/memory
limits, kernel, browser build, Node/npm, JDK, commit, asset manifest and fixture
hash. Use the pinned Playwright Chromium, Firefox and WebKit revisions for CI;
qualify current stable Chrome/Edge and Firefox on Linux, and current Safari on
macOS with VoiceOver at release. Native execution remains Linux-only. Safari
qualification is a separate browser-host check, not proof of a macOS JVM workflow.
Manual NVDA/Firefox accessibility checks use a Windows 11 browser host accessing
the qualified packaged Linux server; record Windows, NVDA and Firefox builds in
#217's evidence. This does not qualify Windows as a native execution host.

Desktop viewport is 1440×900 at 1× scale; narrow is 390×844, with a 320 CSS-pixel
reflow check and 200%/400% zoom. Baseline uses same-host loopback. A constrained
profile uses 4× browser CPU slowdown, 10 Mbit/s download, 2 Mbit/s upload and 100 ms
round-trip latency. Record 20 cold loads and 50 interactions per workload; report
median/p95 and failures. Empty browser cache/storage and a fresh process define
cold load; warm data is measured separately. Do not hide failing runs as outliers.

The packaged D0 dashboard gate currently enforces four measures: ready-dashboard
p95, first data-page response p95, peak browser heap, and incremental server RSS
above a warmed idle baseline. It runs twenty cold loads against distinct server
processes, using the checked-in 10,000-job fixture and the selected loopback or
constrained profile. The constrained profile applies four-times CPU throttling,
100 ms network latency, 10 Mbit/s download and 2 Mbit/s upload. Both profiles
retain the complete report on success or failure. The 50-page keyboard traversal
reports its own p95; this network-dependent measure does not stand in for local
interaction-feedback latency. Request-head bytes are
reconstructed from CDP's method, URL and header metadata, not captured from the
wire; response bytes use CDP transfer accounting. For the recorded D0 job API
requests, the driver also enforces an 8 KiB request-head ceiling, a 1 MiB
response-transfer ceiling and a 6 s end-to-end request ceiling; the cancellation
control reads the paused response body to measure its complete size. Other
request timings, startup latency and forced-scan latency are diagnostics. The
broader local interaction-feedback p95 and non-job API limits still require
their own measured gate before they can be reported as qualified.

Each D0 fresh-process sample also retains the service's one-line startup-seed
observation. Its version 1 JSON contains only `seedStatus`, retained `seedRows`,
retained `seedBytes`, and `initializationMs`; it excludes job identities, labels,
paths, digests, exception text, and credentials. `seedStatus` is `seeded`,
`disabled`, `ineligible`, or `no-data`. The row and byte counts describe only a
retained dashboard image; `seedBytes` includes its retained storage-stamp charge
and is not disk usage or JVM heap. `initializationMs` measures successful
`WebJobService` initialization through recovery and retention-worker startup,
captured before diagnostic output; it excludes later listener, bootstrap, and
session readiness. A `seeded` observation proves image creation at startup, not
that the first request later adopts it: request-time validation may discard a
stale image. The packaged scale gate requires all 20 ordinary cold samples and
the separate memory-baseline process to report the complete fixture image, and
requires all three induced-deadline controls to report seeding disabled.
Dashboard search fields accept at most 256 characters. A direct URL with an
overlong or otherwise invalid saved filter is rejected before the jobs API read
and shows the bounded “The saved filters are invalid. Reset filters to load
jobs.” recovery message; the packaged scale control verifies both the response
and the absence of a job-list request.
Forced-scan controls verify that an over-deadline library returns no partial rows,
shows a bounded listing-limit error, and recommends narrowing filters.
The packaged forced-scan browser control induces this existing refusal path with
a diagnostic-only 1 ms collection deadline in a fresh, unseeded JVM; the override
is rejected unless startup seeding is disabled and can never exceed the production
5 s default. All three samples must capture the same request's 503/LISTING_LIMIT
response body and rendered refusal UI. This proves the error contract, not natural
exhaustion of the production deadline.

For function-inventory qualification (#536), each cold sample uses a new packaged
JVM and a new Chrome process/profile. The 100,000-function fixture is seeded before
JVM launch. The normal bootstrap handoff is exchanged before timing; the timed
interval remains the inventory action through the first 100 rendered rows. This
measures cold application caches and browser cache/storage, not a cold operating
system page cache. The 20 per-profile samples retain every child report and gate the
nearest-rank p95, raw inventory failures, browser heap and incremental JVM RSS. The
separate full structure journey still supplies the 50 interactions and navigation
evidence for each profile.

Structure reports bind the files actually read by the qualification driver to Git
blobs in the declared source commit. Pull-request attribution is accepted only
when that commit is the declared head or a merge commit whose parents are the
declared base and head; push runs bind to the checked-out commit and event. The
browser must be the installed Chrome whose executable digest, version and
installation lock match the reviewed browser lock. Cold-sample aggregation rejects
missing or inconsistent source, browser, archive or application identities.

| Metric | Initial acceptance budget and measurement | Fixture / owner |
| --- | --- | --- |
| Entry payload | ≤150 KiB gzip-9 combined HTML + initial JS/CSS; ≤500 KiB gzip-9 all UI resources excluding private maps; sum exact shipped bytes and identify lazy chunks | Asset manifest; #151 #157 #219 |
| Cold shell / ready dashboard | p95 ≤1.5 s loopback, ≤3 s constrained to interactive main landmark / first usable job page; browser performance marks and trace | 10,000 jobs; #219 #225 |
| Interaction | p95 ≤100 ms local feedback for tabs/filter submit/dialog/open file; first data page ≤500 ms loopback or ≤1 s constrained | Jobs/functions/tree/history; #219 #220 |
| Browser heap | ≤128 MiB after initial large-project browsing; ≤192 MiB after 20 min stream/source navigation; ≤16 MiB retained growth between post-GC five-minute checkpoints | Functions/tree/log/event records; Chromium heap trace, other engines process trend; #220 #226 |
| DOM/list work | ≤500 mounted result rows, ≤200 graph nodes/400 edges; append/scroll p95 task ≤50 ms | 100,000 functions, 25,000 files, 10,000 commits; #183 #184 #188 #202 #220 |
| Event latency | p95 ≤1 s from persisted event timestamp to rendered event on loopback; ≤2 s constrained; reconcile gap before rendering acceptance | 100/s stream, 1,000/s burst; #174 #175 #179 #226 |
| Concurrent clients | Eight sessions, up to sixteen SSE streams; normal paged GET p95 ≤500 ms loopback during two scripted workflows; reject over-quota clients predictably | Jobs/events and contained inert workflow fixtures; #208 #220 #224 |
| JVM memory | Incremental web workload RSS ≤256 MiB above warmed idle JVM; bounded request/snapshot state under long session; native workflow memory separately recorded | Full scale profile; #208 #220 #226 |
| Source/log viewing | First bounded chunk ≤500 ms loopback; no full 8 MiB file/64 MiB log load into a view; 256 KiB long line remains responsive | Actual payload files; #178 #189 #220 |
| Search | First ≤200 results within 2 s loopback, cancellable with deadline ≤10 s and explicit truncated/incomplete state | 25,000 files with rare/common/missing terms; #190 #220 |
| Local Git | First status/history page ≤1 s; first diff page ≤2 s; 50 default/200 max rows, 1 MiB response ceiling and 256 KiB diff hunk read | 10,000 commits, 2,000 changed paths, 200 refs; #202 #206 |
| Git transfer | Reserved growth ≤512 MiB; over-limit/timeout/cancel produces terminal bounded operation evidence, ≤5 s process-tree cleanup after cancel | Isolated 64/256/512 MiB remote with delay/disconnect injection; #209 #215 |
| Accessible use | WCAG 2.2 AA target, zero serious/critical automated violations, all documented keyboard/dialog/status cases pass; manual NVDA/Firefox and VoiceOver/Safari smoke | Four navigation walkthroughs plus conflict/push review; #147 #217 #226 |

### Packaged navigation and interaction timing

`node scripts/check-packaged-web-browser.mjs --mode audit` (CI `web-packaged`) measures the
packaged JVM at `/nested/` in the pinned Chrome on the CI runner, after its layout, contrast and
keyboard checks pass (`scripts/packaged-browser-audit.mjs`). It records 20 cold dashboard loads,
each in a new target with the HTTP cache disabled, timed from navigation to a populated first
page with no alert; and 50 in-app route activations cycling through job, attempt, activity,
evidence, source directory/file and source-search views, timed to the new heading receiving focus (local feedback) and to the
view's initial-route metadata (or source rows for source views). Attempt metadata readiness
is not evidence/activity readiness: those routes intentionally require explicit reads. Before
each layout/contrast/focus pass, the audit activates the activity/exploration/history/receipt
controls and requires populated content and successful reads. The source-search form and
populated results each have independent route coverage, and visible input values and placeholders
are included in contrast measurements. Each explicit action's page, action, context, elapsed time
and ordered fixture reads are validated against the trusted fixture contract. The finite,
nonnegative raw interaction samples are tied to those records and their samples/median/p95 summary
is recomputed into `report.json`; they have no interaction budget, so that summary is not a qualified
interaction p95 threshold. The navigation gate asserts p95 ≤1.5 s cold, ≤100 ms feedback and ≤500 ms
first route data. The audit also submits the job-library filename filter 50
times, alternating between `audit-filter-match` and clearing that filter. Each timed action starts
with focus on the submit button, so a previous sample's focus cannot satisfy the next one. It
measures local feedback when the applied query and visible status survive a later animation-frame
observation, then measures first data when the distinctive, in-viewport job row is visible and
focus reaches the results heading on a later frame. Visibility requires a nonzero viewport box and
no `display:none`, hidden/collapsed visibility, or zero-opacity ancestor. These are browser
DOM/layout readiness timings, not a measurement of compositor presentation or pixel scanout. Each
sample is bound to its exact successfully fulfilled `/jobs` query, the sole job ID in that response,
and the job ID in the rendered link. The gate compares the raw p95
against ≤100 ms filter feedback and ≤500 ms first data, using the documented loopback interaction
budgets. These filter samples are
reported independently from route timing in `report.json`.

The audit also times opening a source file 50 times, alternating between two distinct files in
the pinned loopback fixture revision. Each sample re-enters the pinned source directory untimed,
then measures two phases. Phase A is the directory-link click into file metadata: the
heading receives focus, the file's name, ID and digest render, the preview stays closed and no
source chunk may be requested. Phase B is the explicit "Open source preview" action into the first
bounded chunk (`offset=0`, `maxBytes=65536`, pinned `metadataVersion`; the runtime's absolute source
view ceiling is 262,144 bytes): the preview heading takes focus, `aria-busy` is `false`, no alert is
shown and the rendered rows and bytes hash to the file's digest. Each phase must contain exactly
one successfully fulfilled request, bound to the
contract's job, run, revision, file, source digest and metadata version. Each phase is gated on its
raw p95 at exactly ≤100 ms feedback and ≤500 ms first data (metadata or chunk). The report keeps the
raw samples and recomputed summaries, and compaction retains every request in the filter and
source-open windows so an unexpected request is still rejected. Fixture API responses are
loopback contract fixtures, so these timings exclude server latency and storage. Under the opt-in constrained profile they are recorded
without budgets; they do not measure cross-engine source-open timing (Playwright
engines opt out of this Chromium DevTools measurement) or compositor presentation and pixel
scanout. A phase is "ready" when Chromium's DOM state is unchanged across two consecutive
`requestAnimationFrame` observations (10 s hard deadline); that is DOM readiness, not a
measured frame on screen. Other explicit actions remain recorded
in `interactions` without qualified latency budgets. The report retains raw samples and recomputed
median/p95 values.

The API reads in this mode are contract fixtures fulfilled in DevTools; the document, CSP,
chunks and worker are real packaged responses. That isolates browser-side navigation and
rendering work. The default `--profile reference` preserves browser defaults and applies the
documented navigation budgets. An opt-in `--profile constrained` applies the constrained measurement profile above (4× CPU,
10 Mbit/s download, 2 Mbit/s upload, 100 ms latency) to each audit page target. It records and validates the same timing
evidence (navigation, filter and source-open) but does not apply the reference timing thresholds; it creates no new interaction budget
or CI gate. The profile does not create a fresh browser process per cold load, measure server
latency or establish a cross-engine result. A local reference-profile run on a development host
measured cold p95 0.25–0.94 s, feedback p95 39–64 ms and first data p95 61–86 ms; CI retains its
own numbers.


The API reads in this mode are contract fixtures fulfilled in DevTools; the document, CSP,
chunks and worker are real packaged responses. That isolates browser-side navigation and
rendering work. The filter workload renders one fixture row, so it does not measure scanning a
large server-side job library. It is not a fresh browser
process per cold load, a server-latency measurement or a cross-engine filter result. Tabs and
dialogs remain outside this timing qualification; constrained-profile filter and source-open samples are recorded
but not gated. CI
retains its own raw and summary timing evidence.

`node scripts/check-packaged-web-browser.mjs --mode source-tree` (CI `web-packaged`) seeds one
persisted 24,999-file `generated-c-make-v1` revision: 4,999 modules × five profile files, plus four
shared files. It opens that revision's lazy source tree in pinned Chrome against the real JVM
(#188). Each of three passes expands `src`, `include` and `reports`, then their wide `modules`
directory, and pages it with "Load more entries" until the 500-row budget stops it. The step
asserts the fallback link to the directory's own page, then collapses. There are 90 measured actions in all.
Each action is one real click, timed in the page to local feedback (`aria-expanded` or a disabled
control) and to settled rows. Each records its long tasks (≥50 ms, PerformanceObserver), its single
bounded `limit=50` directory read, that response's bytes and its server time to first byte. The step asserts p95 feedback ≤100 ms,
p95 settled data ≤500 ms, p95 longest task ≤50 ms (the D0 append budget) and ≤500 mounted rows.
It also asserts post-GC JS heap ≤128 MiB at peak mounted rows. That heap is sampled nine times, with
each wide branch paged to the row budget and still open. It asserts ≤16 MiB retained growth between the
collapsed checkpoints after the first and third passes, which are seconds apart rather than five minutes. A red
data budget states the server's time-to-first-byte p95 and the page's p95 separately. A layout phase then fulfils
a 12-level synthetic chain for a separate revision ID with contract-shaped pages. At 1280 px,
320 px and 400% zoom (320×200 CSS px at 4×), it requires no sideways page scroll. The deepest
toggle, link, file and keyboard focus ring must stay inside the viewport and every clipping
ancestor, and directory and file links must align. Deep levels must state their depth and show a
closing rule. Forced colours must keep the chevron visible. These are DOM/CDP readiness timings on the reference
profile only; they do not measure compositor presentation, other engines or the constrained profile.

Historical limitation (#2054): before the #2057 manifest cache, settled data included the JVM's
per-request metadata capture of the whole 24,999-file manifest, making the p95 ≤500 ms data
budget server-bound and not repeatable. The cache is now integrated; the same gate and budget
remain required. Pre-cache local runs on a shared 20-core host on 2026-11-29:

| Run (load average) | Data p95 | Server TTFB p95 | Page p95 | Feedback p95 | Longest task p95 | Heap at 457 rows | Retained growth | Gate |
|---|---|---|---|---|---|---|---|---|
| 1 (about 34) | 476 ms | 437 ms | 63 ms | 16 ms | 0 ms | not sampled | 50 KB | passed |
| 2 (about 45) | 1151 ms | not recorded | not recorded | — | — | not sampled | — | failed: data |
| 3 (about 40) | 669 ms | 641 ms | 66 ms | 17 ms | 0 ms | 3.71 MB | 47 KB | failed: data |
| 4 (about 35) | 531 ms | 467 ms | 62 ms | 16 ms | 0 ms | 3.70 MB | 46 KB | failed: data |
| 5 (about 40) | 532 ms | 483 ms | 63 ms | 16 ms | 0 ms | 3.70 MB | 46 KB | failed: data |

Runs 1–2 predate the heap-at-peak sample. In runs 3–5 every other budget and the layout phase passed.

Heavy browser work is bounded rather than deferred: source previews read at most one
64 KiB chunk and mount at most 200 rows, and syntax highlighting is an explicit action that runs
in a dedicated module worker with a one-second deadline and is cancelled whenever the row window,
file or route changes (`sources/highlightOperation.ts`). The audit drives that worker under the
enforced CSP and requires its tokens to render.

Performance tools may themselves consume memory; record measurement overhead and
use the same method for control/candidate comparisons. Use server counters and
heap snapshots alongside process RSS; GC-sensitive numbers cannot be compared
across different browser builds without a fresh baseline. Accessibility budgets
require manual evidence as well as automation.

## Reproducibility, evidence and changes

Frontend determinism means two clean locked builds produce identical asset bytes,
names, content digests and canonical manifest; no wall-clock time, host paths or
untracked environment variables enter the bundle. Application JAR reproducibility
means sorted resource entries, fixed timestamps and identical UI entries; #157
also verifies omitted/duplicate/stale/digest-mismatched assets are rejected.
Whole-JAR identity remains an input to existing runtime references after final
JAR bytes exist. Native helper bytes/modes, dependency order, platform closures and
entire distribution reproducibility are separate existing gates under #156;
frontend determinism cannot stand in for them.

Every acceptance result records commit, command, input/fixture/asset hashes,
machine/browser profile, samples, failures/skips, traces/screenshots/logs and
criterion IDs in a retained artifact. Documentation gates include user workflows,
unavailable capabilities, development/build commands, migration/rollback and
deployment/retention operations (#228–#232). Required CI links and independent
packaged checks feed #233's complete criterion-by-criterion release report.

Budget changes require an update to the owning GitHub issue with the original
budget, reproducible before/after measurements, user impact and reason, followed
by reviewed code/spec changes. A weaker machine is not an automatic exemption;
record a new profile and rerun the required baseline. Do not mark a criterion
passed because a limit was silently raised, rows were hidden, a fixture was
shrunk, a capability was relabeled, or an acceptance check was removed.

## Retained listeners, timers and stream buffers

`frontend/tests/retention-leaks.test.tsx` (#624) instruments the test page and counts what can
outlive a view: listeners on `window`, `document`, media queries and still-live abort signals,
pending timers and intervals, and open broadcast channels. Element listeners are excluded because
they die with their nodes. It navigates through every SPA route four times with a live session.
After the first cycle, which loads each lazy route, every later cycle must end with exactly the
same retained set, and unmounting the shell and disposing the session must return to the
pre-render baseline. A second case subscribes to the event stream 60 times with one shared page signal that is never
aborted, unsubscribing at each yielded event. Every response body must be cancelled, and no
reader, deadline timer or listener on that live signal may remain. The harness patches both the
DOM and the runtime `EventTarget` implementations, so abort-signal listeners are counted. Control
cases prove it reports an injected global listener, interval, channel and live-signal listener. This is a structural retention check in jsdom; the Chromium heap
budgets above still need a heap trace on the reference profile.
