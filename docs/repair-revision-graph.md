# Dependency-indexed crash-consistent repair

Trace-guided repair constructs a sparse dependency index and does not put the complete program into
every repair request. The revision/transaction core has no language, compiler, build-command,
directory-layout, entry-symbol, or output-path convention. Callers inject a `RepairIndexProfile`
which resolves normalized source/editability paths, ownership evidence, dependency edges, shared
inputs, and behavior roots. Profiles return generic, deeply frozen module and entity evidence:
module-owned source paths, read-only dependency context, entity ownership, relevance tokens, and
module/entity/path dependency edges. Source ownership is independent of editability, so a diagnostic
in a read-only input can select its owning module without making that diagnostic input writable.
`DeclarativeRepairIndexProfile` supports arbitrary layouts directly.
The generated-C application injects `GeneratedCRepairIndexProfile`; only that adapter knows about C
suffixes and includes, the generated source tree, Make, generated entry symbols, or build-contract
diagnostics. `RepairValidationStrategy` similarly keeps build commands and rebuilt-program locations
outside the repair loop. GCC is one useful C benchmark, not an architectural dependency.

The generated-C repair configuration fingerprint is SHA-256 over these UTF-8 bytes:
`generated-c-repair-index-v10\n`, the canonical SHA-256 of the selected reconstruction descriptor,
a newline, the canonical repair resource-budget JSON, and a final newline. The prefix versions
repair-policy interpretation independently of the descriptor's layout, roles, and build
configuration. The resolved plan/model semantic facts are committed separately through the layout
and index digests, so changing report contents cannot hide behind an unchanged descriptor identity.

This intentionally changes both the historical ID-only fingerprint and the v2 policy fingerprint.
Existing graphs carrying either prior identity are rejected before pending recovery writes;
they are not silently relabelled or migrated. Preserve the existing workspace and retained graph.
Recover a pending transaction using its matching historical implementation before moving accepted
source into a separate new workspace with a new graph. This does not import or claim continuity
of the historical accepted lineage. A qualified graph migration remains separate work.
`GeneratedCRepairIndexProfile.forProfile(descriptor)` selects an index policy for registered
Make and Ninja reconstruction descriptors. The compatibility singleton selects the built-in Make
descriptor. Discovery retains descriptor-bound traversal of `src/` and `include/`. Nested build
definitions are opened one component at a time under pinned parent descriptors, with regular-file,
directory-identity and mount checks. Each visited build-definition ancestor consumes discovery
entry/directory budget, and the complete path must fit the discovery-depth limit. Other source
roots remain unsupported. Evidence paths, shared/private interfaces and entry candidates follow the selected
descriptor. Declared module source/header paths must agree with the plan's module ID.

Only declared UTF-8 build inputs with the EDITABLE role grant writes. Undeclared auxiliary inputs
are retained in the source inventory without write permission; read-only module interfaces remain
owned context. Recovery derives the same editability set without consulting candidate content.
This is index policy admission, not production runtime registration: the validation provider and
snapshot boundary still admit only their fixed Make contract and remain unqualified.

For that fixed Make registration, validation staging shares `GeneratedCRepairSourcePolicy` with
the index and recovery path. It checks the exact descriptor/policy fingerprint before copying
candidate bytes, and derives editable paths from the same role/content rules. An undeclared C
auxiliary input remains read-only context rather than becoming editable because of its suffix.
The validation entry point also checks the identity before loading runtime configuration, after
the unchanged production-qualification guard. Local policy tests cover a changed descriptor under
the same ID, Ninja's different ID, and the historical ID-only fingerprint. These checks do not
exercise quota-backed snapshot creation or qualify production validation.

Production validation is a mandatory capability, not a weak default. Both
`RepairValidationStrategy` and the generated-C `GeneratedCRepairValidationBoundary` expose immutable
`STRICT_CONTAINED` versus `TEST_ONLY_HOST_PROCESS` assurance; the public loop rejects anything but
strict containment before graph creation or agent execution. The strict contract requires an exact
bounded private source snapshot (never the canonical tree mounted read/write), an empty explicit
environment, authenticated executable/runtime inputs rather than sibling-directory mounts, network
denial, and tree-wide pids, memory, writable-file, wall, and output cleanup. Builds and behavior runs
use separate contained scopes. The registered provider creates
`LinuxGeneratedCRepairValidationBoundary`, whose availability path deliberately throws until its
complete provisioned compiler/runtime closure and public-factory path are qualified. The CLI
therefore remains unavailable for production repair; local fixture success does not remove that gate.

The repair core never discovers or parses a report path or program-model schema. The generated-C
profile alone reads its declared module-plan and program-model evidence paths, translates C
function/global/call evidence into the generic module/entity contract, adds the transitive local-
include graph, and supplies source-bound build-failure ownership. Other profiles ignore those report
names unless they explicitly choose them. The two generated-C index reports are an all-or-nothing,
exact version-1 evidence pair: when both are absent the profile may use its declared per-path policy,
but a present report with a missing peer, field, array, incompatible field, or wrong type/version is
rejected. Top-level and nested collection cardinalities and string lengths are preflighted before
mapping, sorting, or de-duplication. Likewise, an absent generated-C build contract means that no
profile-authenticated failure ownership is available, while a present contract must be valid version-3
evidence, must attest a stable exact source revision, and must satisfy module/failed-owner bounds; it is
never treated as absent after a parse or validation failure. The profile identity, configuration
fingerprint, complete resolved evidence, and resulting index are canonicalized into the graph binding
through a streaming byte-capped digest. Budget-aware profiles must apply the same index-evidence cap to
configuration fingerprinting. A candidate that
changes dependency evidence is restored and rejected; dependency migrations require a separately
reviewed graph migration.

The v10 layout commitment includes a deterministic semantic evidence index. Each origin identifies a
captured document role, its exact content digest, schema version, and field locator; it never stores
the host path. Program-model functions, globals, and types remain recovered evidence. Their prototypes,
bodies, initializers, and declarations are referenced by document fields, not reclassified as facts
about the current C source. Calls, global references, and module ownership retain separate relation
kinds. Module ownership is derived from the admitted module plan and the existing graph layout, and
graph admission checks that semantic entity IDs exactly match that ownership inventory. A recovered
type declaration is not called a definition when no separate definition evidence exists.
The index records the build-definition path separately from generated target identities. For the
generated-C Make profile it maps `all` and `build/reconstructed` to the plan-owned module sources
and generated entrypoint; for Ninja it maps `build/reconstructed`. Membership comes from the
profile's renderer contract and admitted source/ownership inventory, never from parsing Make/Ninja
text or treating the produced artifact as a target. Target-to-target dependency edges remain
explicitly unknown. Unlisted C files are not treated as target members. Editable build-definition
bytes are bound by the working/source-revision digest, not duplicated as static semantic-index
origins; this allows an authorized build-file candidate to retain the same static index identity
while changing revisions. When paired plan/model evidence is unavailable, target membership remains
explicitly uncertain. The generated entrypoint participates when the admitted model has no
`main` function and the renderer therefore emits it, even if the expected path is missing from the
current source snapshot; that expected path remains in target membership and is separately reported
as `EVIDENCE_NOT_CAPTURED` for `build-target-source-availability`. Plan-owned module source paths
must still be present as declared discovered inputs. This distinguishes renderer-expected target
membership from physical presence in the indexed working tree. Module-plan and program-model document roots remain
committed even when a valid document contains no module/entity records, so empty evidence cannot be
confused with absent evidence during target projection.
The focused built-in contract checkpoint is retained in
`docs/evidence/issue-798-revision-evidence-index-2026-11-13.json`; it is local fixture evidence,
not production-provider or workflow-release qualification.

Context selection uses the existing ownership, dependency, readable-path, writable-path, and budget
decisions. Its v2 evidence snapshot binds the selected evidence to the profile and reconstruction
descriptor, structural index and source basis, working revision, graph head/status, fully accepted
head when one exists, and retained regression corpus. Deferred context and unavailable source
locations, definitions, target membership/dependency edges, recovery assessment, or authenticated diagnostic attribution
are represented as subject-specific uncertainty, and omitted projected entities, relations,
declarations, definitions, build evidence, and uncertainties are counted by comparing the complete
projection with the retained one. A caller-supplied diagnostic hint is hashed as a hint; the snapshot
records its subject source revision, selected modules, matched in-tree paths, and
attribution basis without retaining the text or treating it as a compiler receipt. For provisional
work, the hint subject is the provisional working revision; profile-derived ownership can authorize
selection only if its contract names that working revision. An older accepted index-basis contract is
observed but never used to choose writable modules. Every compile context commits the observed
contract's presence, exact document hash and field locator, source revision, failed owner IDs and
shared ownership, even when the contract is absent or has no failed owners. Retained behavior
cases identify their input and corpus, but do not claim that the case ran or passed. This projection
is descriptive and grants no read/write or acceptance authority.

The profile re-reads the admitted plan/model pair before index publication and requires the semantic
commitment to match. A later evidence change cannot reuse an old recovery binding. Context snapshots
are likewise rechecked against current plan/model and observed compile build-contract evidence, as well
as the graph and corpus, before and after staging capture. The canonical JSON
projection is subject to both the configured index/request budgets and the strict JSON layer's
64 MiB hard byte ceiling and one-million-node ceiling; exceeding these limits fails closed without truncation.

Immediately before `headId` is persisted, acceptance rebuilds the complete index from the current
profile, source tree, generic resolved evidence, and profile-specific diagnostic evidence and requires
the same profile/layout/index binding plus the installed candidate revision. Evidence changed after
installation therefore cannot be committed using a stale index. Repair-owned canonical/projection
paths (`reports/repair-revisions/**`, `reports/source_revisions.jsonl`, `reports/repair_history.json`,
and `source_tree_manifest.json`) are reserved and cannot be claimed as profile source/editable paths.

For compile failures, profile-authenticated source-bound ownership has first authority; otherwise exact
indexed paths identify seed modules. Raw relevance tokens and module IDs are considered only when
neither stronger source exists, and are accepted only when the complete raw evidence resolves to one
owner. A token shared by multiple owners, or separate raw tokens naming separate owners, fails closed.
Raw tokens therefore cannot widen exact-path or profile-authenticated write authority. Multiple exact
paths are distinct evidence and may intentionally select multiple file owners. Exact path recognition
supports indexed names containing spaces, punctuation, and Unicode; ambiguous unqualified basenames
still fail closed. Unknown profile-supplied IDs and compile diagnostics with no indexed ownership fail
closed; there is no first-module or global-editable fallback. The original and profile-transformed
diagnostic text are independently bounded before indexing.

Every seed's full profile-declared owned corpus remains readable, including a specifically diagnosed
read-only input, while only its editable owned subset is writable. `sharedContextPaths` are read context
only and never imply write authority; only separately declared `sharedInvalidationPaths`, selected by
exact or profile-authenticated shared ownership, can be writable. Profile-declared context paths of
direct dependencies are added read-only. For behavior failures, explicit ownership evidence is treated
the same way. When behavior evidence has no module identity, an explicit profile-declared behavior-root
frontier is required; only those explicit roots are writable seeds. Their transitive dependencies may
be retained as read-only context but do not inherit write authority. Disconnected sinks, cycles, and
lexicographic minima never become implicit authority.

The resolved layout's fallback-module map must exactly cover every otherwise-unowned, non-shared path.
Mappings are injective and cannot collide with explicit IDs. The generic loader never synthesizes,
silently suffixes, or rebinds them. `DeclarativeRepairIndexProfile` applies its explicit zero-module
per-path policy before hashing the resolved layout, using an injective UTF-8 path encoding rather than
lossy name normalization. Declared module/entity roots must resolve exactly. Only each module's
evidence-authorized editable subset is writable.
Selection order and any deferred dependency modules are recorded in the immutable
`dependency-indexed-repair-context` agent input.

Production repair requires an injected `RepairStagingAuthority` with `STRICT_CAPTURED` assurance;
construction fails before an attempt or agent call if it is absent or test-only. The default captured
authority exposes no writable ordinary host directory: a trusted transport adapter emits proposed
file bodies through an authority-owned sink which enforces the allowed paths, patch-file and byte
budgets, complete workspace-byte budget, file-entry budget, and directory-entry budget as each
output is captured. Consequently an agent cannot create a sparse file, FIFO, device, symbolic link,
hostile-permission entry, undeclared directory, or background writer in this authority. A future
broker, quota filesystem, or container implementation can implement the same program-neutral
interface. An ordinary-directory staging implementation is a test seam only and does not satisfy
the public production constructor. Every response is still checked against the writable set,
reported before/after hashes, and accepted source revision.

Project source/evidence reads are descriptor-bound bounded reads of regular files with `NOFOLLOW`;
links, FIFOs, devices, parent-identity changes observed during a read, and oversized inputs fail closed.
The descriptor primitive requires the default filesystem provider on supported Linux architectures
with `/proc/self/fd`: it traverses with pinned `openat` directory descriptors, authorizes the final
entry using `O_PATH | O_NOFOLLOW`, reopens that descriptor rather than its pathname, compares stable
device/inode/mount identity and descriptor metadata, and re-resolves the complete binding after the
read. Unsupported hosts fail closed instead of falling back to a path-based read.

Graph open pins the authenticated project-root directory descriptor before JVM coordination and
retains it until after the root-inode lock and repair-state descriptors are released. The
cross-process `flock` is held on an authenticated duplicate of that project-root directory itself,
not on a replaceable file below `reports/`; replacing or renaming the state subtree therefore cannot
create a second graph-aware lock domain. Pre-index recovery, profile/index
reads, source publication, lock/state/blob access, cleanup, and compatibility projections all resolve
from that descriptor's inode. Renaming the root or retargeting an ancestor therefore cannot redirect
an open graph into a replacement tree; a replacement root has a distinct coordinator and lock.
Lexical-binding checks during open are supplemental detection only. The ephemeral
`/proc/self/fd/N` anchor is never written into canonical graph or portable evidence; user-facing
absolute paths are normalized against the originally supplied project path.

Candidate blobs and a pending journal are durably written before replacements are installed. Each
file commit stages an unnamed `O_TMPFILE`, copies the exact POSIX permission mode, verifies ownership,
rejects extended attributes or multiple hard links that cannot be preserved, and only then links the
prepared inode at a journal-owned name. It uses descriptor-relative `renameat2(RENAME_EXCHANGE)`:
the target and prepared inode are
content- and identity-checked, their names are revalidated immediately before the exchange, and both
displaced and installed identities are validated afterward. If the target changes in the final gap,
the exchange is rolled back without discarding the concurrent inode. Rollback publication uses the
same compare/exchange/validate protocol and refuses to overwrite an unrecognized external
replacement. There is no check-then-`REPLACE_EXISTING` or non-atomic fallback. If installation or
validation fails, installed candidate paths are restored to their content-addressed preimages and the
full source-revision digest is checked; failures before candidate installation perform no source
write and preserve file identity and metadata. A process crash can leave a pending journal,
but the next public repair entry acquires the graph lock and restores those same content-addressed
preimages before dependency indexing, compilation, behavior assessment, or another attempt. Before
the first recovery write, startup validates the complete graph topology, accepted-head derivation,
profile binding, pending parent/ordinal/authorization/deltas, blob digests and sizes, and resource
budget. A separately canonical `recovery-binding.json`, written before the first graph journal,
immutably binds profile/configuration, budget, exact source/editable paths, and index digest. A
content-sensitive profile must authorize that persisted layout without reading possibly dirty live
source; only after restoration may normal profile resolution rebuild and verify the live index.
The binding becomes immutable authority only once `graph.json` exists. If first initialization fails
before that graph publication, the next root-locked attempt size-checks and atomically replaces the
unparsed binding residue. It also bounded-lists, authenticates by content digest, and removes every
graphless blob final/temporary/quarantine name before reserving the new root snapshot; a failed
profile or budget cannot strand unrelated initialization blobs that consume all future capacity.
Pending preimage/context and candidate patch cardinality and aggregate-byte limits are checked before
any recovery blob or retained preimage body is read. `beginAttempt` derives preimage sizes and hashes
from the already verified head, applies the aggregate limit, and only then allocates captured file bodies.
The same pending-preimage aggregate validator is used before `beginAttempt`
persists, during every live-state persistence validation, and during startup recovery validation.
The complete selected readable staging context is captured and checked against both context and
staging byte limits before `beginAttempt`, so a valid staging/context configuration cannot create a
durable pending record that startup would reject. Startup also preflights the complete accepted
source set and refuses unknown replacements. Cleanup
removes only exact transaction-derived temporaries whose content matches that journal; arbitrary
`*.repair` files are preserved. Irreversible cleanup first atomically renames an owned entry to a
deterministic quarantine name, validates inode identity and content again at the unlink boundary,
and restores the name on failure; an unrecognized entry observed before the final unlink is never
deleted. Exact transaction/quarantine names are reserved to graph-lock-cooperating repair code. A
same-credential process that mutates those reserved names outside the lock at the final syscall
boundary violates this authority contract; deployments with such adversaries must protect the
project directories with a stronger filesystem boundary.

Schema-4 rollback flows also persist an attempt record bound to the attempt/run, exact target
revision, expected full source-tree digest, and whether candidate source installation started
before a restore exchange. Startup writes the same marker before recovering a pending attempt,
including before pre-index source recovery. A rejected
node is committed only after every source file is read back and the complete tree digest matches
the target. Failure state is committed only as an allowlisted stage/code record; an observed digest
is included only after complete-tree measurement. If failure-record publication fails, the
write-ahead marker remains authoritative. A later successful recovery after a durable failure is
recorded as `RESTORED_AFTER_FAILURE`. Older schema-1/2/3 pending attempts are upgraded as
recovery-required/unknown and are not assigned a failure outcome from generic validation status.
Detached promotion records the published pre-promotion head as its target, which can differ from
the attempt's provisional parent. A staged detached candidate does not count as source installation;
`NOT_REQUIRED_VERIFIED` is allowed only when the durable installation marker is false. Legacy pending
records with an existing candidate retain an unknown installation marker and require verified restore.

The project-root inode lock serializes every repair-owned context selection, publication, build,
behavior assessment, acceptance, and rollback. JVM admission and the root-inode lock consume one
monotonic persisted wait deadline rather than independent timeout windows. Each individual exchange
is atomic and the journal makes a
multi-file attempt crash-consistent. A general filesystem does not provide an atomic multi-file tree
swap: a non-cooperating external reader can observe a mixed revision between per-file renames. Such
readers must acquire the same graph lock if they require transaction-level visibility.

Canonical state, blobs, and compatibility projections use a separate descriptor-relative atomic
writer: it fsyncs an unnamed inode, links and fsyncs one exact recovery name, exchanges or installs
that name, validates both identities, and fsyncs the parent directory as the commit boundary.
Ordinary pre-commit exceptions roll the exchange back durably; ordinary failures after that boundary
cannot turn the committed write into an ambiguous API failure. A non-`Exception` throwable is treated
as process termination: cleanup is skipped, the live graph is poisoned, and callers must close and
reopen it so journal recovery selects the durable state. Before the directory fsync, a real storage
crash may replay either the complete old mapping or the complete new mapping; recovery supports both
outcomes. Unit fault injection proves namespace/restart handling in a live kernel, while power-loss
ordering still relies on Linux `renameat2` plus file-and-directory `fsync` semantics and is not a
substitute for faulted-block-device testing.

The full retained regression corpus (IDs, argv, and stdin bytes) and its canonical digest live in
the graph, not merely in `repair_history.json`. Corpus additions acquire the same cross-process graph
lock, merge by ID, reject conflicting bodies, sort deterministically, and persist before assessment.
Each attempt binds the exact corpus digest and complete ID set; a concurrently enlarged corpus makes
a previously constructed request fail and the caller must rebuild/assess against the merged snapshot.
Compatibility history is imported only as migration input and is thereafter an exact graph-derived
projection. This gives independent processes deterministic union-on-retry and restart semantics.

`reports/repair-revisions/graph.json` is the canonical deterministic revision graph. Accepted nodes
advance `headId`; rejected nodes remain attached to their attempted parent without advancing it.
Every node records changed modules and the complete transitive set of downstream modules that must
be invalidated. Source contents live under `reports/repair-revisions/blobs/` by SHA-256. Every
referenced blob is size- and digest-checked on open; transaction persistence accounts
already-validated retained blobs and verifies newly stored blobs instead of rescanning a
multi-gigabyte store on every state transition. The graph has no timestamps, and persisted free-form
evidence replaces the project-root path with `${PROJECT_ROOT}` so equivalent repairs remain
byte-identical across roots.

`repair_history.json`, `source_revisions.jsonl`, and source-manifest updates are derived compatibility
views of the canonical graph. They are reconciled on public entry, and an ordinary projection I/O
failure after durable `headId` persistence cannot turn a committed repair into an ambiguous API
failure. A process kill at any post-commit point is repaired on restart. Thus a crash after `headId`
persistence but before a view is written does not lose or invent canonical repair history. Behavior candidates are compiled and run
against all retained inputs before one-shot acceptance; iterative candidates that regress a case
which previously matched are rejected byte-for-byte.
Any ordinary exception after a candidate has been returned as an executed repair first performs an
idempotent rejection and byte-exact preimage restoration before the public API returns. The original
exception remains primary; rollback and close failures are attached as suppressed detail. This
includes validation strategies that throw after observing the installed candidate.

Generic revisions and compatibility history are byte-neutral: patch bodies are immutable defensive
copies and compatibility JSON stores canonical lowercase `replacementHex`, with its two-times
expansion charged before allocation. Strict UTF-8 is imposed only by the legacy text repair client
and the generated-C text profile. The OpenAI-compatible transport receives the mandatory invocation
budget, deadline, and cancellation token; its actual escaped UTF-8 request body is capped, success
responses are streamed to the smaller of the agent-output and persisted response limits, error
bodies have a small redacted cap, and deadline/cancellation closes and cancels the in-flight exchange.
There is no production overload through which a client can discard those invocation limits.

Compatibility projections are aggregate-accounted before any retained blob is decoded. In-memory
projection budgets have a hard 64 MiB ceiling. `source_revisions.jsonl` contains one record per
revision with one evidence value and a bounded `changes` array, rather than repeating evidence for
every changed file.

## Enforced default resource budget

| Resource | Default limit |
| --- | ---: |
| Indexed modules | 100,000 |
| Indexed entities | 2,000,000 |
| Dependency edges | 20,000,000 |
| Source inputs | 500,000 files / 128 MiB per file / 4 GiB total |
| Profile-specific index evidence | 512 MiB |
| Diagnostic text | 1,000,000 characters |
| Retained regression inputs | 10,000 cases / 100,000 total argv entries / 1 MiB payload |
| Complete agent request | 4 MiB |
| Successful repair response | 16 MiB (also capped by agent output limit) |
| One repair context | 64 modules / 256 files / 2 MiB |
| Strict staging workspace | 512 directories / 2 MiB total captured file data |
| One candidate patch | 32 files / 2 MiB |
| Candidate behavior output/time | 8 MiB stdout / 8 MiB stderr / 16 MiB aggregate / 5 s |
| Generated-C discovery | 1,000,000 entries / 100,000 directories / depth 128 |
| Repair state traversal | 1,000,000 directory entries |
| Graph lock admission | 10 s |
| Revision nodes | 10,000 |
| Serialized revision graph | 256 MiB |
| Content-addressed revision blobs | 4 GiB |
| Legacy repair history / revision compatibility log | 64 MiB each |

Callers may supply a smaller `RepairResourceBudget`. The exact budget is persisted in the graph and
must match on restart; changing it requires an explicit new graph rather than silently changing the
meaning of an existing repair history. Required seed context that exceeds a limit fails closed.
Dependency frontiers are deterministically truncated and the omitted module IDs are recorded as
`deferredModules`. Generated-C discovery charges each directory entry before adding it to the list
that will be sorted, so a single huge directory cannot be materialized past the discovery cap. Layout,
profile-configuration, and final-index canonical bytes are fed incrementally into capped digests rather
than accumulated in unbounded strings. Generated-C evidence checks top-level module/entity/type/cycle
counts and aggregate nested-array/reference counts before collection transforms. Diagnostic path
recovery additionally caps a line at 16,384 characters and the number of line-prefix probes at 4,096.
JVM-local and cross-process graph-lock acquisition share the persisted admission deadline, and blob
cleanup charges the state-directory entry limit before sorting or deleting any entry. Root and
candidate blob batches reserve their prospective distinct directory entries with one bounded listing
before publication, and loaded graph references are rejected if they exceed the same limit; this
prevents a live graph from creating state that its own next open cannot traverse without making
initialization quadratic in the number of source blobs. Before every pending journal transition, the
graph renders and validates the deterministic crash-recovered rejection it would need on restart,
including graph bytes, node/blob limits, and exact history/compatibility projection limits. Retained
corpus changes and final accept/reject states pass the same commit-readiness preflight before durable
state or source rollback, so no successful call can create a journal that its persisted budget cannot
clear.

The mechanism is program-agnostic. A large compiler recovery is a useful benchmark, but benchmark-
specific fixtures, compiler names, flags, commands, paths, or expected behavior do not belong in the
revision or transaction API. Real-toolchain benchmark evidence is external acceptance evidence for a
profile/strategy combination, not a prerequisite for the generic graph invariants above.

## ACP repair integration verification

`TraceGuidedRepairAcpIntegrationTest` runs the same compile repair, behavior repair, compile-breaking
candidate, and retained-case regression through both a deterministic fake client and a benign ACP v1
agent. The scripted agent uses the production contained process boundary and bounded captured
filesystem callbacks, verifies dependency-relevant context and exact retained stdin, and produces
receipt-bound edits. The tests reopen canonical state, compare all source preimages after rejection,
and inspect receipt digests, provider/version/session commitments, request limits, streamed events,
filesystem audits, changes, and acceptance assessments. Separate terminal cases cover no-change,
refusal, limits, and process crash without advancing the accepted head. Ordinary terminal and
validation exceptions reconcile their rejected history before returning when projection storage is
available; the canonical graph remains authoritative if projection persistence fails.

The public session facade preserves invocation bindings and publication mode in detached returned
iterations. A completed result with a verified unchanged workspace is distinct from an invalid edit.

Run the focused gate with:

```sh
DECOMP_REQUIRE_LIVE_ACP_CONTRACT=1 ./gradlew test \
  --tests decompengine.repair.TraceGuidedRepairTest \
  --tests decompengine.repair.TraceGuidedRepairAcpIntegrationTest \
  --tests decompengine.repair.SecureRepairSessionProjectionTest
```

The C compiler/behavior strategy in these fixtures remains explicitly test-only and non-release.
This gate does not supply the missing production C validation provider, replace independent-agent
interoperability evidence, or certify behavior-invalid intermediate revisions as accepted repairs.

The local profile-index fixture places Make and Ninja definitions beneath `config/build/`,
relocates model/plan evidence, and verifies pending graph recovery and unchanged permissions.
A separate authored inventory fixture checks ancestor entry/directory charging and path-depth
rejection. These are local index/recovery checks, not a qualification of production staging.
