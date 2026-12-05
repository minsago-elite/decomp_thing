# Built-in checkpoint continuation v1

The optional `BuiltinCheckpointConfiguration` adds checkpoint publication and `resumeReceipt`
to `BuiltinAgentHarness`. It requires journal configuration and a trusted tool session implementing
`checkpointSnapshot`. That callback hashes the actual stage through `BuiltinWorkspaceSnapshot`;
the initial snapshot must match the workflow's configured source identity. Sorted root/path/size/
content-hash manifests distinguish source contents, namespace and file identity without persisting
source text in the checkpoint store.

The loop checkpoints immediately before its first model request and between fully completed tool
batches. Checkpoint state schema 5 binds the configured provider and model to the identity exposed by
the actual provider instance, the logical stage digest (the stage's content lineage, not a temporary
directory or process identity), and the accepted-revision digest. Resume requires the caller to
supply the expected accepted-revision digest independently; it must match
both the checkpoint and the trusted journal identity. This is a continuation precondition, not proof
that a workflow accepted or published a revision. Checkpoint-enabled execution rejects providers
without an explicit stable identity. The record also binds the conversation and tool schemas,
source/context hashes, original journal identities, loop-limit fingerprint, usage, remaining
wall-clock allowance and absolute expiry, event sequence, prior state trace, used call IDs and
canonical-action repetition counts. A digest of
the original checkpoint state detects redaction: altered text remains evidence and cannot silently
become restored model context. When redaction or identifier aliasing changes the persisted state, the
CHECKPOINT record carries `"resumable": false`, no resume reference is published, and the live run
continues instead of suspending; restore still rejects such a record. Reopening also refuses any
committed prefix that does not satisfy the active redaction policy, so a journal written under weaker
rules cannot be extended. A resumed run reuses the validated restored context-entry digests for
evidence retrieval. Remaining turns/tools/tokens/output bytes are derived from the bound
request/loop limits and restored usage; they do not reset. Reported and estimated input/output
subtotals must reconcile exactly to the restored totals. Schema 3 is resumable: each committed
response's usage flag partitions its counts, and every historical checkpoint aggregate must
match the rebuilt totals. The committed prefix, deadline and remaining budgets are unchanged.
Schema 4 already records these usage subtotals. Both schemas 3 and 4 use unversioned
tool definitions and observations; resume checks their original state and context hashes,
matches their name, description and parameter schema against the live registered version-1
contracts, then binds each successful result to the original preceding tool call's ID and
version in memory. It validates the result shape and the migrated context byte budget before
restoring the stage or making a provider request. New checkpoints use schema 5. No historical
journal bytes are rewritten. Schemas 1 and 2 remain refused.

After forcing a checkpoint record, the loop publishes an immutable commitment in a separate private
workflow directory outside tool authority. The commitment contains only version, record count,
byte count and head hash. Publication uses a fresh 0600 file and forces the file and directory.
There is no overwrite or automatic repair path. The reference's count/hash identifies that exact
commitment; the journal's exact length and head reject an earlier reference once execution advances.

The trusted checkpoint policy may return SUSPEND. This closes the tool session, preserves the journal
at the checkpoint and returns a shared CANCELLED result with a session reference. Built-in receipt
evidence distinguishes `SUSPENDED` and carries a typed checkpoint reference. It does not report a
completed model turn or an accepted source revision. Cleanup failure invalidates suspension and
records failure when storage remains available.

On explicit `resumeReceipt`, the loop:

1. Reads the private commitment and validates the complete journal against the expected immutable
   request and workflow identities. The journal must end at that exact checkpoint.
2. Acquires exclusive append authority and rechecks all inspected bytes under the retained lock.
   An active writer or intervening append is rejected; no source/model work is replayed. A
   JVM-wide lease per journal path is taken before any channel on the journal opens. A same-JVM
   contender is refused without opening one, because closing its channel would also drop the
   holder's process-owned POSIX lock. Every exit path, including an `Error` from tool-session
   teardown, closes the journal and releases its lease. The lease is keyed by path: workflow
   maintenance must keep the journal file and its parent at a fixed path until every holder closes.
   Live relocation is unsupported; binding the lease to the opened file's identity is future work.
3. Validates the checkpoint state digest, schema, limit fingerprint, correlated history and counters.
   Both remaining duration and absolute expiry constrain the original deadline, including downtime.
4. Opens the workflow-supplied stage and compares its actual source hash and registered tools with
   the checkpoint. Changed source or schemas stop before the provider runs.
5. Appends RESUME before making another request and continues from the saved conversation. Completed
   tool calls remain in history, and their IDs/repetition counts retain their original charges.

A failed precondition before RESUME closes the inspection handle without consuming the valid
checkpoint. The workflow can correct a source/schema/configuration mismatch and try again. Once
RESUME or any later record is persisted, the earlier reference cannot authorize another continuation.

A model/tool/validation intent after a checkpoint makes that earlier commitment unusable. There is
no fallback that truncates later records or replays indeterminate effects. A caught fatal unwind
releases the journal descriptor while preserving its exact crash prefix. If it happened immediately
after durable checkpoint publication, the workflow can recover using that separate commitment.
If it happened during an effect, that commitment fails the exact-tail check.

This is a continuation API for a workflow that can reopen verified staged bytes. It does not recover
missing source files from hashes, reconstruct redacted inputs, restore an absent process sandbox,
or reconcile an uncertain publication. Factory selection, archived source rehydration,
accepted/rejected revision events and archive verification remain required under #75 and C1/C2.
Private directory ancestors must be protected by the workflow, as for the journal boundary.
Clock fields are operational values; full live checkpoints are not claimed byte-identical across runs.

Ten tests cover a fresh invocation continuing a persisted stage without replaying its edit, consumed
references, source/schema/request/limit mismatches, turn/tool/token/repetition/call-ID conservation,
redacted context rejection, torn journal/extra intent/modified commitment rejection, recovery after
checkpoint publication interruption, canonical bounded snapshots, storage admission, expiry and
initial source identity. Local v5 selection reports 91 total, 85 passed, six live-terminal skips,
zero failures/errors. The hosted v5 result must be qualified separately.

```sh
./gradlew --offline test --tests 'decompengine.builtin.*' --tests 'decompengine.agent.*' --console=plain
```

The subsequent [captured-repair integration](builtin-captured-recovery-v1.md) now rehydrates supplied
candidate bytes through the shared bounded callbacks while preserving the original accepted base.
Checkpoint state schema 5 binds the trusted tool session's additional authority digest, including
captured repair quotas and effective sink paths. Schema-1 and schema-2 checkpoint states are rejected;
they do not bind the provider instance identity and independent accepted-revision precondition.
Schema-3 states reconstruct usage subtotals from their committed response history; schema-3 and schema-4 states then recover versioned tool result identities.
Durable archived source retrieval and workflow acceptance remain separate requirements.
