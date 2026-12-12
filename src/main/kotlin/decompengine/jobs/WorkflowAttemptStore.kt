package decompengine.jobs

import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.util.Collections
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.withLock
import kotlin.concurrent.write

enum class WorkflowKind(val wireName: String) { EXPLORE("explore"), RECONSTRUCT("reconstruct"), BUILD("build"), VALIDATE("validate"), REPAIR("repair") }
enum class WorkflowRunState(val wireName: String) {
    QUEUED("queued"), RUNNING("running"), CANCELLING("cancelling"), COMPLETED("completed"), FAILED("failed"), CANCELLED("cancelled"), INTERRUPTED("interrupted");
    val terminal: Boolean get() = this in setOf(COMPLETED, FAILED, CANCELLED, INTERRUPTED)
}
/**
 * Stop outcomes stay distinct: LIMIT_EXHAUSTED is a budget (tool calls, output, tokens), TIMED_OUT a
 * wall-clock or idle deadline, CANCELLED a recorded user request, FAILED a workflow-reported failure,
 * INFRASTRUCTURE_FAILED an adapter that could not report any outcome and PROCESS_INTERRUPTED a stopped service.
 */
enum class WorkflowTerminalReason { COMPLETED, NO_CHANGES, REFUSED, CANCELLED, LIMIT_EXHAUSTED, TIMED_OUT, FAILED, INFRASTRUCTURE_FAILED, PROCESS_INTERRUPTED }

/** Exact public launch option selected at admission; null on older attempts means unrecorded. */
data class WorkflowLaunchSelection(val capabilityId: String, val mode: String) {
    init {
        require(capabilityId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) { "invalid workflow capability identity" }
        require(mode in MODES) { "invalid workflow launch mode" }
    }

    internal fun encode() = buildJsonObject {
        put("capabilityId", capabilityId); put("mode", mode)
    }

    companion object {
        private val MODES = setOf("tools", "agent", "evidence-only")
        internal fun decode(value: JsonObject): WorkflowLaunchSelection {
            value.keysExactly("capabilityId", "mode")
            return WorkflowLaunchSelection(value.string("capabilityId"), value.string("mode"))
        }
    }
}

data class WorkflowExecutionLimits(val wallClockMs: ULong, val idleMs: ULong, val maxOutputBytes: ULong, val maxToolCalls: ULong) {
    init { require(wallClockMs > 0uL && idleMs > 0uL && idleMs <= wallClockMs && maxOutputBytes > 0uL) { "invalid workflow execution limits" } }
}
data class WorkflowUsage(val inputTokens: ULong? = null, val outputTokens: ULong? = null, val cachedInputTokens: ULong? = null, val toolCalls: ULong? = null, val wallClockMs: ULong? = null)
data class WorkflowCandidate(val revisionId: String, val sourceSha256: String) {
    init { requireId(revisionId); requireSha(sourceSha256) }
}

/** A reference attested by a trusted publication adapter; this store does not validate source or infer acceptance. */
data class WorkflowAcceptanceReference(
    val jobId: String, val runId: String, val revisionId: String, val sourceSha256: String,
    val graphNodeId: String, val artifactId: String, val artifactSha256: String,
) {
    init { requireJobId(jobId); listOf(runId, revisionId, graphNodeId, artifactId).forEach(::requireId); requireSha(sourceSha256); requireSha(artifactSha256) }
}

data class NewWorkflowAttempt(
    val workflow: WorkflowKind, val limits: WorkflowExecutionLimits,
    val inputRevisionId: String? = null, val harnessCapabilityId: String? = null, val previousRunId: String? = null,
    val recovery: WorkflowAttemptRecovery? = null, val launchSelection: WorkflowLaunchSelection? = null,
) {
    init {
        listOfNotNull(inputRevisionId, harnessCapabilityId, previousRunId).forEach(::requireId)
        require(recovery == null || previousRunId != null) { "a recovery attempt requires its predecessor" }
    }
}

/** Owner state for a graph result returned directly by the executing repair workflow. */
@ConsistentCopyVisibility
data class WorkflowRepairBinding private constructor(
    val jobId: String, val runId: String, val nonce: String, val graphRunId: String,
    val graphSha256: String, val graphNodeId: String, val sourceSha256: String,
    val invocationId: String, val receiptSha256: String, val profileSha256: String,
    val indexSha256: String, val corpusSha256: String,
) {
    init {
        requireJobId(jobId)
        listOf(runId, nonce).forEach(::requireId)
        require(graphRunId.matches(Regex("run_[0-9]{8}")))
        require(graphNodeId.matches(Regex("(?:root_[0-9a-f]{24}|revision_[0-9]{8}_[0-9a-f]{16})")))
        require(invocationId.matches(Regex("validation_[0-9a-f]{32}")))
        listOf(graphSha256, sourceSha256, receiptSha256, profileSha256, indexSha256, corpusSha256).forEach(::requireSha)
    }

    internal fun encode() = buildJsonObject {
        put("schemaVersion", 1)
        put("jobId", jobId)
        put("runId", runId)
        put("nonce", nonce)
        put("graphRunId", graphRunId)
        put("graphSha256", graphSha256)
        put("graphNodeId", graphNodeId)
        put("sourceSha256", sourceSha256)
        put("invocationId", invocationId)
        put("receiptSha256", receiptSha256)
        put("profileSha256", profileSha256)
        put("indexSha256", indexSha256)
        put("corpusSha256", corpusSha256)
    }

    companion object {
        internal fun from(attempt: WorkflowAttempt, publication: decompengine.repair.RepairPublicationCommitment): WorkflowRepairBinding? {
            val nonce = attempt.repairPublicationNonce ?: return null
            require(attempt.workflow == WorkflowKind.REPAIR && attempt.state == WorkflowRunState.RUNNING)
            require(publication.owner == decompengine.repair.RepairPublicationOwner(attempt.jobId, attempt.runId, nonce)) {
                "repair graph result belongs to a different dispatch"
            }
            val invocation = publication.invocation
            return WorkflowRepairBinding(attempt.jobId, attempt.runId, nonce, invocation.runId, publication.graphSha256,
                invocation.candidateRevisionId, invocation.sourceRevisionSha256, invocation.id, publication.receiptSha256,
                invocation.profileSha256, invocation.indexSha256, invocation.regressionCorpusSha256)
        }

        internal fun decode(a: JsonObject): WorkflowRepairBinding {
            a.keysExactly("schemaVersion", "jobId", "runId", "nonce", "graphRunId", "graphSha256", "graphNodeId",
                "sourceSha256", "invocationId", "receiptSha256", "profileSha256", "indexSha256", "corpusSha256")
            require(a.number("schemaVersion").content == "1")
            return WorkflowRepairBinding(a.string("jobId"), a.string("runId"), a.string("nonce"), a.string("graphRunId"),
                a.string("graphSha256"), a.string("graphNodeId"), a.string("sourceSha256"), a.string("invocationId"),
                a.string("receiptSha256"), a.string("profileSha256"), a.string("indexSha256"), a.string("corpusSha256"))
        }
    }
}

data class WorkflowAttempt(
    val runId: String, val jobId: String, val workflow: WorkflowKind, val state: WorkflowRunState, val version: String,
    val createdAt: Instant, val startedAt: Instant?, val endedAt: Instant?, val previousRunId: String?,
    val inputRevisionId: String?, val harnessCapabilityId: String?, val limits: WorkflowExecutionLimits,
    val terminalReason: WorkflowTerminalReason?, val usage: WorkflowUsage?, val candidate: WorkflowCandidate?,
    val acceptedRevision: WorkflowAcceptanceReference?,
    val progressRetentionPinned: Boolean = false,
    internal val startReceipt: WorkflowStartReceipt? = null,
    val recovery: WorkflowAttemptRecovery? = null,
    /** Durable pre-decision outcome data used only if a repair tree commit needs startup recovery. */
    internal val repairPublicationReceipt: WorkflowRepairPublicationReceipt? = null,
    internal val repairPublicationNonce: String? = null,
    internal val repairBinding: WorkflowRepairBinding? = null,
    val launchSelection: WorkflowLaunchSelection? = null,
    /** The exact repair-graph run whose committed outcome this attempt records; never inferred from time. */
    internal val repairGraphRunId: String? = null,
) {
    val publicationPending: Boolean get() = state == WorkflowRunState.COMPLETED && candidate != null && acceptedRevision == null
}

data class WorkflowRepairPublicationReceipt(
    val candidate: WorkflowCandidate,
    val state: WorkflowRunState,
    val reason: WorkflowTerminalReason,
    val usage: WorkflowUsage,
    val preparedAt: Instant,
    val binding: WorkflowRepairBinding? = null,
    /** The exact repair-graph run validated before the decision; null only for a tree without a repair graph. */
    val graphRunId: String? = null,
)

/** One retained run root of an admitted job, as observed by the startup scan. */
internal data class WorkflowStartupRunRecord(
    val runId: String, val workflow: WorkflowKind, val disposition: WorkflowRecoveryDisposition,
    val repairPublicationReceipt: Boolean,
)

/**
 * The bounded run inventory startup carries forward from its single admitted metadata scan, so later startup
 * phases need not read a clean job's records again. Every field already reflects the planned interruption of
 * unfinished attempts. Its size is bounded by the scan's own aggregate read allowance.
 */
internal data class WorkflowStartupJobInventory(
    val jobId: String, val runs: List<WorkflowStartupRunRecord>,
    /** The latest attempt's workflow and harness when it is a completed candidate awaiting acceptance. */
    val pendingPublication: Pair<WorkflowKind, String?>?,
)

/**
 * How a restarted server must treat an attempt, derived only from durable state. Startup recovery
 * turns unfinished attempts into interrupted ones; the start time distinguishes queued work that
 * never executed from interrupted active work. Neither is ever resumed or re-executed implicitly.
 */
enum class WorkflowRecoveryDisposition {
    /** Still queued, running or cancelling (an owning live server, before any restart). */
    UNFINISHED,
    /** Interrupted before it started: no binary or model execution happened for it. */
    QUEUED_NOT_STARTED,
    /** Interrupted after it started; its partial evidence is retained, never resumed automatically. */
    INTERRUPTED_ACTIVE,
    /** Completed with a candidate that has no recorded acceptance. */
    COMPLETED_UNPUBLISHED,
    /** Bound to a validated accepted revision; immutable and never published twice. */
    ACCEPTED,
    /** Any other terminal outcome. */
    TERMINAL,
}

val WorkflowAttempt.recoveryDisposition: WorkflowRecoveryDisposition get() = when {
    !state.terminal -> WorkflowRecoveryDisposition.UNFINISHED
    acceptedRevision != null -> WorkflowRecoveryDisposition.ACCEPTED
    publicationPending -> WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED
    state == WorkflowRunState.INTERRUPTED && startedAt == null -> WorkflowRecoveryDisposition.QUEUED_NOT_STARTED
    state == WorkflowRunState.INTERRUPTED -> WorkflowRecoveryDisposition.INTERRUPTED_ACTIVE
    else -> WorkflowRecoveryDisposition.TERMINAL
}

sealed interface WorkflowTransition {
    data object Start : WorkflowTransition
    data object RequestCancellation : WorkflowTransition
    data class Finish(val state: WorkflowRunState, val reason: WorkflowTerminalReason, val candidate: WorkflowCandidate? = null, val usage: WorkflowUsage? = null, val repairBinding: WorkflowRepairBinding? = null) : WorkflowTransition
}

data class LegacyWorkflowObservation(val originalJobSha256: String, val status: String, val recoveredInterrupted: Boolean)
data class LegacyJobRecord(val jobId: String, val displayFilename: String, val createdAt: Instant, val updatedAt: Instant, val status: String, val sizeBytes: Long)
data class WorkflowJobSnapshot(
    val jobId: String, val version: String, val legacy: LegacyWorkflowObservation, val attempts: List<WorkflowAttempt>,
    val acceptedRevision: WorkflowAcceptanceReference?,
    val pinAudit: WorkflowPinAudit = WorkflowPinAudit.EMPTY,
    val cancellationReceipts: WorkflowCancellationReceipts = WorkflowCancellationReceipts.EMPTY,
) {
    val latestRun: WorkflowAttempt? get() = attempts.lastOrNull()
}
data class WorkflowStoreDiagnostic(val code: String, val message: String)
sealed interface WorkflowJobInspection {
    val jobId: String
    data class Available(val legacyJob: LegacyJobRecord, val snapshot: WorkflowJobSnapshot, val diagnostics: List<WorkflowStoreDiagnostic>) : WorkflowJobInspection {
        override val jobId: String get() = snapshot.jobId
    }
    data class Unavailable(override val jobId: String, val diagnostic: WorkflowStoreDiagnostic) : WorkflowJobInspection
}
data class WorkflowMutation(val snapshot: WorkflowJobSnapshot, val attempt: WorkflowAttempt)
/** Current attempt is for owned-task coordination; receipt describes the original request response. */
internal data class WorkflowPinRequestResult(val attempt: WorkflowAttempt, val receipt: WorkflowPinAuditEntry, val replayed: Boolean)
class WorkflowStoreException(val code: String, message: String, val outcomeUnknown: Boolean = false, cause: Throwable? = null) : RuntimeException(message, cause)

internal enum class WorkflowStoreFaultPoint { AFTER_TEMP_WRITE, AFTER_TEMP_FSYNC, BEFORE_RENAME, AFTER_RENAME, AFTER_DIRECTORY_FSYNC }
internal fun interface WorkflowStoreFaultInjector { fun hit(point: WorkflowStoreFaultPoint) }

/**
 * Owns the storage root for its entire lifetime: a second server cannot recover a live server's work.
 * Original job.json bytes remain migration input and are never rewritten here. All execution,
 * scheduling, artifact registration and authoritative acceptance checks remain outside this store.
 * The configured root and reserved state/lock filenames are application-owned, not upload paths.
 */
class WorkflowAttemptStore private constructor(
    private val root: Path, private val ownerChannel: FileChannel, private val ownerLock: FileLock,
    private val clock: Clock, private val faultInjector: WorkflowStoreFaultInjector, private val ownerToken: Any,
    private val newId: (String) -> String,
) : AutoCloseable {
    private val lifetime = ReentrantReadWriteLock(true)
    private val stripes = Array(64) { ReentrantLock() }
    // Guarded by the matching stripe (or the exclusive lifetime lock during startup).
    // Identity tokens are bounded and cannot wrap back to an earlier observation.
    private val listingEpochs = Array<Any>(stripes.size) { Any() }
    private val poisoned = AtomicBoolean()
    private var closed = false

    fun inspect(jobId: String): WorkflowJobInspection = withJob(jobId, readOnly = true) { directory -> inspectLocked(jobId, directory) }

    /** Startup-only reread charged to the same aggregate evidence budget as recovery mutations. */
    internal fun inspectForStartupRecovery(jobId: String, budget: WorkflowStartupRecoveryBudget): WorkflowJobInspection =
        withJob(jobId, readOnly = true) { directory ->
            try {
                inspectRecord(jobId, directory) { path, maximum ->
                    budget.read(root, "$jobId/${path.fileName}", maximum)
                }
            } catch (failure: WorkflowStoreException) {
                WorkflowJobInspection.Unavailable(jobId, WorkflowStoreDiagnostic(failure.code,
                    failure.message ?: "The job record is unavailable."))
            }
        }

    /** Optimistic display-only read: neither lifetime nor stripe locks span physical listing I/O.
     * Validate after presentation too, so a command crossing either metadata read refuses the row.
     * Close/recovery/publication failures are rechecked before returning captured data; listing
     * callbacks must only capture bounded metadata/presentation, never mutate or publish it.
     */
    internal fun <T> inspectForListing(jobId: String, read: (String, Int) -> ByteArray,
        onEpochRefusal: () -> Unit = {}, present: (WorkflowJobInspection.Available) -> T): T {
        val epoch = listingEpoch(jobId)
        val directory = root.resolve(jobId)
        if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) fail("JOB_NOT_FOUND", "The job storage directory is missing or invalid.")
        val result = present(inspectRecord(jobId, directory) { path, maximum -> read("$jobId/${path.fileName}", maximum) })
        if (epoch !== listingEpoch(jobId)) {
            try { onEpochRefusal() } catch (_: Exception) { }
            fail("JOB_RECORD_UNAVAILABLE", "The job changed during listing capture; refresh its state.")
        }
        return result
    }

    /** Only in-memory checks under these locks: even directory probes belong outside them. */
    private fun listingEpoch(jobId: String): Any = lifetime.read {
        ensureOpen()
        requireJobId(jobId)
        val stripe = (jobId.hashCode() and Int.MAX_VALUE) % stripes.size
        stripes[stripe].withLock { ensureOpen(); listingEpochs[stripe] }
    }

    /** Caller holds the matching stripe through withJob. */
    private fun invalidateListingEpoch(jobId: String) {
        val stripe = (jobId.hashCode() and Int.MAX_VALUE) % stripes.size
        listingEpochs[stripe] = Any()
    }

    /** Read-side transaction: callers may read bounded local evidence, never wait on network delivery.
     * Lifecycle publication and close cannot interleave until the callback has returned.
     */
    internal fun <T> withAttemptSnapshot(jobId: String, runId: String, read: (WorkflowAttempt) -> T): T = withJob(jobId, readOnly = true) { directory ->
        val attempt = available(jobId, directory).snapshot.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
        read(attempt)
    }

    /** Explicit maintenance only: durable progress pins are enforced here. Callers additionally
     * supply protection from active read leases or broader retention policy.
     * No HTTP read or automatic sweep invokes this operation yet.
     */
    internal fun expireProgressJournal(jobId: String, runId: String, protectedFromRetention: Boolean,
        retention: java.time.Duration = AgentProgressJournalRetention.DEFAULT_TERMINAL_RETENTION,
        fault: (ProgressRetentionFaultPoint) -> Unit = {}): ProgressRetentionResult {
        var filesystemPhase = false
        return withJob(jobId, invalidateOnSuccess = { filesystemPhase }) { directory ->
            val attempt = available(jobId, directory).snapshot.attempts.singleOrNull { it.runId == runId }
                ?: fail("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
            if (protectedFromRetention || attempt.progressRetentionPinned) ProgressRetentionResult.RETAINED else try {
                AgentProgressJournalMaintenance.expire(root, attempt, clock.instant(), retention, fault,
                    beforeFilesystem = { filesystemPhase = true })
            } catch (failure: Exception) {
                throw WorkflowStoreException("PROGRESS_RETENTION_FAILED",
                    "Progress retention did not finish. Preserve the journal and pending retention file, then retry maintenance with storage ownership.",
                    outcomeUnknown = true, cause = failure)
            }
        }
    }

    /** Retention policy is durable and versioned, separate from workflow execution/acceptance. */
    internal fun setProgressRetentionPinned(jobId: String, runId: String, expectedRunVersion: String,
        pinned: Boolean, actor: WorkflowPinActor = WorkflowPinActor.INTERNAL): WorkflowMutation = withJob(jobId) { directory ->
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
        checkVersion(old.version, expectedRunVersion)
        if (old.progressRetentionPinned == pinned) WorkflowMutation(current, old) else {
            val attempt = old.copy(version = newId("version"), progressRetentionPinned = pinned)
            val updated = replace(current, attempt).copy(pinAudit = current.pinAudit.append(clock.instant(), actor, old, attempt))
            persist(directory, updated)
            WorkflowMutation(updated, attempt)
        }
    }

    /** HTTP-request preparation: scope keys to actor and selected pin resource. Replay precedes CAS. */
    internal fun requestProgressRetentionPinned(jobId: String, runId: String, expectedRunVersion: String,
        pinned: Boolean, actor: WorkflowPinActor, requestKey: String): WorkflowPinRequestResult = withJob(jobId) { directory ->
        if (actor.kind != "browser_session") fail("INVALID_PIN_ACTOR", "A pin request requires a browser session actor.")
        if (!requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}"))) fail("INVALID_IDEMPOTENCY_KEY", "The pin request key is invalid.")
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
        val keyDigest = sha256("decomp-pin-request-v1\u0000$jobId\u0000$runId\u0000${actor.sessionDigest}\u0000$requestKey".toByteArray(Charsets.US_ASCII))
        val recorded = current.pinAudit.entries.singleOrNull { it.actor == actor && it.runId == runId && it.requestKeyDigest == keyDigest }
        if (recorded != null) {
            if (recorded.previousVersion != expectedRunVersion || recorded.pinned != pinned) {
                fail("IDEMPOTENCY_CONFLICT", "The pin request key was already used for different intent.")
            }
            WorkflowPinRequestResult(old, recorded, replayed = true)
        } else {
            checkVersion(old.version, expectedRunVersion)
            val attempt = if (old.progressRetentionPinned == pinned) old else old.copy(version = newId("version"), progressRetentionPinned = pinned)
            val audit = current.pinAudit.append(clock.instant(), actor, old, attempt, keyDigest)
            persist(directory, replace(current, attempt).copy(pinAudit = audit))
            WorkflowPinRequestResult(attempt, audit.entries.last(), replayed = false)
        }
    }

    internal fun requestCancellation(jobId: String, runId: String, expectedRunVersion: String,
        actor: WorkflowCancellationActor, requestKey: String): WorkflowCancellationRequestResult = withJob(jobId) { directory ->
        if (!requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}"))) fail("INVALID_IDEMPOTENCY_KEY", "The cancellation request key is invalid.")
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
        val digest = cancellationDigest("decomp-cancel-request-v1\u0000$jobId\u0000$runId\u0000${actor.digest}\u0000$requestKey")
        val recorded = current.cancellationReceipts.entries.singleOrNull {
            it.actorDigest == actor.digest && it.runId == runId && it.requestKeyDigest == digest
        }
        if (recorded != null) {
            if (recorded.expectedVersion != expectedRunVersion) fail("IDEMPOTENCY_CONFLICT", "The cancellation key was used for different intent.")
            WorkflowCancellationRequestResult(old, recorded, true)
        } else {
            checkVersion(old.version, expectedRunVersion)
            val attempt = if (old.state in setOf(WorkflowRunState.QUEUED, WorkflowRunState.RUNNING))
                old.copy(state = WorkflowRunState.CANCELLING, version = newId("version")) else old
            val receipt = WorkflowCancellationReceipt(actor.digest, digest, runId, expectedRunVersion, attempt.version, attempt.state, clock.instant())
            val receipts = current.cancellationReceipts.append(receipt)
            persist(directory, replace(current, attempt).copy(cancellationReceipts = receipts))
            WorkflowCancellationRequestResult(attempt, receipt, false)
        }
    }

    fun create(jobId: String, expectedJobVersion: String, request: NewWorkflowAttempt): WorkflowMutation = withJob(jobId) { directory ->
        val current = available(jobId, directory).snapshot
        createLocked(directory, current, expectedJobVersion, request)
    }

    /** Read-only replay lookup for a future authenticated service admission, before queue/CAS checks. */
    internal fun replayStart(jobId: String, request: NewWorkflowAttempt, requestKey: String,
        expectedRequestVersion: String): WorkflowStartResult? = withJob(jobId, readOnly = true) { directory ->
        val key = workflowStartKeyDigest(jobId, requestKey)
        val intent = workflowStartIntentSha256(expectedRequestVersion, request)
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        replayStartLocked(current, key, intent)
    }

    /** Read-only recovery replay lookup; it precedes predecessor, capability and CAS checks. */
    internal fun replayRecovery(jobId: String, previousRunId: String, expectedRunVersion: String, mode: WorkflowRecoveryMode,
        inputRevisionId: String?, requestKey: String): WorkflowStartResult? = withJob(jobId, readOnly = true) { directory ->
        val key = workflowStartKeyDigest(jobId, requestKey)
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        // A retained key owns replay precedence, even if its predecessor or registration has since changed.
        val intent = workflowRecoveryIntentSha256(expectedRunVersion, previousRunId, mode, inputRevisionId)
        replayStartLocked(current, key, intent)
    }

    /** The attempt and its receipt share the existing single atomic durable publication. */
    internal fun createIdempotent(jobId: String, expectedJobVersion: String, request: NewWorkflowAttempt,
        requestKey: String, expectedRequestVersion: String = expectedJobVersion): WorkflowStartResult = withJob(jobId) { directory ->
        val key = workflowStartKeyDigest(jobId, requestKey)
        val intent = workflowStartIntentSha256(expectedRequestVersion, request)
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        replayStartLocked(current, key, intent) ?: run {
            val created = createLocked(directory, current, expectedJobVersion, request,
                { runId -> WorkflowStartReceipt(runId, key, expectedRequestVersion, intent, request.launchSelection) })
            WorkflowStartResult(created.snapshot, created.attempt, replayed = false)
        }
    }

    private fun replayStartLocked(current: WorkflowJobSnapshot, key: String, intent: String): WorkflowStartResult? {
        val selected = current.attempts.singleOrNull { it.startReceipt?.requestKeyDigest == key } ?: return null
        if (selected.startReceipt!!.intentSha256 != intent) {
            fail("IDEMPOTENCY_CONFLICT", "The workflow start request key was already used for different intent.")
        }
        return WorkflowStartResult(current, selected, replayed = true)
    }

    private fun createLocked(directory: Path, current: WorkflowJobSnapshot, expectedJobVersion: String,
        request: NewWorkflowAttempt, receipt: ((String) -> WorkflowStartReceipt)? = null): WorkflowMutation {
        checkVersion(current.version, expectedJobVersion)
        requireRecovered(current, directory)
        if (current.attempts.any { !it.state.terminal }) fail("ACTIVE_RUN", "This job already has an active workflow attempt.")
        if (current.attempts.size >= MAX_ATTEMPTS) fail("STORE_LIMIT", "This job reached its retained workflow attempt limit.")
        request.previousRunId?.let { previous ->
            if (current.attempts.none { it.runId == previous && it.state.terminal }) fail("INVALID_PREVIOUS_RUN", "The previous attempt must be a terminal attempt of this job.")
        }
        if (request.recovery != null) {
            // Recovery links exactly one successor to the latest unsuccessful attempt, under the same lock as publication.
            val latest = current.latestRun
            if (receipt == null || latest == null || latest.runId != request.previousRunId || latest.state == WorkflowRunState.COMPLETED) {
                fail("INVALID_PREVIOUS_RUN", "Recovery requires the latest unsuccessful attempt of this job and a keyed command.")
            }
        }
        val initial = WorkflowAttempt(newId("run"), current.jobId, request.workflow, WorkflowRunState.QUEUED, newId("version"),
            clock.instant(), null, null, request.previousRunId, request.inputRevisionId, request.harnessCapabilityId,
            request.limits, null, null, null, null, recovery = request.recovery,
            repairPublicationNonce = if (request.workflow == WorkflowKind.REPAIR) newId("publication") else null,
            launchSelection = request.launchSelection)
        val attempt = if (receipt == null) initial else initial.copy(startReceipt = receipt(initial.runId))
        val updated = current.copy(version = newId("version"), attempts = immutable(current.attempts + attempt))
        persist(directory, updated)
        return WorkflowMutation(updated, attempt)
    }

    fun transition(jobId: String, runId: String, expectedRunVersion: String, transition: WorkflowTransition): WorkflowMutation = withJob(jobId) { directory ->
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId } ?: fail("RUN_NOT_FOUND", "The requested workflow attempt does not belong to this job.")
        checkVersion(old.version, expectedRunVersion)
        if (old.state.terminal) fail("INVALID_TRANSITION", "A terminal attempt is immutable; start a new attempt for a retry.")
        val now = maxOf(clock.instant(), old.startedAt ?: old.createdAt)
        val updatedAttempt = when (transition) {
            WorkflowTransition.Start -> {
                if (old.state != WorkflowRunState.QUEUED) fail("INVALID_TRANSITION", "Only a queued attempt can start.")
                old.copy(state = WorkflowRunState.RUNNING, startedAt = now)
            }
            WorkflowTransition.RequestCancellation -> {
                if (old.state !in setOf(WorkflowRunState.QUEUED, WorkflowRunState.RUNNING)) fail("INVALID_TRANSITION", "Cancellation is already pending.")
                old.copy(state = WorkflowRunState.CANCELLING)
            }
            is WorkflowTransition.Finish -> {
                validateTerminal(transition.state, transition.reason)
                if (old.startedAt == null && transition.state == WorkflowRunState.COMPLETED) {
                    fail("INVALID_TRANSITION", "An unstarted attempt cannot report completed execution.")
                }
                if (old.startedAt == null && transition.candidate != null) fail("INVALID_TRANSITION", "An unstarted attempt cannot publish candidate output.")
                old.copy(state = transition.state, endedAt = now, terminalReason = transition.reason, candidate = transition.candidate, usage = transition.usage,
                    repairBinding = transition.repairBinding, repairPublicationReceipt = null)
            }
        }.copy(version = newId("version"))
        val updated = replace(current, updatedAttempt)
        persist(directory, updated)
        WorkflowMutation(updated, updatedAttempt)
    }

    /**
     * Persist the exact repair outcome before the publication journal can make its decision.
     * If the process dies after the tree swap, startup can reconcile the same candidate, terminal
     * classification, completion time, and measured usage without inventing recovery-time values.
     */
    internal fun prepareRepairPublication(
        jobId: String,
        runId: String,
        candidate: WorkflowCandidate,
        state: WorkflowRunState,
        reason: WorkflowTerminalReason,
        usage: WorkflowUsage,
        binding: WorkflowRepairBinding? = null,
        graphRunId: String? = binding?.graphRunId,
    ): WorkflowMutation = withJob(jobId) { directory ->
        require(binding == null || graphRunId == binding.graphRunId) { "a bound repair receipt must name its bound graph run" }
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The repair publication attempt is unavailable.")
        if (current.latestRun?.runId != runId || old.workflow != WorkflowKind.REPAIR || old.startedAt == null ||
            old.state !in setOf(WorkflowRunState.RUNNING, WorkflowRunState.CANCELLING) || old.acceptedRevision != null) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "Only the active repair attempt can prepare a publication receipt.")
        }
        validateTerminal(state, reason)
        val existing = old.repairPublicationReceipt
        val receipt = existing ?: WorkflowRepairPublicationReceipt(candidate, state, reason, usage,
            maxOf(clock.instant(), old.startedAt), binding, graphRunId)
        if (existing != null && (existing.candidate != candidate || existing.state != state ||
                existing.reason != reason || existing.usage != usage || existing.binding != binding ||
                existing.graphRunId != graphRunId)) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "The repair publication receipt cannot be replaced.")
        }
        if (existing != null) return@withJob WorkflowMutation(current, old)
        val prepared = old.copy(version = newId("version"), repairPublicationReceipt = receipt)
        val updated = replace(current, prepared)
        persist(directory, updated)
        WorkflowMutation(updated, prepared)
    }

    /** Clear a pre-decision receipt only after startup has recovered/aborted its run journal. */
    internal fun clearAbortedRepairPublicationReceipt(jobId: String, runId: String,
        startup: WorkflowStartupRecoveryBudget? = null): WorkflowMutation = withJob(jobId) { directory ->
        startup?.checkpoint()
        val current = if (startup == null) available(jobId, directory).snapshot else
            inspectRecord(jobId, directory) { path, maximum -> startup.read(root, root.relativize(path).toString(), maximum) }.snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The repair publication attempt is unavailable.")
        if (old.repairPublicationReceipt == null) return@withJob WorkflowMutation(current, old)
        if (old.workflow != WorkflowKind.REPAIR || old.state != WorkflowRunState.INTERRUPTED ||
            old.terminalReason != WorkflowTerminalReason.PROCESS_INTERRUPTED) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "Only an aborted interrupted repair receipt can be discarded.")
        }
        val cleared = old.copy(version = newId("version"), repairPublicationReceipt = null)
        val updated = replace(current, cleared)
        if (startup == null) persist(directory, updated) else {
            val replacement = encodeSnapshot(updated)
            startup.retain(replacement.size.toLong())
            persistPrepared(directory, replacement, startup::checkpoint)
        }
        WorkflowMutation(updated, cleared)
    }

    /**
     * A reconstruction publication journal is the commit authority for this narrow recovery.
     * Called only while reopening that run's leased reports root, after the publisher verified the
     * decided generation and before it removes the journal. It repairs the crash window between
     * filesystem commit and workflow-attempt completion; it never accepts arbitrary interrupted
     * executions or changes an already-recorded different candidate.
     */
    internal fun reconcileCommittedReconstruction(
        jobId: String,
        runId: String,
        candidate: WorkflowCandidate,
        startup: WorkflowStartupRecoveryBudget? = null,
    ): WorkflowMutation = withJob(jobId) { directory ->
        startup?.checkpoint()
        val current = if (startup == null) available(jobId, directory).snapshot else
            inspectRecord(jobId, directory) { path, maximum -> startup.read(root, root.relativize(path).toString(), maximum) }.snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The committed reconstruction attempt is unavailable.")
        if (current.latestRun?.runId != runId || old.workflow != WorkflowKind.RECONSTRUCT || old.startedAt == null ||
            old.acceptedRevision != null) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "The committed output does not bind to the latest reconstruction attempt.")
        }
        if (old.state == WorkflowRunState.COMPLETED) {
            if (old.candidate != candidate || old.terminalReason !in setOf(WorkflowTerminalReason.COMPLETED, WorkflowTerminalReason.NO_CHANGES)) {
                fail("PUBLICATION_ATTEMPT_CONFLICT", "The recorded reconstruction outcome differs from its committed output.")
            }
            startup?.checkpoint()
            return@withJob WorkflowMutation(current, old)
        }
        if (old.state != WorkflowRunState.INTERRUPTED || old.terminalReason != WorkflowTerminalReason.PROCESS_INTERRUPTED) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "Only a process-interrupted reconstruction can be reconciled from its publication journal.")
        }
        val repaired = old.copy(version = newId("version"), state = WorkflowRunState.COMPLETED,
            endedAt = maxOf(old.endedAt ?: old.startedAt, old.startedAt),
            terminalReason = WorkflowTerminalReason.COMPLETED, candidate = candidate, usage = null)
        val updated = replace(current, repaired)
        if (startup == null) persist(directory, updated) else {
            val replacement = encodeSnapshot(updated)
            startup.retain(replacement.size.toLong())
            persistPrepared(directory, replacement, startup::checkpoint)
        }
        WorkflowMutation(updated, repaired)
    }

    /**
     * A repair tree publication journal is also a commit authority for its terminal workflow
     * outcome. The repair graph inside the committed tree supplies the bounded status and source
     * identity; this single transition records candidate, terminal time and measured usage before
     * the journal can be removed.
     */
    internal fun reconcileCommittedRepair(
        jobId: String,
        runId: String,
        candidate: WorkflowCandidate,
        state: WorkflowRunState,
        reason: WorkflowTerminalReason,
        usage: WorkflowUsage? = null,
        startup: WorkflowStartupRecoveryBudget? = null,
        binding: WorkflowRepairBinding? = null,
        graphRunId: String? = null,
    ): WorkflowMutation = withJob(jobId) { directory ->
        startup?.checkpoint()
        require(state in setOf(WorkflowRunState.COMPLETED, WorkflowRunState.FAILED))
        validateTerminal(state, reason)
        val current = if (startup == null) available(jobId, directory).snapshot else
            inspectRecord(jobId, directory) { path, maximum -> startup.read(root, root.relativize(path).toString(), maximum) }.snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The committed repair attempt is unavailable.")
        if (current.latestRun?.runId != runId || old.workflow != WorkflowKind.REPAIR || old.startedAt == null ||
            old.acceptedRevision != null) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "The committed output does not bind to the latest repair attempt.")
        }
        if (old.state == state && old.terminalReason == reason && old.candidate == candidate) {
            // An attempt acknowledged before the run identity had its own field names the run only in its binding.
            val acknowledgedRun = old.repairGraphRunId ?: old.repairBinding?.graphRunId
            if ((usage != null && old.usage != usage) || (binding != null && old.repairBinding != binding) ||
                (graphRunId != null && acknowledgedRun != graphRunId))
                fail("PUBLICATION_ATTEMPT_CONFLICT", "Committed repair usage cannot be replaced.")
            startup?.checkpoint()
            return@withJob WorkflowMutation(current, old)
        }
        val recoveredInterrupted = old.state == WorkflowRunState.INTERRUPTED &&
            old.terminalReason == WorkflowTerminalReason.PROCESS_INTERRUPTED
        if (old.state.terminal && !recoveredInterrupted) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "A different terminal repair outcome is already recorded.")
        }
        if (!recoveredInterrupted && old.state !in setOf(WorkflowRunState.RUNNING, WorkflowRunState.CANCELLING)) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "Only an active or process-interrupted repair can be reconciled from its publication journal.")
        }
        val receipt = old.repairPublicationReceipt
        if (receipt != null && (receipt.candidate != candidate || receipt.state != state || receipt.reason != reason ||
                (usage != null && receipt.usage != usage) || (binding != null && receipt.binding != binding) ||
                (graphRunId != null && receipt.graphRunId != graphRunId))) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "The committed repair differs from its pre-decision receipt.")
        }
        val committedUsage = receipt?.usage ?: usage
        val committedAt = receipt?.preparedAt ?: maxOf(old.endedAt ?: old.startedAt, clock.instant())
        val repaired = old.copy(version = newId("version"), state = state,
            endedAt = committedAt,
            terminalReason = reason, candidate = candidate, usage = committedUsage, repairPublicationReceipt = null, repairBinding = receipt?.binding ?: binding,
            repairGraphRunId = receipt?.graphRunId ?: graphRunId)
        val updated = replace(current, repaired)
        if (startup == null) persist(directory, updated) else {
            val replacement = encodeSnapshot(updated)
            startup.retain(replacement.size.toLong())
            persistPrepared(directory, replacement, startup::checkpoint)
        }
        WorkflowMutation(updated, repaired)
    }

    /** Attach the final measured usage after a runtime publication was durably completed in-place. */
    internal fun recordCommittedReconstructionUsage(
        jobId: String,
        runId: String,
        expectedRunVersion: String,
        candidate: WorkflowCandidate,
        usage: WorkflowUsage,
    ): WorkflowMutation = withJob(jobId) { directory ->
        val current = available(jobId, directory).snapshot
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId }
            ?: fail("RUN_NOT_FOUND", "The committed reconstruction attempt is unavailable.")
        if (current.latestRun?.runId != runId || old.workflow != WorkflowKind.RECONSTRUCT ||
            old.state != WorkflowRunState.COMPLETED || old.candidate != candidate || old.acceptedRevision != null ||
            old.terminalReason !in setOf(WorkflowTerminalReason.COMPLETED, WorkflowTerminalReason.NO_CHANGES)) {
            fail("PUBLICATION_ATTEMPT_CONFLICT", "Usage must bind to the exact completed reconstruction candidate.")
        }
        if (old.usage != null) {
            if (old.usage != usage) fail("PUBLICATION_ATTEMPT_CONFLICT", "Committed reconstruction usage cannot be replaced.")
            return@withJob WorkflowMutation(current, old)
        }
        checkVersion(old.version, expectedRunVersion)
        val updatedAttempt = old.copy(version = newId("version"), usage = usage)
        val updated = replace(current, updatedAttempt)
        persist(directory, updated)
        WorkflowMutation(updated, updatedAttempt)
    }

    /** Call only after a trusted adapter verifies canonical source, graph and acceptance artifact binding. */
    fun recordAcceptedRevision(jobId: String, runId: String, expectedJobVersion: String, expectedRunVersion: String, reference: WorkflowAcceptanceReference): WorkflowMutation =
        recordAcceptedRevision(jobId, runId, expectedJobVersion, expectedRunVersion, reference, null)

    internal fun recordAcceptedRevision(jobId: String, runId: String, expectedJobVersion: String, expectedRunVersion: String,
        reference: WorkflowAcceptanceReference, startup: WorkflowStartupRecoveryBudget?): WorkflowMutation = withJob(jobId) { directory ->
        val current = if (startup == null) available(jobId, directory).snapshot else
            inspectRecord(jobId, directory) { path, maximum -> startup.read(root, root.relativize(path).toString(), maximum) }.snapshot
        checkVersion(current.version, expectedJobVersion)
        requireRecovered(current, directory)
        val old = current.attempts.singleOrNull { it.runId == runId } ?: fail("RUN_NOT_FOUND", "The requested workflow attempt does not belong to this job.")
        checkVersion(old.version, expectedRunVersion)
        if (current.latestRun?.runId != runId || old.state != WorkflowRunState.COMPLETED || old.acceptedRevision != null ||
            reference.jobId != jobId || reference.runId != runId || old.candidate != WorkflowCandidate(reference.revisionId, reference.sourceSha256)) {
            fail("ACCEPTANCE_BINDING_CONFLICT", "Acceptance must bind the latest completed candidate and its exact job, attempt and source revision.")
        }
        val attempt = old.copy(version = newId("version"), acceptedRevision = reference)
        val updated = replace(current, attempt).copy(acceptedRevision = reference)
        if (startup == null) persist(directory, updated) else {
            val replacement = encodeSnapshot(updated)
            startup.retain(replacement.size.toLong())
            persistPrepared(directory, replacement, startup::checkpoint)
        }
        WorkflowMutation(updated, attempt)
    }

    /** Explicit startup operation under the exclusive root lease; it cannot execute or resume a workflow. */
    fun recoverAfterRestart(jobId: String): WorkflowJobInspection = withJob(jobId) { directory ->
        val inspected = inspectLocked(jobId, directory)
        if (inspected !is WorkflowJobInspection.Available) return@withJob inspected
        removePending(directory)
        recoveredWorkflowSnapshot(inspected.snapshot, clock::instant, newId)?.let { persist(directory, it) }
        inspectLocked(jobId, directory)
    }

    /** Complete startup admission; all bounded reads and encoded replacements precede any recovery mutation. */
    internal fun recoverForStartup(
        limits: WorkflowStartupRecoveryLimits = WorkflowStartupRecoveryLimits(),
        cancellation: () -> Boolean = { false },
        budget: WorkflowStartupRecoveryBudget = WorkflowStartupRecoveryBudget(limits, cancellation),
        beforeChanges: (() -> Unit) -> Unit = {},
        observe: ((String, WorkflowJobInspection.Available, ByteArray, Boolean) -> Unit)? = null,
        inventory: ((WorkflowStartupJobInventory, ByteArray) -> Unit)? = null,
    ) = lifetime.write {
        ensureOpen()
        try {
            Files.newDirectoryStream(root).use { entries ->
                executeWorkflowStartupRecovery(entries.asSequence().map { it.fileName.toString() }, budget,
                    prepare = { jobId ->
                        val directory = root.resolve(jobId)
                        if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) fail("INVALID_STORAGE_ENTRY", "A startup job directory is invalid.")
                        var legacyBytes: ByteArray? = null
                        val inspected = inspectRecord(jobId, directory) { path, maximum ->
                            budget.checkpoint()
                            val perFile = if (path.fileName.toString() == "job.json") minOf(maximum, 256 * 1024) else maximum
                            val bytes = try {
                                decompengine.repair.readStableRegularFile(root,
                                    root.relativize(path).joinToString("/") { it.toString() },
                                    budget.readAllowance(perFile), cancellationCheck = budget::checkpoint).bytes
                            } catch (failure: WorkflowStoreException) { throw failure } catch (failure: Exception) {
                                budget.checkpoint()
                                throw workflowStartupReadFailure(failure)
                            }
                            budget.chargeRead(bytes.size.toLong())
                            if (path.fileName.toString() == "job.json") legacyBytes = bytes
                            bytes
                        }
                        val pending = directory.resolve(PENDING_FILE)
                        val hasPending = Files.exists(pending, NOFOLLOW_LINKS)
                        if (hasPending && (!Files.isRegularFile(pending, NOFOLLOW_LINKS) || Files.size(pending) > STATE_BYTES)) {
                            fail("CORRUPT_WORKFLOW_STATE", "The reserved pending state file is invalid; preserve storage for recovery.")
                        }
                        budget.checkpoint()
                        val recovered = recoveredWorkflowSnapshot(inspected.snapshot, clock::instant, newId)
                        val replacement = recovered?.let(::encodeSnapshot)
                        // Required, unlike the optional observation below: later startup phases rely on it
                        // instead of reading this job's records again. The job record bytes are the ones this
                        // scan already captured, so the owner can validate them without another read.
                        inventory?.invoke((recovered ?: inspected.snapshot).let { planned ->
                            WorkflowStartupJobInventory(jobId, immutable(planned.attempts.map {
                                WorkflowStartupRunRecord(it.runId, it.workflow, it.recoveryDisposition, it.repairPublicationReceipt != null)
                            }), planned.latestRun?.takeIf(WorkflowAttempt::publicationPending)?.let { it.workflow to it.harnessCapabilityId })
                        }, checkNotNull(legacyBytes))
                        try { observe?.invoke(jobId, inspected, checkNotNull(legacyBytes), replacement != null || hasPending) }
                        catch (_: Exception) { /* Optional read-only cache observation never changes recovery. */ }
                        if (replacement == null && !hasPending) null else WorkflowStartupRecoveryMutation(
                            replacement?.size?.toLong() ?: 0L,
                        ) {
                            budget.checkpoint()
                            removePending(directory)
                            replacement?.let { persistPrepared(directory, it, budget::checkpoint) }
                        }
                    }, beforeChanges = { beforeChanges(budget::checkpoint) })
            }
        } catch (failure: java.io.IOException) {
            throw WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE",
                "Startup recovery did not finish; preserve storage and reconcile any admitted changes before retrying.",
                budget.changesStarted, failure)
        } catch (failure: java.nio.file.DirectoryIteratorException) {
            throw WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE",
                "Startup recovery enumeration did not finish; preserve storage before retrying.", budget.changesStarted, failure)
        } catch (failure: Error) {
            if (budget.changesStarted) poisoned.set(true)
            throw failure
        } finally {
            // Recovery uses the exclusive lifetime lock rather than withJob's command boundary.
            listingEpochs.indices.forEach { listingEpochs[it] = Any() }
        }
    }

    fun recoverAll(): List<WorkflowJobInspection> = lifetime.read {
        ensureOpen()
        val ids = mutableListOf<String>()
        Files.newDirectoryStream(root).use { entries ->
            for (entry in entries) {
                val name = entry.fileName.toString()
                if (JOB_ID.matches(name)) {
                    if (ids.size >= MAX_JOBS) fail("STORE_LIMIT", "The job storage scan exceeds its configured bound.")
                    ids += name
                }
            }
        }
        immutable(ids.sorted().map { id ->
            try { recoverAfterRestart(id) } catch (failure: WorkflowStoreException) {
                if (failure.outcomeUnknown || poisoned.get()) throw failure
                WorkflowJobInspection.Unavailable(id, WorkflowStoreDiagnostic(failure.code, failure.message ?: "Job recovery failed."))
            }
        })
    }

    override fun close() = lifetime.write {
        if (!closed) {
            closed = true
            try { ownerLock.release() } finally {
                try { ownerChannel.close() } finally { JVM_OWNERS.remove(root, ownerToken) }
            }
        }
    }

    private fun replace(current: WorkflowJobSnapshot, attempt: WorkflowAttempt): WorkflowJobSnapshot =
        current.copy(version = newId("version"), attempts = immutable(current.attempts.map { if (it.runId == attempt.runId) attempt else it }))

    private fun inspectLocked(jobId: String, directory: Path): WorkflowJobInspection = try {
        inspectRecord(jobId, directory, ::readRegular)
    } catch (failure: WorkflowStoreException) {
        WorkflowJobInspection.Unavailable(jobId, WorkflowStoreDiagnostic(failure.code, failure.message ?: "The job record is unavailable."))
    }

    private fun inspectRecord(jobId: String, directory: Path, read: (Path, Int) -> ByteArray): WorkflowJobInspection.Available {
        val (legacy, bytes) = readLegacy(jobId, directory, read)
        val statePath = directory.resolve(STATE_FILE)
        val snapshot = if (Files.exists(statePath, NOFOLLOW_LINKS)) {
            val stateBytes = read(statePath, STATE_BYTES)
            val persisted = parseState(stateBytes, jobId)
            // Before durable migration, legacy adapters can still change job.json. Bind the read/CAS
            // version to both files so a retained recovery sidecar cannot hide a legacy status change.
            if (persisted.attempts.isEmpty()) {
                val digest = MessageDigest.getInstance("SHA-256")
                digest.update("decomp-web-legacy-version-v1\u0000".toByteArray())
                digest.update(stateBytes)
                digest.update(0.toByte())
                digest.update(bytes)
                persisted.copy(version = "legacy_" + digest.digest().joinToString("") { "%02x".format(it) })
            } else persisted
        } else {
            val sha = sha256(bytes)
            WorkflowJobSnapshot(jobId, "legacy_$sha", LegacyWorkflowObservation(sha, legacy.status, false), emptyList(), null)
        }
        val diagnostics = buildList {
            if (snapshot.legacy.status in setOf("queued", "analyzing")) add(WorkflowStoreDiagnostic(
                if (snapshot.legacy.recoveredInterrupted) "LEGACY_INTERRUPTED" else "LEGACY_RECOVERY_REQUIRED",
                "The legacy status has no workflow identity. Its historical operation is unverified; an explicit new attempt is required.",
            ))
            if (snapshot.attempts.any(WorkflowAttempt::publicationPending)) add(WorkflowStoreDiagnostic("PUBLICATION_PENDING", "Completed candidate output awaits canonical publication review; it is not accepted evidence."))
            if (Files.exists(directory.resolve(PENDING_FILE), NOFOLLOW_LINKS)) add(WorkflowStoreDiagnostic("RECOVERY_REQUIRED", "An unpublished state write remains; run startup recovery before admitting work."))
        }
        return WorkflowJobInspection.Available(legacy, snapshot, immutable(diagnostics))
    }

    private fun available(jobId: String, directory: Path): WorkflowJobInspection.Available = when (val value = inspectLocked(jobId, directory)) {
        is WorkflowJobInspection.Available -> value
        is WorkflowJobInspection.Unavailable -> fail(value.diagnostic.code, value.diagnostic.message)
    }

    private fun requireRecovered(snapshot: WorkflowJobSnapshot, directory: Path) {
        if ((snapshot.legacy.status in setOf("queued", "analyzing") && !snapshot.legacy.recoveredInterrupted) || Files.exists(directory.resolve(PENDING_FILE), NOFOLLOW_LINKS)) {
            fail("RECOVERY_REQUIRED", "Startup recovery is required before admitting workflow changes.")
        }
    }

    private fun persist(directory: Path, snapshot: WorkflowJobSnapshot) = persistPrepared(directory, encodeSnapshot(snapshot))

    private fun encodeSnapshot(snapshot: WorkflowJobSnapshot): ByteArray {
        validateSnapshot(snapshot)
        return try { OracleJson.canonicalBytes(encodeState(snapshot), JSON_LIMITS) } catch (failure: Exception) {
            throw WorkflowStoreException("STORE_LIMIT", "The workflow state exceeds its persistence limits.", cause = failure)
        }
    }

    private fun persistPrepared(directory: Path, bytes: ByteArray, check: () -> Unit = {}) {
        check()
        val target = directory.resolve(STATE_FILE)
        val pending = directory.resolve(PENDING_FILE)
        if (Files.exists(pending, NOFOLLOW_LINKS)) fail("RECOVERY_REQUIRED", "An unpublished state write requires startup recovery.")
        var renameAttempted = false
        var committed = false
        try {
            FileChannel.open(pending, CREATE_NEW, WRITE, NOFOLLOW_LINKS).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) { check(); channel.write(buffer) }
                check()
                faultInjector.hit(WorkflowStoreFaultPoint.AFTER_TEMP_WRITE)
                check()
                channel.force(true)
                faultInjector.hit(WorkflowStoreFaultPoint.AFTER_TEMP_FSYNC)
            }
            // A provider may throw after changing the directory entry; a failed return cannot prove rollback.
            check()
            renameAttempted = true
            faultInjector.hit(WorkflowStoreFaultPoint.BEFORE_RENAME)
            check()
            Files.move(pending, target, ATOMIC_MOVE, REPLACE_EXISTING)
            faultInjector.hit(WorkflowStoreFaultPoint.AFTER_RENAME)
            check()
            forceDirectory(directory)
            committed = true
            faultInjector.hit(WorkflowStoreFaultPoint.AFTER_DIRECTORY_FSYNC)
        } catch (failure: Throwable) {
            if (failure !is Exception) {
                poisoned.set(true)
                throw failure
            }
            if (committed) return // An ordinary post-commit failure cannot turn a durable admission into failure.
            if (!renameAttempted) {
                try { removePending(directory) } catch (cleanup: Exception) { failure.addSuppressed(cleanup) }
            } else poisoned.set(true)
            if (failure is WorkflowStoreException && failure.code == "RECOVERY_CANCELLED") throw failure
            throw WorkflowStoreException("PERSISTENCE_FAILED", if (renameAttempted) "Workflow publication may have committed; close and reopen storage to reconcile before retrying." else "Workflow state was not published; the prior durable state is preserved.", renameAttempted, failure)
        }
    }

    private fun removePending(directory: Path) {
        val path = directory.resolve(PENDING_FILE)
        if (Files.exists(path, NOFOLLOW_LINKS)) {
            if (!Files.isRegularFile(path, NOFOLLOW_LINKS) || Files.size(path) > STATE_BYTES) fail("CORRUPT_WORKFLOW_STATE", "The reserved pending state file is invalid; preserve storage for recovery.")
            Files.delete(path)
            forceDirectory(directory)
        }
    }

    private fun readLegacy(jobId: String, directory: Path, read: (Path, Int) -> ByteArray): Pair<LegacyJobRecord, ByteArray> {
        val path = directory.resolve("job.json")
        if (!Files.exists(path, NOFOLLOW_LINKS)) fail("JOB_NOT_FOUND", "The job has no persisted upload record.")
        val bytes = read(path, LEGACY_BYTES)
        try {
            val root = OracleJson.parse(bytes, JSON_LIMITS.copy(maximumInputBytes = LEGACY_BYTES)).asObject()
            require(root.string("id") == jobId)
            val filename = root.string("filename").also { require(it.length in 1..1024) }
            val status = root.string("status").also { require(it in LEGACY_STATUSES) }
            val created = Instant.parse(root.string("created_at"))
            val updated = root["updated_at"]?.let { Instant.parse(it.stringValue()) } ?: created
            val size = root.number("size_bytes").longOrNull?.also { require(it in 0..Int.MAX_VALUE.toLong()) } ?: error("invalid legacy size")
            root.string("binary_path").also { require(it.length in 1..4096) }
            val metadata = root.getValue("metadata").asObject()
            listOf("format", "endianness", "os_abi", "object_type", "machine").forEach { key -> require(metadata.string(key).length in 1..128) }
            listOf("elf_version", "entry_point", "elf_header_size", "program_header_count", "section_header_count", "section_name_table_index").forEach { key -> require(metadata.number(key).longOrNull != null) }
            // binary_path and arbitrary metadata content never determine a path used by this store.
            return LegacyJobRecord(jobId, filename, created, updated, status, size) to bytes
        } catch (failure: Exception) {
            throw WorkflowStoreException("CORRUPT_LEGACY_JOB", "The legacy upload record is invalid; preserve job.json and restore a verified backup before retrying.", cause = failure)
        }
    }

    private fun parseState(bytes: ByteArray, jobId: String): WorkflowJobSnapshot = try {
        val root = OracleJson.parse(bytes, JSON_LIMITS).asObject()
        if (root.number("schemaVersion").intOrNull != 1) fail("UNSUPPORTED_WORKFLOW_SCHEMA", "This workflow storage version is unsupported; use a compatible application or restore a backup.")
        JsonObject(root - "pinAudit" - "cancellationReceipts").keysExactly("schemaVersion", "jobId", "version", "legacy", "attempts", "acceptedRevision")
        require(root.string("jobId") == jobId)
        val legacy = root.getValue("legacy").asObject().also { it.keysExactly("originalJobSha256", "status", "recoveredInterrupted") }
        val attempts = root.getValue("attempts") as? JsonArray ?: error("invalid attempts")
        require(attempts.size <= MAX_ATTEMPTS)
        WorkflowJobSnapshot(jobId, root.string("version"), LegacyWorkflowObservation(legacy.string("originalJobSha256"), legacy.string("status"), legacy.boolean("recoveredInterrupted")),
            immutable(attempts.map(::parseAttempt)), root.optional("acceptedRevision")?.let(::parseAcceptance),
            if ("pinAudit" in root) WorkflowPinAudit.decode(root.getValue("pinAudit")) else WorkflowPinAudit.EMPTY,
            if ("cancellationReceipts" in root) WorkflowCancellationReceipts.decode(root.getValue("cancellationReceipts")) else WorkflowCancellationReceipts.EMPTY).also(::validateSnapshot)
    } catch (failure: WorkflowStoreException) {
        if (failure.code == "UNSUPPORTED_WORKFLOW_SCHEMA") throw failure
        throw WorkflowStoreException("CORRUPT_WORKFLOW_STATE", "The workflow state has inconsistent lifecycle records; preserve it and restore a verified backup.", cause = failure)
    } catch (failure: Exception) {
        throw WorkflowStoreException("CORRUPT_WORKFLOW_STATE", "The workflow state is invalid; preserve workflow-state.json and restore a verified backup before retrying.", cause = failure)
    }

    private fun <T> withJob(jobId: String, readOnly: Boolean = false, invalidateOnSuccess: () -> Boolean = { true }, operation: (Path) -> T): T = lifetime.read {
        ensureOpen()
        requireJobId(jobId)
        val stripe = (jobId.hashCode() and Int.MAX_VALUE) % stripes.size
        stripes[stripe].withLock {
            ensureOpen()
            val directory = root.resolve(jobId)
            if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) fail("JOB_NOT_FOUND", "The job storage directory is missing or invalid.")
            var invalidate = true
            try {
                val result = operation(directory)
                invalidate = invalidateOnSuccess()
                result
            } finally {
                // Invalidate even a failed/uncertain command, and conservatively include colliding
                // jobs. Read-only status/replay calls do not invalidate concurrent listing rows.
                if (!readOnly && invalidate) invalidateListingEpoch(jobId)
            }
        }
    }
    private fun ensureOpen() {
        if (closed) fail("STORE_CLOSED", "Workflow storage ownership has been released.")
        if (poisoned.get()) fail("RECOVERY_REQUIRED", "Workflow storage must be closed and reopened after an uncertain publication.")
    }

    companion object {
        private const val STATE_FILE = "workflow-state.json"
        private const val PENDING_FILE = "workflow-state.pending.json"
        internal const val LISTING_STATE_FILE = STATE_FILE
        internal const val LISTING_PENDING_FILE = PENDING_FILE
        private const val STATE_BYTES = 8 * 1024 * 1024
        private val GRAPH_RUN_ID = Regex("run_[0-9]{8}")
        private const val LEGACY_BYTES = 1024 * 1024
        private const val MAX_ATTEMPTS = 1024
        private const val MAX_JOBS = 10_000
        private val LEGACY_STATUSES = setOf("uploaded", "queued", "analyzing", "complete", "failed")
        private val JSON_LIMITS = StrictJsonLimits(STATE_BYTES, STATE_BYTES, 32, 100_000, LEGACY_BYTES, STATE_BYTES, 32)
        private val JVM_OWNERS = ConcurrentHashMap<Path, Any>()

        fun open(root: Path, clock: Clock = Clock.systemUTC()): WorkflowAttemptStore = open(root, clock, WorkflowStoreFaultInjector {})
        internal fun open(
            root: Path, clock: Clock, faultInjector: WorkflowStoreFaultInjector,
            newId: (String) -> String = ::newId,
        ): WorkflowAttemptStore {
            val normalized = root.toAbsolutePath().normalize()
            Files.createDirectories(normalized)
            if (!Files.isDirectory(normalized, NOFOLLOW_LINKS)) fail("INVALID_STORAGE_ROOT", "Workflow storage must be an owned directory.")
            val canonical = normalized.toRealPath()
            val token = Any()
            if (JVM_OWNERS.putIfAbsent(canonical, token) != null) fail("OWNERSHIP_CONFLICT", "Another server owns this job storage; stop it before opening workflow storage.")
            var channel: FileChannel? = null
            try {
                channel = FileChannel.open(canonical.resolve(".workflow-owner.lock"), CREATE, WRITE, NOFOLLOW_LINKS)
                val lock = try { channel.tryLock() } catch (_: OverlappingFileLockException) { null }
                if (lock == null) fail("OWNERSHIP_CONFLICT", "Another server owns this job storage; stop it before opening workflow storage.")
                return WorkflowAttemptStore(canonical, channel, lock, clock, faultInjector, token, newId)
            } catch (failure: Throwable) {
                try { channel?.close() } finally { JVM_OWNERS.remove(canonical, token) }
                throw failure
            }
        }

        private fun readRegular(path: Path, maximum: Int): ByteArray = try {
            if (!Files.isRegularFile(path, NOFOLLOW_LINKS)) fail("INVALID_STORAGE_ENTRY", "A persisted job record is not an owned regular file.")
            FileChannel.open(path, READ, NOFOLLOW_LINKS).use { channel ->
                val size = channel.size()
                if (size > maximum) fail("STORE_LIMIT", "A persisted job record exceeds its byte limit.")
                val buffer = ByteBuffer.allocate(size.toInt())
                while (buffer.hasRemaining()) if (channel.read(buffer) < 0) fail("INVALID_STORAGE_ENTRY", "A persisted job record changed while reading.")
                if (channel.read(ByteBuffer.allocate(1)) != -1) fail("INVALID_STORAGE_ENTRY", "A persisted job record changed while reading.")
                buffer.array()
            }
        } catch (failure: WorkflowStoreException) { throw failure } catch (failure: Exception) {
            throw WorkflowStoreException("INVALID_STORAGE_ENTRY", "A persisted job record could not be read; preserve storage and inspect its permissions or restore a verified backup.", cause = failure)
        }
        private fun forceDirectory(directory: Path) { FileChannel.open(directory, READ).use { it.force(true) } }
        private fun checkVersion(actual: String, expected: String) { if (actual != expected) fail("VERSION_CONFLICT", "The persisted workflow version changed; refresh before applying another transition.") }
        private fun validateTerminal(state: WorkflowRunState, reason: WorkflowTerminalReason) {
            val valid = when (state) {
                WorkflowRunState.COMPLETED -> reason in setOf(WorkflowTerminalReason.COMPLETED, WorkflowTerminalReason.NO_CHANGES)
                WorkflowRunState.FAILED -> reason in setOf(WorkflowTerminalReason.FAILED, WorkflowTerminalReason.REFUSED, WorkflowTerminalReason.LIMIT_EXHAUSTED,
                    WorkflowTerminalReason.TIMED_OUT, WorkflowTerminalReason.INFRASTRUCTURE_FAILED)
                WorkflowRunState.CANCELLED -> reason == WorkflowTerminalReason.CANCELLED
                WorkflowRunState.INTERRUPTED -> reason == WorkflowTerminalReason.PROCESS_INTERRUPTED
                else -> false
            }
            if (!valid) fail("INVALID_TRANSITION", "The terminal state and reason are inconsistent.")
        }
        private fun validateSnapshot(snapshot: WorkflowJobSnapshot) {
            snapshot.pinAudit.validateTargets(snapshot.attempts)
            snapshot.cancellationReceipts.validateTargets(snapshot.attempts)
            requireJobId(snapshot.jobId); requireId(snapshot.version); requireSha(snapshot.legacy.originalJobSha256)
            require(snapshot.legacy.status in LEGACY_STATUSES && snapshot.attempts.size <= MAX_ATTEMPTS)
            require(!snapshot.legacy.recoveredInterrupted || snapshot.legacy.status in setOf("queued", "analyzing"))
            require(snapshot.attempts.map(WorkflowAttempt::runId).distinct().size == snapshot.attempts.size)
            val startKeys = snapshot.attempts.mapNotNull { it.startReceipt?.requestKeyDigest }
            require(startKeys.size == startKeys.distinct().size) { "duplicate workflow start receipt key" }
            require(snapshot.attempts.count { !it.state.terminal } <= 1)
            require(snapshot.attempts.none { !it.state.terminal } || !snapshot.attempts.last().state.terminal)
            val previous = mutableSetOf<String>()
            snapshot.attempts.forEach { attempt ->
                attempt.repairPublicationNonce?.let {
                    requireId(it)
                    require(attempt.workflow == WorkflowKind.REPAIR)
                }
                attempt.repairBinding?.let {
                    require(attempt.state == WorkflowRunState.COMPLETED && attempt.terminalReason == WorkflowTerminalReason.COMPLETED)
                    require(it.jobId == attempt.jobId && it.runId == attempt.runId && it.nonce == attempt.repairPublicationNonce)
                    require(attempt.candidate == WorkflowCandidate("source_${it.sourceSha256}", it.sourceSha256))
                }
                attempt.repairGraphRunId?.let {
                    require(it.matches(GRAPH_RUN_ID) && attempt.workflow == WorkflowKind.REPAIR && attempt.candidate != null)
                    require(attempt.repairBinding == null || attempt.repairBinding.graphRunId == it)
                }
                attempt.startReceipt?.validate(attempt)
                attempt.repairPublicationReceipt?.let { receipt ->
                    require(attempt.workflow == WorkflowKind.REPAIR && attempt.startedAt != null &&
                        attempt.state in setOf(WorkflowRunState.RUNNING, WorkflowRunState.CANCELLING,
                            WorkflowRunState.INTERRUPTED) && receipt.preparedAt >= attempt.startedAt)
                    validateTerminal(receipt.state, receipt.reason)
                    requireId(receipt.candidate.revisionId)
                    requireSha(receipt.candidate.sourceSha256)
                    receipt.binding?.let {
                        require(receipt.state == WorkflowRunState.COMPLETED && receipt.reason == WorkflowTerminalReason.COMPLETED)
                        require(it.jobId == attempt.jobId && it.runId == attempt.runId && it.nonce == attempt.repairPublicationNonce)
                        require(receipt.candidate == WorkflowCandidate("source_${it.sourceSha256}", it.sourceSha256))
                    }
                    receipt.graphRunId?.let { require(it.matches(GRAPH_RUN_ID)) }
                    require(receipt.binding == null || receipt.binding.graphRunId == receipt.graphRunId)
                }
                require(attempt.recovery == null || (attempt.previousRunId != null && attempt.startReceipt != null)) {
                    "a recovery attempt requires its predecessor and keyed receipt"
                }
                requireId(attempt.runId); requireId(attempt.version); require(attempt.jobId == snapshot.jobId)
                listOfNotNull(attempt.inputRevisionId, attempt.harnessCapabilityId, attempt.previousRunId).forEach(::requireId)
                require(attempt.previousRunId == null || attempt.previousRunId in previous)
                require(attempt.previousRunId == null || snapshot.attempts.first { it.runId == attempt.previousRunId }.state.terminal)
                require(attempt.startedAt == null || attempt.startedAt >= attempt.createdAt)
                if (attempt.state.terminal) {
                    validateTerminal(attempt.state, requireNotNull(attempt.terminalReason))
                    require(attempt.endedAt != null && attempt.endedAt >= (attempt.startedAt ?: attempt.createdAt))
                } else require(attempt.endedAt == null && attempt.terminalReason == null && attempt.candidate == null && attempt.usage == null)
                require(attempt.state != WorkflowRunState.QUEUED || attempt.startedAt == null)
                require(attempt.state != WorkflowRunState.RUNNING || attempt.startedAt != null)
                require(attempt.state != WorkflowRunState.COMPLETED || attempt.startedAt != null)
                require(attempt.candidate == null || attempt.startedAt != null)
                attempt.acceptedRevision?.let { reference ->
                    require(attempt.state == WorkflowRunState.COMPLETED && reference.jobId == snapshot.jobId && reference.runId == attempt.runId)
                    require(attempt.candidate == WorkflowCandidate(reference.revisionId, reference.sourceSha256))
                }
                previous += attempt.runId
            }
            require(snapshot.acceptedRevision == snapshot.attempts.mapNotNull(WorkflowAttempt::acceptedRevision).lastOrNull())
        }

        private fun encodeState(snapshot: WorkflowJobSnapshot): JsonObject = buildJsonObject {
            put("schemaVersion", 1); put("jobId", snapshot.jobId); put("version", snapshot.version)
            put("legacy", buildJsonObject { put("originalJobSha256", snapshot.legacy.originalJobSha256); put("status", snapshot.legacy.status); put("recoveredInterrupted", snapshot.legacy.recoveredInterrupted) })
            put("attempts", JsonArray(snapshot.attempts.map(::encodeAttempt)))
            if (snapshot.pinAudit.entries.isNotEmpty()) put("pinAudit", snapshot.pinAudit.encode())
            if (snapshot.cancellationReceipts.entries.isNotEmpty()) put("cancellationReceipts", snapshot.cancellationReceipts.encode())
            put("acceptedRevision", snapshot.acceptedRevision?.let(::encodeAcceptance) ?: JsonNull)
        }
        private fun encodeAttempt(a: WorkflowAttempt): JsonObject = buildJsonObject {
            put("runId", a.runId); put("jobId", a.jobId); put("workflow", a.workflow.wireName); put("state", a.state.wireName); put("version", a.version)
            put("createdAt", a.createdAt.toString()); put("startedAt", a.startedAt?.toString()); put("endedAt", a.endedAt?.toString())
            put("previousRunId", a.previousRunId); put("inputRevisionId", a.inputRevisionId); put("harnessCapabilityId", a.harnessCapabilityId)
            put("limits", buildJsonObject { put("wallClockMs", a.limits.wallClockMs.toString()); put("idleMs", a.limits.idleMs.toString()); put("maxOutputBytes", a.limits.maxOutputBytes.toString()); put("maxToolCalls", a.limits.maxToolCalls.toString()) })
            put("terminalReason", a.terminalReason?.name)
            put("usage", a.usage?.let { u -> buildJsonObject { put("inputTokens", u.inputTokens?.toString()); put("outputTokens", u.outputTokens?.toString()); put("cachedInputTokens", u.cachedInputTokens?.toString()); put("toolCalls", u.toolCalls?.toString()); put("wallClockMs", u.wallClockMs?.toString()) } } ?: JsonNull)
            put("candidate", a.candidate?.let { c -> buildJsonObject { put("revisionId", c.revisionId); put("sourceSha256", c.sourceSha256) } } ?: JsonNull)
            put("acceptedRevision", a.acceptedRevision?.let(::encodeAcceptance) ?: JsonNull)
            if (a.progressRetentionPinned) put("progressRetentionPinned", true)
            a.startReceipt?.let { put("startReceipt", it.encode()) }
            a.recovery?.let { put("recovery", it.encode()) }
            a.repairPublicationReceipt?.let { receipt -> put("repairPublicationReceipt", buildJsonObject {
                put("candidate", buildJsonObject {
                    put("revisionId", receipt.candidate.revisionId)
                    put("sourceSha256", receipt.candidate.sourceSha256)
                })
                put("state", receipt.state.wireName)
                put("reason", receipt.reason.name)
                put("usage", encodeUsage(receipt.usage))
                put("preparedAt", receipt.preparedAt.toString())
                receipt.binding?.let { put("binding", it.encode()) }
                receipt.graphRunId?.let { put("graphRunId", it) }
            }) }
            a.repairPublicationNonce?.let { put("repairPublicationNonce", it) }
            a.repairBinding?.let { put("repairBinding", it.encode()) }
            a.launchSelection?.let { put("launchSelection", it.encode()) }
            a.repairGraphRunId?.let { put("repairGraphRunId", it) }
        }
        private fun encodeUsage(u: WorkflowUsage): JsonObject = buildJsonObject {
            put("inputTokens", u.inputTokens?.toString()); put("outputTokens", u.outputTokens?.toString())
            put("cachedInputTokens", u.cachedInputTokens?.toString()); put("toolCalls", u.toolCalls?.toString())
            put("wallClockMs", u.wallClockMs?.toString())
        }
        private fun encodeAcceptance(a: WorkflowAcceptanceReference): JsonObject = buildJsonObject {
            put("jobId", a.jobId); put("runId", a.runId); put("revisionId", a.revisionId); put("sourceSha256", a.sourceSha256)
            put("graphNodeId", a.graphNodeId); put("artifactId", a.artifactId); put("artifactSha256", a.artifactSha256)
        }
        private fun parseAttempt(value: JsonElement): WorkflowAttempt {
            val a = value.asObject().also { JsonObject(it - "progressRetentionPinned" - "startReceipt" - "recovery" - "repairPublicationReceipt" - "repairPublicationNonce" - "repairBinding" - "launchSelection" - "repairGraphRunId").keysExactly("runId", "jobId", "workflow", "state", "version", "createdAt", "startedAt", "endedAt", "previousRunId", "inputRevisionId", "harnessCapabilityId", "limits", "terminalReason", "usage", "candidate", "acceptedRevision") }
            val limits = a.getValue("limits").asObject().also { it.keysExactly("wallClockMs", "idleMs", "maxOutputBytes", "maxToolCalls") }
            val usage = a.optional("usage")?.asObject()?.also { it.keysExactly("inputTokens", "outputTokens", "cachedInputTokens", "toolCalls", "wallClockMs") }
            val candidate = a.optional("candidate")?.asObject()?.also { it.keysExactly("revisionId", "sourceSha256") }
            val publicationReceipt = a["repairPublicationReceipt"]?.takeUnless { it == JsonNull }?.asObject()?.also {
                JsonObject(it - "binding" - "graphRunId").keysExactly("candidate", "state", "reason", "usage", "preparedAt")
            }?.let { receipt ->
                val receiptCandidate = receipt.getValue("candidate").asObject().also { it.keysExactly("revisionId", "sourceSha256") }
                val receiptUsage = receipt.getValue("usage").asObject().also {
                    it.keysExactly("inputTokens", "outputTokens", "cachedInputTokens", "toolCalls", "wallClockMs")
                }
                val receiptBinding = receipt["binding"]?.let { WorkflowRepairBinding.decode(it.asObject()) }
                WorkflowRepairPublicationReceipt(
                    WorkflowCandidate(receiptCandidate.string("revisionId"), receiptCandidate.string("sourceSha256")),
                    WorkflowRunState.entries.single { it.wireName == receipt.string("state") },
                    WorkflowTerminalReason.valueOf(receipt.string("reason")),
                    WorkflowUsage(receiptUsage.optionalUInt("inputTokens"), receiptUsage.optionalUInt("outputTokens"),
                        receiptUsage.optionalUInt("cachedInputTokens"), receiptUsage.optionalUInt("toolCalls"),
                        receiptUsage.optionalUInt("wallClockMs")),
                    Instant.parse(receipt.string("preparedAt")),
                    receiptBinding,
                    // Receipts prepared before the run identity had its own field name the run only inside
                    // their binding. An explicit field is kept as written, so validation still rejects a
                    // receipt whose two identities disagree.
                    if ("graphRunId" in receipt) receipt.string("graphRunId") else receiptBinding?.graphRunId,
                )
            }
            return WorkflowAttempt(a.string("runId"), a.string("jobId"), WorkflowKind.entries.single { it.wireName == a.string("workflow") }, WorkflowRunState.entries.single { it.wireName == a.string("state") }, a.string("version"),
                Instant.parse(a.string("createdAt")), a.optionalString("startedAt")?.let(Instant::parse), a.optionalString("endedAt")?.let(Instant::parse), a.optionalString("previousRunId"), a.optionalString("inputRevisionId"), a.optionalString("harnessCapabilityId"),
                WorkflowExecutionLimits(limits.uint("wallClockMs"), limits.uint("idleMs"), limits.uint("maxOutputBytes"), limits.uint("maxToolCalls")), a.optionalString("terminalReason")?.let(WorkflowTerminalReason::valueOf),
                usage?.let { WorkflowUsage(it.optionalUInt("inputTokens"), it.optionalUInt("outputTokens"), it.optionalUInt("cachedInputTokens"), it.optionalUInt("toolCalls"), it.optionalUInt("wallClockMs")) },
                candidate?.let { WorkflowCandidate(it.string("revisionId"), it.string("sourceSha256")) }, a.optional("acceptedRevision")?.let(::parseAcceptance),
                if ("progressRetentionPinned" in a) a.boolean("progressRetentionPinned") else false,
                if ("startReceipt" in a) WorkflowStartReceipt.decode(a.getValue("startReceipt").asObject()) else null,
                if ("recovery" in a) WorkflowAttemptRecovery.decode(a.getValue("recovery").asObject()) else null,
                publicationReceipt,
                if ("repairPublicationNonce" in a) a.string("repairPublicationNonce") else null,
                if ("repairBinding" in a) WorkflowRepairBinding.decode(a.getValue("repairBinding").asObject()) else null,
                if ("launchSelection" in a) WorkflowLaunchSelection.decode(a.getValue("launchSelection").asObject()) else null,
                if ("repairGraphRunId" in a) a.string("repairGraphRunId") else null)
        }
        private fun parseAcceptance(value: JsonElement): WorkflowAcceptanceReference {
            val a = value.asObject().also { it.keysExactly("jobId", "runId", "revisionId", "sourceSha256", "graphNodeId", "artifactId", "artifactSha256") }
            return WorkflowAcceptanceReference(a.string("jobId"), a.string("runId"), a.string("revisionId"), a.string("sourceSha256"), a.string("graphNodeId"), a.string("artifactId"), a.string("artifactSha256"))
        }
    }
}

internal fun workflowStartupReadFailure(failure: Exception): WorkflowStoreException =
    if (failure is decompengine.repair.RepairBudgetExceededException)
        WorkflowStoreException("STORE_LIMIT", "Startup recovery exceeds its metadata-read limit; no recovery changes were applied.", cause = failure)
    else WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE",
        "The bounded startup inspection did not finish; no recovery changes were applied.", cause = failure)

internal enum class WorkflowStartupRecoveryProfile(val maximumEntries: Int, val maximumJobs: Int) {
    LEGACY(4096, 4096), WEB_LIBRARY(10_512, 10_000),
}

internal data class WorkflowStartupRecoveryLimits(
    val maximumEntries: Int = 4096, val maximumReadBytes: Long = 64L * 1024 * 1024,
    val maximumPlanBytes: Long = 64L * 1024 * 1024,
    val profile: WorkflowStartupRecoveryProfile = WorkflowStartupRecoveryProfile.LEGACY,
    val maximumPublicationRecoveryEntries: Int = 1_000_000,
    val maximumPublicationRecoveryBytes: Long = 16L * 1024 * 1024 * 1024,
) {
    init {
        require(maximumEntries in 1..profile.maximumEntries)
        require(maximumReadBytes in 1..64L * 1024 * 1024 && maximumPlanBytes in 1..64L * 1024 * 1024)
        require(maximumPublicationRecoveryEntries in 1..2_000_000)
        require(maximumPublicationRecoveryBytes in 1..(32L * 1024 * 1024 * 1024))
    }
    companion object {
        fun webLibrary() = WorkflowStartupRecoveryLimits(
            maximumEntries = WorkflowStartupRecoveryProfile.WEB_LIBRARY.maximumEntries,
            profile = WorkflowStartupRecoveryProfile.WEB_LIBRARY,
        )
    }
}

/** Operation-local accounting. No unchecked record or mutable parsed snapshot survives into publication. */
internal class WorkflowStartupRecoveryBudget(
    private val limits: WorkflowStartupRecoveryLimits = WorkflowStartupRecoveryLimits(),
    private val cancellation: () -> Boolean = { false },
    private val onPublicationRecoveryEntry: () -> Unit = {},
) {
    var entries: Int = 0; private set
    var jobs: Int = 0; private set
    var readBytes: Long = 0; private set
    var planBytes: Long = 0; private set
    var publicationRecoveryEntries: Int = 0; private set
    var publicationRecoveryBytes: Long = 0; private set
    var changesStarted: Boolean = false; private set
    private var cancelled = false
    private var refusal: WorkflowStoreException? = null

    private fun refuse(code: String, message: String, cause: Throwable? = null): Nothing {
        if (refusal == null) refusal = WorkflowStoreException(code, message, changesStarted, cause)
        throw checkNotNull(refusal)
    }

    fun checkpoint() {
        refusal?.let { throw it }
        if (cancelled || Thread.currentThread().isInterrupted || cancellation()) {
            cancelled = true
            throw WorkflowStoreException("RECOVERY_CANCELLED", if (changesStarted)
                "Startup recovery was cancelled after changes may have begun; preserve storage and reconcile before retrying."
                else "Startup recovery was cancelled before any recovery changes.", changesStarted)
        }
    }
    fun entry() {
        checkpoint()
        if (entries >= limits.maximumEntries) refuse("STORE_LIMIT", "Startup recovery exceeds its complete root-entry limit.")
        entries++
    }
    fun job() {
        checkpoint()
        if (jobs >= limits.profile.maximumJobs) refuse("STORE_LIMIT", "Startup recovery exceeds its job-identity limit.")
        jobs++
    }
    fun readAllowance(perFile: Int): Long {
        checkpoint()
        val remaining = limits.maximumReadBytes - readBytes
        if (remaining == 0L) refuse("STORE_LIMIT", "Startup recovery has exhausted its aggregate metadata-read allowance.")
        return minOf(perFile.toLong(), remaining)
    }
    fun chargeRead(bytes: Long) {
        require(bytes >= 0)
        if (bytes > limits.maximumReadBytes - readBytes) refuse("STORE_LIMIT", "Startup recovery exceeds its aggregate metadata-read limit.")
        readBytes += bytes
        checkpoint()
    }
    fun retain(bytes: Long) {
        checkpoint()
        require(bytes >= 0)
        if (bytes > limits.maximumPlanBytes - planBytes) refuse("STORE_LIMIT", "Startup recovery exceeds its retained replacement-byte limit.")
        planBytes += bytes
    }
    /** Shared by reconciliation metadata and mutation rechecks; failures latch before the next unit. */
    fun read(root: Path, relative: String, maximum: Int): ByteArray {
        val allowance = readAllowance(maximum)
        val bytes = try {
            decompengine.repair.readStableRegularFile(root, relative, allowance, cancellationCheck = ::checkpoint).bytes
        } catch (failure: Exception) {
            checkpoint()
            refuse(if (failure is decompengine.repair.RepairBudgetExceededException) "STORE_LIMIT" else "STARTUP_RECOVERY_INCOMPLETE",
                "Startup evidence capture did not finish; preserve storage and reconcile before retrying.", failure)
        }
        chargeRead(bytes.size.toLong())
        return bytes
    }

    /**
     * A recovery read whose absence or invalidity the caller classifies itself. It is charged like [read] and
     * checks cancellation between bounded reads, but only the aggregate allowance or cancellation latches:
     * a file that does not fit the remaining allowance refuses startup instead of reading past the budget.
     */
    fun readEvidence(root: Path, relative: String, maximum: Int): ByteArray {
        val allowance = readAllowance(maximum)
        val bytes = try {
            decompengine.repair.readStableRegularFile(root, relative, allowance, cancellationCheck = ::checkpoint).bytes
        } catch (failure: Exception) {
            checkpoint()
            if (failure is decompengine.repair.RepairBudgetExceededException && allowance < maximum) refuse("STORE_LIMIT",
                "Startup recovery evidence exceeds the remaining aggregate metadata-read allowance.", failure)
            throw failure
        }
        chargeRead(bytes.size.toLong())
        return bytes
    }

    /** Reserve BEFORE an evidence capture; conservatively retain its full size through this operation. */
    fun reserveEvidence(bytes: Long) { checkpoint(); chargeRead(bytes); retain(bytes) }
    /** Separate aggregate bound for recovery of accepted source trees, which are larger than metadata receipts. */
    fun publicationRecoveryEntry() {
        checkpoint()
        if (publicationRecoveryEntries >= limits.maximumPublicationRecoveryEntries)
            refuse("STORE_LIMIT", "Startup publication recovery exceeds its aggregate entry limit.")
        publicationRecoveryEntries++
        onPublicationRecoveryEntry()
    }
    fun publicationRecoveryBytes(bytes: Long) {
        checkpoint()
        require(bytes >= 0)
        if (bytes > limits.maximumPublicationRecoveryBytes - publicationRecoveryBytes)
            refuse("STORE_LIMIT", "Startup publication recovery exceeds its aggregate byte limit.")
        publicationRecoveryBytes += bytes
        checkpoint()
    }
    fun beginChanges() { checkpoint(); changesStarted = true }
}

internal class WorkflowStartupRecoveryMutation(val retainedBytes: Long, val apply: () -> Unit)

internal fun executeWorkflowStartupRecovery(
    rootEntries: Sequence<String>, budget: WorkflowStartupRecoveryBudget,
    prepare: (String) -> WorkflowStartupRecoveryMutation?, beforeChanges: () -> Unit,
): List<String> {
    budget.checkpoint()
    val ids = ArrayList<String>()
    for (name in rootEntries) { budget.entry(); if (JOB_ID.matches(name)) { budget.job(); ids += name } }
    val plan = ArrayList<WorkflowStartupRecoveryMutation>()
    for (id in ids.sorted()) {
        budget.checkpoint()
        prepare(id)?.let { mutation -> budget.retain(mutation.retainedBytes); plan += mutation }
    }
    budget.beginChanges()
    try {
        beforeChanges()
        budget.checkpoint()
        for (mutation in plan) { budget.checkpoint(); mutation.apply(); budget.checkpoint() }
        budget.checkpoint()
    } catch (failure: Exception) {
        if (failure is WorkflowStoreException && failure.outcomeUnknown) throw failure
        throw WorkflowStoreException((failure as? WorkflowStoreException)?.code ?: "STARTUP_RECOVERY_INCOMPLETE",
            "Startup recovery did not finish; changes may have begun. Preserve storage and reconcile before retrying.", true, failure)
    }
    return ids.sorted()
}

internal fun recoveredWorkflowSnapshot(
    current: WorkflowJobSnapshot, now: () -> Instant, newId: (String) -> String,
): WorkflowJobSnapshot? {
    val attempts = current.attempts.map { attempt ->
        if (attempt.state.terminal) attempt else attempt.copy(state = WorkflowRunState.INTERRUPTED, version = newId("version"),
            endedAt = maxOf(now(), attempt.startedAt ?: attempt.createdAt), terminalReason = WorkflowTerminalReason.PROCESS_INTERRUPTED)
    }
    val legacy = current.legacy.let { observation ->
        if (observation.status in setOf("queued", "analyzing") && !observation.recoveredInterrupted) observation.copy(recoveredInterrupted = true) else observation
    }
    return if (attempts != current.attempts || legacy != current.legacy)
        current.copy(version = newId("version"), attempts = immutable(attempts), legacy = legacy) else null
}

private val JOB_ID = Regex("[0-9a-f]{32}")
private fun requireJobId(value: String) { require(JOB_ID.matches(value)) { "invalid persisted job identity" } }
private fun requireId(value: String) { require(value.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) { "invalid workflow identity" } }
private fun requireSha(value: String) { require(value.matches(Regex("[0-9a-f]{64}"))) { "invalid workflow digest" } }
private fun newId(prefix: String): String = "${prefix}_${UUID.randomUUID().toString().replace("-", "") }"
private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
private fun <T> immutable(values: List<T>): List<T> = Collections.unmodifiableList(values.toList())
private fun fail(code: String, message: String): Nothing = throw WorkflowStoreException(code, message)
private fun JsonElement.asObject(): JsonObject = this as? JsonObject ?: error("object required")
private fun JsonElement.stringValue(): String = (this as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content ?: error("string required")
private fun JsonObject.string(key: String): String = getValue(key).stringValue()
private fun JsonObject.number(key: String): JsonPrimitive = (getValue(key) as? JsonPrimitive)?.takeUnless(JsonPrimitive::isString) ?: error("number required")
private fun JsonObject.boolean(key: String): Boolean = number(key).booleanOrNull ?: error("boolean required")
private fun JsonObject.optional(key: String): JsonElement? = getValue(key).takeUnless { it == JsonNull }
private fun JsonObject.optionalString(key: String): String? = optional(key)?.stringValue()
private fun JsonObject.uint(key: String): ULong = string(key).let { value -> require(value.matches(Regex("0|[1-9][0-9]{0,19}"))); value.toULong() }
private fun JsonObject.optionalUInt(key: String): ULong? = if (optional(key) == null) null else uint(key)
private fun JsonObject.keysExactly(vararg names: String) { require(keys == names.toSet()) { "missing or unknown persisted fields" } }
