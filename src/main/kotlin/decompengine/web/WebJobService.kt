package decompengine.web

import decompengine.jobs.Job
import decompengine.jobs.JobStore
import decompengine.jobs.NewWorkflowAttempt
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowAttemptRecovery
import decompengine.jobs.WorkflowAttemptStore
import decompengine.jobs.WorkflowCancellationReceipts
import decompengine.jobs.WorkflowJobInspection
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowRecoveryMode
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowStoreException
import decompengine.jobs.WorkflowTerminalReason
import decompengine.jobs.WorkflowTransition
import decompengine.jobs.recoveryDisposition
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.acp.LinuxPathEntryMetadata
import decompengine.oracle.core.OracleJson
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.atomic.AtomicLong
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.BlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.withLock
import kotlin.concurrent.write

/** Legacy adapters retain their legacy provenance; they are not durable workflow registrations. */
enum class WebWorkflow { EXPLORE, RECONSTRUCT }
sealed interface WebWorkflowAdmission {
    data class Started(val jobId: String) : WebWorkflowAdmission
    data object AlreadyRunning : WebWorkflowAdmission
    data object Unavailable : WebWorkflowAdmission
}

/** Both upload adapters must retain uncertainty before returning a recovery-required failure. */
internal fun <T> withWebUploadPublicationOutcome(
    retainUncertain: (WebJobDiagnostic) -> Unit,
    publish: () -> T,
): T = try {
    publish()
} catch (failure: Exception) {
    val jobId = when (failure) {
        is decompengine.jobs.UploadPublicationUncertainException -> failure.jobId
        is decompengine.jobs.UploadPublicationUncertain -> failure.jobId
        else -> throw failure
    }
    retainUncertain(WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
        "An upload may have been published. Reopen storage before admitting more work; do not retry blindly."))
    throw WebJobServiceException("RECOVERY_REQUIRED", "Upload publication is uncertain. Inspect storage before retrying.", failure)
}

/**
 * Terminal publication, shutdown signalling, publication decision permits and continuation launch permits share
 * this fence, independently of cleanup locks. A launch permit is granted only before the shutdown signal, under
 * the same lock that publishes it, so shutdown either refuses a launch or finds its permit and interrupts the
 * holder. At most [maximumLaunches] launch permits are outstanding at once.
 */
internal class WebCompletionPublicationFence(private val maximumLaunches: Int = 1, private val publishShutdown: () -> Unit) {
    init { require(maximumLaunches in 1..64) }
    private val mutex = ReentrantLock(true)
    private var shutdownSignalled = false
    private val launches = LinkedHashSet<WebLaunchPermit<*>>()
    fun signalShutdown() = mutex.withLock {
        shutdownSignalled = true
        try { publishShutdown() } finally { launches.forEach { it.holder.interrupt() } }
    }
    fun <T> publishCompletion(publish: () -> T): T = mutex.withLock { publish() }

    /**
     * The final permit for one output publication decision, ordered against the shutdown signal under the same
     * lock that publishes it. [admit] runs only while the signal is unpublished and the result says whether it
     * ran. A permit granted here is never revoked: shutdown then waits for that decision's terminal
     * acknowledgement in [publishCompletion] instead of racing it.
     */
    fun admitDecision(admit: () -> Unit): Boolean = mutex.withLock {
        if (shutdownSignalled) false else { admit(); true }
    }

    /**
     * Grants the calling thread a permit, or returns null after the shutdown signal or at capacity. [prepare]
     * runs under the fence and must be inert and bounded; it must not wait for, or call back into, the service.
     */
    fun <W> grantLaunch(prepare: () -> W): WebLaunchPermit<W>? = mutex.withLock {
        if (shutdownSignalled || launches.size >= maximumLaunches) null
        else WebLaunchPermit(Thread.currentThread(), prepare()).also { launches += it }
    }

    /** The holder releases its permit after the launched work returns; shutdown no longer interrupts it. */
    fun releaseLaunch(permit: WebLaunchPermit<*>) = mutex.withLock { launches.remove(permit); Unit }
}

internal class WebLaunchPermit<W>(val holder: Thread, val prepared: W)

internal fun selectWebLegacyCompletion(status: String, message: String, stopped: Boolean): Pair<String, String> =
    if (status == "complete" && stopped) "failed" to "Server stopped before the operation reported completion"
    else status to message

internal fun startupRecoveryLimitsForWeb(uiMode: WebUiMode): decompengine.jobs.WorkflowStartupRecoveryLimits =
    if (uiMode == WebUiMode.SPA) decompengine.jobs.WorkflowStartupRecoveryLimits.webLibrary()
    else decompengine.jobs.WorkflowStartupRecoveryLimits()

/** Keep the web refusal contract while retaining the coordinator's recovery context as a private cause. */
internal fun webStartupFailure(failure: Throwable): Throwable {
    val recovery = failure as? decompengine.jobs.WorkflowStoreException ?: return failure
    val maintenance = recovery.cause as? WebJobServiceException ?: return failure
    return if (recovery.code == "STARTUP_RECOVERY_INCOMPLETE" && maintenance.code == "STORE_DURABILITY_UNAVAILABLE")
        WebJobServiceException(maintenance.code, publicWebDiagnosticMessage(maintenance.code), recovery)
    else failure
}

/** toTypedArray delegates to Collection.toArray(T[]): ArrayBlockingQueue copies under its queue lock.
 * Unlike toList, it never samples size and then separately calls iterator.next for a singleton.
 */
internal fun snapshotWebWorkflowQueue(queue: BlockingQueue<Runnable>): Array<Runnable> = queue.toTypedArray()

internal data class WebDashboardRows(val jobs: List<Job>, val unavailable: List<WebJobDiagnostic>)

/** Reuse the authenticated legacy-record bytes between workflow inspection and row projection. */
internal fun memoizeJobJsonListingRead(jobId: String, source: (String, Int) -> ByteArray): (String, Int) -> ByteArray {
    val path = "$jobId/job.json"
    var cached: ByteArray? = null
    return { relative, maximum ->
        val prior = cached
        if (relative != path || prior == null || prior.size > maximum) {
            source(relative, maximum).also { if (relative == path) cached = it }
        } else prior
    }
}

internal data class WebDashboardReadLimits(
    val maximumEntries: Int = 4096,
    val maximumReadBytes: Long = 64L * 1024 * 1024,
    val maximumRetainedTextUnits: Long = 16L * 1024 * 1024,
) {
    init {
        require(maximumEntries in 1..4096)
        require(maximumReadBytes in 1..64L * 1024 * 1024)
        require(maximumRetainedTextUnits in 1..16L * 1024 * 1024)
    }
}

/** Counts successful bytes; the first incomplete physical read latches refusal before any next read. */
internal class WebDashboardReadBudget(
    private val limits: WebDashboardReadLimits = WebDashboardReadLimits(),
    private val cancellation: () -> Boolean = { false },
) {
    var entries: Int = 0; private set
    var readBytes: Long = 0; private set
    var retainedRows: Int = 0; private set
    var retainedTextUnits: Long = 0; private set
    private var failureCode: String? = null
    private var failureCause: Exception? = null

    private fun refuse(code: String, cause: Exception? = null): Nothing {
        if (failureCode == null) { failureCode = code; failureCause = cause }
        val selected = checkNotNull(failureCode)
        throw WebJobServiceException(selected, when (selected) {
            "STORE_LIMIT" -> "The complete dashboard listing exceeds its configured inspection limits."
            "SERVICE_STOPPED" -> "The dashboard listing stopped before completing."
            else -> "The complete dashboard listing could not be inspected. Preserve storage before retrying."
        }, failureCause)
    }
    fun checkpoint() {
        failureCode?.let { refuse(it) }
        if (Thread.currentThread().isInterrupted || cancellation()) refuse("SERVICE_STOPPED")
    }
    fun entry() {
        checkpoint()
        if (entries >= limits.maximumEntries) refuse("STORE_LIMIT")
        entries++
    }
    fun read(maximum: Int, reader: (Long, () -> Unit) -> ByteArray): ByteArray {
        require(maximum > 0)
        checkpoint()
        val remaining = limits.maximumReadBytes - readBytes
        if (remaining == 0L) refuse("STORE_LIMIT")
        val allowance = minOf(maximum.toLong(), remaining)
        val bytes = try { reader(allowance, ::checkpoint) } catch (failure: Exception) {
            refuse(if (failure is decompengine.repair.RepairBudgetExceededException) "STORE_LIMIT" else "JOB_STORAGE_UNAVAILABLE", failure)
        }
        if (bytes.size.toLong() > allowance || bytes.size.toLong() > limits.maximumReadBytes - readBytes) refuse("STORE_LIMIT")
        readBytes += bytes.size.toLong()
        checkpoint()
        return bytes
    }
    fun retain(textUnits: Long) {
        checkpoint()
        require(textUnits >= 0)
        if (retainedRows >= limits.maximumEntries || textUnits > limits.maximumRetainedTextUnits - retainedTextUnits) refuse("STORE_LIMIT")
        retainedRows++
        retainedTextUnits += textUnits
    }
    fun incomplete(failure: Exception): Nothing = refuse("JOB_STORAGE_UNAVAILABLE", failure)
}

internal data class WebJobLibraryEntryLimits(val maximumEntries: Int = 10_512, val maximumJobs: Int = 10_000) {
    init {
        require(maximumEntries in 1..10_512 && maximumJobs in 1..10_000 && maximumJobs <= maximumEntries)
    }
}

/** Upload refusal at library capacity; deleting jobs is the only recovery, so it is not retryable as-is. */
internal const val JOB_LIBRARY_FULL_MESSAGE =
    "The job library is at its 10,000-job capacity. Delete jobs you no longer need, then upload again."

/** The API retains its ten-thousand-job profile while counting every root entry before metadata reads. */
internal fun collectWebJobLibraryIds(
    rootEntries: Sequence<String>, checkpoint: () -> Unit,
    limits: WebJobLibraryEntryLimits = WebJobLibraryEntryLimits(),
): List<String> = try {
    checkpoint()
    var entries = 0
    val jobName = Regex("[0-9a-f]{32}")
    val ids = ArrayList<String>()
    for (name in rootEntries) {
        checkpoint()
        if (entries >= limits.maximumEntries) throw WebJobServiceException("STORE_LIMIT", "The job library exceeds its complete root-entry limit.")
        entries++
        if (jobName.matches(name)) {
            if (ids.size >= limits.maximumJobs) throw WebJobServiceException("STORE_LIMIT", "The job library exceeds its job-identity limit.")
            ids += name
        }
    }
    checkpoint()
    ids.sorted().also { checkpoint() }
} catch (failure: WebAccessDenied) { throw failure } catch (failure: WebJobServiceException) { throw failure }
catch (failure: Exception) {
    throw WebJobServiceException("JOB_STORAGE_UNAVAILABLE", "The complete job library could not be inspected. Preserve storage before retrying.", failure)
}

/** Preserve the caller's latched deadline even when a per-record catch runs around an interrupted read. */
internal fun readWebJobCollectionMetadata(
    budget: WebDashboardReadBudget, maximum: Int, progress: () -> Unit,
    reader: (Long, () -> Unit) -> ByteArray,
): ByteArray {
    progress()
    try {
        val bytes = budget.read(maximum) { allowance, check -> reader(allowance) { progress(); check() } }
        progress()
        return bytes
    } catch (failure: Exception) {
        progress()
        throw failure
    }
}

/** Full enumeration precedes reads; only compact rows survive each temporary workflow snapshot. */
internal fun collectWebDashboardRows(
    rootEntries: Sequence<String>, budget: WebDashboardReadBudget, inspect: (String) -> WebJobInspection,
): WebDashboardRows = try {
    budget.checkpoint()
    val jobName = Regex("[0-9a-f]{32}")
    val ids = ArrayList<String>()
    for (name in rootEntries) { budget.entry(); if (jobName.matches(name)) ids += name }
    val jobs = ArrayList<Job>()
    val unavailable = ArrayList<WebJobDiagnostic>()
    for (id in ids.sorted()) {
        budget.checkpoint()
        val row = inspect(id)
        budget.checkpoint() // An ordinary per-record catch cannot hide an incomplete physical read.
        when (row) {
            is WebJobInspection.Available -> {
                val job = row.presentation.job
                check(job.id == id) { "Dashboard job identity changed" }
                val metadata = job.metadata
                budget.retain(listOf(job.id, job.filename, job.status, job.createdAt, job.updatedAt,
                    job.statusMessage.orEmpty(), job.binaryPath.toString(), metadata.format, metadata.endianness,
                    metadata.osAbi, metadata.objectType, metadata.machine).sumOf { it.length.toLong() })
                jobs += job
            }
            is WebJobInspection.Unavailable -> {
                val diagnostic = row.diagnostic
                check(diagnostic.jobId == id) { "Dashboard diagnostic identity changed" }
                budget.retain(listOf(diagnostic.jobId, diagnostic.code, diagnostic.message).sumOf { it.length.toLong() })
                unavailable += diagnostic
            }
        }
    }
    budget.checkpoint()
    WebDashboardRows(jobs.sortedWith(compareByDescending<Job> { it.createdAt }.thenByDescending { it.id }),
        unavailable.sortedByDescending { it.jobId })
} catch (failure: WebJobServiceException) { throw failure } catch (failure: Exception) { budget.incomplete(failure) }

/**
 * Shared service boundary. HTTP adapters authorize before calling it. Initialization is explicit,
 * runs before requests, and recovers only an existing root; reads never acquire ownership or recover.
 * Production durable adapters remain unregistered until their limits and capabilities are qualified.
 */
class WebJobService(
    private val store: JobStore,
    private val analyzer: JobAnalyzer,
    private val reconstructor: JobReconstructor,
    executor: Executor? = null,
    workers: Int = 2,
    queueCapacity: Int = 32,
    durableAdapters: List<DurableWebWorkflowAdapter> = emptyList(),
    private val attemptStoreFactory: (Path) -> WorkflowAttemptStore = { WorkflowAttemptStore.open(it) },
    private val shutdownTimeoutMs: Long = 1000,
    maximumRetainedStorageBytes: Long = WebUploadStorage.DEFAULT_MAXIMUM_BYTES,
    private val failureDiagnostic: (Exception) -> String = { "Workflow failed; inspect its available diagnostics before retrying" },
    progressRetentionIntervalMs: Long? = null,
    private val sourceProfiles: List<decompengine.project.ReconstructionProfile> = defaultWebSourceProfiles(),
    retentionHolds: List<JobRetentionHold> = emptyList(),
    private val listingRefusalDiagnosticOutput: (String) -> Unit = {},
    /** Test seam for disposable disk-full fixtures; null measures the actual storage filesystem. */
    private val uploadAvailableBytes: (() -> Long)? = null,
) : AutoCloseable {
    private data class Registration(val adapter: DurableWebWorkflowAdapter, val limits: decompengine.jobs.WorkflowExecutionLimits,
        val harnessCapabilityId: String?) {
        /** Exact defaults, or (when adjustable) any valid lowering of each declared ceiling. */
        fun admits(requested: decompengine.jobs.WorkflowExecutionLimits): Boolean = requested == limits || (adapter.limitsAdjustable &&
            requested.wallClockMs <= limits.wallClockMs && requested.idleMs <= limits.idleMs &&
            requested.maxOutputBytes <= limits.maxOutputBytes && requested.maxToolCalls <= limits.maxToolCalls)
    }
    // One registration per workflow and harness option: an agent and an evidence-only reconstruction are distinct choices.
    private val registrations = durableAdapters.associate { (it.workflow to it.harnessCapabilityId) to Registration(it, it.limits, it.harnessCapabilityId) }.also {
        require(it.size == durableAdapters.size) { "duplicate durable workflow registration" }
        require(shutdownTimeoutMs in 0..5000) { "invalid workflow shutdown deadline" }
        require(it.values.all { row -> row.harnessCapabilityId == null || row.harnessCapabilityId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")) }) {
            "invalid registered harness capability identity"
        }
    }
    private val registeredAdapters = durableAdapters.toList()

    /** Immutable registration facts for capability reports; never execution authority. */
    internal fun durableRegistrations(): List<DurableWebWorkflowAdapter> = registeredAdapters

    /** An unnamed harness selects the workflow's only registration, preserving single-option callers. */
    private fun registrationFor(workflow: WorkflowKind, harness: String?): Registration? =
        registrations[workflow to harness] ?: if (harness == null) registrations.values.singleOrNull { it.adapter.workflow == workflow } else null
    private val maximumInFlight = run {
        require(workers in 1..2 && queueCapacity in 1..32) { "invalid workflow worker or queue bound" }
        workers + queueCapacity
    }
    private val recoveryInspections = java.util.concurrent.Semaphore(maximumInFlight)
    private val ownedExecutor = if (executor == null) {
        require(workers in 1..2 && queueCapacity in 1..32)
        ThreadPoolExecutor(workers, workers, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(queueCapacity), { task ->
            Thread(task, "decomp-web-workflow").apply { isDaemon = true }
        }, ThreadPoolExecutor.AbortPolicy())
    } else null
    private val configuredQueueCapacity = queueCapacity
    private val workflowExecutor = executor ?: ownedExecutor!!
    private val active = mutableMapOf<String, OwnedTask>()
    // Identity token, not a counter: detects even a legacy start/finish wholly inside a row read.
    // Conservatively invalidate in-flight rows on any legacy admission; retain no per-job history.
    private var legacyListingEpoch = Any()
    private val uploads = mutableMapOf<Thread, CountDownLatch>()
    private val dashboardGeneration = AtomicLong()
    private var startupCollectionSeed: WebJobCollectionSeed? = null
    /** Sidecars whose per-file metadata must be checked; absent sidecars rely on job-directory ctime/mtime. */
    @Volatile private var dashboardOrganizationIds: Set<String>? = null
    /** Excludes other writers inside the store root (the listener's audit log) during upload accounting. */
    @Volatile internal var storageWriterExclusion: (() -> Long) -> Long = { measure -> measure() }
    @Volatile private var uploadStorage = newUploadStorage(maximumRetainedStorageBytes)

    private fun newUploadStorage(maximumBytes: Long) = WebUploadStorage(
        store.storageRoot,
        maximumBytes,
        measure = { storageWriterExclusion { decompengine.jobs.RetainedStorageUsage.measure(store.storageRoot, maximumBytes).logicalBytes } },
        available = uploadAvailableBytes ?: { Files.getFileStore(store.storageRoot).usableSpace },
    )
    private val sourceCatalogEvidence = WebSourceCatalogEvidence(sourceProfiles, ::readSourceCatalogInput, ::readArtifact)
    private val programStructureCache = WebProgramStructureCache()

    /** Installs a deterministic retained-byte ceiling before tests admit any upload. */
    @Synchronized internal fun configureUploadStorageLimitForTests(maximumBytes: Long) {
        check(!closed && !stopping && uploads.isEmpty()) { "Upload storage limit can only change while upload admission is idle." }
        uploadStorage = newUploadStorage(maximumBytes)
    }
    internal var uploadStorageMeasureObserver: () -> Unit
        get() = uploadStorage.beforeMeasureObserver
        set(value) { uploadStorage.beforeMeasureObserver = value }

    /** Internal seam for deterministic publication-failure fixtures; production code never reassigns this. */
    internal var uploadPublisher = decompengine.jobs.StagedJobUpload(store.storageRoot)
    private val publicationFailures = ConcurrentHashMap<String, WebJobDiagnostic>()
    /** Internal seams for disk-full/read-only and interrupted-cleanup fixtures. */
    internal var organizationWriter: decompengine.jobs.JobOrganizationWriter = decompengine.jobs.AtomicJobOrganizationWriter
    internal var deletionFaults: decompengine.jobs.JobDeletionFaults = decompengine.jobs.JobDeletionFaults {}
    private var deletions: decompengine.jobs.JobDeletionStore? = null
    private val deletionWorkers = mutableMapOf<Thread, CountDownLatch>()
    /** One purger per operation: request and maintenance passes must never traverse the same tree. */
    private val purgingOperations = mutableSetOf<String>()
    private var lastResumedDeletion: String? = null
    private val downloadLeases = mutableMapOf<String, Int>()
    private data class LeasedReportContext(val jobId: String, val context: WebReportContext)
    private val leasedReportContext = ThreadLocal<LeasedReportContext?>()
    /** Reservations bridge job deletion admission with Git's own admission without nesting locks. */
    private val pendingGitAdmissions = mutableMapOf<String, Int>()
    private val holds = java.util.concurrent.CopyOnWriteArrayList(retentionHolds)
    // Queue observers never take the service monitor. This fence only publishes/releases storage;
    // it is never held while acquiring that monitor or invoking an adapter.
    private val attemptReadLifetime = ReentrantReadWriteLock()
    private var attempts: WorkflowAttemptStore? = null
    private var startupRecoveryLimits = decompengine.jobs.WorkflowStartupRecoveryLimits()
    @Volatile private var initialized = false
    @Volatile private var stopping = false
    @Volatile private var closed = false
    /** Deterministic freshness boundary for startup-seed qualification. */
    internal var dashboardFreshnessClock: () -> Long = System::currentTimeMillis
    private val completionPublication = WebCompletionPublicationFence(maximumInFlight) { stopping = true }
    private val retentionJobs = java.util.ArrayDeque<String>()
    private val retentionRuns = java.util.ArrayDeque<Pair<String, String>>()
    private var retentionCycleActive = false
    @Volatile private var retentionStatus = WebProgressRetentionStatus(progressRetentionIntervalMs != null, 0, 0, 0, null)
    private val retentionWorker = progressRetentionIntervalMs?.let { interval ->
        WebProgressRetentionWorker(interval, ::runProgressRetentionBatch) {
            synchronized(this) { releaseIfQuiescent() }
        }
    }

    // Immutable observation only: a bootstrap read must not wait for storage work.
    internal fun progressRetentionStatus(): WebProgressRetentionStatus = retentionStatus

    /** At most 32 discovery/attempt units per tick. Release the service monitor between each unit. */
    private fun runProgressRetentionBatch() {
        resumeOnePendingDeletion()
        repeat(32) {
            val continueBatch = synchronized(this) {
                if (!initialized || closed || stopping || attempts == null || publicationFailures.isNotEmpty() || uploads.isNotEmpty() || deletionWorkers.isNotEmpty())
                    return@synchronized false
                try {
                    if (retentionRuns.isNotEmpty()) {
                        val (jobId, runId) = retentionRuns.removeFirst()
                        val result = expireProgressJournal(jobId, runId, protectedFromRetention = false)
                        retentionStatus = retentionStatus.copy(examined = incrementRetentionCount(retentionStatus.examined),
                            expired = if (result == decompengine.jobs.ProgressRetentionResult.EXPIRED) incrementRetentionCount(retentionStatus.expired) else retentionStatus.expired)
                        true
                    } else {
                        if (retentionJobs.isEmpty()) {
                            if (retentionCycleActive) { retentionCycleActive = false; return@synchronized false }
                            retentionJobs.addAll(store.jobIds())
                            retentionCycleActive = true
                            if (retentionJobs.isEmpty()) { retentionCycleActive = false; return@synchronized false }
                        }
                        val jobId = retentionJobs.removeFirst()
                        val inspection = inspectStoredJob(attempts!!, jobId)
                        if (inspection is WorkflowJobInspection.Available) {
                            // One bounded attempt inventory at a time; each decision is revalidated on execution.
                            retentionRuns.addAll(inspection.snapshot.attempts.map { jobId to it.runId })
                        } else recordRetentionFailure("JOB_RECORD_UNAVAILABLE")
                        true
                    }
                } catch (failure: Exception) {
                    val code = when (failure) {
                        is WebJobServiceException -> failure.code
                        is WorkflowStoreException -> failure.code
                        else -> "RETENTION_UNAVAILABLE"
                    }
                    recordRetentionFailure(code)
                    retentionCycleActive // A failed root inventory must wait for the next tick.
                }
            }
            if (!continueBatch || Thread.currentThread().isInterrupted) return
        }
    }
    private fun incrementRetentionCount(value: Long) = if (value == Long.MAX_VALUE) value else value + 1
    private fun recordRetentionFailure(code: String) {
        retentionStatus = retentionStatus.copy(failures = incrementRetentionCount(retentionStatus.failures),
            lastFailureCode = code.takeIf { it.matches(Regex("[A-Z][A-Z0-9_]{0,63}")) } ?: "RETENTION_UNAVAILABLE")
    }

    /** Aggregate executor telemetry only; independent readings are approximate, never admission authority.
     * Passive sampling does not acquire the monitor used for storage and workflow transitions.
     */
    fun schedulerSnapshot(): WebSchedulerSnapshot {
        requireInitializedRead()
        val sampledAt = java.time.Instant.now()
        val pool = ownedExecutor ?: return WebSchedulerSnapshot.Unavailable(sampledAt)
        return WebSchedulerSnapshot.Available(sampledAt, stopping, pool.activeCount, pool.maximumPoolSize,
            pool.queue.size, configuredQueueCapacity)
    }

    /**
     * Sampled position of one queued attempt. The executor queue is FIFO, but queued work can be
     * cancelled or stopped, two workers start tasks independently and the attempt record and queue are
     * read separately, so the result is approximate. Only a count of other queued tasks is exposed.
     * Like [schedulerSnapshot], this does not acquire the service monitor.
     */
    fun queuePosition(jobId: String, runId: String): WebQueuePosition {
        val attempt = queuePositionAttempt(jobId, runId)
        val sampledAt = java.time.Instant.now()
        if (attempt.state != WorkflowRunState.QUEUED) return WebQueuePosition.NotQueued(sampledAt, attempt.state)
        val pool = ownedExecutor ?: return WebQueuePosition.Unavailable(sampledAt, "EXTERNAL_EXECUTOR")
        val queued = snapshotWebWorkflowQueue(pool.queue)
        val index = queued.indexOfFirst { it is DurableTask && it.jobId == jobId && it.attempt.runId == runId }
        if (index < 0) return WebQueuePosition.Unavailable(sampledAt, "NOT_IN_LOCAL_QUEUE")
        val limit = pool.maximumPoolSize
        return WebQueuePosition.Queued(sampledAt, index + 1, queued.size.coerceIn(index + 1, 32),
            pool.activeCount.coerceIn(0, limit), limit)
    }

    private fun queuePositionAttempt(jobId: String, runId: String): WorkflowAttempt = attemptReadLifetime.read {
        requireInitializedRead()
        fun checkPublication() {
            publicationFailures[jobId]?.let { throw WebJobServiceException(it.code, it.message) }
        }
        checkPublication()
        val owner = attempts ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        val inspected = inspectStoredJob(owner, jobId)
        // Shutdown or uncertain publication may have begun during the bounded storage read.
        requireInitializedRead()
        checkPublication()
        val available = when (inspected) {
            is WorkflowJobInspection.Available -> inspected
            is WorkflowJobInspection.Unavailable -> throw WebJobServiceException(inspected.diagnostic.code, inspected.diagnostic.message)
        }
        available.snapshot.attempts.singleOrNull { it.runId == runId }
            ?: throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
    }

    /** Serialize with terminal publication before acquiring the service, executor or listener cleanup locks. */
    internal fun signalShutdown() = completionPublication.signalShutdown()

    @Synchronized fun beginShutdown() { completionPublication.signalShutdown(); retentionWorker?.stop() }

    /** True when the service is closed and no workflows or uploads remain; ownership-handoff evidence. */
    internal fun isIdle(): Boolean = synchronized(this) { closed && active.isEmpty() && uploads.isEmpty() && deletionWorkers.isEmpty() && retentionWorker?.isIdle != false }

    /** Invoked whenever quiescence is (re)established after close; used to release outer ownership. */
    internal var onQuiescent: (() -> Unit)? = null

    @Synchronized
    fun initializeExistingStorage() = initializeExistingStorage { false }

    @Synchronized
    internal fun initializeExistingStorage(cancellation: () -> Boolean) =
        initializeExistingStorage(decompengine.jobs.WorkflowStartupRecoveryLimits(), cancellation)

    @Synchronized
    internal fun initializeExistingStorage(limits: decompengine.jobs.WorkflowStartupRecoveryLimits, cancellation: () -> Boolean) {
        initializeExistingStorage(limits, cancellation, {})
    }

    @Synchronized
    internal fun initializeExistingStorage(
        limits: decompengine.jobs.WorkflowStartupRecoveryLimits,
        cancellation: () -> Boolean,
        onPublicationRecoveryEntry: () -> Unit,
    ) {
        check(!closed && active.isEmpty()) { "Storage initialization requires an idle service" }
        if (initialized) return
        val initializationStarted = System.nanoTime()
        val dashboardSeedDisabled = java.lang.Boolean.getBoolean("decomp.web.dashboardSeedDisabled")
        val storageRootPresent = Files.exists(store.storageRoot, NOFOLLOW_LINKS)
        startupRecoveryLimits = limits
        fun checkCancellation() {
            if (stopping || Thread.currentThread().isInterrupted || cancellation()) throw decompengine.jobs.WorkflowStoreException(
                "RECOVERY_CANCELLED", "Startup recovery was cancelled; preserve any already reconciled storage.", attempts != null)
        }
        checkCancellation()
        if (storageRootPresent) {
            acquireAndRecover(cancellation, dashboardSeedDisabled, onPublicationRecoveryEntry)
            // Interrupted purges resume before any request is admitted; a rename that never
            // happened is recorded as failed and its job is retained unchanged.
            deletions?.let { journal ->
                for (pending in journal.pending()) {
                    checkCancellation()
                    val running = journal.reconcileBeforePurge(pending)
                    if (running.state == decompengine.jobs.JobDeletionState.RUNNING) {
                        journal.record(running, journal.purge(running, { !stopping && !cancellation() }))
                    }
                }
            }
        }
        checkCancellation()
        initialized = true
        if (!stopping) retentionWorker?.start()
        emitStartupCollectionObservation(dashboardSeedDisabled, storageRootPresent,
            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - initializationStarted))
    }

    /** Emits only bounded startup-seed facts; it never inspects or consumes the retained seed. */
    private fun emitStartupCollectionObservation(dashboardSeedDisabled: Boolean, storageRootPresent: Boolean, initializationMs: Long) {
        val retainedSeed = startupCollectionSeed
        val status = when {
            !storageRootPresent -> "no-data"
            dashboardSeedDisabled -> "disabled"
            retainedSeed != null -> "seeded"
            else -> "ineligible"
        }
        val observation = JsonObject(mapOf(
            "schemaVersion" to JsonPrimitive(1),
            "seedStatus" to JsonPrimitive(status),
            "seedRows" to JsonPrimitive(if (status == "seeded") retainedSeed!!.rows.size else 0),
            "seedBytes" to JsonPrimitive(if (status == "seeded") retainedSeed!!.bytes else 0L),
            "initializationMs" to JsonPrimitive(initializationMs.coerceAtLeast(0L)),
        ))
        System.err.println("Web job-library startup observation: $observation")
    }

    private fun acquireAndRecover(cancellation: () -> Boolean = { false },
        dashboardSeedDisabled: Boolean = java.lang.Boolean.getBoolean("decomp.web.dashboardSeedDisabled"), onPublicationRecoveryEntry: () -> Unit = {}): WorkflowAttemptStore {
        attempts?.let { return it }
        if (stopping || Thread.currentThread().isInterrupted || cancellation()) throw decompengine.jobs.WorkflowStoreException(
            "RECOVERY_CANCELLED", "Startup recovery was cancelled before acquiring storage.")
        val acquired = attemptStoreFactory(store.storageRoot)
        val budget = decompengine.jobs.WorkflowStartupRecoveryBudget(
            startupRecoveryLimits, { stopping || cancellation() }, onPublicationRecoveryEntry,
        )
        // Cache seeding is optional work. Give it an independent byte allowance so parsing rich
        // organization sidecars cannot consume or latch the budget required for recovery.
        val seedBudget = decompengine.jobs.WorkflowStartupRecoveryBudget(startupRecoveryLimits, { stopping || cancellation() })
        var recoveryCompleted = false
        val freshSince = dashboardFreshnessClock()
        fun seedCheckpoint() { seedBudget.checkpoint() }
        val seedBefore = if (dashboardSeedDisabled) null else try {
            dashboardStorageStamp(freshSince, ::seedCheckpoint).takeIf { it.cacheable }
        } catch (_: Exception) { null }
        val seedRows = ArrayList<WebJobCollectionRow>()
        var seedBytes = 0L
        var seedEligible = seedBefore != null
        // The one admitted scan's run inventory. Later startup phases use it instead of reading every job's
        // records again, which could exhaust the metadata allowance of a clean library by rereads alone.
        val inventory = LinkedHashMap<String, decompengine.jobs.WorkflowStartupJobInventory>()
        // Every job record still passes the store's full decoder, on the bytes the scan already captured. A
        // refusal is raised where startup used to read the record again, so the outcome is unchanged.
        val invalidJobRecords = LinkedHashMap<String, Exception>()
        try {
            val admittedIds = acquired.recoverForStartup(limits = startupRecoveryLimits, budget = budget,
                inventory = { scanned, jobJson ->
                    inventory[scanned.jobId] = scanned
                    try { store.decodeJobRecord(scanned.jobId, OracleJson.parse(jobJson).jsonObject) }
                    catch (failure: Exception) { invalidJobRecords[scanned.jobId] = failure }
                },
                observe = { jobId, inspected, jobJson, mutationPlanned ->
                    if (seedEligible) {
                        if (mutationPlanned) { seedEligible = false; seedRows.clear() }
                        else try {
                            val raw = store.decodeJobRecord(jobId, OracleJson.parse(jobJson).jsonObject)
                            val latest = inspected.snapshot.latestRun
                            val legacyInterrupted = latest == null && inspected.snapshot.legacy.recoveredInterrupted &&
                                raw.status in setOf("queued", "analyzing")
                            val projected = when {
                                latest != null -> raw.copy(status = legacyStatus(latest.state),
                                    updatedAt = (latest.endedAt ?: latest.startedAt ?: latest.createdAt).toString(),
                                    statusMessage = "Workflow ${latest.workflow.wireName}: ${latest.state.wireName}. Completion does not establish acceptance.")
                                legacyInterrupted -> raw.copy(status = "failed",
                                    statusMessage = "Historical legacy work was interrupted; its workflow identity is unknown.")
                                else -> raw
                            }
                            val organization = decompengine.jobs.JobOrganizationStore(store.storageRoot, organizationWriter)
                                .read(jobId) { relative, maximum ->
                                    seedCheckpoint()
                                    val bytes = decompengine.repair.readStableRegularFile(store.storageRoot, relative,
                                        seedBudget.readAllowance(maximum), cancellationCheck = ::seedCheckpoint).bytes
                                    seedBudget.chargeRead(bytes.size.toLong())
                                    bytes
                                }
                            val reports = latest?.let { context(jobId, it.runId) }
                                ?: WebReportContext(store.storageRoot.resolve(jobId).resolve("reports"))
                            val item = webJob(WebJobPresentation(projected, inspected.snapshot, reports,
                                inspected.diagnostics.map { publicWorkflowDiagnostic(it.code) }, legacyInterrupted, organization))
                            val bytes = item.toString().toByteArray(StandardCharsets.UTF_8).size
                            if (bytes > 4096 || seedBytes + bytes + seedBefore!!.retainedBytes > 16L * 1024 * 1024) {
                                seedEligible = false; seedRows.clear()
                            } else {
                                seedRows += WebJobCollectionRow(item, java.time.Instant.parse(item.getValue("createdAt").jsonPrimitive.content), jobId, bytes)
                                seedBytes += bytes
                            }
                        } catch (_: Exception) { seedEligible = false; seedRows.clear() }
                    }
                }, beforeChanges = { check ->
                check()
                try {
                    store.prepareStorageDirectories()
                } catch (failure: Exception) {
                    throw WebJobServiceException("STORE_DURABILITY_UNAVAILABLE",
                        "Store directory durability could not be confirmed. Preserve stored data and verify filesystem support before retrying.", failure)
                }
                check()
                decompengine.jobs.UploadStagingRecovery.recover(store.storageRoot, check)
            })
            recoveryCompleted = true
            val rereadJobs = recoverPendingOutputPublications(acquired, admittedIds, inventory, invalidJobRecords, budget)
            if (seedEligible && seedBefore != null) try {
                val after = dashboardStorageStamp(freshSince, ::seedCheckpoint)
                val idsDigest = MessageDigest.getInstance("SHA-256").also { hash -> seedRows.map { it.jobId }.sorted().forEach { hash.update(it.toByteArray(StandardCharsets.UTF_8)); hash.update(0.toByte()) } }
                    .digest().let { HexFormat.of().formatHex(it) }
                if (after.cacheable && after == seedBefore && after.jobIdsDigest == idsDigest && seedBytes + after.retainedBytes <= 16L * 1024 * 1024) {
                    startupCollectionSeed = WebJobCollectionSeed(dashboardGeneration.get(), after,
                        seedRows.sortedWith(compareBy<WebJobCollectionRow> { it.createdAt }.thenBy { it.jobId }), seedBytes + after.retainedBytes)
                }
            } catch (_: Exception) { /* Startup seed is an optional optimization. */ }
            deletions = decompengine.jobs.JobDeletionStore(store.storageRoot, faults = { point -> deletionFaults.hit(point) }).also { journal ->
                try { journal.load() } catch (failure: WorkflowStoreException) {
                    throw WebJobServiceException(failure.code, "The job deletion journal is invalid. Preserve it before reopening storage.", failure)
                }
            }
            attemptReadLifetime.write { attempts = acquired }
            if (registrations.values.any { it.adapter.publication != null }) {
                reconcileStartupPublications(acquired, admittedIds, inventory, rereadJobs, budget)
            }
            budget.checkpoint()
            return acquired
        } catch (failure: Throwable) {
            attemptReadLifetime.write { attempts = null }
            try { acquired.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
            // A store failure already marked outcome-unknown carries the same uncertainty; keep its code.
            val reported = if (recoveryCompleted && !(failure is WorkflowStoreException && failure.outcomeUnknown)) {
                val code = when (failure) {
                    is WebJobServiceException -> failure.code
                    is WorkflowStoreException -> failure.code
                    else -> "JOB_STORAGE_UNAVAILABLE"
                }
                WebJobServiceException(code, publicWebDiagnosticMessage(code), failure, recoveryMayHaveChanged = true)
            } else failure
            throw webStartupFailure(reported)
        }
    }

    /**
     * A process can die after the publication decision but before the durable attempt transition.
     * Recover every retained run journal before serving reads or admitting another attempt; run
     * roots are distinct, so opening only the next attempt would never reach the interrupted root.
     *
     * Report roots come from [inventory], the admitted scan's bounded run inventory. A clean root costs
     * only its bounded directory listing; job and attempt records are read again (against [budget]) only
     * for a job that has transaction residue or a retained repair receipt. Returns the jobs whose
     * recorded attempts recovery may have changed.
     */
    private fun recoverPendingOutputPublications(
        owner: WorkflowAttemptStore,
        admittedIds: List<String>,
        inventory: Map<String, decompengine.jobs.WorkflowStartupJobInventory>,
        invalidJobRecords: Map<String, Exception>,
        budget: decompengine.jobs.WorkflowStartupRecoveryBudget,
    ): Set<String> {
        val residuePrefixes = listOf(".reconstruction-stage-", ".reconstruction-previous-", ".publication-")
        val changed = LinkedHashSet<String>()
        // A committed tree's build contract is recovery evidence too: charge it and keep it cancellable.
        val readContract: WebContractReader = { tree, relative, maximum -> budget.readEvidence(tree, relative, maximum) }
        for (jobId in admittedIds) {
            budget.checkpoint()
            invalidJobRecords[jobId]?.let { throw it }
            val runs = inventory[jobId]?.runs.orEmpty()
            // Legacy reconstructions publish in reports/; durable attempts publish in their
            // isolated reports/runs/<runId>/ roots. Both need journal recovery before the
            // service accepts readers. Reopening storage must not leave a legacy transaction
            // stranded merely because it has no WorkflowAttempt record.
            val reportRoots = buildList<Pair<Path, String?>> {
                store.existingReportsDirectory(jobId)?.let { add(it to null) }
                runs.forEach { run ->
                    budget.publicationRecoveryEntry()
                    budget.checkpoint()
                    val publicationRun = run.runId.takeIf { run.workflow in setOf(
                        decompengine.jobs.WorkflowKind.RECONSTRUCT, decompengine.jobs.WorkflowKind.REPAIR,
                    ) }
                    add(store.runReportsDirectory(jobId, run.runId) to publicationRun)
                }
            }.distinctBy { it.first }
            // Recovery-specific metadata, loaded at most once and only for a job with residue.
            var recoveryRecords: Pair<Job, decompengine.jobs.WorkflowJobSnapshot>? = null
            for ((reports, publicationRunId) in reportRoots) {
                budget.publicationRecoveryEntry()
                budget.checkpoint()
                if (!Files.isDirectory(reports, NOFOLLOW_LINKS)) continue
                val hasTransactionState = LinuxFilesystemSyscalls.openRoot(reports).use { root ->
                    val names = LinuxFilesystemSyscalls.directoryEntryNames(root,
                        decompengine.project.ReconstructionOutputTree.MAX_ENTRIES,
                        cancellationCheck = budget::checkpoint,
                        onEntry = { budget.publicationRecoveryEntry() })
                    names.any { name -> name == decompengine.project.ReconstructionOutputWorkspace.PUBLICATION ||
                        name == decompengine.project.ReconstructionOutputWorkspace.SWITCH ||
                        residuePrefixes.any(name::startsWith) }
                }
                if (hasTransactionState) {
                    budget.checkpoint()
                    val (job, snapshot) = recoveryRecords ?: run {
                        val inspected = owner.inspectForStartupRecovery(jobId, budget)
                        // An exhausted or cancelled budget is latched; report it rather than the unread record.
                        budget.checkpoint()
                        val recorded = (inspected as? WorkflowJobInspection.Available)?.snapshot
                            ?: throw WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE",
                                "A job with a retained publication transaction has no readable workflow record.")
                        (store.getForStartupRecovery(jobId, budget) to recorded).also { recoveryRecords = it }
                    }
                    changed += jobId
                    val publicationAttempt = publicationRunId?.let { runId -> snapshot.attempts.singleOrNull { it.runId == runId } }
                    val reconcileCommitted = {
                        when (publicationAttempt?.workflow) {
                            decompengine.jobs.WorkflowKind.RECONSTRUCT -> {
                                val contractCandidate = reconstructionCandidate(reports.resolve("source-tree"), readContract)
                                // Candidate derivation reports a refused read as absence; surface the latch first.
                                budget.checkpoint()
                                val candidate = contractCandidate
                                    ?: throw WorkflowStoreException("COMMITTED_RECONSTRUCTION_CANDIDATE_UNAVAILABLE",
                                        "The committed reconstruction has no verifiable candidate receipt.")
                                owner.reconcileCommittedReconstruction(jobId, publicationAttempt.runId, candidate, budget)
                            }
                            decompengine.jobs.WorkflowKind.REPAIR -> reconcileCommittedRepairAtStartup(
                                owner, jobId, publicationAttempt, reports.resolve("source-tree"), budget, readContract)
                            else -> Unit
                        }
                        Unit
                    }
                    decompengine.project.ReconstructionOutputWorkspace.openForStartupRecovery(
                        reports, job.binaryPath, budget, reconcileCommitted,
                    ).use { }
                }
            }
            // A prepared receipt whose journal was recovered as `preparing`/`staged` never
            // committed a tree. Clear it only after every run root has completed recovery.
            runs.filter { it.workflow == decompengine.jobs.WorkflowKind.REPAIR && it.repairPublicationReceipt }.forEach { run ->
                budget.checkpoint()
                changed += jobId
                owner.clearAbortedRepairPublicationReceipt(jobId, run.runId, budget)
            }
        }
        return changed
    }

    /**
     * Bind a committed repair tree to its attempt from ONE budget-charged, cancellable capture of the tree's
     * graph. The run is the exact one named by the attempt's dispatch binding or pre-decision receipt; the
     * candidate, the terminal outcome and the binding check all come from that capture.
     */
    private fun reconcileCommittedRepairAtStartup(
        owner: WorkflowAttemptStore,
        jobId: String,
        attempt: WorkflowAttempt,
        project: Path,
        budget: decompengine.jobs.WorkflowStartupRecoveryBudget,
        readContract: WebContractReader,
    ) {
        val receipt = attempt.repairPublicationReceipt
        val binding = attempt.repairBinding ?: receipt?.binding
        val graphRunId = binding?.graphRunId ?: receipt?.graphRunId ?: attempt.repairGraphRunId
        val committed = captureRepairPublication(project, graphRunId, binding, allowTestOnly = true,
            reserveCapture = budget::reserveEvidence, cancel = budget::checkpoint, readContract = readContract)
        budget.checkpoint()
        // A tree without a repair graph is identified by its build contract; only the durable receipt (or the
        // already acknowledged attempt) can then supply the terminal classification.
        val terminal = committed?.terminal
            ?: receipt?.let { it.state to it.reason }
            ?: attempt.takeIf { it.state in setOf(WorkflowRunState.COMPLETED, WorkflowRunState.FAILED) }
                ?.let { recorded -> recorded.terminalReason?.let { recorded.state to it } }
        if (committed == null || terminal == null) throw WorkflowStoreException("COMMITTED_REPAIR_CANDIDATE_UNAVAILABLE",
            if (binding != null) "The recovered repair graph differs from its prepared dispatch binding."
            else "The committed repair has no verifiable terminal outcome and candidate.")
        owner.reconcileCommittedRepair(jobId, attempt.runId, committed.candidate, terminal.first, terminal.second,
            startup = budget, binding = binding, graphRunId = committed.graphRunId)
    }


    private fun writableStore(): WorkflowAttemptStore {
        if (closed || stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        requirePublicationAvailable()
        if (!initialized) initializeExistingStorage()
        return acquireAndRecover()
    }

    private fun requirePublicationAvailable() {
        if (publicationFailures.isNotEmpty()) throw WebJobServiceException("RECOVERY_REQUIRED",
            "Workflow publication failed. Stop the service and reopen storage to reconcile before admitting more work.")
    }

    private fun inspectStoredJob(owner: WorkflowAttemptStore, jobId: String): WorkflowJobInspection {
        if (!jobId.matches(Regex("[0-9a-f]{32}"))) throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        val result = try { owner.inspect(jobId) } catch (failure: WorkflowStoreException) {
            if (failure.code == "JOB_NOT_FOUND") throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
            throw failure
        }
        if (result is WorkflowJobInspection.Unavailable && result.diagnostic.code == "JOB_NOT_FOUND") {
            throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        }
        return if (result is WorkflowJobInspection.Unavailable) {
            WorkflowJobInspection.Unavailable(result.jobId, publicWorkflowDiagnostic(result.diagnostic.code))
        } else result
    }

    private fun requireInitializedRead() {
        if (!initialized) throw WebJobServiceException("SERVICE_NOT_INITIALIZED", "Job storage must be initialized before serving reads.")
        if (closed) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopped.")
    }

    /** Bounded display-only inspection; never acquires ownership, replays work or removes files. */
    /** A cached row image is reusable only while owned writes are quiescent and certain. */
    @Synchronized
    internal fun dashboardCollectionVersion(): Long? {
        if (!initialized || closed || stopping || uploads.isNotEmpty() || active.isNotEmpty() ||
            deletionWorkers.isNotEmpty() || purgingOperations.isNotEmpty() || publicationFailures.isNotEmpty() ||
            dashboardOrganizationIds == null) return null
        return dashboardGeneration.get()
    }

    /** Consume the recovery-seeded image once; request-time storage stamping remains mandatory. */
    @Synchronized
    internal fun takeDashboardCollectionSeed(): WebJobCollectionSeed? {
        val seed = startupCollectionSeed
        startupCollectionSeed = null
        if (java.lang.Boolean.getBoolean("decomp.web.dashboardSeedDisabled")) return null
        if (seed == null || dashboardCollectionVersion() != seed.version) return null
        return seed
    }

    /** Test hook run after job enumeration and stamping, before the final root metadata check. */
    @Volatile internal var dashboardStampBeforeRootRecheck: (() -> Unit)? = null

    /** Test hook: maps the real before/after root-metadata equality to the value the stamp uses. */
    @Volatile internal var dashboardRootStampsEqual: ((Boolean) -> Boolean)? = null

    /**
     * Revalidate the persisted inputs used by the dashboard image, including writes performed
     * through another JobStore instance or by a cooperating external process. This is metadata
     * only: no job JSON or organization JSON is opened or parsed on a cache hit. A recent ctime/mtime disables reuse
     * briefly to avoid caching across filesystems with coarse timestamp resolution.
     *
     * The storage root contributes only its identity and its job-id entry names. Service-owned
     * siblings such as the lazily created `.web-audit` directory or `.web-owner.lock` change the
     * root's timestamps and link count without changing any job, so they must not invalidate the
     * image. The root's full metadata is still compared before and after stamping, so a root
     * change during stamping marks the stamp uncacheable. Job additions and removals still change
     * the hashed job-id names, and replacements or edits still change the per-job directory and
     * file stamps.
     */
    internal fun dashboardStorageStamp(freshSinceMillis: Long, checkpoint: () -> Unit): WebJobCollectionStamp {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("web-job-library-stamp-v4".toByteArray(StandardCharsets.US_ASCII))
        var cacheable = true
        var inventoryComplete = true
        val knownOrganizations = dashboardOrganizationIds
        val observedOrganizations = linkedSetOf<String>()
        var probe = try { LinuxFilesystemSyscalls.pathMetadataProbe() } catch (_: Exception) { null }
        data class EntryStamp(
            val device: Long, val inode: Long, val mode: Int, val links: Int, val size: Long,
            val modifiedSeconds: Long, val modifiedNanoseconds: Int,
            val changedSeconds: Long, val changedNanoseconds: Int, val complete: Boolean,
        )
        val record = ByteBuffer.allocate(64).order(ByteOrder.BIG_ENDIAN)
        fun addRecord(tag: Int, state: Int, entry: EntryStamp? = null) {
            record.clear()
            record.putInt(tag)
            record.put(state.toByte())
            record.put((if (entry?.complete == true) 1 else 0).toByte())
            record.putLong(entry?.device ?: 0L)
            record.putLong(entry?.inode ?: 0L)
            record.putInt(entry?.mode ?: 0)
            record.putInt(entry?.links ?: 0)
            record.putLong(entry?.size ?: 0L)
            record.putLong(entry?.modifiedSeconds ?: 0L)
            record.putInt(entry?.modifiedNanoseconds ?: 0)
            record.putLong(entry?.changedSeconds ?: 0L)
            record.putInt(entry?.changedNanoseconds ?: 0)
            digest.update(record.array(), 0, record.position())
        }
        fun addName(tag: Int, name: String) {
            val encoded = name.toByteArray(StandardCharsets.UTF_8)
            record.clear()
            record.putInt(tag)
            record.putInt(encoded.size)
            digest.update(record.array(), 0, record.position())
            digest.update(encoded)
        }
        fun atOrAfter(seconds: Long, nanoseconds: Int, epochMillis: Long): Boolean {
            val thresholdSeconds = Math.floorDiv(epochMillis, 1_000L)
            val thresholdNanoseconds = Math.floorMod(epochMillis, 1_000L) * 1_000_000
            return seconds > thresholdSeconds || seconds == thresholdSeconds && nanoseconds >= thresholdNanoseconds
        }
        fun stampFile(path: Path, tag: Int, expectedKind: Int, missingAllowed: Boolean, identityOnly: Boolean = false): EntryStamp? {
            checkpoint()
            var entry: LinuxPathEntryMetadata? = null
            if (probe != null) try {
                entry = probe!!.stat(path)
            } catch (_: UnsupportedOperationException) {
                probe?.close()
                probe = null
            } catch (_: Exception) {
                addRecord(tag, 3)
                cacheable = false
                inventoryComplete = false
                return null
            }
            var stamp: EntryStamp?
            if (probe == null) {
                val attributes = try {
                    Files.readAttributes(path, "unix:dev,ino,mode,nlink,size,lastModifiedTime,ctime", NOFOLLOW_LINKS)
                } catch (_: NoSuchFileException) {
                    addRecord(tag, 1)
                    if (!missingAllowed) cacheable = false
                    null
                } catch (_: Exception) {
                    addRecord(tag, 3)
                    cacheable = false
                    inventoryComplete = false
                    return null
                }
                if (attributes == null) return null
                val modified = (attributes["lastModifiedTime"] as? FileTime)?.toInstant()
                val changed = (attributes["ctime"] as? FileTime)?.toInstant()
                val device = attributes["dev"] as? Number
                val inode = attributes["ino"] as? Number
                val mode = attributes["mode"] as? Number
                val links = attributes["nlink"] as? Number
                val size = attributes["size"] as? Number
                stamp = EntryStamp(device?.toLong() ?: 0L, inode?.toLong() ?: 0L,
                    mode?.toInt() ?: 0, links?.toInt() ?: 0, size?.toLong() ?: 0L,
                    modified?.epochSecond ?: 0L, modified?.nano ?: 0,
                    changed?.epochSecond ?: 0L, changed?.nano ?: 0,
                    device != null && inode != null && mode != null && links != null && size != null && modified != null && changed != null)
            } else {
                if (entry == null) {
                    addRecord(tag, 1)
                    if (!missingAllowed) cacheable = false
                    return null
                }
                stamp = EntryStamp(entry.device, entry.inode, entry.mode, entry.linkCount, entry.size,
                    entry.modifiedSeconds, entry.modifiedNanoseconds, entry.changedSeconds, entry.changedNanoseconds, entry.complete)
            }
            val observed = checkNotNull(stamp)
            val current = if (identityOnly) EntryStamp(observed.device, observed.inode, observed.mode, 0, 0L, 0L, 0, 0L, 0, observed.complete)
                else observed
            addRecord(tag, 2, current)
            if (!current.complete || current.mode and 0xf000 != expectedKind) cacheable = false
            if (!identityOnly && (atOrAfter(current.modifiedSeconds, current.modifiedNanoseconds, freshSinceMillis - 2_000L) ||
                atOrAfter(current.changedSeconds, current.changedNanoseconds, freshSinceMillis - 2_000L))) cacheable = false
            // Callers compare full metadata; identity-only entries limit only what enters the digest.
            return observed
        }

        try {
        val root = store.storageRoot
        val rootBefore = stampFile(root, 1, 0x4000, missingAllowed = true, identityOnly = true)
        if (rootBefore == null) {
            if (inventoryComplete) dashboardOrganizationIds = emptySet()
            val emptyIds = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest())
            return WebJobCollectionStamp(HexFormat.of().formatHex(digest.digest()), emptyIds, cacheable)
        }
        // Bounded by the root-entry limit; only published job-id names (never `.upload-*`
        // staging or service-owned siblings) are returned.
        fun publishedJobIds(): List<String> {
            val allNames = try {
                Files.newDirectoryStream(root).use { entries ->
                    val names = ArrayList<String>()
                    for (entry in entries) {
                        checkpoint()
                        if (names.size >= WebJobLibraryEntryLimits().maximumEntries) {
                            cacheable = false
                            break
                        }
                        names += entry.fileName.toString()
                    }
                    names.sorted()
                }
            } catch (_: Exception) {
                cacheable = false
                inventoryComplete = false
                emptyList()
            }
            return try { collectWebJobLibraryIds(allNames.asSequence(), checkpoint) }
            catch (_: Exception) { cacheable = false; inventoryComplete = false; emptyList() }
        }
        val ids = publishedJobIds()
        for (id in ids) addName(2, id)
        val jobIdsDigest = MessageDigest.getInstance("SHA-256").also { hash ->
            ids.forEach { id -> hash.update(id.toByteArray(StandardCharsets.UTF_8)); hash.update(0.toByte()) }
        }.digest().let { HexFormat.of().formatHex(it) }
        for (id in ids) {
            val directory = root.resolve(id)
            val directoryState = stampFile(directory, 3, 0x4000, missingAllowed = false)
            if (directoryState == null) {
                cacheable = false
                inventoryComplete = false
                continue
            }
            stampFile(directory.resolve("job.json"), 4, 0x8000, missingAllowed = false)
            stampFile(directory.resolve(decompengine.jobs.WorkflowAttemptStore.LISTING_STATE_FILE), 5, 0x8000, missingAllowed = true)
            stampFile(directory.resolve(decompengine.jobs.WorkflowAttemptStore.LISTING_PENDING_FILE), 6, 0x8000, missingAllowed = true)
            if (knownOrganizations == null || id in knownOrganizations) {
                if (stampFile(directory.resolve(decompengine.jobs.JobOrganization.FILE_NAME), 7, 0x8000, missingAllowed = true) != null) {
                    observedOrganizations += id
                }
            } else {
                // Creating or removing a sidecar changes the already-stamped containing directory.
                addRecord(7, 1)
            }
        }
        dashboardStampBeforeRootRecheck?.invoke()
        // Any root change while stamping (a job published after enumeration, or a service-owned
        // sibling appearing) makes this stamp unusable; the caller rescans instead of reusing it.
        val rootAfter = stampFile(root, 8, 0x4000, missingAllowed = false, identityOnly = true)
        val rootUnchanged = rootAfter != null && rootBefore == rootAfter
        if (!(dashboardRootStampsEqual?.invoke(rootUnchanged) ?: rootUnchanged)) { cacheable = false; inventoryComplete = false }
        // Root metadata cannot detect every publication: renaming a staging directory that is
        // already inside the root can leave its link count and size unchanged, and its times may
        // fall in the same filesystem tick. Accept the stamp only if the published job-id
        // inventory is unchanged since enumeration (O(entry budget), names only).
        if (cacheable && publishedJobIds() != ids) { cacheable = false; inventoryComplete = false }
        if (knownOrganizations == null && inventoryComplete) dashboardOrganizationIds = observedOrganizations.toSet()
        return WebJobCollectionStamp(HexFormat.of().formatHex(digest.digest()), jobIdsDigest, cacheable)
        } finally { probe?.close() }
    }

    private fun invalidateDashboardCollection() {
        dashboardGeneration.incrementAndGet()
    }

    /** Bounded display-only inspection; never acquires ownership, replays work or removes files. */

    @Synchronized
    fun recoveryInventory(): decompengine.jobs.JobRecoveryInventory {
        requireInitializedRead()
        // Multipart writers release this monitor while their staging directories are live.
        // Keep upload admission excluded throughout the scan when there are no active writers.
        if (uploads.isNotEmpty()) throw WebJobServiceException("RECOVERY_INSPECTION_BUSY",
            "Recovery inspection is paused while uploads are in progress. Refresh after uploads finish.")
        return store.recoveryInventory()
    }

    @Synchronized
    fun inspect(jobId: String): WebJobInspection = inspectJob(jobId)

    private fun inspectJob(jobId: String): WebJobInspection {
        requireInitializedRead()
        return inspectRecord(jobId, publicationFailures[jobId], attempts, { active[jobId] is LegacyTask }, null)
    }

    /**
     * One listing row (#162). Metadata I/O holds neither the service monitor nor a store stripe.
     * The store validates its command epoch after the complete row capture; service ownership
     * and legacy admission are separately rechecked before publication.
     */
    private fun inspectListedJob(jobId: String, read: (String, Int) -> ByteArray,
        organizationObserved: ((String, Boolean) -> Unit)? = null): WebJobInspection {
        val (state, epoch) = synchronized(this) {
            requireInitializedRead()
            Triple(publicationFailures[jobId], attempts, active[jobId]) to legacyListingEpoch
        }
        val (failure, owner, task) = state
        val inspection = inspectRecord(jobId, failure, owner, { task is LegacyTask }, read, organizationObserved)
        return synchronized(this) {
            requireInitializedRead() // A row read across shutdown is never published.
            publicationFailures[jobId]?.let { return@synchronized WebJobInspection.Unavailable(it) }
            if (failure != null || owner !== attempts || task !== active[jobId] || epoch !== legacyListingEpoch) {
                // Do not retry physical reads outside the original listing budget. In particular,
                // never combine newly queued legacy metadata with a pre-admission task observation.
                recordWebListingRefusal(WebListingRefusalBoundary.SERVICE_EPOCH, listingRefusalDiagnosticOutput)
                WebJobInspection.Unavailable(publicWebDiagnostic(jobId, "JOB_RECORD_UNAVAILABLE"))
            } else inspection
        }
    }

    private fun inspectRecord(jobId: String, failure: WebJobDiagnostic?, owner: WorkflowAttemptStore?,
        legacyActive: () -> Boolean, read: ((String, Int) -> ByteArray)?,
        organizationObserved: ((String, Boolean) -> Unit)? = null): WebJobInspection {
        failure?.let { return WebJobInspection.Unavailable(it) }
        if (!jobId.matches(Regex("[0-9a-f]{32}")) || owner == null) return WebJobInspection.Unavailable(
            WebJobDiagnostic(jobId, "JOB_NOT_FOUND", "The requested job is unavailable."))
        var boundary = WebListingRefusalBoundary.WORKFLOW_CAPTURE
        fun present(inspected: WorkflowJobInspection): WebJobInspection {
            if (inspected is WorkflowJobInspection.Unavailable) return WebJobInspection.Unavailable(
                publicWebDiagnostic(jobId, inspected.diagnostic.code))
            val snapshot = (inspected as? WorkflowJobInspection.Available)?.snapshot
            boundary = WebListingRefusalBoundary.LEGACY_METADATA
            val raw = if (read == null) store.get(jobId) else store.getForListing(jobId, read)
            boundary = WebListingRefusalBoundary.ELF_CATEGORIES
            requirePublicElfCategories(raw.metadata)
            boundary = WebListingRefusalBoundary.ORGANIZATION
            val organizations = decompengine.jobs.JobOrganizationStore(store.storageRoot, organizationWriter)
            val organizationRead = if (read == null) organizations.readObserved(jobId) else organizations.readObserved(jobId, read)
            organizationObserved?.invoke(jobId, organizationRead.present)
            val organization = organizationRead.organization
            if (snapshot != null && snapshot.attempts.isNotEmpty()) {
                boundary = WebListingRefusalBoundary.WORKFLOW_VERSION
                require(snapshot.version.matches(Regex("version_[a-f0-9]{32}"))) { "Invalid stored workflow version" }
            }
            val latest = snapshot?.latestRun
            val legacyInterrupted = latest == null && snapshot?.legacy?.recoveredInterrupted == true &&
                raw.status in setOf("queued", "analyzing") && !legacyActive()
            val job = when {
                latest != null -> raw.copy(status = legacyStatus(latest.state),
                    updatedAt = (latest.endedAt ?: latest.startedAt ?: latest.createdAt).toString(),
                    statusMessage = "Workflow ${latest.workflow.wireName}: ${latest.state.wireName}. Completion does not establish acceptance.")
                legacyInterrupted ->
                    raw.copy(status = "failed", statusMessage = "Historical legacy work was interrupted; its workflow identity is unknown.")
                else -> raw
            }
            boundary = WebListingRefusalBoundary.REPORT_CONTEXT
            val reports = latest?.let { context(jobId, it.runId) }
                ?: WebReportContext(store.storageRoot.resolve(jobId).resolve("reports"))
            return WebJobInspection.Available(WebJobPresentation(job, snapshot, reports,
                (inspected as? WorkflowJobInspection.Available)?.diagnostics.orEmpty()
                    .map { publicWorkflowDiagnostic(it.code) }, legacyInterrupted, organization))
        }
        return try {
            if (read == null) present(owner.inspect(jobId)) else owner.inspectForListing(jobId, read,
                onEpochRefusal = { boundary = WebListingRefusalBoundary.WORKFLOW_EPOCH }, present = ::present)
        } catch (failure: WorkflowStoreException) {
            recordWebListingRefusal(boundary, listingRefusalDiagnosticOutput)
            WebJobInspection.Unavailable(publicWebDiagnostic(jobId, failure.code))
        } catch (_: Exception) {
            recordWebListingRefusal(boundary, listingRefusalDiagnosticOutput)
            WebJobInspection.Unavailable(publicWebDiagnostic(jobId, "JOB_RECORD_UNAVAILABLE"))
        }
    }

    private fun listingReader(budget: WebDashboardReadBudget, progress: () -> Unit = {}): (String, Int) -> ByteArray =
        { relative, maximum ->
            val perFile = if (relative.endsWith("/job.json")) minOf(maximum, 256 * 1024) else maximum
            readWebJobCollectionMetadata(budget, perFile, progress) { allowance, check ->
                listingReadObserver(relative)
                decompengine.repair.readStableRegularFile(store.storageRoot, relative, allowance, cancellationCheck = check).bytes
            }
        }

    /** Test seam: runs inside each physical listing read, where no service monitor may be held. */
    @Volatile internal var listingReadObserver: (String) -> Unit = {}
    /** Test seam: runs under the service monitor after the continuation's last ownership check, before its permit. */
    @Volatile internal var continuationLaunchObserver: () -> Unit = {}

    /**
     * Complete bounded HTML collection. Reads never acquire ownership or retain workflow histories.
     * Enumeration and each record take only short service-monitor sections (#162).
     */
    internal fun dashboardRows(): WebDashboardRows {
        synchronized(this) { requireInitializedRead() }
        val budget = WebDashboardReadBudget(cancellation = { stopping })
        val read = listingReader(budget)
        try {
            budget.checkpoint()
            if (Files.notExists(store.storageRoot, NOFOLLOW_LINKS)) {
                budget.checkpoint()
                return WebDashboardRows(emptyList(), emptyList())
            }
            check(Files.isDirectory(store.storageRoot, NOFOLLOW_LINKS)) { "Dashboard storage root is unavailable" }
            val rows = Files.newDirectoryStream(store.storageRoot).use { entries ->
                collectWebDashboardRows(entries.asSequence().map { it.fileName.toString() }, budget) { id -> inspectListedJob(id, read) }
            }
            budget.checkpoint()
            return rows
        } catch (failure: WebJobServiceException) { throw failure } catch (failure: Exception) { budget.incomplete(failure) }
    }

    @Synchronized
    fun listInspections(): List<WebJobInspection> {
        requireInitializedRead()
        return store.jobIds().map(::inspect).sortedWith(
            compareByDescending<WebJobInspection> { (it as? WebJobInspection.Available)?.presentation?.job?.createdAt.orEmpty() }
                .thenByDescending { when (it) {
                    is WebJobInspection.Available -> it.presentation.job.id
                    is WebJobInspection.Unavailable -> it.diagnostic.jobId
                } },
        )
    }

    /** Status reads interleave with collection; record metadata reads hold no service monitor. */
    internal fun collectionRecords(): Sequence<kotlinx.serialization.json.JsonObject> = collectionRecordsWithProgress {}

    internal fun collectionRecordsWithProgress(progress: () -> Unit): Sequence<kotlinx.serialization.json.JsonObject> {
        val budget = WebDashboardReadBudget(cancellation = { stopping })
        val read = listingReader(budget, progress)
        fun checkpoint() { progress(); budget.checkpoint() }
        val ids = synchronized(this) {
            requireInitializedRead()
            try {
                checkpoint()
                val root = store.storageRoot
                val inspected = if (Files.notExists(root, NOFOLLOW_LINKS)) emptyList() else {
                    check(Files.isDirectory(root, NOFOLLOW_LINKS)) { "Job library root is unavailable" }
                    Files.newDirectoryStream(root).use { entries ->
                        collectWebJobLibraryIds(entries.asSequence().map { it.fileName.toString() }, ::checkpoint)
                    }
                }
                checkpoint()
                inspected
            } catch (failure: WebAccessDenied) { throw failure } catch (failure: WebJobServiceException) { throw failure }
            catch (failure: Exception) { progress(); budget.incomplete(failure) }
        }
        return sequence {
            val organizationIds = linkedSetOf<String>()
            for (id in ids) {
                checkpoint()
                val inspection = inspectListedJob(id, read) { observedJob, present ->
                    if (present) organizationIds += observedJob
                }
                checkpoint()
                val record = when (inspection) {
                    is WebJobInspection.Available -> webJob(inspection.presentation)
                    is WebJobInspection.Unavailable -> {
                        // A guarded deletion may have detached this job after IDs were captured.
                        // Skip only when its journal confirms the deletion; otherwise preserve the failure.
                        if (inspection.diagnostic.code == "JOB_NOT_FOUND" && deletedJob(id) != null) null
                        else throw WebJobServiceException(inspection.diagnostic.code, inspection.diagnostic.message)
                    }
                }
                checkpoint()
                if (record != null) yield(record)
            }
            checkpoint()
            dashboardOrganizationIds = organizationIds.toSet()
        }
    }

    fun presentation(jobId: String): WebJobPresentation = when (val value = inspect(jobId)) {
        is WebJobInspection.Available -> value.presentation
        is WebJobInspection.Unavailable -> throw WebJobServiceException(value.diagnostic.code, value.diagnostic.message)
    }
    fun get(jobId: String): Job = presentation(jobId).job
    fun list(): List<Job> = listInspections().map { value -> when (value) {
        is WebJobInspection.Available -> value.presentation.job
        is WebJobInspection.Unavailable -> throw WebJobServiceException(value.diagnostic.code, value.diagnostic.message)
    } }

    @Synchronized
    fun inspectDurableJob(jobId: String): WorkflowJobInspection {
        requireInitializedRead()
        publicationFailures[jobId]?.let { return WorkflowJobInspection.Unavailable(jobId,
            decompengine.jobs.WorkflowStoreDiagnostic(it.code, it.message)) }
        return attempts?.let { inspectStoredJob(it, jobId) } ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
    }

    @Synchronized
    fun getAttempt(jobId: String, runId: String): WorkflowAttempt {
        val available = when (val inspected = inspectDurableJob(jobId)) {
            is WorkflowJobInspection.Available -> inspected
            is WorkflowJobInspection.Unavailable -> throw WebJobServiceException(inspected.diagnostic.code, inspected.diagnostic.message)
        }
        return available.snapshot.attempts.singleOrNull { it.runId == runId }
            ?: throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
    }

    private fun context(jobId: String, runId: String): WebReportContext =
        WebReportContext(store.runReportsDirectory(jobId, runId), "reports/runs/$runId", runId)

    @Synchronized
    fun reportContext(jobId: String, runId: String? = null): WebReportContext {
        leasedReportContext.get()?.let { leased ->
            if (leased.jobId == jobId && (runId == null || leased.context.runId == runId)) return leased.context
        }
        if (runId == null) return presentation(jobId).reports
        getAttempt(jobId, runId)
        return context(jobId, runId)
    }

    internal fun listArtifactSummaries(jobId: String, runId: String? = null): List<WebArtifactSummary> =
        listLegacyArtifactSummaries(reportContext(jobId, runId))

    internal fun listArtifactSummaries(jobId: String, runId: String?,
        recordedRepair: decompengine.repair.RepairHistoryReadResult?): List<WebArtifactSummary> =
        listLegacyArtifactSummaries(reportContext(jobId, runId), recordedRepair)

    internal fun listArtifactSummaries(jobId: String, runId: String?,
        recordedRepair: decompengine.repair.RepairHistoryReadResult?,
        page: decompengine.repair.RepairRecordedHistoryPage?): List<WebArtifactSummary> =
        listLegacyArtifactSummaries(reportContext(jobId, runId), recordedRepair, page)

    /** Authorize the selected durable job/run before the fixed retained canonical read. */
    internal fun readRecordedRepairHistory(
        jobId: String,
        runId: String? = null,
        failFast: Boolean = true,
    ): decompengine.repair.RepairHistoryReadResult {
        requireInitializedRead()
        val selected = reportContext(jobId, runId)
        return store.readRecordedRepairHistory(jobId, selected.runId, failFast = failFast)
    }

    /** One existing read unit under lifecycle ownership; manifest parsing never holds this monitor. */
    @Synchronized
    private fun readSourceCatalogInput(jobId: String): decompengine.repair.StableRegularFile {
        requireInitializedRead()
        return store.readInput(jobId)
    }

    /** Authorize before capture and again before returning, without locking jobs during JSON parsing. */
    internal fun readSourceCatalog(jobId: String, runId: String): WebSourceCatalogSnapshot {
        val attempt = getAttempt(jobId, runId)
        val snapshot = try {
            withRunSourceReadLease(jobId, attempt.runId) { sourceCatalogEvidence.read(jobId, attempt.runId) }
        }
            catch (changed: WebAccessDenied) { throw changed }
            catch (_: Exception) {
                throw WebAccessDenied(503, "SOURCE_CATALOG_UNAVAILABLE", "The source catalog is unavailable or exceeds its metadata limits.")
            }
        if (getAttempt(jobId, runId).version != attempt.version) {
            throw WebAccessDenied(409, "SOURCE_CATALOG_CHANGED", "The attempt changed during capture. Refresh its source catalog.")
        }
        return snapshot
    }

    @Synchronized
    internal fun revisionSourceReference(jobId: String, runId: String, revisionId: String): WebRevisionSourceReference =
        when (val inspected = inspectDurableJob(jobId)) {
            is WorkflowJobInspection.Available -> selectWebRevisionSource(inspected.snapshot, jobId, runId, revisionId)
            is WorkflowJobInspection.Unavailable -> throw WebJobServiceException(inspected.diagnostic.code, inspected.diagnostic.message)
        }

    /** The persisted candidate supplies identity; bounded descriptors supply only source commitments. */
    internal fun readRevisionSources(jobId: String, runId: String, revisionId: String): WebRevisionSourceSnapshot {
        val reference = revisionSourceReference(jobId, runId, revisionId)
        val snapshot = try {
            withRunSourceReadLease(jobId, reference.runId) { sourceCatalogEvidence.readRevision(reference) }
        }
            catch (changed: WebAccessDenied) { throw changed }
            catch (_: Exception) {
                throw WebAccessDenied(503, "SOURCE_REVISION_UNAVAILABLE", "The revision source input metadata is unavailable or exceeds its limits.")
            }
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return snapshot
    }

    /** Optional artifact inventory evidence shares the request budget, deadline and pinned read boundary.
     * Only short lifecycle/ownership checks take this monitor; input and metadata IO never do.
     */
    internal fun readArtifactRevisionSources(jobId: String, runId: String, revisionId: String,
        budget: WebArtifactReadBudget): WebRevisionSourceSnapshot {
        val reference = revisionSourceReference(jobId, runId, revisionId)
        fun authorize(selectedJobId: String) {
            check(selectedJobId == jobId)
            budget.cancellationCheck()
            synchronized(this) { requireInitializedRead(); getAttempt(jobId, runId) }
        }
        fun read(selectedJobId: String, path: String, maximum: Long): decompengine.repair.StableRegularFile {
            authorize(selectedJobId)
            return store.readArtifactInventoryFile(jobId, path, maximum, budget::reserve, budget.cancellationCheck)
        }
        val evidence = WebSourceCatalogEvidence(sourceProfiles, { selectedJobId ->
            authorize(selectedJobId)
            store.readArtifactInventoryInput(selectedJobId, budget::reserve, budget.cancellationCheck)
        }, ::read)
        val snapshot = evidence.readRevision(reference)
        budget.cancellationCheck()
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return snapshot
    }

    /** Recorded model/plan projection of the actual persisted candidate, rechecked after projection. */
    internal fun <T> readProgramStructure(jobId: String, runId: String, revisionId: String,
        project: (WebProgramStructureIndex, () -> ByteArray) -> T): T {
        val reference = revisionSourceReference(jobId, runId, revisionId)
        val result = try { sourceCatalogEvidence.readStructure(reference, programStructureCache, project) }
            catch (changed: WebAccessDenied) { throw changed }
            catch (failure: Exception) {
                if (failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
                throw WebAccessDenied(503, "PROGRAM_STRUCTURE_UNAVAILABLE", "The revision structure records are unavailable or exceed their limits.")
            }
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return result
    }

    /** Generation declarations use the same current-candidate and bounded metadata capture boundary. */
    internal fun readRevisionFileMetadata(jobId: String, runId: String, revisionId: String,
        fileId: String): WebRevisionFileMetadataSnapshot {
        revisionSourceFileIndex(fileId)
        val reference = revisionSourceReference(jobId, runId, revisionId)
        val captured = try {
            withRunSourceReadLease(jobId, reference.runId) { sourceCatalogEvidence.readFileMetadata(reference, fileId) }
        }
            catch (changed: WebAccessDenied) { throw changed }
            catch (failure: Exception) {
                if (failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
                throw WebAccessDenied(503, "SOURCE_REVISION_UNAVAILABLE", "The revision metadata is unavailable or exceeds its limits.")
            }
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return captured
    }

    /** Source body capture shares metadata admission and rechecks the actual persisted candidate. */
    internal fun readRevisionSourceFile(jobId: String, runId: String, revisionId: String, fileId: String,
        purpose: WebSourceReadPurpose, expectedMetadataVersion: String? = null): WebRevisionSourceContent {
        revisionSourceFileIndex(fileId) // Reject malformed selectors before metadata or source IO.
        val reference = revisionSourceReference(jobId, runId, revisionId)
        val content = try {
            withRunSourceReadLease(jobId, reference.runId) {
                sourceCatalogEvidence.readFile(reference, fileId, purpose, expectedMetadataVersion, ::readSourceInput)
            }
        }
            catch (changed: WebAccessDenied) { throw changed }
            catch (_: Exception) {
                throw WebAccessDenied(503, "SOURCE_FILE_UNAVAILABLE", "The selected source file is unavailable or cannot be captured within its limits.")
            }
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return content
    }

    /** Bounded literal search over the persisted candidate's canonical inputs; no index or body is retained. */
    internal fun searchRevisionSources(jobId: String, runId: String, revisionId: String,
        scan: (WebRevisionSourceSnapshot, (WebRevisionSourceFile) -> ByteArray?) -> kotlinx.serialization.json.JsonObject,
    ): kotlinx.serialization.json.JsonObject {
        val reference = revisionSourceReference(jobId, runId, revisionId)
        val result = try {
            withRunSourceReadLease(jobId, reference.runId) { sourceCatalogEvidence.search(reference, ::readSourceInput, scan) }
        }
            catch (changed: WebAccessDenied) { throw changed }
            catch (failure: Exception) {
                if (failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
                throw WebAccessDenied(503, "SOURCE_SEARCH_UNAVAILABLE", "The revision sources could not be searched within their limits.")
            }
        if (revisionSourceReference(jobId, runId, revisionId) != reference) revisionSourceChanged()
        return result
    }

    /** Hold one shared lease across a complete capture of one authorized attempt. */
    internal fun <T> withRunSourceReadLease(
        jobId: String,
        runId: String?,
        failFast: Boolean = true,
        action: () -> T,
    ): T {
        // Resolve authorization before taking the publication lease. Service authorization uses
        // this monitor, while publication can wait for the workspace lock; do not nest them.
        val selected = reportContext(jobId, runId)
        return decompengine.project.ReconstructionOutputWorkspace.withReadLeaseIfManaged(
            selected.reportsDirectory, failFast = failFast,
        ) {
            val previous = leasedReportContext.get()
            leasedReportContext.set(LeasedReportContext(jobId, selected))
            try { action() } finally {
                if (previous == null) leasedReportContext.remove() else leasedReportContext.set(previous)
            }
        }
    }

    @Synchronized
    private fun readSourceInput(jobId: String, runId: String, path: String, maximumBytes: Long): decompengine.repair.StableRegularFile {
        requireInitializedRead()
        getAttempt(jobId, runId)
        return store.readSourceInput(jobId, runId, path, maximumBytes)
    }

    /**
     * The recorded source snapshot of one ended attempt's persisted candidate, for managed
     * repository initialization. The directory is only ever read by the Git service.
     */
    internal fun gitSourceSnapshot(jobId: String, runId: String, revisionId: String): decompengine.git.GitSourceSnapshot {
        fun unavailable(): Nothing = throw decompengine.git.ManagedGitException("SOURCE_REVISION_UNAVAILABLE",
            "The selected attempt has no recorded source snapshot for that revision.")
        requireInitializedRead()
        val attempt = try { getAttempt(jobId, runId) } catch (_: WebJobServiceException) { unavailable() }
        val candidate = attempt.candidate?.takeIf { it.revisionId == revisionId && attempt.endedAt != null } ?: unavailable()
        val directory = try { store.runReportsDirectory(jobId, runId).resolve("source-tree") } catch (_: Exception) { unavailable() }
        val readLease = try {
            decompengine.project.ReconstructionOutputWorkspace.acquireReadLeaseIfManaged(
                directory.parent, failFast = true,
            )
        } catch (_: Exception) { unavailable() }
        try {
        if (!java.nio.file.Files.isDirectory(directory, java.nio.file.LinkOption.NOFOLLOW_LINKS)) unavailable()
        // Canonical build-input commitments, cross-checked with the manifest and build contract digest.
        val sources = try { readRevisionSources(jobId, runId, revisionId) } catch (_: Exception) { unavailable() }
        if (sources.reference.sourceSha256 != candidate.sourceSha256) unavailable()
        val commitments = sources.files.filter { it.committedInput }.associate { it.evidence.path to decompengine.git.GitSourceCommitment(it.evidence.sha256, checkNotNull(it.sizeBytes)) }
        return decompengine.git.GitSourceSnapshot(directory, runId, revisionId, candidate.sourceSha256, commitments).also {
            it.readLease = readLease
        }
        } catch (failure: Throwable) {
            try { readLease?.close() } catch (closing: Throwable) { if (failure !== closing) failure.addSuppressed(closing) }
            throw failure
        }
    }

    /** Shared fixed-path journal read for both HTTP adapters; absence is not empty history. */
    internal fun readProgressJournal(jobId: String, runId: String? = null): ByteArray {
        val context = reportContext(jobId, runId)
        return try {
            readArtifact(jobId, "${context.artifactPrefix}/${decompengine.jobs.AgentProgressJournal.FILE_NAME}",
                decompengine.jobs.AgentProgressJournal.MAXIMUM_READ_BYTES.toLong()).bytes
        } catch (_: Exception) {
            throw WebJobServiceException("PROGRESS_UNAVAILABLE",
                "The retained progress journal is unavailable. Missing data does not establish an empty history.")
        }
    }

    /** Capture authorization first, then keep the store stripe free of service-monitor callbacks. */
    internal fun readProgressSnapshot(jobId: String, runId: String): Pair<WorkflowAttempt, ByteArray> {
        val (owner, artifactPrefix) = synchronized(this) {
            requireInitializedRead()
            val attempt = getAttempt(jobId, runId)
            val selectedStore = attempts ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
            selectedStore to "reports/runs/${attempt.runId}"
        }
        return try {
            owner.withAttemptSnapshot(jobId, runId) { attempt ->
                val bytes = try {
                    store.readArtifact(jobId, "$artifactPrefix/${decompengine.jobs.AgentProgressJournal.FILE_NAME}",
                        decompengine.jobs.AgentProgressJournal.MAXIMUM_READ_BYTES.toLong(), failFast = true).bytes
                } catch (_: Exception) {
                    throw WebJobServiceException("PROGRESS_UNAVAILABLE",
                        "The retained progress journal is unavailable. Missing data does not establish an empty history.")
                }
                attempt to bytes
            }
        } catch (failure: WorkflowStoreException) {
            throw WebJobServiceException(failure.code, "The requested progress snapshot is unavailable.")
        }
    }

    /** Explicit maintenance, serialized with bounded artifact capture and service shutdown.
     * Durable progress pins are enforced by the store; callers keep any additional protection
     * decision (such as read leases or broader job policy) stable through this call.
     * No request handler or automatic scheduler invokes this until that policy is integrated.
     */
    @Synchronized
    internal fun expireProgressJournal(jobId: String, runId: String, protectedFromRetention: Boolean,
        retention: java.time.Duration = decompengine.jobs.AgentProgressJournalRetention.DEFAULT_TERMINAL_RETENTION,
    ): decompengine.jobs.ProgressRetentionResult {
        val owner = writableStore()
        getAttempt(jobId, runId)
        // Terminal metadata can precede worker exit; keep all artifacts until work really releases.
        if (protectedFromRetention || active.containsKey(jobId) || uploads.isNotEmpty())
            return decompengine.jobs.ProgressRetentionResult.RETAINED
        return try { owner.expireProgressJournal(jobId, runId, protectedFromRetention = false, retention = retention) }
        catch (failure: WorkflowStoreException) {
            throw WebJobServiceException(failure.code,
                "Progress retention did not finish. Preserve its journal and pending retention file, then retry maintenance with storage ownership.", failure)
        }
    }

    /** Internal command boundary. Coordinate policy publication with the owned task's version. */
    @Synchronized
    internal fun setProgressRetentionPinned(jobId: String, runId: String, expectedRunVersion: String,
        pinned: Boolean, actor: decompengine.jobs.WorkflowPinActor = decompengine.jobs.WorkflowPinActor.INTERNAL): WorkflowAttempt =
        coordinatePinPublication(jobId, runId, { owner -> owner.setProgressRetentionPinned(jobId, runId, expectedRunVersion, pinned, actor).attempt }, { it })

    @Synchronized
    internal fun requestProgressRetentionPinned(jobId: String, runId: String, expectedRunVersion: String,
        pinned: Boolean, actor: decompengine.jobs.WorkflowPinActor, requestKey: String): decompengine.jobs.WorkflowPinRequestResult =
        coordinatePinPublication(jobId, runId, { owner -> owner.requestProgressRetentionPinned(jobId, runId, expectedRunVersion, pinned, actor, requestKey) }, { it.attempt })

    /** Called only under the service monitor. A replay's original response version must never
     * replace the current version used by a queued/running task's next lifecycle transition.
     */
    private fun <T> coordinatePinPublication(jobId: String, runId: String, command: (WorkflowAttemptStore) -> T,
        currentAttempt: (T) -> WorkflowAttempt): T {
        val owner = writableStore()
        val previous = getAttempt(jobId, runId)
        val task = active[jobId] as? DurableTask
        return try {
            if (task == null) command(owner) else synchronized(task) {
                command(owner).also { result -> task.pinPublished(previous, currentAttempt(result)) }
            }
        } catch (failure: Throwable) {
            if (failure is WorkflowStoreException && !failure.outcomeUnknown) {
                throw WebJobServiceException(failure.code, "The progress retention pin request was not applied. Refresh the attempt before retrying.", failure)
            }
            val diagnostic = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
                "Retention pin publication is uncertain. Reopen storage before making further changes.")
            publicationFailures[jobId] = diagnostic
            val unavailable = WebJobServiceException(diagnostic.code, diagnostic.message, failure)
            task?.failPublication(unavailable)
            if (failure !is Exception) throw failure
            throw unavailable
        }
    }

    /**
     * Authorize one fixed attempt artifact under the service monitor, then hash or stream it through pinned
     * descriptors without holding the monitor, so workflow publication and retention are never blocked by a reader.
     */
    internal fun streamRunArtifact(jobId: String, runId: String, artifactPath: String, declaredSize: (Long) -> Unit,
        consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit): decompengine.repair.StableFileDigest {
        val relative = "reports/runs/$runId/$artifactPath"
        canonicalReportSegments(relative)
        synchronized(this) { requireInitializedRead(); getAttempt(jobId, runId) }
        return store.streamArtifact(jobId, relative, declaredSize, consume, cancellationCheck)
    }

    /**
     * Presence only: a regular file at the fixed attempt path. It is never opened or trusted for content.
     * Authorization uses the service monitor; the check itself runs outside it, under the publication read lease
     * of a replaceable member, and reports a concurrent publication as contention rather than absence.
     */
    internal fun runArtifactPresent(jobId: String, runId: String, artifactPath: String): Boolean {
        synchronized(this) { requireInitializedRead(); getAttempt(jobId, runId) }
        return store.runArtifactPresent(jobId, runId, artifactPath)
    }

    /** Host root used only to redact display text; it never enters a DTO. */
    internal val redactionStorageRoot: Path get() = store.storageRoot

    /** The attempt and its recorded build log, or null with an oversized flag; absence is not an error. */
    internal fun readRunBuildLog(jobId: String, runId: String, maximumBytes: Long): Triple<WorkflowAttempt, decompengine.repair.StableRegularFile?, Boolean> {
        val attempt = getAttempt(jobId, runId)
        return try {
            Triple(attempt, readArtifact(jobId, "reports/runs/$runId/source-tree/reports/build.log", maximumBytes, distinguishInitialAbsence = true), false)
        } catch (_: decompengine.repair.RepairBudgetExceededException) {
            Triple(attempt, null, true)
        } catch (_: decompengine.repair.StableRegularFileAbsentException) {
            Triple(attempt, null, false)
        } catch (failure: Exception) {
            if (failure is InterruptedException || failure is WebJobServiceException) throw failure
            throw WebJobServiceException("JOB_STORAGE_UNAVAILABLE",
                "The recorded build log could not be read safely. Refresh before retrying.", failure)
        }
    }

    /** Validate the report namespace and attempt ownership before a bounded retained-descriptor read. */
    internal fun readArtifact(
        jobId: String,
        relativePath: String,
        maximumBytes: Long,
        failFast: Boolean = true,
        distinguishInitialAbsence: Boolean = false,
    ): decompengine.repair.StableRegularFile {
        val segments = canonicalReportSegments(relativePath)
        leasedReportContext.get()?.takeIf { it.jobId == jobId }?.let { leased ->
            require(relativePath.startsWith("${leased.context.artifactPrefix}/")) {
                "artifact read escaped its pinned report context"
            }
            requireInitializedRead()
            return store.readArtifact(jobId, relativePath, maximumBytes, failFast, distinguishInitialAbsence)
        }
        val selectedVersion = synchronized(this) {
            requireInitializedRead()
            if (segments[1] == "runs") getAttempt(jobId, segments[2]).version
            else presentationStateToken(presentation(jobId))
        }
        // Never hold the service monitor while the store waits for the reconstruction read lease.
        val artifact = store.readArtifact(jobId, relativePath, maximumBytes, failFast, distinguishInitialAbsence)
        synchronized(this) {
            requireInitializedRead()
            val currentVersion = if (segments[1] == "runs") getAttempt(jobId, segments[2]).version
                else presentationStateToken(presentation(jobId))
            if (currentVersion != selectedVersion) {
                throw WebJobServiceException("ARTIFACT_CHANGED", "The selected report changed during capture. Refresh and try again.")
            }
        }
        return artifact
    }

    private fun presentationStateToken(presentation: WebJobPresentation): String =
        listOf(presentation.job.updatedAt, presentation.job.status, presentation.snapshot?.version.orEmpty()).joinToString("\u0000")

    @Synchronized
    fun upload(filename: String, content: ByteArray): Job {
        writableStore()
        if (uploads.isNotEmpty()) throw WebJobServiceException("UPLOAD_CAPACITY", "Upload storage is reserved by another transfer.")
        requireJobAdmissionCapacity(reservedUploads = 0)
        return publishUpload { store.createFromUpload(filename, content) }.also { invalidateDashboardCollection() }
    }

    /**
     * Listing and startup recovery refuse a library beyond [WebJobLibraryEntryLimits]; never admit
     * the upload that would cross it. Other registered uploads may each publish one more job and
     * one more root entry, so they are counted as already admitted. Caller holds the monitor.
     */
    private fun requireJobAdmissionCapacity(reservedUploads: Int) {
        val limits = WebJobLibraryEntryLimits()
        val jobName = Regex("[0-9a-f]{32}")
        var entries = 0
        var jobs = 0
        try {
            Files.newDirectoryStream(store.storageRoot).use { stream ->
                for (entry in stream) {
                    entries++
                    if (jobName.matches(entry.fileName.toString())) jobs++
                    if (entries >= limits.maximumEntries) break
                }
            }
        } catch (_: NoSuchFileException) {
        } catch (failure: Exception) {
            throw WebJobServiceException("JOB_STORAGE_UNAVAILABLE", "The job library could not be counted before upload. Inspect storage before retrying.", failure)
        }
        if (jobs + reservedUploads >= limits.maximumJobs || entries + reservedUploads >= limits.maximumEntries) {
            throw WebJobServiceException("JOB_LIBRARY_FULL", JOB_LIBRARY_FULL_MESSAGE)
        }
    }

    private fun <T> publishUpload(publish: () -> T): T = withWebUploadPublicationOutcome(
        retainUncertain = { diagnostic -> synchronized(this) { publicationFailures[diagnostic.jobId] = diagnostic } },
        publish = publish,
    )

    /** Multipart bytes are copied outside the service monitor; publication retains root ownership through completion. */
    fun uploadMultipart(input: java.io.InputStream, contentType: String): Job =
        uploadMultipartReceipt(input, contentType).job

    /** Receipt-aware operation used by authenticated HTTP capabilities and idempotent uploads. */
    internal fun uploadMultipartReceipt(input: java.io.InputStream, contentType: String, idempotencyKey: String? = null, progress: WebUploadProgress.Transfer? = null): decompengine.jobs.PublishedJobUpload {
        val worker = Thread.currentThread()
        val finished = synchronized(this) {
            writableStore()
            if (uploads.size >= 2 || worker in uploads) throw WebJobServiceException("UPLOAD_CAPACITY", "Two uploads are already in progress. Retry later.")
            if (active.isNotEmpty()) throw WebJobServiceException("UPLOAD_CAPACITY", "Wait for active workflows before uploading.")
            if (deletionWorkers.isNotEmpty()) throw WebJobServiceException("UPLOAD_CAPACITY", "Wait for job deletion cleanup before uploading.")
            // A keyed retry derives its original job identity; never recreate a job behind a retained tombstone.
            // Deletion is refused while this upload is registered, so the check holds through publication.
            if (idempotencyKey != null && deletedJob(decompengine.jobs.StagedJobUpload.keyedJobId(idempotencyKey)) != null) {
                throw WebJobServiceException("UPLOAD_KEY_RETIRED", "The job created with this upload key was deleted. Upload again with a new key.")
            }
            // A keyed retry of an already-published job replays its receipt and adds no job.
            val replayJobId = idempotencyKey?.let(decompengine.jobs.StagedJobUpload::keyedJobId)
            if (replayJobId == null || !Files.exists(store.storageRoot.resolve(replayJobId), NOFOLLOW_LINKS)) {
                requireJobAdmissionCapacity(reservedUploads = uploads.size)
            }
            CountDownLatch(1).also { uploads[worker] = it }
        }
        var reservation: AutoCloseable? = null
        try {
            reservation = uploadStorage.reserve()
            return publishUpload {
                uploadPublisher.publish(idempotencyKey) { sink ->
                    StreamingMultipartUpload.copy(input, contentType, sink, onReceived = { progress?.received(it) }).also { progress?.validating() }.filename
                }
            }
        } finally {
            reservation?.close()
            synchronized(this) { uploads.remove(worker); finished.countDown(); releaseIfQuiescent() }
        }
    }

    /** Compatibility startup entry point; recovery never rewrites historical job.json bytes. */
    fun recoverInterruptedJobs() = initializeExistingStorage()

    @Synchronized
    fun start(jobId: String, workflow: WebWorkflow): WebWorkflowAdmission {
        if (closed || stopping || uploads.isNotEmpty()) return WebWorkflowAdmission.Unavailable
        if (publicationFailures.isNotEmpty()) return WebWorkflowAdmission.Unavailable
        val owner = writableStore()
        val record = inspectStoredJob(owner, jobId) as? WorkflowJobInspection.Available ?: return WebWorkflowAdmission.Unavailable
        if (active.containsKey(jobId)) return WebWorkflowAdmission.AlreadyRunning
        // Legacy shared report locations cannot be used to write into a job with durable history.
        if (record.snapshot.attempts.isNotEmpty()) return WebWorkflowAdmission.Unavailable
        store.get(jobId)
        val task = LegacyTask(jobId, workflow)
        legacyListingEpoch = Any()
        invalidateDashboardCollection()
        active[jobId] = task
        try {
            store.updateStatus(jobId, "queued", "Waiting for a legacy workflow worker; attempt provenance is unavailable")
            workflowExecutor.execute(task)
        } catch (_: RejectedExecutionException) {
            task.finish("failed", "Workflow capacity is unavailable; retry when a worker is available")
            return WebWorkflowAdmission.Unavailable
        } catch (failure: Throwable) {
            try { task.finish("failed", "Workflow could not be scheduled; retry when a worker is available") }
            catch (cleanup: Throwable) { if (cleanup !== failure) failure.addSuppressed(cleanup) }
            throw failure
        }
        return WebWorkflowAdmission.Started(jobId)
    }

    @Synchronized
    fun startDurable(jobId: String, expectedJobVersion: String, request: DurableWebWorkflowRequest): DurableWebWorkflowAdmission {
        if (uploads.isNotEmpty()) return DurableWebWorkflowAdmission.Unavailable("UPLOAD_CAPACITY")
        if (closed || stopping) return DurableWebWorkflowAdmission.Unavailable("SERVICE_STOPPED")
        if (publicationFailures.isNotEmpty()) return DurableWebWorkflowAdmission.Unavailable("RECOVERY_REQUIRED")
        val registration = registrationFor(request.workflow, request.harnessCapabilityId)
            ?: return DurableWebWorkflowAdmission.Unsupported(request.workflow)
        val owner = writableStore()
        val view = inspectStoredJob(owner, jobId) as? WorkflowJobInspection.Available
            ?: throw WebJobServiceException("JOB_RECORD_UNAVAILABLE", "The job record is unavailable; inspect its storage diagnostic.")
        val publicVersion = webJob(presentation(jobId)).getValue("version").jsonPrimitive.content
        if (publicVersion != expectedJobVersion) throw WorkflowStoreException("VERSION_CONFLICT", "The workflow version changed; refresh before starting another attempt.")
        if (active.containsKey(jobId) || view.snapshot.attempts.any { !it.state.terminal }) return DurableWebWorkflowAdmission.AlreadyRunning
        val inputSourceTree = selectInput(jobId, view.snapshot, registration.adapter.input, request.inputRevisionId)
        val job = store.get(jobId)
        val queued = owner.create(jobId, view.snapshot.version,
            NewWorkflowAttempt(request.workflow, registration.limits, request.inputRevisionId,
                harnessCapabilityId = registration.harnessCapabilityId, previousRunId = request.previousRunId))
        val task = DurableTask(job, queued.attempt, registration.adapter, inputSourceTree = inputSourceTree)
        invalidateDashboardCollection()
        active[jobId] = task
        try { workflowExecutor.execute(task) }
        catch (_: RejectedExecutionException) {
            task.finish(WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.REFUSED))
            return DurableWebWorkflowAdmission.Unavailable("CAPACITY_UNAVAILABLE")
        } catch (failure: Throwable) {
            try { task.finish(WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.INFRASTRUCTURE_FAILED)) }
            catch (cleanup: Throwable) { if (cleanup !== failure) failure.addSuppressed(cleanup) }
            throw failure
        }
        return DurableWebWorkflowAdmission.Started(jobId, queued.attempt.runId)
    }

    /** Transport availability is not runtime readiness. Existing receipts remain replayable
     * after registrations are removed; default production registrations are still empty.
     * Called only after the shared HTTP mutation boundary authorizes the request.
     */
    @Synchronized
    internal fun durableStartRouteAvailable(jobId: String): Boolean {
        requireInitializedRead()
        requirePublicationAvailable()
        if (registrations.isNotEmpty()) return true
        val owner = attempts ?: return false
        return when (val view = inspectStoredJob(owner, jobId)) {
            is WorkflowJobInspection.Available -> view.snapshot.attempts.any { it.startReceipt != null }
            is WorkflowJobInspection.Unavailable -> throw WebJobServiceException(view.diagnostic.code, view.diagnostic.message)
        }
    }

    /** Caller must authorize the command before this service boundary. A replay is read-only;
     * a new command validates its public If-Match before using the separate storage CAS token.
     * Once admitted durably, a scheduler refusal retains that run rather than inviting re-execution.
     */
    @Synchronized
    internal fun requestDurableStart(jobId: String, expectedJobVersion: String, request: NewWorkflowAttempt,
        requestKey: String, prerequisites: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): DurableWebWorkflowStartResult {
        requireInitializedRead()
        requirePublicationAvailable()
        if (!jobId.matches(Regex("[0-9a-f]{32}"))) throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        if (!requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}"))) throw WebJobServiceException("INVALID_IDEMPOTENCY_KEY", "The workflow start key is invalid.")
        if (!expectedJobVersion.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")) || request.previousRunId != null) {
            throw WebJobServiceException("INVALID_WORKFLOW_REQUEST", "The workflow start request is invalid; explicit recovery requires a separate operation.")
        }
        val owner = attempts
        val replay = try { owner?.replayStart(jobId, request, requestKey, expectedJobVersion) }
        catch (failure: WorkflowStoreException) {
            throw WebJobServiceException(failure.code, "The recorded workflow start is unavailable. Refresh its state before retrying.", failure)
        }
        if (replay != null) return DurableWebWorkflowStartResult(replay.attempt, replayed = true)
        if (stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        if (uploads.isNotEmpty()) throw WebJobServiceException("UPLOAD_CAPACITY", "Upload capacity is currently in use.")
        if (registrations.keys.none { it.first == request.workflow })
            throw WebJobServiceException("WORKFLOW_UNAVAILABLE", "The requested workflow is unavailable.")
        // The harness is an explicit choice: an unnamed or unknown option never falls back to another one.
        val registration = registrations[request.workflow to request.harnessCapabilityId]
            ?: throw WebJobServiceException("HARNESS_UNAVAILABLE", "The requested harness capability is unavailable.")
        request.launchSelection?.let { selected ->
            val launch = registration.adapter.launch
            if (launch == null || selected.capabilityId != webWorkflowCapabilityId(registration.adapter) ||
                selected.mode != launch.mode.wireName) {
                throw WebJobServiceException("LAUNCH_SELECTION_UNAVAILABLE", "The selected workflow capability is unavailable.")
            }
        }
        if (!registration.admits(request.limits)) throw WebJobServiceException("WORKFLOW_LIMITS_UNAVAILABLE", "The requested workflow limits are unavailable.")
        requirePrerequisites(registration.adapter, prerequisites)
        if (owner == null) throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        val view = inspectStoredJob(owner, jobId) as? WorkflowJobInspection.Available
            ?: throw WebJobServiceException("JOB_RECORD_UNAVAILABLE", "The job record is unavailable; inspect its storage diagnostic.")
        val publicVersion = webJob(presentation(jobId)).getValue("version").jsonPrimitive.content
        if (publicVersion != expectedJobVersion) throw WebJobServiceException("VERSION_CONFLICT", "The job version changed. Refresh before starting new work.")
        if (active.containsKey(jobId) || view.snapshot.attempts.any { !it.state.terminal }) {
            throw WebJobServiceException("ACTIVE_RUN", "This job already has an active workflow attempt.")
        }
        // Admission uses owned task accounting, never sampled executor telemetry.
        if (active.size >= maximumInFlight) throw WebJobServiceException("CAPACITY_UNAVAILABLE", "Workflow capacity is currently full.")
        val inputSourceTree = selectInput(jobId, view.snapshot, registration.adapter.input, request.inputRevisionId)
        val job = store.get(jobId)
        val admitted = publishStart(jobId) {
            owner.createIdempotent(jobId, view.snapshot.version, request, requestKey, expectedJobVersion)
        }
        if (admitted.replayed) return DurableWebWorkflowStartResult(admitted.attempt, replayed = true)
        return dispatchAdmitted(DurableTask(job, admitted.attempt, registration.adapter, inputSourceTree = inputSourceTree))
    }

    /** Once admitted durably, a scheduler refusal retains that run rather than inviting re-execution. */
    private fun dispatchAdmitted(task: DurableTask): DurableWebWorkflowStartResult {
        active[task.jobId] = task
        try { workflowExecutor.execute(task) }
        catch (_: RejectedExecutionException) {
            task.finish(WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.REFUSED))
        } catch (failure: Throwable) {
            try { task.finish(WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.INFRASTRUCTURE_FAILED)) }
            catch (cleanup: Throwable) { if (cleanup !== failure) failure.addSuppressed(cleanup) }
            if (failure !is Exception) throw failure
            if (publicationFailures.isNotEmpty()) throw WebJobServiceException("RECOVERY_REQUIRED",
                "Workflow publication is uncertain. Reopen storage before starting more work.", failure)
            throw WebJobServiceException("SCHEDULING_FAILED", "Workflow scheduling did not finish. Read its retained attempt before retrying.", failure)
        }
        return DurableWebWorkflowStartResult(task.attempt, replayed = false)
    }

    /**
     * Trusted read-only attestation, then one recorded acceptance. Verification reads retained evidence
     * outside the monitor; recording rechecks the persisted candidate and versions under the completion
     * fence. A shutdown, a superseding attempt or an existing acceptance leaves the attempt unchanged.
     */
    private fun publishAcceptance(job: Job, adapter: DurableWebWorkflowAdapter, runId: String, reportsDirectory: Path): WorkflowAttempt? {
        val publication = adapter.publication ?: return null
        val completed = synchronized(this) {
            if (closed || stopping) return null
            (attempts?.inspect(job.id) as? WorkflowJobInspection.Available)?.snapshot?.attempts?.singleOrNull { it.runId == runId }
        } ?: return null
        if (!completed.publicationPending) return null
        val reference = try { publication.verify(DurableWebWorkflowPublicationContext(job, completed, reportsDirectory)) }
            catch (failure: Exception) {
                if (failure is InterruptedException) Thread.currentThread().interrupt()
                null
            } ?: return null
        return synchronized(this) { recordAcceptance(job.id, completed, reference) }
    }

    /** Called under the service monitor. recordAcceptedRevision refuses a second acceptance for the attempt. */
    private fun recordAcceptance(jobId: String, verified: WorkflowAttempt, reference: decompengine.jobs.WorkflowAcceptanceReference,
        startup: decompengine.jobs.WorkflowStartupRecoveryBudget? = null,
    ): WorkflowAttempt? = completionPublication.publishCompletion {
            val owner = attempts
            if (closed || stopping || owner == null || publicationFailures.isNotEmpty()) return@publishCompletion null
            val view = (if (startup == null) owner.inspect(jobId) else owner.inspectForListing(
                jobId,
                { relative, maximum -> startup.read(store.storageRoot, relative, maximum) },
            ) { it }) as? WorkflowJobInspection.Available ?: return@publishCompletion null
            val current = view.snapshot.attempts.singleOrNull { it.runId == verified.runId } ?: return@publishCompletion null
            if (!current.publicationPending || current.candidate != verified.candidate || view.snapshot.latestRun?.runId != current.runId)
                return@publishCompletion null
            try {
                owner.recordAcceptedRevision(jobId, current.runId, view.snapshot.version, current.version, reference, startup).attempt
            } catch (failure: WorkflowStoreException) {
                if (failure.outcomeUnknown) publicationFailures[jobId] = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
                    "Acceptance publication is uncertain. Reopen storage to reconcile before admitting more work.")
                null
            }
        }

    /**
     * Startup reconciliation after durable recovery. Interrupted queued and active attempts stay
     * interrupted; a completed candidate whose trusted attestation verifies is published once; an
     * existing acceptance is never repeated. Nothing here executes a binary, model or adapter body.
     */
    private fun reconcileStartupPublications(owner: WorkflowAttemptStore, admittedIds: List<String>,
        inventory: Map<String, decompengine.jobs.WorkflowStartupJobInventory>, rereadJobs: Set<String>,
        budget: decompengine.jobs.WorkflowStartupRecoveryBudget,
    ) {
        val counts = IntArray(decompengine.jobs.WorkflowRecoveryDisposition.entries.size)
        var published = 0
        // Reuse the complete admitted inventory, not a second unaccounted root enumeration.
        for (jobId in admittedIds) {
            budget.checkpoint()
            // The admitted scan's inventory already holds a clean job's dispositions. Records are read again
            // only where publication recovery may have changed them, or where a registered publisher has a
            // completed candidate to verify.
            val scanned = inventory[jobId]
            val verifiable = scanned?.pendingPublication?.let { registrations[it]?.adapter?.publication != null } == true
            if (scanned != null && jobId !in rereadJobs && !verifiable) {
                scanned.runs.forEach { counts[it.disposition.ordinal]++ }
                continue
            }
            var jobBytes: ByteArray? = null
            val snapshot = (owner.inspectForListing(
                jobId,
                { relative, maximum -> budget.read(store.storageRoot, relative, maximum).also {
                    if (relative.endsWith("/job.json")) jobBytes = it
                } },
            ) { it } as? WorkflowJobInspection.Available)?.snapshot ?: continue
            snapshot.attempts.forEach { counts[it.recoveryDisposition.ordinal]++ }
            val latest = snapshot.latestRun?.takeIf { it.publicationPending } ?: continue
            val registration = registrations[latest.workflow to latest.harnessCapabilityId] ?: continue
            val publication = registration.adapter.publication ?: continue
            val reference = try {
                val job = store.decodeJobRecord(jobId, decompengine.oracle.core.OracleJson.parse(checkNotNull(jobBytes)) as kotlinx.serialization.json.JsonObject)
                publication.verify(DurableWebWorkflowPublicationContext(job, latest, store.runReportsDirectory(jobId, latest.runId),
                    budget::checkpoint, budget::reserveEvidence))
            } catch (_: Exception) { null }
            budget.checkpoint() // A diagnostic reader/adapter cannot swallow cancellation or exhaustion.
            if (reference == null) continue
            val recorded = recordAcceptance(jobId, latest, reference, budget)
            budget.checkpoint()
            if (recorded != null) {
                published++
                counts[decompengine.jobs.WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED.ordinal]--
                counts[decompengine.jobs.WorkflowRecoveryDisposition.ACCEPTED.ordinal]++
            }
        }
        startupReconciliation = WebStartupReconciliation(
            decompengine.jobs.WorkflowRecoveryDisposition.entries.associateWith { counts[it.ordinal] }, published)
    }

    @Volatile private var startupReconciliation: WebStartupReconciliation? = null

    /** Last startup reconciliation, or null when no registered workflow publishes acceptance. */
    internal fun startupReconciliation(): WebStartupReconciliation? = startupReconciliation

    /** Applies the adapter's input policy under the service monitor; the returned source tree never leaves the service. */
    private fun selectInput(jobId: String, snapshot: decompengine.jobs.WorkflowJobSnapshot, policy: DurableWebWorkflowInput,
        inputRevisionId: String?): Path? {
        fun unavailable(message: String = "The selected input revision is unavailable for this job."): Nothing =
            throw WebJobServiceException("INPUT_REVISION_UNAVAILABLE", message)
        return when (policy) {
            DurableWebWorkflowInput.NONE -> {
                if (inputRevisionId != null) unavailable("This workflow starts from the uploaded binary and does not accept an input revision.")
                null
            }
            DurableWebWorkflowInput.ACCEPTED_OPTIONAL -> {
                if (inputRevisionId != null && inputRevisionId != snapshot.acceptedRevision?.revisionId) unavailable()
                null
            }
            DurableWebWorkflowInput.RECORDED_REQUIRED -> {
                if (inputRevisionId == null) throw WebJobServiceException("INPUT_REVISION_REQUIRED",
                    "This workflow starts from a revision recorded by this job. Select one before starting.")
                // The accepted revision first; otherwise the newest completed attempt that recorded this candidate.
                val sourceRun = snapshot.acceptedRevision?.takeIf { it.revisionId == inputRevisionId }?.runId
                    ?: snapshot.attempts.lastOrNull { it.state == WorkflowRunState.COMPLETED && it.candidate?.revisionId == inputRevisionId }?.runId
                    ?: unavailable()
                val tree = try { store.runReportsDirectory(jobId, sourceRun).resolve("source-tree") } catch (_: Exception) { unavailable() }
                if (!Files.isDirectory(tree, NOFOLLOW_LINKS)) unavailable("The selected revision's retained source is unavailable.")
                tree
            }
        }
    }

    /** Read-only eligibility for one attempt. It reserves nothing; every command re-checks under the same lock. */
    internal fun attemptControls(jobId: String, runId: String): WebAttemptControls = withRecoveryInspection { observed ->
        val attempt = getAttempt(jobId, runId)
        val view = inspectStoredJob(checkNotNull(attempts), jobId) as? WorkflowJobInspection.Available
            ?: throw WebJobServiceException("JOB_RECORD_UNAVAILABLE", "The job record is unavailable; inspect its storage diagnostic.")
        val blocked = if (publicationFailures.isNotEmpty()) "RECOVERY_REQUIRED" else null
        val cancel = blocked ?: when {
            attempt.state.terminal -> "ATTEMPT_TERMINAL"
            attempt.state == WorkflowRunState.CANCELLING -> "CANCEL_PENDING"
            stopping -> "SERVICE_STOPPED"
            (active[jobId] as? DurableTask)?.attempt?.runId != runId -> "NO_OWNED_WORKER"
            view.snapshot.cancellationReceipts.entries.size >= WorkflowCancellationReceipts.MAX_ENTRIES -> "RECEIPT_CAPACITY"
            else -> null
        }
        fun recovery(mode: WorkflowRecoveryMode): RecoveryDecision = blocked?.let { RecoveryDecision.Refused(it) }
            ?: recoveryDecision(jobId, view, attempt, mode, observed)
        val retry = recovery(WorkflowRecoveryMode.RETRY)
        val resume = recovery(WorkflowRecoveryMode.RESUME)
        if (resume is PendingInspection) return@withRecoveryInspection resume
        RecoveryStep.Done(WebAttemptControls(attempt, cancel, (retry as? RecoveryDecision.Refused)?.code,
            (resume as? RecoveryDecision.Refused)?.code, (resume as? RecoveryDecision.Admissible)?.recovery?.restores,
            view.snapshot.attempts.lastOrNull { it.previousRunId == runId }?.runId))
    }

    private sealed interface RecoveryDecision {
        data class Admissible(val registration: Registration, val recovery: WorkflowAttemptRecovery,
            val inputSourceTree: Path? = null) : RecoveryDecision
        data class Refused(val code: String) : RecoveryDecision
    }

    private sealed interface RecoveryStep<out T> {
        data class Done<T>(val value: T) : RecoveryStep<T>
    }

    private data class PendingInspection(
        val owner: WorkflowAttemptStore, val jobVersion: String, val registration: Registration,
        val policy: DurableWebWorkflowCheckpointPolicy, val request: DurableWebWorkflowCheckpointRequest,
    ) : RecoveryDecision, RecoveryStep<Nothing>

    private data class ObservedInspection(val pending: PendingInspection, val checkpoint: DurableWebWorkflowCheckpoint?,
        val refused: String? = null)

    /** Both passes run the same locked decision. Replay, version, ownership and capacity are checked again after I/O. */
    private fun <T> withRecoveryInspection(operation: (ObservedInspection?) -> RecoveryStep<T>): T {
        val pending = when (val first = synchronized(this) { operation(null) }) {
            is RecoveryStep.Done -> return first.value
            is PendingInspection -> first
        }
        val observed = if (!recoveryInspections.tryAcquire()) ObservedInspection(pending, null, "CAPACITY_UNAVAILABLE")
        else try {
            ObservedInspection(pending, pending.policy.inspect(pending.request))
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            ObservedInspection(pending, null, "CHECKPOINT_UNVERIFIED")
        } catch (_: Exception) {
            ObservedInspection(pending, null, "CHECKPOINT_UNVERIFIED")
        } finally {
            recoveryInspections.release()
        }
        return when (val second = synchronized(this) { operation(observed) }) {
            is RecoveryStep.Done -> second.value
            is PendingInspection -> error("recovery inspection must finish after revalidation")
        }
    }

    /**
     * Shared by the eligibility read and the command. Durable reasons precede transient capacity, so a
     * refusal names the most specific cause. Resume requires the registered trusted checkpoint policy and
     * the exact recorded harness identity; it never infers continuation from a fresh session or caller input.
     */
    private fun recoveryDecision(jobId: String, view: WorkflowJobInspection.Available, predecessor: WorkflowAttempt,
        mode: WorkflowRecoveryMode, observed: ObservedInspection?): RecoveryDecision {
        val snapshot = view.snapshot
        fun refuse(code: String) = RecoveryDecision.Refused(code)
        if (closed || stopping) return refuse("SERVICE_STOPPED")
        if (view.diagnostics.any { it.code in setOf("RECOVERY_REQUIRED", "LEGACY_RECOVERY_REQUIRED") }) return refuse("RECOVERY_REQUIRED")
        if (!predecessor.state.terminal) return refuse("ATTEMPT_ACTIVE")
        if (predecessor.state == WorkflowRunState.COMPLETED) return refuse("ATTEMPT_COMPLETED")
        if (snapshot.latestRun?.runId != predecessor.runId) return refuse("ATTEMPT_SUPERSEDED")
        if (active.containsKey(jobId)) return refuse("ACTIVE_RUN")
        // The predecessor's own option when it is still registered. Otherwise an explicit retry is a fresh
        // attempt under the workflow's sole current option, except that a different agent is never
        // substituted for one the user chose; resume can never continue under another harness.
        val sole = registrationFor(predecessor.workflow, null)
        val registration = if (predecessor.launchSelection != null) {
            registrations[predecessor.workflow to predecessor.harnessCapabilityId]
                ?.takeIf { registered -> registered.adapter.launch?.let { launch ->
                    webWorkflowCapabilityId(registered.adapter) == predecessor.launchSelection.capabilityId &&
                        launch.mode.wireName == predecessor.launchSelection.mode
                } == true }
                ?: return refuse("HARNESS_CHANGED")
        } else registrations[predecessor.workflow to predecessor.harnessCapabilityId]
            ?: sole?.takeIf { mode == WorkflowRecoveryMode.RESUME || it.adapter.launch?.contactsAgent != true }
            ?: return refuse(if (mode == WorkflowRecoveryMode.RESUME && registrations.keys.any { it.first == predecessor.workflow })
                "HARNESS_CHANGED" else "WORKFLOW_UNAVAILABLE")
        // Never silently substitute another workspace: the recorded input must still be trusted evidence.
        // An option that starts from a recorded revision re-resolves that revision's retained source here.
        val inputSourceTree = if (registration.adapter.input == DurableWebWorkflowInput.RECORDED_REQUIRED) {
            try { selectInput(jobId, snapshot, registration.adapter.input, predecessor.inputRevisionId) }
            catch (_: WebJobServiceException) { return refuse("INPUT_UNVERIFIED") }
        } else {
            if (predecessor.inputRevisionId != null && predecessor.inputRevisionId != snapshot.acceptedRevision?.revisionId) {
                return refuse("INPUT_UNVERIFIED")
            }
            null
        }
        val decision = if (mode == WorkflowRecoveryMode.RETRY) {
            RecoveryDecision.Admissible(registration, WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY), inputSourceTree)
        } else {
            if (registration.adapter.continuation == null) return refuse("RESUME_UNSUPPORTED")
            val policy = registration.adapter.checkpoints ?: return refuse("RESUME_UNSUPPORTED")
            if (predecessor.harnessCapabilityId != registration.harnessCapabilityId) return refuse("HARNESS_CHANGED")
            val directory = try { store.runReportsDirectory(jobId, predecessor.runId) } catch (_: Exception) { return refuse("CHECKPOINT_MISSING") }
            val pending = PendingInspection(checkNotNull(attempts), snapshot.version, registration, policy,
                DurableWebWorkflowCheckpointRequest(store.get(jobId), predecessor, directory))
            if (observed == null) return pending
            if (observed.pending != pending) return refuse("CHECKPOINT_UNVERIFIED")
            val checkpoint = observed.checkpoint ?: return refuse(observed.refused ?: "CHECKPOINT_UNVERIFIED")
            when (checkpoint) {
                is DurableWebWorkflowCheckpoint.Refused -> return refuse(checkpoint.reason.code)
                is DurableWebWorkflowCheckpoint.Verified -> RecoveryDecision.Admissible(registration,
                    WorkflowAttemptRecovery(WorkflowRecoveryMode.RESUME, checkpoint.restores, checkpoint.checkpointSha256),
                    inputSourceTree)
            }
        }
        if (uploads.isNotEmpty()) return refuse("UPLOAD_CAPACITY")
        if (active.size >= maximumInFlight) return refuse("CAPACITY_UNAVAILABLE")
        return decision
    }

    /**
     * Caller must authorize first. Replay of the retained key precedes every predecessor, capability and
     * capacity check and is read-only. A new command binds the predecessor's exact version and recorded input;
     * retry always publishes a new linked attempt, and resume records the verified checkpoint it continues.
     */
    internal fun requestDurableRecovery(jobId: String, runId: String, expectedRunVersion: String, mode: WorkflowRecoveryMode,
        expectedInputRevisionId: String?, requestKey: String,
        prerequisites: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): DurableWebWorkflowStartResult = withRecoveryInspection { observed ->
        requireInitializedRead()
        requirePublicationAvailable()
        val id = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
        if (!jobId.matches(Regex("[0-9a-f]{32}")) || !runId.matches(id)) throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt is unavailable.")
        if (!requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}"))) throw WebJobServiceException("INVALID_IDEMPOTENCY_KEY", "The recovery key is invalid.")
        if (!expectedRunVersion.matches(id) || expectedInputRevisionId?.matches(id) == false) {
            throw WebJobServiceException("INVALID_WORKFLOW_REQUEST", "The recovery request is invalid.")
        }
        val owner = attempts ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        val replay = try { owner.replayRecovery(jobId, runId, expectedRunVersion, mode, expectedInputRevisionId, requestKey) }
        catch (failure: WorkflowStoreException) {
            throw WebJobServiceException(failure.code, "The recorded recovery is unavailable. Refresh its state before retrying.", failure)
        }
        if (replay != null) return@withRecoveryInspection RecoveryStep.Done(DurableWebWorkflowStartResult(replay.attempt, replayed = true))
        if (stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        val view = inspectStoredJob(owner, jobId) as? WorkflowJobInspection.Available
            ?: throw WebJobServiceException("JOB_RECORD_UNAVAILABLE", "The job record is unavailable; inspect its storage diagnostic.")
        val predecessor = view.snapshot.attempts.singleOrNull { it.runId == runId }
            ?: throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
        if (predecessor.version != expectedRunVersion) throw WebJobServiceException("VERSION_CONFLICT", "The attempt changed. Read its current state before recovering it.")
        if (predecessor.inputRevisionId != expectedInputRevisionId) {
            throw WebJobServiceException("INPUT_REVISION_CONFLICT", "The attempt's recorded input differs from the expected input revision.")
        }
        val decision = when (val selected = recoveryDecision(jobId, view, predecessor, mode, observed)) {
            is PendingInspection -> return@withRecoveryInspection selected
            is RecoveryDecision.Refused -> throw WebJobServiceException(selected.code, "This attempt cannot be recovered in the requested mode.")
            is RecoveryDecision.Admissible -> selected
        }
        // A new execution needs the same runtime prerequisites as a fresh start; replay above stays read-only.
        requirePrerequisites(decision.registration.adapter, prerequisites)
        // The successor keeps the predecessor's recorded (possibly lowered) limits; recovery never raises them.
        if (!decision.registration.admits(predecessor.limits)) {
            throw WebJobServiceException("WORKFLOW_LIMITS_UNAVAILABLE", "The attempt's recorded limits are no longer server-approved.")
        }
        val request = NewWorkflowAttempt(predecessor.workflow, predecessor.limits, predecessor.inputRevisionId,
            decision.registration.harnessCapabilityId, predecessor.runId, decision.recovery, predecessor.launchSelection)
        val job = store.get(jobId)
        val admitted = publishStart(jobId) {
            owner.createIdempotent(jobId, view.snapshot.version, request, requestKey, expectedRunVersion)
        }
        if (admitted.replayed) return@withRecoveryInspection RecoveryStep.Done(DurableWebWorkflowStartResult(admitted.attempt, replayed = true))
        RecoveryStep.Done(dispatchAdmitted(DurableTask(job, admitted.attempt, decision.registration.adapter,
            decision.inputSourceTree, predecessor)))
    }

    /** Shared by starts and recovery commands: a declared prerequisite must hold in the supplied snapshot. */
    private fun requirePrerequisites(adapter: DurableWebWorkflowAdapter, prerequisites: WebWorkflowPrerequisites?) {
        val requirements = adapter.requirements
        val unmet = if (requirements.isEmpty()) null
            else prerequisites?.unmet(requirements) ?: if (prerequisites == null)
                WebPrerequisite(false, "PREREQUISITES_UNKNOWN", "Runtime prerequisites could not be determined. Refresh runtime readiness before retrying.") else null
        if (unmet != null) throw WebJobServiceException("WORKFLOW_PREREQUISITE_UNAVAILABLE", unmet.message)
    }

    private fun <T> publishStart(jobId: String, command: () -> T): T = try { command() }
    catch (failure: Throwable) {
        if (failure is WorkflowStoreException && !failure.outcomeUnknown) {
            throw WebJobServiceException(failure.code, "The workflow start was not recorded. Refresh its state before retrying.", failure)
        }
        val diagnostic = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED", "Workflow publication is uncertain. Reopen storage before starting more work.")
        publicationFailures[jobId] = diagnostic
        if (failure !is Exception) throw failure
        throw WebJobServiceException(diagnostic.code, diagnostic.message, failure)
    }

    /** Internal command boundary; HTTP adapters must authorize and bind command replay separately. */
    @Synchronized
    internal fun cancelDurable(jobId: String, runId: String, expectedRunVersion: String): WorkflowAttempt {
        requireInitializedRead()
        if (stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        requirePublicationAvailable()
        val current = getAttempt(jobId, runId)
        if (current.version != expectedRunVersion)
            throw WebJobServiceException("VERSION_CONFLICT", "The attempt changed; refresh before requesting cancellation.")
        if (current.state.terminal) return current
        val task = (active[jobId] as? DurableTask)?.takeIf { it.attempt.runId == runId }
            ?: throw WebJobServiceException("RECOVERY_REQUIRED", "This attempt has no owned worker; reopen storage to reconcile it.")
        if (current.state == WorkflowRunState.CANCELLING) return current
        synchronized(task) {
            task.attempt = recordCancellation(jobId, task) {
                checkNotNull(attempts).transition(jobId, runId, expectedRunVersion, WorkflowTransition.RequestCancellation).attempt
            }
        }
        signalCancellation(task)
        invalidateDashboardCollection()
        return task.attempt
    }

    /** Authorized adapters supply actor/key; a replay never restores an old task version or repeats a signal. */
    @Synchronized
    internal fun requestDurableCancellation(jobId: String, runId: String, expectedRunVersion: String,
        actor: decompengine.jobs.WorkflowCancellationActor, requestKey: String): decompengine.jobs.WorkflowCancellationRequestResult {
        requireInitializedRead()
        if (stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        requirePublicationAvailable()
        val current = getAttempt(jobId, runId)
        val task = (active[jobId] as? DurableTask)?.takeIf { it.attempt.runId == runId }
        if (!current.state.terminal && task == null)
            throw WebJobServiceException("RECOVERY_REQUIRED", "This attempt has no owned worker; reopen storage to reconcile it.")
        val result = if (task == null) recordCancellation(jobId, null) {
            checkNotNull(attempts).requestCancellation(jobId, runId, expectedRunVersion, actor, requestKey)
        } else synchronized(task) {
            recordCancellation(jobId, task) {
                checkNotNull(attempts).requestCancellation(jobId, runId, expectedRunVersion, actor, requestKey)
            }.also {
                task.attempt = it.attempt
                if (!task.attempt.state.terminal) signalCancellation(task)
            }
        }
        invalidateDashboardCollection()
        return result.copy(attempt = task?.attempt ?: result.attempt)
    }

    private fun <T> recordCancellation(jobId: String, task: DurableTask?, operation: () -> T): T = try { operation() }
    catch (failure: Throwable) {
        if (failure is WorkflowStoreException && !failure.outcomeUnknown)
            throw WebJobServiceException(failure.code, "Cancellation was not recorded; refresh the attempt before retrying.", failure)
        val diagnostic = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED", "Cancellation publication is uncertain. Reopen storage before making further changes.")
        publicationFailures[diagnostic.jobId] = diagnostic
        val unavailable = WebJobServiceException(diagnostic.code, diagnostic.message, failure)
        task?.failPublication(unavailable)
        if (failure !is Exception) throw failure
        throw unavailable
    }

    private fun signalCancellation(task: DurableTask) {
        if (task.cancellationRequested) return
        // Publication precedes signalling. Uncooperative running workers remain cancelling.
        task.cancellationRequested = true
        if (!task.started) {
            ownedExecutor?.remove(task)
            task.finish(WorkflowTransition.Finish(WorkflowRunState.CANCELLED, WorkflowTerminalReason.CANCELLED))
        } else task.worker?.interrupt()
    }

    /**
     * Reserve a job against deletion, then enter the Git subsystem without holding this service's
     * monitor. Git source resolution can acquire reconstruction publication read leases; holding
     * this monitor across that wait would invert the reader/publisher/service lock order. Once the
     * Git request returns, its own persisted operation/retention hold takes over the reservation.
     */
    internal fun <T> withGitAdmission(jobId: String, admit: () -> T): T {
        synchronized(this) {
            requireInitializedRead()
            if (closed || stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
            val journal = deletions
            if (journal != null && (journal.deleted(jobId) != null || journal.pending().any { it.jobId == jobId })) {
                throw WebJobServiceException("JOB_DELETED", "The job was deleted.")
            }
            pendingGitAdmissions[jobId] = (pendingGitAdmissions[jobId] ?: 0) + 1
        }
        try {
            return admit()
        } finally {
            synchronized(this) {
                val remaining = (pendingGitAdmissions[jobId] ?: 1) - 1
                if (remaining <= 0) pendingGitAdmissions.remove(jobId) else pendingGitAdmissions[jobId] = remaining
                releaseIfQuiescent()
            }
        }
    }

    /** Subsystems such as the managed Git repositories (and fixtures) register read-only holds here; see #509. */
    fun registerRetentionHold(hold: JobRetentionHold): AutoCloseable {
        holds += hold
        return AutoCloseable { holds.remove(hold) }
    }

    /** Download delivery keeps a lease so deletion cannot remove bytes a response is still sending. */
    internal fun downloadLease(jobId: String): AutoCloseable = synchronized(this) {
        requireInitializedRead()
        downloadLeases[jobId] = (downloadLeases[jobId] ?: 0) + 1
        var released = false
        AutoCloseable {
            synchronized(this) {
                if (!released) {
                    released = true
                    val remaining = (downloadLeases[jobId] ?: 1) - 1
                    if (remaining <= 0) downloadLeases.remove(jobId) else downloadLeases[jobId] = remaining
                }
            }
        }
    }

    /** A retained deletion tombstone, so readers can report "deleted" rather than "never existed". */
    @Synchronized
    internal fun deletedJob(jobId: String): decompengine.jobs.JobDeletionOperation? =
        if (!jobId.matches(Regex("[0-9a-f]{32}"))) null else deletions?.deleted(jobId)

    @Synchronized
    internal fun jobDeletionOperation(jobId: String, operationId: String): decompengine.jobs.JobDeletionOperation {
        requireInitializedRead()
        return deletions?.get(operationId)?.takeIf { it.jobId == jobId }
            ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested operation is unavailable.")
    }

    /** Explicit, fixed policy. Under it nothing deletes a job automatically; every path re-checks this list. */
    private fun protectionsLocked(jobId: String, snapshot: decompengine.jobs.WorkflowJobSnapshot?): List<WebRetentionProtection> {
        val result = ArrayList<WebRetentionProtection>()
        val attempts = snapshot?.attempts.orEmpty()
        if (attempts.any { !it.state.terminal }) result += WebRetentionProtection.ACTIVE_ATTEMPT
        if (active.containsKey(jobId)) result += WebRetentionProtection.OWNED_WORKER
        if (attempts.any { it.publicationPending }) result += WebRetentionProtection.PUBLICATION_PENDING
        if (attempts.any { it.progressRetentionPinned }) result += WebRetentionProtection.PINNED_EVIDENCE
        if ((downloadLeases[jobId] ?: 0) > 0) result += WebRetentionProtection.DOWNLOAD_IN_PROGRESS
        // The managed Git admission mutex is global. Any in-flight reservation may be holding it
        // while resolving another job's publication lease, so calling any retention hold here
        // could create a service -> Git -> publication -> service cycle across different jobs.
        val gitAdmissionPending = pendingGitAdmissions.isNotEmpty()
        if (gitAdmissionPending) result += WebRetentionProtection.STORAGE_BUSY
        if (uploads.isNotEmpty()) result += WebRetentionProtection.STORAGE_BUSY
        if (publicationFailures.isNotEmpty()) result += WebRetentionProtection.RECOVERY_REQUIRED
        // STORAGE_BUSY conservatively protects deletion globally. Do not enter any Git retention
        // hold while a reserved request may be waiting for a publication read lease under the
        // global Git lock, even when this deletion concerns a different job.
        if (!gitAdmissionPending) {
            for (hold in holds) {
                val reasons = try { hold.holds(jobId) } catch (_: Exception) { null }
                if (reasons == null) result += WebRetentionProtection.HOLD_UNAVAILABLE
                else reasons.take(8).forEach { result += WebRetentionProtection.hold(it) }
            }
        }
        return result.distinct().take(32)
    }

    /** Read-only per-job dry run: the same protection list and storage categories deletion would use. */
    internal fun jobDeletionPreview(jobId: String): WebJobDeletionPreview {
        val (presentation, protections, version) = synchronized(this) {
            requireInitializedRead()
            deletedJob(jobId)?.let { throw WebJobServiceException("JOB_DELETED", "The job was deleted.") }
            val selected = presentation(jobId)
            Triple(selected, protectionsLocked(jobId, selected.snapshot), webJob(selected).getValue("version").jsonPrimitive.content)
        }
        val scan = decompengine.jobs.JobStorageAccounting.scan(store.storageRoot, onlyJob = jobId)
        return WebJobDeletionPreview(presentation, version, scan.jobs[jobId] ?: decompengine.jobs.StorageBreakdown.EMPTY,
            scan.complete, protections)
    }

    /** Authorized capability boundary; actor identity comes only from the session. Key lookup precedes
     * every precondition, so an exact replay returns the original operation even after the job is gone.
     */
    @Synchronized
    internal fun requestJobDeletion(jobId: String, expectedVersion: String, sessionId: String, requestKey: String): WebJobDeletionAdmission {
        requireInitializedRead()
        if (!jobId.matches(Regex("[0-9a-f]{32}"))) throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        require(requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}")) && expectedVersion.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")))
        val actor = lifecycleDigest("decomp-job-delete-actor-v1:$sessionId")
        val keyDigest = lifecycleDigest("decomp-job-delete-request-v1\u0000$jobId\u0000$actor\u0000$requestKey")
        val requestDigest = lifecycleDigest("decomp-job-delete-intent-v1\u0000$jobId\u0000$expectedVersion")
        if (closed || stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        val journal = deletions ?: run { writableStore(); deletions } ?: throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        try { journal.replay(keyDigest, requestDigest)?.let { return WebJobDeletionAdmission(it, replayed = true) } }
        catch (_: decompengine.jobs.JobDeletionKeyConflictException) {
            throw WebJobServiceException("IDEMPOTENCY_CONFLICT", "The request key was used for a different deletion.")
        }
        journal.deleted(jobId)?.let { throw WebJobServiceException("JOB_DELETED", "The job was already deleted.") }
        val selected = presentation(jobId)
        if (webJob(selected).getValue("version").jsonPrimitive.content != expectedVersion) {
            throw WebJobServiceException("VERSION_CONFLICT", "The job changed. Review it again before deleting.")
        }
        val protections = protectionsLocked(jobId, selected.snapshot)
        if (protections.isNotEmpty()) throw WebJobRetentionConflict(protections)
        val admitted = try { journal.admit(jobId, actor, keyDigest, requestDigest) }
            catch (_: decompengine.jobs.JobDeletionCapacityException) {
                throw WebJobServiceException("DELETION_CAPACITY", "Deletion history is at capacity. Retry after older records age out.")
            } catch (failure: decompengine.jobs.JobStorageWriteException) {
                throw WebJobServiceException("STORAGE_UNAVAILABLE", "The deletion could not be recorded: storage is full, read-only or unavailable. The job is unchanged.", failure)
            }
        val running = try { journal.detach(admitted) } catch (failure: decompengine.jobs.JobStorageWriteException) {
            throw WebJobServiceException("STORAGE_UNAVAILABLE", "The job could not be removed: storage is full, read-only or unavailable. The job is unchanged.", failure)
        }
        return WebJobDeletionAdmission(running, replayed = false)
    }

    /** Purge outside the monitor with registered ownership; an incomplete pass stays resumable. */
    internal fun continueJobDeletion(operation: decompengine.jobs.JobDeletionOperation,
        maximumNanos: Long = 5_000_000_000L): decompengine.jobs.JobDeletionOperation {
        val worker = Thread.currentThread()
        val journal: decompengine.jobs.JobDeletionStore
        val finished = synchronized(this) {
            journal = deletions ?: return operation
            val current = journal.get(operation.operationId) ?: return operation
            // Concurrent purges touch disjoint detached directories; uploads measure the whole root.
            if (current.state != decompengine.jobs.JobDeletionState.RUNNING || closed || stopping ||
                worker in deletionWorkers || uploads.isNotEmpty() || current.operationId in purgingOperations) return current
            purgingOperations += current.operationId
            CountDownLatch(1).also { deletionWorkers[worker] = it }
        }
        try {
            val result = journal.purge(operation, { !closed && !stopping }, maximumNanos)
            return synchronized(this) { journal.record(operation, result) }
        } finally {
            synchronized(this) {
                purgingOperations -= operation.operationId
                deletionWorkers.remove(worker); finished.countDown(); releaseIfQuiescent()
            }
        }
    }

    private fun resumeOnePendingDeletion() {
        val pending = synchronized(this) {
            if (!initialized || closed || stopping || uploads.isNotEmpty()) return
            val journal = deletions ?: return
            val next = nextPendingDeletion(journal.pending().map { it.operationId }.filter { it !in purgingOperations }, lastResumedDeletion)
                ?: return
            lastResumedDeletion = next
            journal.get(next)?.let(journal::reconcileBeforePurge)
        } ?: return
        if (pending.state == decompengine.jobs.JobDeletionState.RUNNING) continueJobDeletion(pending, 1_000_000_000L)
    }

    /** Allowlisted display metadata. It changes only organization.json and the public version. */
    @Synchronized
    internal fun requestJobOrganization(jobId: String, expectedVersion: String, change: decompengine.jobs.JobOrganizationChange,
        sessionId: String, requestKey: String): Pair<WebJobPresentation, Boolean> {
        requireInitializedRead()
        if (!jobId.matches(Regex("[0-9a-f]{32}"))) throw WebJobServiceException("JOB_NOT_FOUND", "The requested job is unavailable.")
        if (closed || stopping) throw WebJobServiceException("SERVICE_STOPPED", "The job service is stopping.")
        writableStore()
        deletedJob(jobId)?.let { throw WebJobServiceException("JOB_DELETED", "The job was deleted.") }
        val actor = lifecycleDigest("decomp-job-organization-actor-v1:$sessionId")
        val keyDigest = lifecycleDigest("decomp-job-organization-request-v1\u0000$jobId\u0000$actor\u0000$requestKey")
        val requestDigest = lifecycleDigest("decomp-job-organization-intent-v1\u0000$expectedVersion\u0000${change.canonical()}")
        val organizations = decompengine.jobs.JobOrganizationStore(store.storageRoot, organizationWriter)
        try {
            organizations.replay(jobId, keyDigest, requestDigest)?.let { return presentation(jobId) to true }
            val current = presentation(jobId)
            if (webJob(current).getValue("version").jsonPrimitive.content != expectedVersion) {
                throw WebJobServiceException("VERSION_CONFLICT", "The job changed. Refresh it before editing.")
            }
            organizations.apply(jobId, change, keyDigest, requestDigest, java.time.Instant.now())
        } catch (_: decompengine.jobs.JobOrganizationKeyConflictException) {
            throw WebJobServiceException("IDEMPOTENCY_CONFLICT", "The request key was used for a different change.")
        } catch (_: decompengine.jobs.JobOrganizationReceiptCapacityException) {
            throw WebJobServiceException("ORGANIZATION_RECEIPT_CAPACITY", "Edit history is at capacity. Retry later.")
        } catch (failure: decompengine.jobs.JobStorageWriteException) {
            throw WebJobServiceException(if (failure.applied) "STORAGE_UNCONFIRMED" else "STORAGE_UNAVAILABLE",
                if (failure.applied) "The change was written but could not be confirmed durable. Refresh the job."
                else "The change was not saved: storage is full, read-only or unavailable. The previous metadata is preserved.", failure)
        } catch (failure: WorkflowStoreException) {
            throw WebJobServiceException(failure.code, publicWebDiagnosticMessage(failure.code), failure)
        }
        return presentation(jobId) to false
    }

    /** Read-only, tolerant library accounting. Runs without the monitor; never blocks status reads. */
    internal fun storageSummary(): WebStorageSummary {
        val pending = synchronized(this) {
            requireInitializedRead()
            deletions?.pending().orEmpty().size
        }
        return WebStorageSummary(decompengine.jobs.JobStorageAccounting.scan(store.storageRoot), pending, java.time.Instant.now())
    }

    /** Dry run of the maintenance that really runs. Short per-job monitor holds; no write, no workflow. */
    internal fun maintenancePreview(nanoTime: () -> Long = System::nanoTime): WebMaintenancePreview {
        val started = nanoTime()
        val now = java.time.Instant.now()
        val ids = synchronized(this) { requireInitializedRead(); if (attempts == null) emptyList() else store.jobIds() }
        val actions = ArrayList<WebMaintenanceAction>()
        val protectedJobs = ArrayList<Pair<String, List<WebRetentionProtection>>>()
        var complete = true
        var readBytes = 0L
        val scan = decompengine.jobs.JobStorageAccounting.scan(store.storageRoot)
        if (!scan.complete) complete = false
        synchronized(this) {
            deletions?.pending().orEmpty().forEach { operation ->
                actions += WebMaintenanceAction("deletion-resume", operation.jobId, null,
                    scan.pendingDeletions[operation.operationId]?.bytes ?: 0, if (retentionWorker != null) "periodic" else "startup")
            }
        }
        // Budgets are checked before every bounded unit; each journal read holds the monitor alone,
        // and parsing happens after it is released, so status reads and shutdown interleave.
        fun exhausted() = nanoTime() - started > 5_000_000_000L || readBytes > 64L * 1024 * 1024 || Thread.currentThread().isInterrupted
        val threshold = now.minus(decompengine.jobs.AgentProgressJournalRetention.DEFAULT_TERMINAL_RETENTION)
        jobs@ for (id in ids) {
            if (exhausted()) { complete = false; break }
            val candidates = synchronized(this) {
                requireInitializedRead()
                val owner = attempts ?: return@synchronized emptyList()
                val inspection = try { inspectStoredJob(owner, id) } catch (_: Exception) { null }
                val snapshot = (inspection as? WorkflowJobInspection.Available)?.snapshot
                if (snapshot == null) { complete = false; return@synchronized emptyList() }
                val protections = protectionsLocked(id, snapshot)
                if (protections.isNotEmpty()) protectedJobs += id to protections
                if (active.containsKey(id)) emptyList() else snapshot.attempts.filter { attempt ->
                    attempt.state.terminal && !attempt.publicationPending && !attempt.progressRetentionPinned &&
                        attempt.endedAt?.let { !it.isAfter(threshold) } == true
                }
            }
            for (attempt in candidates) {
                if (exhausted()) { complete = false; break@jobs }
                val path = "reports/runs/${attempt.runId}/${decompengine.jobs.AgentProgressJournal.FILE_NAME}"
                val readable = synchronized(this) {
                    try { requireInitializedRead(); true } catch (_: Exception) { false }
                }
                if (!readable) { complete = false; break@jobs }
                // This is an HTTP preview: do not wait behind publication ownership or hold the
                // service monitor across a storage read. Mark transient refusal as incomplete.
                val bytes = try {
                    store.readArtifact(id, path, decompengine.jobs.AgentProgressJournal.MAXIMUM_READ_BYTES.toLong(),
                        failFast = true).bytes
                } catch (_: decompengine.project.ReconstructionOutputReadUnavailableException) {
                    // The HTTP preview is bounded. A publication that is currently exclusive makes
                    // this preview incomplete; it must not pin a request worker waiting for it.
                    complete = false
                    null
                } catch (_: Exception) { null } ?: continue
                readBytes += bytes.size
                val replacement = try { decompengine.jobs.AgentProgressJournalRetention.expiredSnapshot(attempt, bytes, now) }
                    catch (_: Exception) { complete = false; null } ?: continue
                actions += WebMaintenanceAction("progress-journal-expiry", id, attempt.runId,
                    maxOf(0L, bytes.size.toLong() - replacement.size), if (retentionWorker != null) "periodic" else "not-scheduled")
            }
        }
        return WebMaintenancePreview(now, complete, retentionWorker != null, actions, protectedJobs)
    }

    override fun close() {
        var problem: Throwable? = null
        val running = synchronized(this) {
            if (closed) return
            completionPublication.signalShutdown()
            closed = true
            retentionWorker?.stop()
            ownedExecutor?.shutdownNow()
            active.values.filter { !it.started }.toList().forEach { task ->
                try { task.stopPending() } catch (failure: Throwable) {
                    if (problem == null) problem = failure else problem.addSuppressed(failure)
                }
            }
            val runningUploads = uploads.toList() + deletionWorkers.toList()
            runningUploads.forEach { (worker, _) -> worker.interrupt() }
            active.values.toList().also { tasks -> if (ownedExecutor == null) tasks.forEach { it.worker?.interrupt() }; releaseIfQuiescent() } to runningUploads
        }
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(shutdownTimeoutMs)
        running.first.forEach { task ->
            val remaining = deadline - System.nanoTime()
            if (remaining > 0 && task.worker !== Thread.currentThread()) task.finished.await(remaining, TimeUnit.NANOSECONDS)
        }
        running.second.forEach { (worker, finished) ->
            val remaining = deadline - System.nanoTime()
            if (remaining > 0 && worker !== Thread.currentThread()) finished.await(remaining, TimeUnit.NANOSECONDS)
        }
        retentionWorker?.awaitStopped(deadline - System.nanoTime())
        synchronized(this) {
            releaseIfQuiescent()
            if (active.isNotEmpty() || uploads.isNotEmpty() || deletionWorkers.isNotEmpty() ||
                pendingGitAdmissions.isNotEmpty() || retentionWorker?.isIdle == false) {
                val failure = WebJobServiceException("SHUTDOWN_INCOMPLETE", "Owned work has not stopped; storage ownership is retained until it exits.")
                if (problem == null) problem = failure else problem.addSuppressed(failure)
            }
        }
        problem?.let { throw it }
    }

    private fun releaseIfQuiescent() {
        if (closed && active.isEmpty() && uploads.isEmpty() && deletionWorkers.isEmpty() &&
            pendingGitAdmissions.isEmpty() && retentionWorker?.isIdle != false) {
            val restoreInterrupt = Thread.interrupted()
            try { attemptReadLifetime.write { attempts?.close(); attempts = null } }
            finally { if (restoreInterrupt) Thread.currentThread().interrupt() }
            try { onQuiescent?.invoke() } catch (_: Exception) { }
        }
    }

    private abstract inner class OwnedTask(val jobId: String) : Runnable {
        @Volatile var started = false
        @Volatile var terminal = false
        var worker: Thread? = null
        val finished = CountDownLatch(1)
        abstract fun stopPending()
        fun release() {
            active.remove(jobId, this)
            invalidateDashboardCollection()
            finished.countDown()
            releaseIfQuiescent()
        }
    }

    private inner class LegacyTask(jobId: String, val workflow: WebWorkflow) : OwnedTask(jobId) {
        override fun run() {
            try {
                val job = synchronized(this@WebJobService) {
                    if (terminal || active[jobId] !== this) return
                    if (closed || stopping) { stopPending(); return }
                    started = true
                    worker = Thread.currentThread()
                    store.updateStatus(jobId, "analyzing", "Legacy ${workflow.name.lowercase()} workflow is running; attempt provenance is unavailable")
                }
                val reports = store.reportsDirectory(jobId)
                when (workflow) {
                    WebWorkflow.EXPLORE -> analyzer.analyze(job, reports)
                    WebWorkflow.RECONSTRUCT -> reconstructor.reconstruct(job, reports)
                }
                synchronized(this@WebJobService) {
                    if (closed || stopping || Thread.currentThread().isInterrupted) finish("failed", "Server stopped before the operation reported completion")
                    else finish("complete", "Legacy workflow completed; completion does not establish accepted revision evidence")
                }
            } catch (failure: Exception) {
                synchronized(this@WebJobService) { finish("failed", failureDiagnostic(failure)) }
            } finally { synchronized(this@WebJobService) { release() } }
        }
        override fun stopPending() = finish("failed", "Server stopped before the operation started")
        fun finish(status: String, message: String) = completionPublication.publishCompletion<Unit> {
            if (terminal || active[jobId] !== this) return@publishCompletion
            terminal = true
            val restoreInterrupt = Thread.interrupted()
            val selected = selectWebLegacyCompletion(status, message, closed || stopping || restoreInterrupt)
            try { store.updateStatus(jobId, selected.first, selected.second) }
            finally {
                if (restoreInterrupt) Thread.currentThread().interrupt()
                if (!started) release()
            }
        }
    }

    private inner class DurableTask(val job: Job, @Volatile var attempt: WorkflowAttempt, val adapter: DurableWebWorkflowAdapter,
        val inputSourceTree: Path? = null, private var admittedPredecessor: WorkflowAttempt? = null) : OwnedTask(job.id) {
        // Invoked under the service monitor only after pin publication succeeded.
        fun pinPublished(previous: WorkflowAttempt, current: WorkflowAttempt) {
            if (current.runId == attempt.runId) attempt = current
            if (admittedPredecessor == previous && current == previous.copy(version = current.version,
                    progressRetentionPinned = current.progressRetentionPinned)) {
                admittedPredecessor = current
            }
        }
        private val admitted = attempt
        private var publicationFailure: WebJobServiceException? = null
        var cancellationRequested = false
        fun failPublication(failure: WebJobServiceException) {
            publicationFailure = failure
            if (!started) { terminal = true; release() }
        }
        override fun run() {
            try {
                val context = synchronized(this@WebJobService) {
                    if (terminal || active[jobId] !== this) return
                    if (closed || stopping) { stopPending(); return }
                    started = true
                    worker = Thread.currentThread()
                    attempt = checkNotNull(attempts).transition(jobId, attempt.runId, attempt.version, WorkflowTransition.Start).attempt
                    val reports = store.runReportsDirectory(jobId, attempt.runId, create = true)
                    DurableWebWorkflowContext(job, attempt, reports, inputSourceTree = inputSourceTree,
                        onReconstructionPublicationCommitted = {
                            val candidate = reconstructionCandidate(reports.resolve("source-tree"))
                                ?: throw WorkflowStoreException("COMMITTED_RECONSTRUCTION_CANDIDATE_UNAVAILABLE",
                                    "The committed reconstruction has no verifiable candidate receipt.")
                            commitReconstructionPublication(candidate)
                        },
                        onRepairPublicationCommitted = { candidate, state, reason, usage, binding ->
                            commitRepairPublication(candidate, state, reason, usage, binding)
                        },
                        onRepairPublicationPrepared = { candidate, state, reason, usage, binding, graphRunId ->
                            prepareRepairPublication(candidate, state, reason, usage, binding, graphRunId)
                        },
                        admitPublication = ::admitPublication)
                }
                val outcome = when {
                    !matchesAdmission(context.attempt) -> DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED)
                    admitted.recovery?.mode == WorkflowRecoveryMode.RESUME -> resume(context)
                    else -> adapter.execute(context)
                }
                synchronized(this@WebJobService) {
                    finish(when (outcome) {
                        is DurableWebWorkflowOutcome.Completed -> WorkflowTransition.Finish(WorkflowRunState.COMPLETED, outcome.reason, outcome.candidate, outcome.usage, outcome.binding)
                        is DurableWebWorkflowOutcome.Failed -> WorkflowTransition.Finish(WorkflowRunState.FAILED, outcome.reason, outcome.candidate, outcome.usage)
                    }, preserveCompletedOutcome = terminal && outcome is DurableWebWorkflowOutcome.Completed)
                }
                // Still owned: no new attempt can supersede this one while its acceptance is verified.
                publishAcceptance(job, adapter, attempt.runId, context.reportsDirectory)?.let { accepted ->
                    synchronized(this@WebJobService) { attempt = accepted }
                }
            } catch (failure: Exception) {
                val publicationPending = failure is decompengine.project.ReconstructionPublicationPendingException
                if (publicationPending) {
                    publicationFailures[jobId] = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
                        "Reconstruction publication is uncertain. Reopen storage to recover the retained transaction before reading or retrying.")
                }
                synchronized(this@WebJobService) {
                    publicationFailure?.let { throw it }
                    // Keep the attempt nonterminal while a publication decision remains in its
                    // durable journal. Startup recovery will bind the verified committed tree to
                    // this attempt before removing that journal.
                    if (!publicationPending && !terminal) {
                        try { finish(if (closed || stopping || Thread.currentThread().isInterrupted || failure is InterruptedException) interrupted()
                            // An adapter that throws never reported a workflow outcome: record an infrastructure failure.
                            else WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.INFRASTRUCTURE_FAILED)) }
                        catch (cleanup: Exception) { if (cleanup !== failure) failure.addSuppressed(cleanup); throw failure }
                    }
                }
            } finally { synchronized(this@WebJobService) { release() } }
        }
        // Pinning and starting advance lifecycle fields while the admitted execution inputs stay fixed.
        private fun matchesAdmission(current: WorkflowAttempt): Boolean = current == admitted.copy(
            state = current.state, startedAt = current.startedAt, version = current.version,
            progressRetentionPinned = current.progressRetentionPinned,
        )

        private fun resume(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome {
            val refused = DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED)
            val continuation = adapter.continuation ?: return refused
            val predecessor = synchronized(this@WebJobService) { admittedPredecessor } ?: return refused
            val recovery = admitted.recovery ?: return refused
            fun stillOwned(): Boolean = synchronized(this@WebJobService) {
                publicationFailure?.let { throw it }
                if (terminal || active[jobId] !== this || closed || stopping || cancellationRequested) {
                    throw InterruptedException("Continuation ownership changed")
                }
                val snapshot = (checkNotNull(attempts).inspect(jobId) as? WorkflowJobInspection.Available)?.snapshot
                snapshot?.latestRun == attempt && matchesAdmission(attempt) && attempt.previousRunId == predecessor.runId &&
                    snapshot.attempts.singleOrNull { it.runId == predecessor.runId } == admittedPredecessor
            }

            if (!stillOwned()) return refused
            val capture = try {
                val directory = store.runReportsDirectory(jobId, predecessor.runId)
                continuation.capture(DurableWebWorkflowCheckpointRequest(job, predecessor, directory))
            } catch (cancelled: InterruptedException) {
                throw cancelled
            } catch (_: Exception) {
                null
            }
            if (!stillOwned() || capture == null || capture.sha256 != recovery.checkpointSha256 || capture.restores != recovery.restores) {
                return refused
            }
            // Cancellation or shutdown may land between that check and the adapter's first side effect. The fence
            // repeats the check under the service monitor (which orders cancellation) and grants a launch permit
            // under the completion fence (which orders the shutdown signal). Neither lock is held while [run]
            // starts or waits, so cancellation and shutdown can interrupt the permit holder.
            var launchRefused = false
            var launched = false
            val fence = object : DurableWebWorkflowContinuationFence {
                override fun <W, T> launch(prepare: () -> W, run: (W) -> T): T {
                    val permit = synchronized(this@WebJobService) {
                        try {
                            if (launched || !stillOwned()) throw ContinuationLaunchRefused()
                            launched = true
                            continuationLaunchObserver()
                            // The held monitor guards every other ownership fact. Only the shutdown signal can
                            // change without it, and the permit is refused once that signal is published.
                            completionPublication.grantLaunch(prepare) ?: throw ContinuationLaunchRefused()
                        } catch (failure: Throwable) {
                            launchRefused = true
                            throw failure
                        }
                    }
                    return try { run(permit.prepared) } finally { completionPublication.releaseLaunch(permit) }
                }
            }
            val outcome = try { continuation.continueFrom(context, capture, fence) }
            catch (failure: ContinuationLaunchRefused) { return refused }
            return if (launchRefused) refused else outcome
        }

        override fun stopPending() = finish(interrupted())

        // Guarded by the completion fence.
        private var publicationAdmitted = false

        /**
         * The last step before an output decision. Shutdown publishes its signal before it interrupts ordinary
         * workers, so the worker's interrupt flag alone cannot order a decision against it: the permit is granted
         * under the fence that publishes the signal, and refused once that signal is out.
         */
        private fun admitPublication() {
            if (!completionPublication.admitDecision { publicationAdmitted = true }) {
                throw InterruptedException("The service stopped before this publication decision was admitted.")
            }
        }

        /** Terminal acknowledgement of an admitted decision, serialized with shutdown and [finish] by the fence. */
        private fun <T> acknowledgeAdmittedPublication(acknowledge: () -> T): T = completionPublication.publishCompletion {
            if (!publicationAdmitted) throw WorkflowStoreException("PUBLICATION_ATTEMPT_CONFLICT",
                "The publication decision was not admitted by the owning service.")
            synchronized(this) { acknowledge() }
        }

        private fun commitReconstructionPublication(candidate: decompengine.jobs.WorkflowCandidate) = acknowledgeAdmittedPublication {
            if (terminal) {
                throw WorkflowStoreException("PUBLICATION_ATTEMPT_CONFLICT",
                    "The reconstruction attempt is no longer the active publication owner.")
            }
            val mutation = checkNotNull(attempts).transition(jobId, attempt.runId, attempt.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, candidate, null))
            attempt = mutation.attempt
            terminal = true
        }
        private fun commitRepairPublication(
            candidate: decompengine.jobs.WorkflowCandidate,
            state: decompengine.jobs.WorkflowRunState,
            reason: WorkflowTerminalReason,
            usage: decompengine.jobs.WorkflowUsage,
            binding: decompengine.jobs.WorkflowRepairBinding?,
        ) = acknowledgeAdmittedPublication {
            if (terminal) {
                if (attempt.state == state && attempt.terminalReason == reason && attempt.candidate == candidate &&
                    attempt.usage == usage && attempt.repairBinding == binding) return@acknowledgeAdmittedPublication
                throw WorkflowStoreException("PUBLICATION_ATTEMPT_CONFLICT",
                    "The repair attempt no longer owns its committed publication.")
            }
            if (active[jobId] !== this) throw WorkflowStoreException("PUBLICATION_ATTEMPT_CONFLICT",
                "The repair attempt is no longer the active publication owner.")
            attempt = checkNotNull(attempts).reconcileCommittedRepair(jobId, attempt.runId, candidate, state, reason,
                usage = usage, binding = binding).attempt
            terminal = true
        }
        private fun prepareRepairPublication(
            candidate: decompengine.jobs.WorkflowCandidate,
            state: decompengine.jobs.WorkflowRunState,
            reason: WorkflowTerminalReason,
            usage: decompengine.jobs.WorkflowUsage,
            binding: decompengine.jobs.WorkflowRepairBinding?,
            graphRunId: String?,
        ) = synchronized(this) {
            if (terminal || active[jobId] !== this) throw WorkflowStoreException("PUBLICATION_ATTEMPT_CONFLICT",
                "The repair attempt is no longer the active publication owner.")
            attempt = checkNotNull(attempts).prepareRepairPublication(jobId, attempt.runId, candidate, state, reason, usage,
                binding, graphRunId).attempt
        }
        fun finish(transition: WorkflowTransition.Finish, preserveCompletedOutcome: Boolean = false) =
            completionPublication.publishCompletion<Unit> {
            publicationFailure?.let { throw it }
            if (terminal) {
                if (active[jobId] === this && preserveCompletedOutcome &&
                    transition.state == WorkflowRunState.COMPLETED && attempt.workflow == decompengine.jobs.WorkflowKind.RECONSTRUCT &&
                    attempt.state == WorkflowRunState.COMPLETED && transition.candidate == attempt.candidate &&
                    transition.usage != null && attempt.usage == null) {
                    val restoreInterrupt = Thread.interrupted()
                    try {
                        attempt = checkNotNull(attempts).recordCommittedReconstructionUsage(
                            jobId, attempt.runId, attempt.version, checkNotNull(attempt.candidate), transition.usage,
                        ).attempt
                    } catch (failure: Exception) {
                        val diagnostic = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
                            "The reconstruction completed, but its final usage receipt could not be persisted. Reopen storage before further changes.")
                        publicationFailures[jobId] = diagnostic
                        throw WebJobServiceException(diagnostic.code, diagnostic.message, failure)
                    } finally {
                        if (restoreInterrupt) Thread.currentThread().interrupt()
                    }
                }
                return@publishCompletion
            }
            if (active[jobId] !== this) return@publishCompletion
            // A cooperative worker can return with its interrupt flag set. Decide the outcome first,
            // then clear that flag only around the bounded atomic metadata operation and restore it.
            val restoreInterrupt = Thread.interrupted()
            val selected = if (!preserveCompletedOutcome &&
                (closed || stopping || (restoreInterrupt && !cancellationRequested))) interrupted() else transition
            try {
                attempt = checkNotNull(attempts).transition(jobId, attempt.runId, attempt.version, selected).attempt
                terminal = true
            } catch (failure: Throwable) {
                val diagnostic = WebJobDiagnostic(jobId, "RECOVERY_REQUIRED",
                    "The workflow terminal outcome could not be published. Stop the service and reopen storage to reconcile; no further work is admitted.")
                publicationFailures[jobId] = diagnostic
                val unavailable = WebJobServiceException(diagnostic.code, diagnostic.message, failure)
                publicationFailure = unavailable
                if (failure !is Exception) throw failure
                throw unavailable
            } finally {
                if (restoreInterrupt) Thread.currentThread().interrupt()
                if (!started) release()
            }
        }
        private fun interrupted() = if (cancellationRequested && !closed && !stopping)
            WorkflowTransition.Finish(WorkflowRunState.CANCELLED, WorkflowTerminalReason.CANCELLED)
        else WorkflowTransition.Finish(WorkflowRunState.INTERRUPTED, WorkflowTerminalReason.PROCESS_INTERRUPTED)
    }

    private class ContinuationLaunchRefused : IllegalStateException("The admitted continuation changed before launch")

    private fun legacyStatus(state: WorkflowRunState): String = when (state) {
        WorkflowRunState.QUEUED -> "queued"
        WorkflowRunState.RUNNING, WorkflowRunState.CANCELLING -> "analyzing"
        WorkflowRunState.COMPLETED -> "complete"
        else -> "failed"
    }
}
