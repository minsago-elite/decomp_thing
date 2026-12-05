package decompengine.jobs

import decompengine.agent.*
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import kotlinx.serialization.json.*
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.security.MessageDigest
import java.time.Instant
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

/**
 * Bounded display projection of the workflow's separate authoritative invocation receipts.
 * Callbacks only normalize and enqueue; one owned writer publishes atomic snapshots. An overloaded
 * view drops records with explicit sequence gaps and counters, never backpressures protocol I/O.
 * At most maximumQueuedEvents ordinary records plus one reserved overflow terminal record wait
 * for the writer; replacement of that terminal record is also counted as explicit queue loss.
 */
class AgentProgressJournal private constructor(
    private val reportsDirectory: Path,
    private val workflow: String,
    sensitiveValues: Collection<String>,
    private val maximumEvents: Int,
    private val maximumQueuedEvents: Int,
    private val maximumSnapshotBytes: Int,
    private val onPhase: (AgentWorkflowPhase) -> Unit,
    private val afterSnapshotWrite: (() -> Unit)?,
    private val beforeSnapshotEncode: (() -> Unit)?,
    private val recordFullRun: Boolean,
    private val maximumFullRunBytes: Long,
    private val fullRunWriterHooks: FullRunJournalWriterHooks? = null,
) : AgentWorkflowProgress, AutoCloseable {
    constructor(
        reportsDirectory: Path,
        workflow: String,
        sensitiveValues: Collection<String> = emptyList(),
        maximumEvents: Int = 256,
        maximumQueuedEvents: Int = 128,
        maximumSnapshotBytes: Int = 512 * 1024,
        onPhase: (AgentWorkflowPhase) -> Unit = {},
        recordFullRun: Boolean = false,
        maximumFullRunBytes: Long = FullRunJournal.MAXIMUM_RUN_BYTES,
    ) : this(reportsDirectory, workflow, sensitiveValues, maximumEvents, maximumQueuedEvents,
        maximumSnapshotBytes, onPhase, null, null, recordFullRun, maximumFullRunBytes)

    private val monitor = Object()
    private val queue = ArrayDeque<JsonObject>()
    private var overflowTerminal: JsonObject? = null
    private val retained = ArrayDeque<JsonObject>()
    private val redactor = ProgressRedactor(sensitiveValues)
    private val failure = AtomicReference<Throwable?>()
    private val runId = UUID.randomUUID().toString()
    internal val journalRunId: String get() = runId
    internal val writerAlive: Boolean get() = writer.isAlive
    private var sequence = 0L
    private var queueDropped = 0L
    private var historyDropped = 0L
    private var closed = false
    private var dirty = false
    private val writerLease: AgentProgressJournalLease
    private val writer: Thread
    private var fullRun: FullRunJournalWriter? = null
    internal val fullRunDirectory: Path? get() = fullRun?.directory
    internal val persistenceFailure: Throwable? get() = failure.get() ?: fullRun?.recordingFailure

    init {
        require(workflow.matches(Regex("[a-z][a-z0-9-]{0,63}"))) { "invalid progress workflow" }
        require(maximumEvents in 1..1024 && maximumQueuedEvents in 1..1024)
        require(maximumSnapshotBytes in 4096..MAXIMUM_READ_BYTES)
        require(maximumFullRunBytes in 4096..FullRunJournal.MAXIMUM_RUN_BYTES)
        Files.createDirectories(reportsDirectory)
        writerLease = requireNotNull(AgentProgressJournalLease.tryAcquire(reportsDirectory) {
            FileChannel.open(reportsDirectory.resolve("agent-progress.lock"), CREATE, WRITE, NOFOLLOW_LINKS)
        }) { "another workflow owns the progress journal" }
        var startedWriter: Thread? = null
        try {
            val previous = read(reportsDirectory)
            if (previous != null) {
                sequence = previous.getValue("nextSequence").jsonPrimitive.long
                queueDropped = previous.getValue("queueDropped").jsonPrimitive.long
                historyDropped = previous.getValue("historyDropped").jsonPrimitive.long
                previous.getValue("events").jsonArray.forEach { retained.add(replayProgressRecord(it.jsonObject)) }
                while (retained.size > maximumEvents) { retained.removeFirst(); historyDropped++ }
            }
            if (recordFullRun) {
                val hooks = fullRunWriterHooks ?: FullRunJournalWriterHooks()
                fullRun = FullRunJournalWriter(
                    FullRunJournal.create(reportsDirectory, runId, workflow, sequence, maximumFullRunBytes,
                        hooks.beforeMetadataDirectoryFsync),
                    hooks.maximumQueuedEvents,
                    hooks.beforeFinalize,
                    hooks.beforeAppend,
                )
            }
            requireSequenceCapacity()
            writer = Thread(::writeLoop, "decomp-progress-$workflow").apply { isDaemon = true }
            startedWriter = writer
            writer.start()
            enqueue("run_started") { put("status", "running") }
        } catch (problem: Throwable) {
            synchronized(monitor) { closed = true; monitor.notifyAll() }
            // A started writer keeps ownership until its own final publication is over.
            if (startedWriter?.isAlive != true) {
                try {
                    fullRun?.close()
                } catch (cleanup: Throwable) {
                    problem.addSuppressed(cleanup)
                } finally {
                    writerLease.close()
                }
            }
            throw problem
        }
    }

    override fun beginTask(taskId: String, request: AgentExecutionRequest): AgentTaskProgress =
        beginCorrelatedTask(taskId, request, null)

    override fun beginTask(taskId: String, request: AgentExecutionRequest, workflowRunId: String): AgentTaskProgress {
        require(workflowRunId.isNotBlank() && workflowRunId.length <= 4096)
        return beginCorrelatedTask(taskId, request, workflowRunId)
    }

    override fun beginTask(
        taskId: String,
        request: AgentExecutionRequest,
        workflowRunId: String,
        revisions: AgentTaskRevisionCorrelation,
    ): AgentTaskProgress {
        require(workflowRunId.isNotBlank() && workflowRunId.length <= 4096)
        return beginCorrelatedTask(taskId, request, workflowRunId, revisions)
    }

    private class SessionCorrelation(val commitment: String, val conflict: Boolean)

    private class RevisionCommitments(val baseline: String, val provisionalParent: String?) {
        constructor(revisions: AgentTaskRevisionCorrelation) : this(
            digest(revisions.canonicalBaselineRevisionId),
            revisions.provisionalParentRevisionId?.let(::digest),
        )

        fun stamp(builder: JsonObjectBuilder) {
            builder.put("baselineRevisionIdSha256", baseline)
            provisionalParent?.let { builder.put("provisionalParentRevisionIdSha256", it) }
        }

        fun agrees(other: RevisionCommitments) = baseline == other.baseline && provisionalParent == other.provisionalParent
    }

    private fun beginCorrelatedTask(
        taskId: String,
        request: AgentExecutionRequest,
        workflowRunId: String?,
        revisions: AgentTaskRevisionCorrelation? = null,
    ): AgentTaskProgress {
        val safeTaskId = redactor.text(taskId)
        val binding = AgentExecutionRequestBinding.capture(request)
        val taskIdSha256 = digest(taskId)
        val workflowRun = workflowRunId?.let { redactor.text(it) to digest(it) }
        val revisionCommitments = revisions?.let(::RevisionCommitments)
        val turnId = UUID.randomUUID().toString()
        // The harness binds its provider session before the prompt. Each row samples the request's
        // immutable binding snapshot, so no observer runs on the protocol thread and a recorded
        // conflict can never be cleared by a later or reordered observation.
        val sampled = AtomicReference<Pair<AgentSessionBinding.Snapshot, SessionCorrelation>?>()
        fun sessionSample(): SessionCorrelation? {
            val snapshot = request.sessionBinding.snapshot ?: return null
            sampled.get()?.let { (cached, correlation) -> if (cached === snapshot) return correlation }
            return SessionCorrelation(digest(snapshot.session.sessionId), snapshot.conflict).also {
                sampled.set(snapshot to it)
            }
        }
        fun post(
            kind: String,
            stampCorrelation: Boolean = true,
            body: JsonObjectBuilder.() -> Unit,
        ) = enqueue(kind) {
            put("taskId", safeTaskId)
            put("taskIdSha256", taskIdSha256)
            put("turnId", turnId)
            put("requestSha256", binding.requestSha256)
            workflowRun?.let { (preview, commitment) ->
                put("workflowRunId", preview)
                put("workflowRunIdSha256", commitment)
            }
            if (stampCorrelation) {
                sessionSample()?.let {
                    put("sessionIdSha256", it.commitment)
                    if (it.conflict) put("sessionCorrelationMismatch", true)
                }
                revisionCommitments?.stamp(this)
            }
            body()
        }
        post("task_started") { put("phase", "agent_running") }
        return object : AgentTaskProgress {
            private var finished = false
            private var previousSequence = -1L
            // Raw chunks stay bounded and are not persisted. Whole-message redaction prevents a
            // credential split across chunks from leaking a prefix through the live projection.
            private val messages = linkedMapOf<String, StringBuilder?>()
            // Once an untracked message has lost a prefix, later capacity must not admit its
            // continuation as a complete message. Fail closed for new IDs for this task.
            private var messageAdmissionExhausted = false

            @Synchronized
            override fun event(event: AgentExecutionEvent) {
                check(!finished) { "progress received an event after task completion" }
                require(event.sequence > previousSequence) { "progress events must be ordered" }
                val gap = event.sequence != previousSequence + 1
                previousSequence = event.sequence
                if (gap) {
                    messages.replaceAll { _, _ -> null }
                    messageAdmissionExhausted = true
                }
                post(when (event) {
                    is AgentMessageEvent -> "message"
                    is AgentContextUsageEvent -> "context_usage"
                    is AgentPlanEvent -> "plan"
                    is AgentToolEvent -> "tool"
                    is AgentPermissionEvent -> "permission"
                    is AgentFileChangeEvent -> "file_change"
                }) {
                    put("agentSequence", event.sequence)
                    put("sourceSequenceGap", gap)
                    when (event) {
                        is AgentContextUsageEvent -> {
                            // Decimal text preserves 64-bit counts in browser JSON consumers.
                            put("contextUsedTokens", event.usedTokens.toString())
                            put("contextWindowTokens", event.contextWindowTokens.toString())
                            event.costAmount?.let { put("reportedCostAmount", it.toString()) }
                            event.costCurrency?.let { put("reportedCostCurrency", redactor.text(it)) }
                        }
                        is AgentMessageEvent -> if (event.role == AgentMessageRole.THOUGHT) {
                            // Private reasoning is neither buffered, measured nor committed. The record
                            // only marks that the provider sent a reasoning update in this position.
                            put("role", "thought")
                            put("completed", event.completed)
                            put("textOmitted", true)
                        } else {
                            val messageIdDigest = digest(event.messageId)
                            val messageKey = event.role.name + ":" + messageIdDigest
                            put("messageIdSha256", messageIdDigest)
                            put("role", event.role.name.lowercase())
                            put("completed", event.completed)
                            put("chunkCharacters", event.textDelta.length)
                            put("contentSha256", digest(event.textDelta))
                            if (messageKey !in messages && !messageAdmissionExhausted) {
                                if (messages.size < 16) messages[messageKey] = StringBuilder()
                                else messageAdmissionExhausted = true
                            }
                            put("messageTrackingExhausted", messageAdmissionExhausted)
                            messages[messageKey]?.let { buffer ->
                                if (buffer.length.toLong() + event.textDelta.length > MAXIMUM_MESSAGE_CHARACTERS) {
                                    messages[messageKey] = null
                                } else buffer.append(event.textDelta)
                            }
                            if (event.completed) {
                                val message = messages.remove(messageKey)
                                put("textOmitted", message == null)
                                message?.let { put("text", redactor.text(it.toString())) }
                            }
                        }
                        is AgentPlanEvent -> {
                            put("entryCount", event.entries.size)
                            put("entriesTruncated", event.entries.size > 8)
                            put("entries", buildJsonArray {
                                event.entries.take(8).forEach { entry -> add(buildJsonObject {
                                    put("idSha256", digest(entry.id))
                                    put("status", entry.status.name.lowercase())
                                    put("text", redactor.text(entry.description, 160))
                                }) }
                            })
                        }
                        is AgentToolEvent -> {
                            put("toolCallIdSha256", digest(event.toolCallId))
                            put("status", event.status.name.lowercase())
                            put("text", redactor.text(event.title))
                        }
                        is AgentPermissionEvent -> {
                            put("permissionIdSha256", digest(event.requestId))
                            put("decision", event.decision.name.lowercase())
                            event.reason?.let { put("text", redactor.text(it)) }
                        }
                        is AgentFileChangeEvent -> {
                            put("path", redactor.text(event.change.path.relativePath))
                            put("change", event.change.kind.name.lowercase())
                            event.change.afterSha256?.let { put("afterSha256", it) }
                        }
                    }
                }
            }

            // Without an explicit completion-time read, revision agreement is unknown, never assumed.
            override fun complete(receipt: AgentExecutionReceipt) = complete(receipt, AgentTaskCompletionRevisions.Unknown)

            @Synchronized
            override fun complete(receipt: AgentExecutionReceipt, revisions: AgentTaskCompletionRevisions) {
                check(!finished) { "progress task already completed" }
                require(receipt.requestBinding == binding) { "progress receipt belongs to another request" }
                finished = true
                messages.clear()
                val receiptSession = when (val outcome = receipt.outcome) {
                    is AgentExecutionOutcome.Returned -> outcome.result.session
                    is AgentExecutionOutcome.Failed -> outcome.failure.session
                }?.let { digest(it.sessionId) }
                val boundSession = sessionSample()
                val completionRevisions = (revisions as? AgentTaskCompletionRevisions.Observed)?.let { RevisionCommitments(it.revisions) }
                // The completion row states the receipt's session and the completion-time revisions.
                // Every earlier row of this turn carried the bound values; disagreement is surfaced here.
                post("agent_finished", stampCorrelation = false) {
                    receiptSession?.let { put("sessionIdSha256", it) }
                    if (boundSession != null) {
                        put("sessionCorrelationMismatch", boundSession.conflict || boundSession.commitment != receiptSession)
                    }
                    completionRevisions?.stamp(this)
                    if (revisionCommitments != null) {
                        if (completionRevisions != null) {
                            put("revisionCorrelationMismatch", !revisionCommitments.agrees(completionRevisions))
                        } else put("revisionCorrelationUnverified", true)
                    }
                    put("validationPending", true)
                    when (val outcome = receipt.outcome) {
                        is AgentExecutionOutcome.Returned -> {
                            put("stopReason", outcome.result.stopReason.name.lowercase())
                            outcome.result.usage?.let { usage ->
                                usage.inputTokens?.let { put("inputTokens", it) }
                                usage.outputTokens?.let { put("outputTokens", it) }
                                usage.cachedInputTokens?.let { put("cachedInputTokens", it) }
                                usage.toolCalls?.let { put("toolCalls", it) }
                                usage.wallClock?.let { put("wallClock", it.toString()) }
                            }
                        }
                        is AgentExecutionOutcome.Failed -> {
                            put("failureKind", outcome.failure.kind.name.lowercase())
                            // Arbitrary exception text can contain credentials; retain classification.
                        }
                    }
                }
                // Only a task bound to a durable workflow run can be identified by later status rows.
                workflowRun?.let { (_, run) -> rememberCompletedTurn(run, taskIdSha256, CompletedTurn(turnId, receiptSession, completionRevisions)) }
            }
        }
    }

    /** Display commitments a completed turn established, for later status rows about the same attempt. */
    private class CompletedTurn(val turnId: String, val session: String?, val revisions: RevisionCommitments?)

    private val completedTurns = object : LinkedHashMap<String, CompletedTurn>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CompletedTurn>) = size > MAXIMUM_REMEMBERED_TURNS
    }

    // A task ID can recur across workflow runs; the run identity keeps a delayed status row from
    // inheriting another run's turn, session or revisions.
    private fun turnKey(workflowRunIdSha256: String, taskIdSha256: String) = "$workflowRunIdSha256/$taskIdSha256"

    private fun rememberCompletedTurn(workflowRunIdSha256: String, taskIdSha256: String, turn: CompletedTurn) =
        synchronized(completedTurns) { completedTurns[turnKey(workflowRunIdSha256, taskIdSha256)] = turn }

    /** A run-state row about a completed attempt repeats that turn's receipt session and completion revisions. */
    private fun JsonObjectBuilder.stampCompletedTurn(workflowRunIdSha256: String, taskIdSha256: String) {
        val turn = synchronized(completedTurns) { completedTurns[turnKey(workflowRunIdSha256, taskIdSha256)] } ?: return
        put("turnId", turn.turnId)
        turn.session?.let { put("sessionIdSha256", it) }
        turn.revisions?.stamp(this)
    }

    override fun phase(phase: AgentWorkflowPhase, taskId: String?, acceptedRevisionSha256: String?) {
        require(acceptedRevisionSha256 == null || acceptedRevisionSha256.matches(Regex("[a-f0-9]{64}")))
        require(acceptedRevisionSha256 == null || phase == AgentWorkflowPhase.ACCEPTED)
        enqueue("workflow_phase", preserveTerminal = phase in TERMINAL_PHASES) {
            put("phase", phase.name.lowercase())
            // A phase row names no workflow run, so its task ID is ambiguous across runs: no turn correlation.
            taskId?.let { put("taskId", redactor.text(it)); put("taskIdSha256", digest(it)) }
            acceptedRevisionSha256?.let { put("acceptedRevisionSha256", it) }
        }
        onPhase(phase)
    }

    override fun runState(observation: AgentWorkflowRunObservation) {
        enqueue("workflow_run_state", preserveTerminal = observation.phase in TERMINAL_PHASES) {
            put("phase", observation.phase.name.lowercase())
            put("workflowRunId", redactor.text(observation.workflowRunId))
            val run = digest(observation.workflowRunId)
            put("workflowRunIdSha256", run)
            observation.revisionId?.let { put("revisionId", redactor.text(it)); put("revisionIdSha256", digest(it)) }
            observation.taskId?.let { put("taskId", redactor.text(it)); put("taskIdSha256", digest(it)); stampCompletedTurn(run, digest(it)) }
            observation.acceptedRevisionSha256?.let { put("acceptedRevisionSha256", it) }
        }
        onPhase(observation.phase)
    }

    override fun runContext(inputSha256: String, profileSha256: String) {
        require(inputSha256.matches(Regex("[0-9a-f]{64}")) && profileSha256.matches(Regex("[0-9a-f]{64}")))
        enqueue("run_context") { put("inputSha256", inputSha256); put("profileSha256", profileSha256) }
    }

    override fun checkpointReused(moduleId: String, sourceSha256: String) {
        require(moduleId.isNotBlank() && moduleId.length <= 4096)
        require(sourceSha256.matches(Regex("[0-9a-f]{64}")))
        enqueue("module_checkpoint_reused") {
            put("moduleIdSha256", digest(moduleId))
            put("sourceSha256", sourceSha256)
        }
    }

    /** Bounded, redacted diagnostic observation; it is never used as workflow authority. */
    internal fun diagnostic(message: String) = enqueue("diagnostic") { put("text", redactor.text(message, 2048)) }

    private fun enqueue(kind: String, preserveTerminal: Boolean = false, body: JsonObjectBuilder.() -> Unit) = synchronized(monitor) {
        check(!closed) { "progress journal is closed" }
        failure.get()?.let { throw IllegalStateException("progress journal persistence failed", it) }
        requireSequenceCapacity()
        val record = buildJsonObject {
            put("sequence", sequence++)
            put("runId", runId)
            put("workflow", workflow)
            put("time", Instant.now().toString())
            put("kind", kind)
            body()
        }
        fullRun?.append(record)
        if (queue.size < maximumQueuedEvents) {
            queue.add(record)
        } else if (preserveTerminal) {
            if (overflowTerminal != null) queueDropped++
            overflowTerminal = record
        } else queueDropped++
        dirty = true
        monitor.notifyAll()
    }

    private fun requireSequenceCapacity() {
        check(sequence < Long.MAX_VALUE - 1) { "progress sequence space is exhausted" }
    }

    private fun writeLoop() {
        try {
            while (true) {
                val boundary = synchronized(monitor) {
                    while (!dirty && !closed) monitor.wait()
                    if (!dirty && closed) return
                    while (queue.isNotEmpty()) retained.add(queue.removeFirst())
                    // Overflow can exist only beside a full ordinary queue. Its last record is
                    // newer than every queued record; drain both atomically in sequence order.
                    overflowTerminal?.let { retained.add(it) }
                    overflowTerminal = null
                    while (retained.size > maximumEvents) { retained.removeFirst(); historyDropped++ }
                    dirty = false
                    SnapshotBoundary(sequence, queueDropped, historyDropped)
                }
                // Only this writer owns retained. Producers may enqueue the next cut while
                // this coherent cut is encoded, trimmed and published without their monitor.
                beforeSnapshotEncode?.invoke()
                var sizeDropped = 0L
                val untrimmed = snapshot(boundary, sizeDropped)
                var snapshotBytes = untrimmed.toString().toByteArray(Charsets.UTF_8)
                if (snapshotBytes.size > maximumSnapshotBytes) {
                    val removed = prefixEvictionsToFit(untrimmed, maximumSnapshotBytes)
                    repeat(removed) { retained.removeFirst() }
                    sizeDropped = removed.toLong()
                    snapshotBytes = snapshot(boundary, sizeDropped).toString().toByteArray(Charsets.UTF_8)
                }
                check(snapshotBytes.size <= maximumSnapshotBytes) { "progress snapshot exceeds its limit" }
                synchronized(monitor) { historyDropped += sizeDropped }
                val temporary = Files.createTempFile(reportsDirectory, ".agent-progress-", ".tmp")
                try {
                    FileChannel.open(temporary, WRITE, NOFOLLOW_LINKS).use { channel ->
                        val buffer = java.nio.ByteBuffer.wrap(snapshotBytes)
                        while (buffer.hasRemaining()) channel.write(buffer)
                        channel.force(true)
                    }
                    Files.move(temporary, reportsDirectory.resolve(FILE_NAME), ATOMIC_MOVE, REPLACE_EXISTING)
                    FileChannel.open(reportsDirectory, java.nio.file.StandardOpenOption.READ).use { it.force(true) }
                } finally {
                    Files.deleteIfExists(temporary)
                }
                afterSnapshotWrite?.invoke()
            }
        } catch (problem: Throwable) {
            failure.compareAndSet(null, problem)
            try { fullRun?.markIncomplete() } catch (markFailure: Throwable) {
                failure.compareAndSet(null, markFailure)
            }
        } finally {
            // The snapshot writer owns final history shutdown and lease retirement. If its caller
            // times out or is interrupted, this finalizer still drains/marks history and retains
            // ownership until both publications have stopped.
            try {
                fullRun?.close()
            } catch (problem: Throwable) {
                failure.compareAndSet(null, problem)
            } finally {
                try { writerLease.close() } catch (problem: Throwable) { failure.compareAndSet(null, problem) }
            }
        }
    }

    private data class SnapshotBoundary(val nextSequence: Long, val queueDropped: Long, val historyDropped: Long)

    private fun snapshot(boundary: SnapshotBoundary, sizeDropped: Long): JsonObject = buildJsonObject {
        val historyLoss = boundary.historyDropped + sizeDropped
        put("schemaVersion", 1)
        put("displayOnly", true)
        put("nextSequence", boundary.nextSequence)
        put("queueDropped", boundary.queueDropped)
        put("historyDropped", historyLoss)
        put("truncated", boundary.queueDropped > 0 || historyLoss > 0)
        put("events", JsonArray(retained.toList()))
        put("omittedSequenceRanges", omissionRanges(retained.toList(), boundary.nextSequence))
    }

    override fun close() {
        synchronized(monitor) { closed = true; monitor.notifyAll() }
        try {
            writer.join(5_000)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
        // The writer, not this caller, owns both finalization and the lease. A timeout leaves
        // that owner alive; another close may wait for its completion without racing cleanup.
        check(!writer.isAlive) { "progress writer did not stop within five seconds" }
        persistenceFailure?.let { throw IllegalStateException("progress journal persistence failed", it) }
    }

    /** Wait without a timeout when another owner must retain resources until publication stops. */
    internal fun awaitWriterTermination() {
        if (Thread.currentThread() === writer) return
        var interrupted = false
        while (writer.isAlive) {
            try {
                writer.join()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    companion object {
        /** Controlled writer boundary for component qualification, without filesystem fault injection. */
        internal fun withSnapshotWriteHook(
            reportsDirectory: Path,
            workflow: String,
            afterSnapshotWrite: () -> Unit,
        ): AgentProgressJournal = AgentProgressJournal(
            reportsDirectory, workflow, emptyList(), 256, 128, 512 * 1024, {}, afterSnapshotWrite, null, false,
            FullRunJournal.MAXIMUM_RUN_BYTES,
        )

        /** Controlled cut/publication boundaries for producer-isolation qualification. */
        internal fun withSnapshotEncodeHooks(
            reportsDirectory: Path,
            workflow: String,
            beforeSnapshotEncode: () -> Unit,
            afterSnapshotWrite: () -> Unit,
            maximumSnapshotBytes: Int = 512 * 1024,
            maximumQueuedEvents: Int = 128,
        ): AgentProgressJournal = AgentProgressJournal(
            reportsDirectory, workflow, emptyList(), 256, maximumQueuedEvents, maximumSnapshotBytes, {},
            afterSnapshotWrite, beforeSnapshotEncode, false, FullRunJournal.MAXIMUM_RUN_BYTES,
        )

        /** Test-only full-history writer controls; production always uses its fixed bounded defaults. */
        internal fun withFullRunWriterHooks(
            reportsDirectory: Path,
            workflow: String,
            hooks: FullRunJournalWriterHooks,
            maximumFullRunBytes: Long = FullRunJournal.MAXIMUM_RUN_BYTES,
            afterSnapshotWrite: () -> Unit = {},
        ): AgentProgressJournal = AgentProgressJournal(
            reportsDirectory, workflow, emptyList(), 256, 128, 512 * 1024, {}, afterSnapshotWrite, null, true,
            maximumFullRunBytes, hooks,
        )

        const val FILE_NAME = "agent-progress.json"
        internal const val MAXIMUM_READ_BYTES = 2 * 1024 * 1024
        private const val MAXIMUM_MESSAGE_CHARACTERS = 8192
        private const val MAXIMUM_REMEMBERED_TURNS = 64
        private val TERMINAL_PHASES = setOf(
            AgentWorkflowPhase.COMPLETED, AgentWorkflowPhase.UNRESOLVED, AgentWorkflowPhase.FAILED,
            AgentWorkflowPhase.ACCEPTED, AgentWorkflowPhase.ROLLED_BACK, AgentWorkflowPhase.COMPILE_VALID,
            AgentWorkflowPhase.REJECTED, AgentWorkflowPhase.EXHAUSTED, AgentWorkflowPhase.RESOURCE_EXHAUSTED,
            AgentWorkflowPhase.CANCELLED, AgentWorkflowPhase.INTERRUPTED,
        )

        fun read(reportsDirectory: Path): JsonObject? {
            val path = reportsDirectory.resolve(FILE_NAME)
            if (!Files.exists(path, NOFOLLOW_LINKS)) return null
            require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "progress snapshot is not a regular file" }
            val bytes = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(MAXIMUM_READ_BYTES + 1) }
            return decode(bytes)
        }

        /** Decode bytes already obtained through the caller's storage authority boundary.
         * This validates the bounded display journal, not workflow acceptance or event completeness.
         */
        internal fun decode(bytes: ByteArray): JsonObject {
            require(bytes.size <= MAXIMUM_READ_BYTES) { "progress snapshot exceeds the read limit" }
            val result = OracleJson.parse(bytes, StrictJsonLimits(
                maximumInputBytes = MAXIMUM_READ_BYTES,
                maximumCanonicalBytes = MAXIMUM_READ_BYTES,
                maximumDepth = 32,
                maximumNodes = 65_536,
                maximumStringBytes = 16 * 1024,
                maximumTotalStringBytes = MAXIMUM_READ_BYTES,
            )).jsonObject
            require(result.getValue("schemaVersion").jsonPrimitive.int == 1)
            require(result.getValue("displayOnly").jsonPrimitive.boolean)
            require(result.getValue("events").jsonArray.size <= 1024)
            val next = result.getValue("nextSequence").jsonPrimitive.long
            require(next >= 0 && next < Long.MAX_VALUE)
            val queueDropped = result.getValue("queueDropped").jsonPrimitive.long
            val historyDropped = result.getValue("historyDropped").jsonPrimitive.long
            val retainedCount = result.getValue("events").jsonArray.size.toLong()
            // Subtract only after checking bounds, so hostile counters cannot overflow a sum.
            require(queueDropped in 0..next && historyDropped in 0..(next - queueDropped)) {
                "progress snapshot contains invalid omission counts"
            }
            require(next - queueDropped - historyDropped == retainedCount) {
                "progress snapshot does not account for every sequence"
            }
            require(result.getValue("truncated").jsonPrimitive.boolean == (queueDropped > 0 || historyDropped > 0)) {
                "progress snapshot contains an inconsistent truncation marker"
            }
            var previous = -1L
            result.getValue("events").jsonArray.forEach {
                val sequence = it.jsonObject.getValue("sequence").jsonPrimitive.long
                require(sequence > previous && sequence < next) { "progress snapshot contains unordered events" }
                previous = sequence
            }
            // History eviction removes a prefix of admitted events. Any later gaps
            // must therefore be queue drops, never history drops.
            val firstRetained = result.getValue("events").jsonArray.firstOrNull()
                ?.jsonObject?.getValue("sequence")?.jsonPrimitive?.long ?: next
            require(historyDropped <= firstRetained) {
                "progress snapshot history omissions exceed the evicted prefix"
            }
            // Sequence zero is admitted to an initially empty queue. Losing it requires eviction.
            require(firstRetained == 0L || historyDropped > 0) {
                "progress snapshot classifies the initial admitted event as queue loss"
            }
            val expiredAt = result["retentionExpiredAt"]?.let {
                val value = it.jsonPrimitive
                require(value.isString && value.content.length <= 40)
                require(Instant.parse(value.content).toString() == value.content) { "invalid retention expiry time" }
                require(retainedCount == 0L) { "expired journal still contains records" }
                value.content
            }
            // Size eviction cannot remove the startup record alone; explicit timed expiry can.
            require(retainedCount > 0 || historyDropped != 1L || expiredAt != null) {
                "progress snapshot contains an impossible single-event history eviction"
            }
            result["omittedSequenceRanges"]?.let { ranges ->
                require(ranges == omissionRanges(result.getValue("events").jsonArray.map { it.jsonObject }, next)) {
                    "progress snapshot contains inconsistent omission ranges"
                }
            }
            return result
        }

        /** Coherent writer snapshots only; retain the exact first fitting suffix in linear work. */
        internal fun prefixEvictionsToFit(snapshot: JsonObject, maximumBytes: Int): Int {
            require(maximumBytes in 4096..MAXIMUM_READ_BYTES)
            val events = snapshot.getValue("events").jsonArray.map { it.jsonObject }
            require(events.size <= 1024)
            val next = snapshot.getValue("nextSequence").jsonPrimitive.long
            val queueLoss = snapshot.getValue("queueDropped").jsonPrimitive.long
            val historyLoss = snapshot.getValue("historyDropped").jsonPrimitive.long
            val sequences = events.map { it.getValue("sequence").jsonPrimitive.long }
            val eventBytes = LongArray(events.size + 1)
            val rangeBytes = LongArray(events.size + 1)
            val rangeCounts = IntArray(events.size + 1)
            fun gapBytes(start: Long, end: Long): Long =
                omissionRange(start, end).toString().toByteArray(Charsets.UTF_8).size.toLong()
            // Each record and each following gap is encoded once, rather than per eviction.
            for (index in events.indices.reversed()) {
                eventBytes[index] = eventBytes[index + 1] +
                    events[index].toString().toByteArray(Charsets.UTF_8).size
                val start = sequences[index] + 1
                val end = sequences.getOrNull(index + 1) ?: next
                val hasGap = start < end
                rangeBytes[index] = rangeBytes[index + 1] + if (hasGap) gapBytes(start, end) else 0L
                rangeCounts[index] = rangeCounts[index + 1] + if (hasGap) 1 else 0
            }
            val empty = JsonArray(emptyList())
            val metadata = snapshot.filterKeys { it != "events" && it != "omittedSequenceRanges" }
            for (removed in 0..events.size) {
                val prefixEnd = sequences.getOrNull(removed) ?: next
                val hasPrefix = prefixEnd > 0
                val gaps = rangeCounts[removed] + if (hasPrefix) 1 else 0
                val frame = JsonObject(metadata + mapOf(
                    "historyDropped" to JsonPrimitive(historyLoss + removed),
                    "truncated" to JsonPrimitive(queueLoss > 0 || historyLoss + removed > 0),
                    "events" to empty,
                    "omittedSequenceRanges" to empty,
                ))
                val frameBytes = frame.toString().toByteArray(Charsets.UTF_8).size.toLong()
                val encodedBytes = frameBytes + eventBytes[removed] +
                    (events.size - removed - 1).coerceAtLeast(0) + rangeBytes[removed] +
                    (if (hasPrefix) gapBytes(0, prefixEnd) else 0L) + (gaps - 1).coerceAtLeast(0)
                if (encodedBytes <= maximumBytes) return removed
            }
            error("progress snapshot exceeds its limit")
        }

        private fun omissionRange(start: Long, end: Long): JsonObject = buildJsonObject {
            put("startInclusive", start.toString())
            put("endExclusive", end.toString())
        }

        // The complement of at most 1024 retained sequences has at most 1025 ranges.
        // Decimal strings preserve exact 64-bit boundaries in browser JSON consumers.
        private fun omissionRanges(events: List<JsonObject>, next: Long): JsonArray = buildJsonArray {
            var cursor = 0L
            fun gap(endExclusive: Long) {
                if (cursor < endExclusive) add(omissionRange(cursor, endExclusive))
            }
            events.forEach { event ->
                val retainedSequence = event.getValue("sequence").jsonPrimitive.long
                gap(retainedSequence)
                cursor = retainedSequence + 1
            }
            gap(next)
        }

        /** Complete display commitment with bounded encoding buffers and the receipt text domain. */
        internal fun displayCommitment(text: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
            var malformed = false
            var index = 0
            while (index < text.length) {
                val unit = text[index]
                if (unit.isHighSurrogate()) {
                    if (index + 1 >= text.length || !text[index + 1].isLowSurrogate()) {
                        malformed = true
                        break
                    }
                    index++
                } else if (unit.isLowSurrogate()) {
                    malformed = true
                    break
                }
                index++
            }
            if (malformed) {
                // Malformation anywhere classifies the WHOLE input as ff + raw UTF-16BE.
                // Never encode a valid prefix as UTF-8 before discovering a later bad unit.
                digest.update(0xff.toByte())
                val buffer = ByteArray(8_192)
                var used = 0
                for (unit in text) {
                    if (used == buffer.size) {
                        digest.update(buffer, 0, used)
                        used = 0
                    }
                    buffer[used++] = (unit.code ushr 8).toByte()
                    buffer[used++] = unit.code.toByte()
                }
                if (used > 0) digest.update(buffer, 0, used)
            } else {
                var start = 0
                while (start < text.length) {
                    var end = start + minOf(4_096, text.length - start)
                    if (end < text.length && text[end - 1].isHighSurrogate()) end--
                    // Each bounded, whole-codepoint chunk keeps the existing strict codec.
                    digest.update(receiptCommitmentBytes(text.substring(start, end)))
                    start = end
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        private fun digest(text: String): String = displayCommitment(text)
    }
}

/** Shared normalization policy for previews, full artifacts and projected original spans. */
internal object ProgressControlPolicy {
    val removable = Regex("[\\p{Cntrl}&&[^\\n\\t]]")
}

/** Project ordered original format matches through control removal without an input-sized map. */
internal class OriginalCredentialSpanCursor(original: String, pattern: Regex, private val retainPrefix: Boolean) {
    private val matcher = pattern.toPattern().matcher(original)
    private val controls = ProgressControlPolicy.removable.toPattern().matcher(original)
    private var controlsStarted = false
    private var nextControl = Int.MAX_VALUE
    private var removed = 0
    var start: Int = 0
        private set
    var end: Int = 0
        private set

    fun advance(): Boolean {
        while (matcher.find()) {
            start = project(if (retainPrefix) matcher.end(1) else matcher.start())
            end = project(matcher.end())
            if (start < end) return true
        }
        return false
    }

    private fun project(offset: Int): Int {
        if (!controlsStarted) {
            nextControl = if (controls.find()) controls.start() else Int.MAX_VALUE
            controlsStarted = true
        }
        while (nextControl < offset) {
            removed += controls.end() - controls.start()
            nextControl = if (controls.find()) controls.start() else Int.MAX_VALUE
        }
        return offset - removed
    }
}

/** Bounded previews only; invocation artifacts continue to retain content commitments. */
internal class ProgressRedactor(values: Collection<String>, additionalValues: Collection<String> = emptyList()) {
    private val removableControls = ProgressControlPolicy.removable
    private val secrets: List<ProgressLiteralSecret>
    init {
        // Bound supplied work before blank scanning and de-duplication, not only its result.
        require(values.size <= 4096 && values.sumOf { it.length.toLong() } <= 1024 * 1024) {
            "progress redaction values exceed the configured limit"
        }
        val primary = values.filter { it.isNotBlank() }.distinct()
        require(primary.size <= 4096 && primary.sumOf { it.length.toLong() } <= 1024 * 1024) {
            "progress redaction values exceed the configured limit"
        }
        // Separate space for a full bounded session preference set (model, mode, 64 ID/value pairs).
        require(additionalValues.size <= 130 && additionalValues.all { it.length <= 256 }) {
            "additional redaction values exceed the configured limit"
        }
        secrets = (primary + additionalValues.filter { it.isNotEmpty() })
            .map { it.replace(removableControls, "") }.filter { it.isNotEmpty() }
            .distinct().sortedByDescending(String::length).map(::ProgressLiteralSecret)
    }

    /** True when any configured secret survives into the given formatted output. */
    fun leaks(text: String): Boolean = secrets.any { it.occursIn(text) }

    fun text(value: String, maximumCharacters: Int = 512): String {
        require(maximumCharacters >= 0)
        // Do not take a raw prefix: that can expose a partial configured secret.
        if (value.length > MAXIMUM_REDACTION_CHARACTERS) return omission("[oversized text omitted]")
        var safe = value.replace(removableControls, "")
        var original: String? = value
        // Replacing one secret can synthesize another ("fooX" with the secrets "foo" and
        // "[redacted]X"); repeat replacement passes until the output is stable and omit
        // any result that still contains a secret.
        for (pass in 1..REDACTION_PASSES) {
            val next = redact(safe, original) ?: return omission("[oversized text omitted]")
            original = null
            if (next == safe) break
            safe = next
            if (safe.length > MAXIMUM_REDACTION_CHARACTERS) return omission("[oversized text omitted]")
        }
        if (safe.length > maximumCharacters) {
            var end = maximumCharacters
            if (end > 0 && safe[end - 1].isHighSurrogate() && safe[end].isLowSurrogate()) end--
            safe = safe.take(end) + "… [preview truncated]"
        }
        if (leaks(safe)) return omission("[unredactable text omitted]")
        return safe
    }

    /** For typed failures whose contract requires a nonblank message, even after omission. */
    fun nonBlankText(value: String, maximumCharacters: Int = 512): String {
        require(maximumCharacters > 0)
        val safe = text(value, maximumCharacters)
        if (safe.isNotBlank()) return safe
        // The bounded inventory has at most 4,096 + 130 literals. A one-character
        // indicator can match only a one-character literal, so the 6,400 nonblank
        // BMP private-use characters guarantee a collision-free choice.
        val indicators = sequenceOf('!', '?', '\u26a0') + ('\ue000'..'\uf8ff').asSequence()
        for (character in indicators) {
            val indicator = character.toString()
            if (!leaks(indicator)) return indicator
        }
        error("bounded redaction inventory exhausted nonblank indicators")
    }

    // Fixed diagnostic text can itself be a configured secret; no fixed replacement is always safe.
    private fun omission(marker: String): String = if (leaks(marker)) "" else marker

    private fun redact(source: String, original: String? = null): String? {
        val replacement = "[redacted]"
        var starts: IntArray? = null
        var ends: IntArray? = null
        fun allocate() {
            if (starts == null) {
                starts = IntArray(source.length + 1)
                ends = IntArray(source.length + 1)
            }
        }
        // Neither format nor literal masking may destroy the other's complete match.
        for ((pattern, retainPrefix) in FORMATS) {
            val matcher = pattern.toPattern().matcher(source)
            while (matcher.find()) {
                allocate()
                starts!![if (retainPrefix) matcher.end(1) else matcher.start()]++
                ends!![matcher.end()]++
            }
        }
        if (original != null) for ((pattern, retainPrefix) in FORMATS) {
            val cursor = OriginalCredentialSpanCursor(original, pattern, retainPrefix)
            while (cursor.advance()) {
                allocate()
                starts!![cursor.start]++
                ends!![cursor.end]++
            }
        }
        // No-match calls need no coverage arrays or builder; keep the immutable KMP inventory.
        if (starts == null && secrets.none { it.occursIn(source) }) return source
        allocate()
        val beginnings = requireNotNull(starts)
        val endings = requireNotNull(ends)
        for (secret in secrets) secret.markCoverage(source, beginnings, endings)
        fun render(output: StringBuilder?): Int? {
            var active = 0
            var masking = false
            var length = 0
            for (index in source.indices) {
                active -= endings[index]
                // Preserve separate adjacent matches, including the existing exact-growth contract.
                if (active == 0) masking = false
                active += beginnings[index]
                if (active > 0) {
                    if (!masking) {
                        if (length > MAXIMUM_REDACTION_CHARACTERS - replacement.length) return null
                        length += replacement.length
                        output?.append(replacement)
                        masking = true
                    }
                } else {
                    if (length == MAXIMUM_REDACTION_CHARACTERS) return null
                    length++
                    output?.append(source[index])
                    masking = false
                }
            }
            return length
        }
        val length = render(null) ?: return null
        // Admit the exact output size before allocating; no builder grows beyond the old cap.
        val output = StringBuilder(length)
        render(output)
        return output.toString()
    }

    private companion object {
        private const val CREDENTIAL_KEYS = "api[_-]?key|access[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|" +
            "auth[_-]?token|client[_-]?secret|password|passwd|passphrase|secret|token|authorization"
        val FORMATS = listOf(
            // Mark full quoted spans alongside literals before rendering either replacement. This also
            // protects ACP inventory previews, which reach the web layer after this redactor has run.
            Regex("""(?i)\b((?:$CREDENTIAL_KEYS)["']?\s*[:=]\s*)(?:"(?:[^"\\\r\n]|\\[^\r\n]?)*+(?:"|(?=[\r\n]|$))|'(?:[^'\\\r\n]|\\[^\r\n]?)*+(?:'|(?=[\r\n]|$)))""") to true,
            Regex("(?i)(\\b(?:proxy-)?authorization\\s*[:=]\\s*)basic\\s+[^\\s,;]+") to true,
            Regex("(?i)(bearer\\s+)[^\\s,;]+") to true,
            Regex("(?i)((?:api[_-]?key|access[_-]?token|password|secret|authorization)\\s*[:=]\\s*)[^\\s,;]+") to true,
            Regex("(?:sk-|ghp_|github_pat_)[A-Za-z0-9_-]+") to false,
        )
        const val REDACTION_PASSES = 8
        const val MAXIMUM_REDACTION_CHARACTERS = 16_384
    }
}

/** Immutable literal index; prefix fallback avoids rescanning a long repeated-prefix match. */
internal class ProgressLiteralSecret(private val value: String) {
    private val prefix: IntArray

    init {
        require(value.isNotEmpty()) { "redaction literal must not be empty" }
        prefix = IntArray(value.length)
        for (index in 1 until value.length) {
            var matched = prefix[index - 1]
            while (matched > 0 && value[index] != value[matched]) matched = prefix[matched - 1]
            if (value[index] == value[matched]) matched++
            prefix[index] = matched
        }
    }

    fun occursIn(source: String): Boolean = find(source, 0) >= 0

    /** Literal, non-overlapping replacement with no intermediate builder beyond the existing cap. */
    fun replaceBounded(source: String, replacement: String, maximumCharacters: Int): String? {
        require(maximumCharacters >= 0)
        var match = find(source, 0)
        if (match < 0) return source.takeIf { it.length <= maximumCharacters }
        val maximumGrowth = (replacement.length.toLong() - value.length).coerceAtLeast(0)
        val maximumOutput = source.length.toLong() + (source.length / value.length).toLong() * maximumGrowth
        val output = StringBuilder(minOf(maximumCharacters.toLong(), maximumOutput).toInt())
        var copied = 0
        while (match >= 0) {
            if (output.length.toLong() + match - copied + replacement.length > maximumCharacters) return null
            output.append(source, copied, match).append(replacement)
            copied = match + value.length
            match = find(source, copied)
        }
        if (output.length.toLong() + source.length - copied > maximumCharacters) return null
        return output.append(source, copied, source.length).toString()
    }

    /** Mark complete overlapping matches without changing text or allocating a match object. */
    fun markCoverage(source: String, starts: IntArray, ends: IntArray) {
        require(starts.size == source.length + 1 && ends.size == starts.size)
        if (value.length > source.length) return
        var matched = 0
        for (index in source.indices) {
            while (matched > 0 && source[index] != value[matched]) matched = prefix[matched - 1]
            if (source[index] == value[matched]) matched++
            if (matched == value.length) {
                starts[index - value.length + 1]++
                ends[index + 1]++
                matched = prefix[matched - 1]
            }
        }
    }

    private fun find(source: String, start: Int): Int {
        if (value.length > source.length - start) return -1
        var matched = 0
        for (index in start until source.length) {
            while (matched > 0 && source[index] != value[matched]) matched = prefix[matched - 1]
            if (source[index] == value[matched]) matched++
            if (matched == value.length) return index - value.length + 1
        }
        return -1
    }
}
