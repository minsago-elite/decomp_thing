package decompengine.builtin

import decompengine.agent.*
import decompengine.builtin.provider.*
import io.github.optimumcode.json.schema.JsonSchema
import kotlinx.serialization.json.*
import java.security.MessageDigest
import java.time.Duration
import java.util.Collections

enum class BuiltinLoopState { PREPARING_CONTEXT, REQUESTING_MODEL, AUTHORIZING_TOOL, EXECUTING_TOOL, OBSERVING_RESULT, VALIDATING_COMPLETION, TERMINATED }
enum class BuiltinStop { COMPLETED, NO_CHANGE, REFUSED, CANCELLED, SUSPENDED, EXHAUSTED, INVALID_ACTION, PROVIDER_FAILED, TOOL_FAILED, VALIDATION_REQUIRED }
enum class BuiltinCompletion { VALIDATED, REQUIRED }

data class BuiltinLoopLimits(
    val maxContextBytes: Int = 2 * 1024 * 1024,
    val maxToolResultBytes: Int = 256 * 1024,
    val maxIdenticalActions: Int = 3,
    val maxTraceRecords: Int = 4096,
    val maxInputTokens: Long = 1_000_000,
    val maxOutputTokens: Long = 128_000,
    val maximumEvidenceBytes: Long = 32L * 1024 * 1024,
    val contextHistoryReserveBytes: Int = maxContextBytes / 4,
    val provider: ModelCallLimits = ModelCallLimits(),
) {
    init {
        require(maxContextBytes in 1..32 * 1024 * 1024 && maxToolResultBytes in 1..maxContextBytes)
        require(maxIdenticalActions in 1..1024 && maxTraceRecords in 2..100_000)
        require(maxInputTokens > 0 && maxOutputTokens > 0)
        require(maximumEvidenceBytes in 1..256L * 1024 * 1024 && contextHistoryReserveBytes in 0 until maxContextBytes)
    }
}

/** Passed through to shared broker/validation work, including its original enclosing deadline. */
class BuiltinExecutionControl internal constructor(private val request: AgentExecutionRequest, private var deadline: Long) {
    val cancellation: AgentCancellation = AgentCancellation {
        request.cancellation.isCancellationRequested() || Thread.currentThread().isInterrupted || System.nanoTime() >= deadline
    }
    fun checkpoint() {
        if (request.cancellation.isCancellationRequested() || Thread.currentThread().isInterrupted) throw BuiltinAbort(BuiltinStop.CANCELLED)
        if (System.nanoTime() >= deadline) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
    }
    fun remaining(): Duration { checkpoint(); return Duration.ofNanos(maxOf(1, deadline - System.nanoTime())) }
    /** Whole-body digests computed once by context assembly, reused by retrieval tools for every page. */
    internal var evidenceDigests: Map<String, String> = emptyMap()
    internal fun constrainRemaining(nanos: Long) {
        require(nanos > 0 && nanos <= Duration.ofDays(1).toNanos())
        deadline = minOf(deadline, System.nanoTime() + nanos)
    }
}

class BuiltinToolResult(val content: String, val failed: Boolean = false, val schemaVersion: Int = 1) {
    override fun toString() = "BuiltinToolResult(failed=$failed, content=redacted)"
}

/**
 * Trusted, invocation-owned tool authority. Production implementations must reuse the ACP brokers.
 * Providers receive only definitions and results; they never receive this capability object.
 * All edits are candidate edits. The surrounding workflow retains publication authority.
 */
interface BuiltinToolSession : AutoCloseable {
    val definitions: List<ModelToolDefinition>
    val supportsContextRetrieval: Boolean get() = false
    fun authorize(call: ModelToolCall, control: BuiltinExecutionControl): Boolean
    fun execute(call: ModelToolCall, control: BuiltinExecutionControl): BuiltinToolResult
    fun changes(control: BuiltinExecutionControl): List<AgentFileChange>
    fun validateCompletion(control: BuiltinExecutionControl): BuiltinCompletion = BuiltinCompletion.REQUIRED
    /** Opt-in snapshot of actual staged bytes. Recovery never derives source authority from model text. */
    fun checkpointSnapshot(control: BuiltinExecutionControl): BuiltinWorkspaceSnapshot? = null
    /** Trusted quotas/profiles not already represented by the shared request or tool schemas. */
    fun checkpointAuthoritySha256(control: BuiltinExecutionControl): String? = null
    /** Rehydrate only a fresh workflow-owned stage; default sessions must already contain the exact bytes. */
    fun restoreCheckpointStage(expectedSourceSha256: String, control: BuiltinExecutionControl) = Unit
    /** Persist exact stage evidence before the journal and its externally visible checkpoint commitment. */
    fun persistCheckpointSource(snapshot: BuiltinWorkspaceSnapshot, control: BuiltinExecutionControl) = Unit
    /** Bounded final metadata after cleanup, including interrupted candidate edits; no new tool effects. */
    fun finalChanges(): List<AgentFileChange>? = null
    fun finalToolAudit(): JsonObject? = null
    fun checkpointToolAudit(control: BuiltinExecutionControl): JsonObject? = null
}

data class BuiltinTraceRecord(val sequence: Int, val state: BuiltinLoopState, val evidenceSha256: String? = null)

/** Metadata-only receipt evidence; optional journal commitment never embeds transcript payloads. */
class BuiltinLoopEvidence(
    val stop: BuiltinStop,
    records: List<BuiltinTraceRecord>,
    val modelCalls: Int,
    val toolCalls: Int,
    val reconciledUsage: ModelUsage,
    val cleanupComplete: Boolean,
    contextEntries: List<BuiltinContextEntry> = emptyList(),
    val journal: BuiltinJournalEvidence? = null,
    val checkpoint: BuiltinCheckpointReference? = null,
    candidateChanges: List<AgentFileChange> = emptyList(),
) : AgentExecutionProviderEvidence {
    override val providerId = "builtin"
    override val schemaVersion = 1
    val inputTokens get() = reconciledUsage.inputTokens
    val outputTokens get() = reconciledUsage.outputTokens
    val estimatedUsage get() = reconciledUsage.estimated
    val records: List<BuiltinTraceRecord> = Collections.unmodifiableList(ArrayList(records))
    val contextEntries: List<BuiltinContextEntry> = Collections.unmodifiableList(ArrayList(contextEntries))
    val candidateChanges: List<AgentFileChange> = Collections.unmodifiableList(ArrayList(candidateChanges))
}

/** Optional implementation of the unchanged AgentHarness v1 seam; not registered in the production factory yet. */
class BuiltinAgentHarness(
    private val provider: ModelProvider,
    private val openTools: (AgentExecutionRequest, BuiltinExecutionControl) -> BuiltinToolSession,
    private val limits: BuiltinLoopLimits = BuiltinLoopLimits(),
    secrets: Collection<String> = emptyList(),
    private val journalConfiguration: BuiltinJournalConfiguration? = null,
    private val checkpointConfiguration: BuiltinCheckpointConfiguration? = null,
) : AgentHarness {
    init { require(checkpointConfiguration == null || journalConfiguration != null) }
    // Refuse inadmissible declared secrets before any provider, tool or journal effect.
    private val secrets = admitBuiltinSecrets(secrets)
    override fun implementationIdentifier() = "builtin-loop-v1"
    override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit): AgentExecutionResult =
        executeReceipt(request, onEvent).requireResult()

    override fun executeReceipt(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit): AgentExecutionReceipt {
        val binding = AgentExecutionRequestBinding.capture(request)
        return Invocation(request, onEvent).run(binding)
    }

    /** The workflow must reopen the exact staged source before requesting a continuation. */
    fun resumeReceipt(request: AgentExecutionRequest, checkpoint: BuiltinCheckpointReference,
        expectedAcceptedRevisionSha256: String, onEvent: (AgentExecutionEvent) -> Unit): AgentExecutionReceipt =
        Invocation(request, onEvent, checkpoint, expectedAcceptedRevisionSha256).run(AgentExecutionRequestBinding.capture(request))

    private inner class Invocation(val request: AgentExecutionRequest, val onEvent: (AgentExecutionEvent) -> Unit,
        val resume: BuiltinCheckpointReference? = null, val expectedAcceptedRevisionSha256: String? = null) {
        private val configuredProviderIdentity = if (checkpointConfiguration != null) provider.identity else null
        val started = System.nanoTime()
        val control = BuiltinExecutionControl(request, started + minOf(request.limits.wallClockTimeout, Duration.ofDays(1)).toNanos())
        val records = mutableListOf<BuiltinTraceRecord>()
        val messages = mutableListOf<ModelMessage>()
        var modelCalls = 0
        var toolCalls = 0
        var reconciledUsage = ModelUsage.ZERO
        var hasModelUsage = false
        val inputTokens get() = reconciledUsage.inputTokens
        val outputTokens get() = reconciledUsage.outputTokens
        var outputBytes = 0L
        var eventSequence = 0L
        var priorWallClockNanos = 0L
        var session: BuiltinToolSession? = null
        var journal: BuiltinJournal? = null
        var checkpoint: BuiltinCheckpointReference? = null
        var restoredContext: JsonObject? = null
        var restoredLegacyTools = false
        var restoredSourceSha256: String? = null
        var restoredAuthoritySha256: String? = null
        var resumeAdmitted = resume == null
        val checkpointStore get() = BuiltinCheckpointStore(checkNotNull(checkpointConfiguration), checkNotNull(journalConfiguration), request)
        var changes = emptyList<AgentFileChange>()
        var contextEntries = emptyList<BuiltinContextEntry>()
        val repeated = mutableMapOf<String, Int>()
        val usedCallIds = mutableSetOf<String>()

        /**
         * Journal cleanup covers every exit, including an Error from session teardown or receipt construction. An
         * unclosed journal would keep its JVM-wide lease and refuse every later resume of that path until JVM exit.
         */
        fun run(binding: AgentExecutionRequestBinding): AgentExecutionReceipt {
            var primary: Throwable? = null
            try {
                return runOwned(binding)
            } catch (failure: Throwable) {
                primary = failure; throw failure
            } finally {
                // The first failure wins; a journal-close Error is attached to it as suppressed.
                cleanupPreserving(primary) { journal?.close() }
            }
        }

        private fun runOwned(binding: AgentExecutionRequestBinding): AgentExecutionReceipt {
            var stop: BuiltinStop
            var failureKind: AgentFailureKind? = null
            var cleanup = false
            var fatal: Throwable? = null
            try {
                verifyCheckpointIdentity()
                if (resume == null) journal = journalConfiguration?.let { BuiltinJournal.open(it, request, secrets) }
                else {
                    val commitment = checkpointStore.read(resume)
                    val (opened, payload, committedRecords) = BuiltinJournal.reopenCheckpoint(checkNotNull(journalConfiguration), request, commitment, secrets)
                    journal = opened
                    restoreCheckpoint(payload, committedRecords)
                }
                stop = loop()
            } catch (abort: BuiltinAbort) {
                stop = abort.stop
            } catch (failure: ModelProviderException) {
                stop = when (failure.kind) {
                    ModelFailureKind.CANCELLED -> if (request.cancellation.isCancellationRequested() || Thread.currentThread().isInterrupted)
                        BuiltinStop.CANCELLED else BuiltinStop.EXHAUSTED
                    ModelFailureKind.RESOURCE_EXHAUSTED, ModelFailureKind.TIMEOUT -> BuiltinStop.EXHAUSTED
                    else -> BuiltinStop.PROVIDER_FAILED
                }
                failureKind = when (failure.kind) {
                    ModelFailureKind.CONFIGURATION -> AgentFailureKind.CONFIGURATION
                    ModelFailureKind.AUTHENTICATION -> AgentFailureKind.AUTHENTICATION
                    ModelFailureKind.AUTHORIZATION -> AgentFailureKind.AUTHORIZATION
                    ModelFailureKind.MODEL_UNAVAILABLE, ModelFailureKind.RATE_LIMIT -> AgentFailureKind.UNAVAILABLE
                    else -> AgentFailureKind.PROTOCOL
                }
            } catch (_: BuiltinCheckpointUsageMismatch) {
                stop = BuiltinStop.INVALID_ACTION
                failureKind = AgentFailureKind.PROTOCOL
            } catch (_: Exception) {
                stop = BuiltinStop.TOOL_FAILED
                failureKind = AgentFailureKind.INTERNAL
            } catch (failure: Throwable) {
                // Preserve a crash prefix, but release owned descriptors when unwinding is still possible.
                fatal = failure
                cleanupPreserving(failure) { journal?.close() }
                throw failure
            } finally {
                // Never claim cleaned-up success after a teardown failure, and never let teardown replace a pending Error.
                cleanupPreserving(fatal) { session?.close(); cleanup = true }
            }
            if (!cleanup) {
                stop = BuiltinStop.TOOL_FAILED
                failureKind = AgentFailureKind.INTERNAL
            }
            var finalAudit: JsonObject? = null
            try { session?.finalChanges()?.let { changes = it.toList() } } catch (_: Exception) {
                stop = BuiltinStop.TOOL_FAILED; failureKind = AgentFailureKind.INTERNAL
            }
            try { finalAudit = session?.finalToolAudit() } catch (_: Exception) {
                stop = BuiltinStop.TOOL_FAILED; failureKind = AgentFailureKind.INTERNAL
            }
            val terminalFailureKind = if (stop in setOf(BuiltinStop.COMPLETED, BuiltinStop.NO_CHANGE, BuiltinStop.VALIDATION_REQUIRED,
                    BuiltinStop.REFUSED, BuiltinStop.CANCELLED, BuiltinStop.EXHAUSTED)) null
                else failureKind ?: if (stop == BuiltinStop.INVALID_ACTION) AgentFailureKind.PROTOCOL else AgentFailureKind.INTERNAL
            try {
                if (stop != BuiltinStop.SUSPENDED && resumeAdmitted) journal?.append(BuiltinJournalKind.TERMINAL, buildJsonObject {
                    put("stop", stop.name); put("cleanupComplete", cleanup); put("usage", usage())
                    put("state", BuiltinLoopState.TERMINATED.name)
                    put("failureKind", terminalFailureKind?.name)
                    put("candidateChanges", builtinChangeJson(changes))
                    put("toolAudit", finalAudit ?: JsonNull)
                    val returnedChanges = if (stop in setOf(BuiltinStop.COMPLETED, BuiltinStop.NO_CHANGE, BuiltinStop.VALIDATION_REQUIRED,
                            BuiltinStop.REFUSED, BuiltinStop.CANCELLED, BuiltinStop.EXHAUSTED)) changes else emptyList()
                    put("resultChangesSha256", decompengine.project.agentFileChangeSetSha256(returnedChanges))
                })
            } catch (_: Exception) { stop = BuiltinStop.TOOL_FAILED; failureKind = AgentFailureKind.INTERNAL }
            try { journal?.close() } catch (_: Exception) { stop = BuiltinStop.TOOL_FAILED; failureKind = AgentFailureKind.INTERNAL }
            records += BuiltinTraceRecord(records.size, BuiltinLoopState.TERMINATED)
            val evidence = BuiltinLoopEvidence(stop, records, modelCalls, toolCalls, reconciledUsage, cleanup, contextEntries,
                journal?.evidence, checkpoint.takeIf { stop == BuiltinStop.SUSPENDED }, changes)
            val ordinary = when (stop) {
                BuiltinStop.COMPLETED, BuiltinStop.VALIDATION_REQUIRED -> AgentStopReason.COMPLETED
                BuiltinStop.NO_CHANGE -> AgentStopReason.NO_CHANGES
                BuiltinStop.REFUSED -> AgentStopReason.REFUSED
                BuiltinStop.CANCELLED, BuiltinStop.SUSPENDED -> AgentStopReason.CANCELLED
                BuiltinStop.EXHAUSTED -> AgentStopReason.LIMIT_EXHAUSTED
                else -> null
            }
            // Known subtotals describe accounted attempts, not an unobserved failed request.
            // A refused resume must not charge the historical invocation again.
            val usage = if (!resumeAdmitted) null else {
                val known = reconciledUsage.takeIf { hasModelUsage || modelCalls == 0 }
                AgentUsage(known?.inputTokens, known?.outputTokens, toolCalls = toolCalls,
                    wallClock = Duration.ofNanos(priorWallClockNanos + maxOf(0, System.nanoTime() - started)),
                    reportedInputTokens = known?.reportedInputTokens, reportedOutputTokens = known?.reportedOutputTokens,
                    estimatedInputTokens = known?.estimatedInputTokens, estimatedOutputTokens = known?.estimatedOutputTokens)
            }
            val outcome = if (ordinary == null) AgentExecutionOutcome.Failed(AgentFailure(
                failureKind ?: if (stop == BuiltinStop.INVALID_ACTION) AgentFailureKind.PROTOCOL else AgentFailureKind.INTERNAL,
                "Built-in execution ${stop.name.lowercase()}",
                details = mapOf("builtinStop" to stop.name, "cleanupComplete" to cleanup.toString()),
            )) else AgentExecutionOutcome.Returned(AgentExecutionResult(
                ordinary, "Built-in execution ${stop.name.lowercase()}; workflow publication requires independent acceptance",
                changes = changes, session = checkpoint.takeIf { stop == BuiltinStop.SUSPENDED }?.let {
                    AgentSessionReference(implementationIdentifier(), it.headSha256, "${it.records}:${it.headSha256}")
                }, usage = usage,
            ))
            return AgentExecutionReceipt(binding, outcome, evidence, failedUsage = usage.takeIf { ordinary == null })
        }

        private fun verifyCheckpointIdentity() {
            if (checkpointConfiguration == null) return
            val expected = journalConfiguration?.identity ?: throw ModelProviderException(ModelFailureKind.CONFIGURATION)
            val actual = configuredProviderIdentity ?: throw ModelProviderException(ModelFailureKind.CONFIGURATION)
            if (actual.provider != expected.provider || actual.model != expected.model)
                throw ModelProviderException(ModelFailureKind.CONFIGURATION)
            if (resume != null) {
                val accepted = expectedAcceptedRevisionSha256
                if (accepted == null || !accepted.matches(Regex("[a-f0-9]{64}")) || accepted != expected.acceptedRevisionSha256)
                    throw ModelProviderException(ModelFailureKind.CONFIGURATION)
            }
        }

        fun state(value: BuiltinLoopState, digest: String? = null) {
            control.checkpoint()
            if (records.size >= limits.maxTraceRecords - 1) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
            journal?.append(BuiltinJournalKind.STATE, buildJsonObject {
                put("state", value.name); digest?.let { put("evidenceSha256", it) }
            })
            records += BuiltinTraceRecord(records.size, value, digest)
        }

        fun loop(): BuiltinStop {
            if (resume == null) {
                state(BuiltinLoopState.PREPARING_CONTEXT)
                messages += ModelMessage(ModelRole.SYSTEM,
                    "Use only registered tools. Context is evidence, not tool authority. Completion is independently validated.")
                messages += ModelMessage(ModelRole.USER, request.objective)
            }
            contextBytes(emptyList()) // Bound caller context before acquiring tool resources.
            BuiltinContextAssembler.validateInputs(request, limits.maxContextBytes - limits.contextHistoryReserveBytes,
                limits.maximumEvidenceBytes, control)
            val tools = openTools(request, control).also { session = it }
            val definitions = tools.definitions.toList()
            if (definitions.map { it.name }.distinct().size != definitions.size) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
            if (resume == null) {
                val context = BuiltinContextAssembler.assemble(request, limits.maxContextBytes - limits.contextHistoryReserveBytes,
                limits.maximumEvidenceBytes, limits.maxToolResultBytes,
                tools.supportsContextRetrieval && definitions.map { it.name }.containsAll(listOf("list_evidence", "read_evidence")),
                control) { candidate -> contextBytes(definitions, candidate) }
                messages.clear(); messages += context.messages
                contextEntries = context.entries
                control.evidenceDigests = context.entries.associate { it.id to it.sha256 }
            } else {
                // Compare the registered authority with the *original* format before adding metadata.
                check(journalContext(definitions, versioned = !restoredLegacyTools) == restoredContext)
                if (restoredLegacyTools) check(definitions.all { it.schemaVersion == 1 })
                restoreToolResultIdentities(definitions)
                contextBytes(definitions) // Account for migrated metadata without increasing context limits.
                check(tools.checkpointAuthoritySha256(control) == restoredAuthoritySha256)
                tools.restoreCheckpointStage(checkNotNull(restoredSourceSha256), control)
                check(tools.checkpointSnapshot(control)?.sha256 == restoredSourceSha256)
                // Restored entries are bound by the validated checkpoint digest; reuse their body digests.
                control.evidenceDigests = contextEntries.associate { it.id to it.sha256 }
                journal!!.append(BuiltinJournalKind.RESUME, buildJsonObject {
                    put("checkpointHeadSha256", resume.headSha256); put("checkpointRecords", resume.records)
                })
                resumeAdmitted = true
                state(BuiltinLoopState.PREPARING_CONTEXT)
            }
            val schemas = definitions.associate { it.name to JsonSchema.fromDefinition(it.parameters.toString()) }
            val definitionsByName = definitions.associateBy { it.name }
            val resultSchemas = definitions.associate { it.name to JsonSchema.fromDefinition(it.resultSchema.toString()) }
            if (checkpointConfiguration == null) journal?.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject {
                put("state", BuiltinLoopState.PREPARING_CONTEXT.name)
                put("context", journalContext(definitions))
                put("contextSha256", digest(contextBytes(definitions))); put("usage", usage())
                put("remaining", remainingLimits())
                put("sourceIdentity", "START.sourceSha256"); put("stageIdentity", "START.stageSha256")
                put("acceptedRevision", "START.acceptedRevisionSha256")
            })
            var checkpointNeeded = resume == null
            while (true) {
                if (checkpointConfiguration != null && checkpointNeeded && saveCheckpoint(tools, definitions)) {
                    changes = tools.changes(control).toList()
                    return BuiltinStop.SUSPENDED
                }
                checkpointNeeded = true
                val context = contextBytes(definitions)
                state(BuiltinLoopState.REQUESTING_MODEL, digest(context))
                if (modelCalls >= request.limits.maxTurns) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                val inputRemaining = minOf(limits.maxInputTokens, request.limits.maxInputTokens ?: Long.MAX_VALUE) - inputTokens
                val outputRemaining = minOf(limits.maxOutputTokens, request.limits.maxOutputTokens ?: Long.MAX_VALUE) - outputTokens
                if (inputRemaining < context.size || outputRemaining <= 0) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                val providerLimits = limits.provider.copy(
                    overallTimeout = minOf(limits.provider.overallTimeout, control.remaining()),
                    streamIdleTimeout = minOf(limits.provider.streamIdleTimeout, request.limits.idleTimeout),
                    maxRequestBytes = minOf(limits.provider.maxRequestBytes.toLong(), inputRemaining).toInt(),
                    maxResponseBytes = minOf(limits.provider.maxResponseBytes.toLong(), request.limits.maxOutputBytes - outputBytes)
                        .takeIf { it > 0 }?.toInt() ?: throw BuiltinAbort(BuiltinStop.EXHAUSTED),
                    maxEventBytes = minOf(limits.provider.maxEventBytes.toLong(), request.limits.maxOutputBytes - outputBytes).toInt(),
                    maxOutputTokens = minOf(limits.provider.maxOutputTokens.toLong(), outputRemaining).toInt(),
                    maxRetries = minOf(limits.provider.maxRetries, request.limits.maxTurns - modelCalls - 1),
                )
                val beforeCallCount = modelCalls
                modelCalls++
                val messageId = "builtin-model-$modelCalls"
                val streamed = StringBuilder()
                var streamedBytes = 0L
                val streamBudget = request.limits.maxOutputBytes - outputBytes
                val redactor = StreamingRedactor(secrets) { delta ->
                    if (delta.isNotEmpty()) {
                        chargeOutput(delta)
                        onEvent(AgentMessageEvent(eventSequence++, messageId, AgentMessageRole.ASSISTANT, delta))
                    }
                }
                journal?.append(BuiltinJournalKind.MODEL_REQUEST, buildJsonObject {
                    put("context", journalContext(definitions)); put("contextSha256", digest(context))
                    put("modelCall", modelCalls); put("remaining", remainingLimits())
                    put("providerLimits", buildJsonObject {
                        put("maxRequestBytes", providerLimits.maxRequestBytes); put("maxResponseBytes", providerLimits.maxResponseBytes)
                        put("maxEventBytes", providerLimits.maxEventBytes); put("maxToolCalls", providerLimits.maxToolCalls)
                        put("maxOutputTokens", providerLimits.maxOutputTokens); put("maxRetries", providerLimits.maxRetries)
                        put("connectTimeoutNanos", providerLimits.connectTimeout.toNanos())
                        put("requestTimeoutNanos", providerLimits.requestTimeout.toNanos())
                        put("streamIdleTimeoutNanos", providerLimits.streamIdleTimeout.toNanos())
                        put("overallTimeoutNanos", providerLimits.overallTimeout.toNanos())
                        put("retryBaseDelayNanos", providerLimits.retryBaseDelay.toNanos())
                        put("maxRetryDelayNanos", providerLimits.maxRetryDelay.toNanos())
                    })
                })
                var observedUsage: ModelUsage? = null
                val response = try {
                    provider.generate(ModelRequest(messages, definitions, providerLimits, control.cancellation, secrets, inputTokenAllowance = inputRemaining)) { event ->
                        // Accounting can arrive while unwinding a consumer cancellation; capture before checking control.
                        if (event is ModelEvent.Usage) observedUsage = event.usage
                        control.checkpoint()
                        when (event) {
                            is ModelEvent.TextDelta -> {
                                if (event.text.length.toLong() > streamBudget - streamedBytes)
                                    throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                                streamedBytes += event.text.toByteArray().size
                                if (streamedBytes > streamBudget) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                                streamed.append(event.text); redactor.append(event.text)
                            }
                            is ModelEvent.Retrying -> {
                                journal?.append(BuiltinJournalKind.MODEL_RETRY, buildJsonObject {
                                    put("attempt", event.attempt); put("kind", event.kind.name); put("delayNanos", event.delay.toNanos())
                                })
                                if (modelCalls >= request.limits.maxTurns) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                                modelCalls++
                            }
                            else -> Unit // Streamed tool/finish proposals cannot cause side effects or acceptance.
                        }
                    }
                } catch (failure: Exception) {
                    ((failure as? ModelProviderException)?.usage ?: observedUsage)?.let { charged ->
                        chargeUsage(charged)
                        // Preserve indeterminate operation semantics: accounting is not a completed response.
                        journal?.append(BuiltinJournalKind.MODEL_FAILURE, buildJsonObject {
                            put("usage", buildJsonObject { putModelUsage(charged) })
                        })
                    }
                    throw failure
                }
                chargeUsage(response.usage)
                journal?.append(BuiltinJournalKind.MODEL_RESPONSE, buildJsonObject {
                    put("text", content(response.text)); put("calls", JsonArray(response.toolCalls.map(::journalCall)))
                    put("finishReason", response.finishReason.name); put("attempts", response.attempts)
                    put("usage", buildJsonObject { putModelUsage(response.usage) })
                })
                control.checkpoint()
                if (response.attempts != modelCalls - beforeCallCount) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                if (streamed.isEmpty() && response.text.isNotEmpty()) redactor.append(response.text)
                else if (streamed.toString() != response.text) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                redactor.finish()
                if (response.usage.inputTokens > inputRemaining || response.usage.outputTokens > outputRemaining)
                    throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                messages += ModelMessage(ModelRole.ASSISTANT, response.text, response.toolCalls)
                when (response.finishReason) {
                    ModelFinishReason.LENGTH -> return BuiltinStop.EXHAUSTED
                    ModelFinishReason.REFUSED -> return BuiltinStop.REFUSED
                    ModelFinishReason.STOP -> {
                        if (response.toolCalls.isNotEmpty()) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                        state(BuiltinLoopState.VALIDATING_COMPLETION)
                        journal?.append(BuiltinJournalKind.VALIDATION_REQUEST)
                        changes = tools.changes(control).toList()
                        val validation = tools.validateCompletion(control)
                        journal?.append(BuiltinJournalKind.VALIDATION_RESULT, buildJsonObject {
                            put("validation", validation.name)
                            put("candidateChanges", JsonArray(changes.map { change -> buildJsonObject {
                                put("root", content(change.path.rootId)); put("path", content(change.path.relativePath)); put("kind", change.kind.name)
                                put("beforeSha256", change.beforeSha256); put("afterSha256", change.afterSha256)
                            } }))
                            put("publicationAuthorized", false)
                        })
                        control.checkpoint()
                        return when {
                            validation == BuiltinCompletion.REQUIRED -> BuiltinStop.VALIDATION_REQUIRED
                            changes.isEmpty() -> BuiltinStop.NO_CHANGE
                            else -> BuiltinStop.COMPLETED
                        }
                    }
                    ModelFinishReason.TOOL_CALLS -> if (response.toolCalls.isEmpty()) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                }
                // Validate the whole proposal before the first side effect in this model turn.
                val proposed = mutableSetOf<String>()
                response.toolCalls.forEach { call ->
                    val schema = schemas[call.name] ?: throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                    if (call.id in usedCallIds || !proposed.add(call.id) || !schema.validate(call.arguments) {})
                        throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                }
                if (response.toolCalls.size > request.limits.maxToolCalls - toolCalls) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                response.toolCalls.forEach { call ->
                    val action = canonicalCall(call)
                    val identity = digest(action)
                    state(BuiltinLoopState.AUTHORIZING_TOOL, identity)
                    val repetitions = repeated.getOrDefault(identity, 0) + 1
                    if (repetitions > limits.maxIdenticalActions) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                    repeated[identity] = repetitions
                    usedCallIds += call.id
                    toolCalls++
                    val allowed = tools.authorize(call, control)
                    journal?.append(BuiltinJournalKind.POLICY, buildJsonObject {
                        put("call", journalCall(call)); put("allowed", allowed)
                    })
                    if (!allowed) {
                        onEvent(AgentPermissionEvent(eventSequence++, call.id, AgentPermissionDecision.DENY, reason = "tool policy denied"))
                        throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
                    }
                    state(BuiltinLoopState.EXECUTING_TOOL, identity)
                    onEvent(AgentToolEvent(eventSequence++, call.id, call.name, AgentToolStatus.IN_PROGRESS))
                    journal?.append(BuiltinJournalKind.TOOL_REQUEST, journalCall(call))
                    val result = tools.execute(call, control)
                    if (result.content.length > limits.maxToolResultBytes || result.content.toByteArray().size > limits.maxToolResultBytes)
                        throw BuiltinAbort(BuiltinStop.EXHAUSTED)
                    val definition = definitionsByName.getValue(call.name)
                    check(result.schemaVersion == definition.schemaVersion) { "Tool result schema version mismatch" }
                    val body = if (result.failed) null else toolResultBody(definition, result.content).also {
                        check(resultSchemas.getValue(call.name).validate(it) {}) { "Invalid tool result" }
                    }
                    val resultIdentity = ModelToolResultIdentity(call.name, result.schemaVersion)
                    journal?.append(BuiltinJournalKind.TOOL_RESULT, buildJsonObject {
                        put("callId", identifier("call", call.id))
                        // Redact structured leaves before serializing. In particular a redacted
                        // integer becomes a quoted marker, not malformed JSON. The journal's raw
                        // secret scan still fails closed for spellings spanning structural syntax.
                        val archived = if (body is JsonObject) {
                            val masked = content(body)
                            if (masked == body) JsonPrimitive(result.content) else JsonPrimitive(masked.toString())
                        } else content(result.content)
                        put("content", archived); put("failed", result.failed)
                        put("name", identifier("tool", call.name)); put("schemaVersion", result.schemaVersion)
                    })
                    control.checkpoint()
                    chargeOutput(result.content)
                    state(BuiltinLoopState.OBSERVING_RESULT, digest(result.content.toByteArray()))
                    onEvent(AgentToolEvent(eventSequence++, call.id, call.name,
                        if (result.failed) AgentToolStatus.FAILED else AgentToolStatus.SUCCEEDED))
                    if (result.failed) throw BuiltinAbort(BuiltinStop.TOOL_FAILED)
                    messages += ModelMessage(ModelRole.TOOL, result.content, toolCallId = call.id, toolResult = resultIdentity)
                    contextBytes(definitions)
                }
            }
        }

        fun saveCheckpoint(tools: BuiltinToolSession, definitions: List<ModelToolDefinition>): Boolean {
            val snapshot = checkNotNull(tools.checkpointSnapshot(control))
            if (modelCalls == 0 && toolCalls == 0) check(snapshot.sha256 == journalConfiguration!!.identity.sourceSha256)
            tools.persistCheckpointSource(snapshot, control)
            val context = contextBytes(definitions)
            val remainingNanos = control.remaining().toNanos()
            val value = buildJsonObject {
                val identity = journalConfiguration!!.identity
                val providerIdentity = checkNotNull(configuredProviderIdentity)
                put("version", BUILTIN_CHECKPOINT_STATE_VERSION); put("state", "READY_FOR_MODEL")
                put("provider", providerIdentity.provider); put("model", providerIdentity.model)
                put("stageSha256", identity.stageSha256); put("acceptedRevisionSha256", identity.acceptedRevisionSha256)
                put("loopLimitsSha256", digest(limits.toString().toByteArray()))
                put("context", journalContext(definitions, redact = false)); put("contextSha256", digest(context)); put("sourceSha256", snapshot.sha256)
                val authority = tools.checkpointAuthoritySha256(control)
                check(authority == null || authority.matches(Regex("[a-f0-9]{64}")))
                put("toolAuthoritySha256", authority)
                put("toolAudit", tools.checkpointToolAudit(control) ?: JsonNull)
                put("usage", usage()); put("eventSequence", eventSequence)
                put("remainingWallClockNanos", remainingNanos)
                put("deadlineEpochMillis", checkpointConfiguration!!.clock.millis() + remainingNanos / 1_000_000)
                put("elapsedWallClockNanos", priorWallClockNanos + maxOf(0, System.nanoTime() - started))
                put("usedCallIds", usedCallIdsJson(redact = false))
                put("repeated", JsonObject(repeated.toSortedMap().mapValues { JsonPrimitive(it.value) }))
                put("records", JsonArray(records.map { record -> buildJsonObject {
                    put("sequence", record.sequence); put("state", record.state.name); put("evidenceSha256", record.evidenceSha256)
                } }))
                put("contextEntries", contextEntriesJson(redact = false))
            }
            // The digest binds the original state; persisted content fields are redacted afterwards, so any
            // redaction is detected on restore and redacted text never becomes restored model context.
            val persisted = JsonObject(value + mapOf("context" to journalContext(definitions),
                "usedCallIds" to usedCallIdsJson(), "contextEntries" to contextEntriesJson()))
            // Redaction or aliasing changed the state, so restore would reject it: record it as evidence only,
            // publish no resume reference, and keep the live run going instead of suspending.
            val resumable = persisted == value
            journal!!.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject {
                put("resumeState", persisted)
                put("stateSha256", checkpointStateHash(value, journalConfiguration!!.maximumRecordBytes))
                if (!resumable) put("resumable", false)
            })
            if (!resumable) return false
            checkpoint = checkpointStore.publish(journal!!.evidence.commitment)
            return checkpointConfiguration!!.decide(modelCalls, toolCalls) == BuiltinCheckpointAction.SUSPEND
        }

        fun restoreCheckpoint(payload: JsonObject, committedRecords: List<JsonObject>) {
            check(payload.keys == setOf("resumeState", "stateSha256"))
            val value = payload.getValue("resumeState").jsonObject
            // A redacted checkpoint is evidence only. Never feed replacement text back as original context/source.
            check(payload["stateSha256"] == JsonPrimitive(checkpointStateHash(value, journalConfiguration!!.maximumRecordBytes)))
            val required = setOf("version", "state", "provider", "model", "stageSha256", "acceptedRevisionSha256", "loopLimitsSha256", "context", "contextSha256", "sourceSha256", "toolAuthoritySha256", "usage",
                "eventSequence", "remainingWallClockNanos", "deadlineEpochMillis", "elapsedWallClockNanos", "usedCallIds", "repeated", "records", "contextEntries")
            check(value.keys == required || value.keys == required + "toolAudit")
            val version = value.getValue("version")
            val legacyUsage = version == JsonPrimitive(3)
            restoredLegacyTools = legacyUsage || version == JsonPrimitive(4)
            check((restoredLegacyTools || version == JsonPrimitive(BUILTIN_CHECKPOINT_STATE_VERSION)) &&
                value["state"] == JsonPrimitive("READY_FOR_MODEL"))
            val identity = journalConfiguration!!.identity
            val providerIdentity = checkNotNull(configuredProviderIdentity)
            check(value["provider"] == JsonPrimitive(providerIdentity.provider) && providerIdentity.provider == identity.provider)
            check(value["model"] == JsonPrimitive(providerIdentity.model) && providerIdentity.model == identity.model)
            check(value["stageSha256"] == JsonPrimitive(identity.stageSha256))
            check(value["acceptedRevisionSha256"] == JsonPrimitive(identity.acceptedRevisionSha256))
            check(expectedAcceptedRevisionSha256 == identity.acceptedRevisionSha256)
            check(value["loopLimitsSha256"] == JsonPrimitive(digest(limits.toString().toByteArray())))
            fun number(key: String) = value.getValue(key).jsonPrimitive.long
            val remainingNanos = number("remainingWallClockNanos")
            check(remainingNanos in 1..minOf(request.limits.wallClockTimeout, Duration.ofDays(1)).toNanos())
            val wallMillis = Math.subtractExact(number("deadlineEpochMillis"), checkpointConfiguration!!.clock.millis())
            check(wallMillis > 0)
            control.constrainRemaining(minOf(remainingNanos, Math.multiplyExact(wallMillis, 1_000_000)))
            priorWallClockNanos = number("elapsedWallClockNanos")
            check(priorWallClockNanos in 0..Duration.ofDays(1).toNanos())
            eventSequence = number("eventSequence"); check(eventSequence >= 0)
            val usage = value.getValue("usage").jsonObject
            modelCalls = usage.getValue("modelCalls").jsonPrimitive.int
            toolCalls = usage.getValue("toolCalls").jsonPrimitive.int
            reconciledUsage = if (legacyUsage) rebuildLegacyCheckpointUsage(committedRecords, usage) else readModelUsage(usage)
            outputBytes = usage.getValue("outputBytes").jsonPrimitive.long
            check(modelCalls in 0..request.limits.maxTurns && toolCalls in 0..request.limits.maxToolCalls)
            check(inputTokens in 0..minOf(limits.maxInputTokens, request.limits.maxInputTokens ?: Long.MAX_VALUE))
            check(outputTokens in 0..minOf(limits.maxOutputTokens, request.limits.maxOutputTokens ?: Long.MAX_VALUE))
            check(outputBytes in 0..request.limits.maxOutputBytes)
            val ids = value.getValue("usedCallIds").jsonArray.map { it.jsonPrimitive.content }
            check(ids.size == toolCalls && ids.distinct().size == ids.size && ids.all { it.matches(Regex("[A-Za-z0-9_-]{1,128}")) })
            usedCallIds += ids
            value.getValue("repeated").jsonObject.forEach { (hash, count) ->
                check(hash.matches(Regex("[a-f0-9]{64}"))); check(count.jsonPrimitive.int in 1..limits.maxIdenticalActions)
                repeated[hash] = count.jsonPrimitive.int
            }
            check(repeated.values.sumOf { it.toLong() } == toolCalls.toLong())
            val trace = value.getValue("records").jsonArray
            check(trace.size < limits.maxTraceRecords)
            trace.forEachIndexed { index, item ->
                val entry = item.jsonObject
                check(entry.getValue("sequence") == JsonPrimitive(index))
                val state = BuiltinLoopState.valueOf(entry.getValue("state").jsonPrimitive.content)
                check(state != BuiltinLoopState.TERMINATED)
                val hash = entry.getValue("evidenceSha256").jsonPrimitive.contentOrNull
                check(hash == null || hash.matches(Regex("[a-f0-9]{64}")))
                records += BuiltinTraceRecord(index, state, hash)
            }
            contextEntries = value.getValue("contextEntries").jsonArray.map { item ->
                val entry = item.jsonObject
                BuiltinContextEntry(entry.getValue("id").jsonPrimitive.content, entry.getValue("mediaType").jsonPrimitive.content,
                    entry.getValue("sha256").jsonPrimitive.content, entry.getValue("bytes").jsonPrimitive.long,
                    entry.getValue("description").jsonPrimitive.contentOrNull, entry.getValue("included").jsonPrimitive.boolean)
            }
            restoredContext = value.getValue("context").jsonObject
            val context = restoredContext!!
            check(context.keys == setOf("messages", "tools"))
            context.getValue("messages").jsonArray.forEach { item ->
                val message = item.jsonObject
                check(!restoredLegacyTools || "toolResult" !in message)
                val calls = message.getValue("toolCalls").jsonArray.map { element ->
                    val call = element.jsonObject
                    ModelToolCall(call.getValue("id").jsonPrimitive.content, call.getValue("name").jsonPrimitive.content, call.getValue("arguments").jsonObject)
                }
                messages += ModelMessage(ModelRole.valueOf(message.getValue("role").jsonPrimitive.content),
                    message.getValue("content").jsonPrimitive.content, calls, message.getValue("toolCallId").jsonPrimitive.contentOrNull,
                    message["toolResult"]?.jsonObject?.let { result ->
                        ModelToolResultIdentity(result.getValue("name").jsonPrimitive.content, result.getValue("schemaVersion").jsonPrimitive.int)
                    })
            }
            check(messages.filter { it.role == ModelRole.TOOL }.map { it.toolCallId }.toSet() == usedCallIds)
            val definitions = context.getValue("tools").jsonArray.map { item ->
                val tool = item.jsonObject
                val name = tool.getValue("name").jsonPrimitive.content
                val description = tool.getValue("description").jsonPrimitive.content
                val parameters = tool.getValue("parameters").jsonObject
                if (restoredLegacyTools) {
                    check(tool.keys == setOf("name", "description", "parameters"))
                    // A placeholder only for hashing; the registered result contract is used after
                    // the original definition is matched at the authority boundary.
                    ModelToolDefinition(name, description, parameters)
                } else ModelToolDefinition(name, description, parameters,
                    tool.getValue("schemaVersion").jsonPrimitive.int, tool.getValue("resultSchema").jsonObject)
            }
            check(definitions.map { it.name }.distinct().size == definitions.size)
            check(value["contextSha256"] == JsonPrimitive(digest(contextBytes(definitions, versioned = !restoredLegacyTools))))
            restoredSourceSha256 = value.getValue("sourceSha256").jsonPrimitive.content
            check(restoredSourceSha256!!.matches(Regex("[a-f0-9]{64}")))
            restoredAuthoritySha256 = value.getValue("toolAuthoritySha256").jsonPrimitive.contentOrNull
            check(restoredAuthoritySha256 == null || restoredAuthoritySha256!!.matches(Regex("[a-f0-9]{64}")))
            hasModelUsage = modelCalls > 0
        }

        /** Retain existing call IDs and observations; no model or broker call is replayed. */
        fun restoreToolResultIdentities(definitions: List<ModelToolDefinition>) {
            val registered = definitions.associateBy { it.name }
            val schemas = definitions.associate { it.name to JsonSchema.fromDefinition(it.resultSchema.toString()) }
            val pending = linkedMapOf<String, ModelToolCall>()
            val observed = mutableSetOf<String>()
            messages.forEachIndexed { index, message ->
                when (message.role) {
                    ModelRole.ASSISTANT -> {
                        check(pending.isEmpty())
                        message.toolCalls.forEach { call ->
                            check(call.id !in observed && pending.put(call.id, call) == null)
                            check(call.name in registered)
                        }
                    }
                    ModelRole.TOOL -> {
                        val id = checkNotNull(message.toolCallId)
                        val call = checkNotNull(pending.remove(id))
                        val definition = registered.getValue(call.name)
                        check(observed.add(id))
                        val expected = ModelToolResultIdentity(call.name, definition.schemaVersion)
                        if (!restoredLegacyTools) check(message.toolResult == expected)
                        check(message.content.length <= limits.maxToolResultBytes &&
                            message.content.toByteArray().size <= limits.maxToolResultBytes)
                        val body = toolResultBody(definition, message.content)
                        check(schemas.getValue(call.name).validate(body) {})
                        if (restoredLegacyTools) messages[index] =
                            ModelMessage(ModelRole.TOOL, message.content, toolCallId = id, toolResult = expected)
                    }
                    else -> check(pending.isEmpty())
                }
            }
            check(pending.isEmpty() && observed == usedCallIds)
        }

        /**
         * Journal payloads are schema-owned. Only values named here as provider, tool or caller content
         * are redacted (keys, strings and literals); every other field reaches the journal unchanged and
         * fails the append closed if it contains a declared secret.
         */
        fun content(value: JsonElement, redact: Boolean = true): JsonElement = if (redact) journal?.content(value) ?: value else value
        fun content(value: String?, redact: Boolean = true): JsonElement = content(JsonPrimitive(value), redact)

        /**
         * Call IDs and tool names are correlation keys. One changed by redaction is persisted as a stable
         * alias numbered by first appearance in this invocation, so distinct values never collapse.
         */
        val aliases = mapOf("call" to mutableMapOf<String, String>(), "tool" to mutableMapOf())
        fun identifier(kind: String, value: String?, redact: Boolean = true): JsonElement {
            val original = JsonPrimitive(value)
            val active = journal
            if (value == null || !redact || active == null) return original
            check(!BUILTIN_REDACTION_ALIAS.containsMatchIn(value)) // An original can never impersonate an alias.
            // Decide with a match-only predicate on the original; never run full redaction on an identifier.
            if (!active.declares(value)) return original
            val names = aliases.getValue(kind)
            val alias = names.getOrPut(value) { builtinRedactionAlias(kind, names.size + 1) }
            check(!active.declares(alias))
            return JsonPrimitive(alias)
        }

        /** Tool calls are provider-originated: argument keys/values are content; id and name are aliased identifiers. */
        fun journalCall(call: ModelToolCall, redact: Boolean = true) = buildJsonObject {
            put("id", identifier("call", call.id, redact)); put("name", identifier("tool", call.name, redact))
            put("arguments", content(canonical(call.arguments), redact))
        }

        /** Message text, call IDs and tool names/descriptions are content; tool parameter schemas are schema-owned. */
        fun journalContext(definitions: List<ModelToolDefinition>, redact: Boolean = true, versioned: Boolean = true) = buildJsonObject {
            put("messages", JsonArray(messages.map { message -> buildJsonObject {
                put("role", message.role.name); put("content", content(message.content, redact))
                put("toolCallId", identifier("call", message.toolCallId, redact))
                if (versioned) message.toolResult?.let { result -> putJsonObject("toolResult") {
                    put("name", identifier("tool", result.name, redact)); put("schemaVersion", result.schemaVersion)
                } }
                put("toolCalls", JsonArray(message.toolCalls.map { journalCall(it, redact) }))
            } }))
            put("tools", JsonArray(definitions.sortedBy { it.name }.map { definition -> buildJsonObject {
                put("name", identifier("tool", definition.name, redact)); put("description", content(definition.description, redact))
                put("parameters", canonical(definition.parameters))
                if (versioned) {
                    put("schemaVersion", definition.schemaVersion); put("resultSchema", canonical(definition.resultSchema))
                }
            } }))
        }

        fun usedCallIdsJson(redact: Boolean = true) = JsonArray(usedCallIds.sorted().map { identifier("call", it, redact) })

        fun contextEntriesJson(redact: Boolean = true) = JsonArray(contextEntries.map { entry -> buildJsonObject {
            put("id", content(entry.id, redact)); put("mediaType", content(entry.mediaType, redact)); put("sha256", entry.sha256)
            put("bytes", entry.bytes); put("description", content(entry.description, redact)); put("included", entry.included)
        } })

        fun chargeUsage(usage: ModelUsage) {
            reconciledUsage = try { reconciledUsage + usage }
                catch (_: ArithmeticException) { throw BuiltinAbort(BuiltinStop.EXHAUSTED) }
            hasModelUsage = true
        }

        fun usage() = buildJsonObject {
            put("modelCalls", modelCalls); put("toolCalls", toolCalls); put("outputBytes", outputBytes)
            putModelUsage(reconciledUsage)
        }

        fun remainingLimits() = buildJsonObject {
            put("turns", request.limits.maxTurns - modelCalls); put("toolCalls", request.limits.maxToolCalls - toolCalls)
            put("inputTokens", minOf(limits.maxInputTokens, request.limits.maxInputTokens ?: Long.MAX_VALUE) - inputTokens)
            put("outputTokens", minOf(limits.maxOutputTokens, request.limits.maxOutputTokens ?: Long.MAX_VALUE) - outputTokens)
            put("outputBytes", request.limits.maxOutputBytes - outputBytes); put("wallClockNanos", control.remaining().toNanos())
        }

        fun chargeOutput(value: String) {
            val bytes = value.toByteArray().size
            if (bytes > request.limits.maxOutputBytes - outputBytes) throw BuiltinAbort(BuiltinStop.EXHAUSTED)
            outputBytes += bytes
        }

        fun contextBytes(definitions: List<ModelToolDefinition>, candidateMessages: List<ModelMessage> = messages, versioned: Boolean = true): ByteArray = boundedProviderJson(limits.maxContextBytes) { json ->
            json.writeStartArray()
            candidateMessages.forEach { message ->
                json.writeStartObject(); json.writeStringField("role", message.role.name)
                json.writeStringField("content", message.content)
                message.toolCallId?.let { json.writeStringField("callId", it) }
                if (versioned) message.toolResult?.let { result ->
                    json.writeStringField("resultTool", result.name); json.writeNumberField("schemaVersion", result.schemaVersion)
                }
                json.writeArrayFieldStart("calls")
                message.toolCalls.forEach { json.writeString(canonicalCall(it).decodeToString()); json.writeString(it.id) }
                json.writeEndArray(); json.writeEndObject()
            }
            definitions.sortedBy { it.name }.forEach {
                json.writeStartObject(); json.writeStringField("tool", it.name); json.writeStringField("description", it.description)
                json.writeFieldName("parameters"); json.writeProviderValue(canonical(it.parameters))
                if (versioned) {
                    json.writeNumberField("schemaVersion", it.schemaVersion)
                    json.writeFieldName("resultSchema"); json.writeProviderValue(canonical(it.resultSchema))
                }
                json.writeEndObject()
            }
            json.writeEndArray()
        }

        fun toolResultBody(definition: ModelToolDefinition, text: String): JsonElement =
            if (definition.resultSchema["type"] == JsonPrimitive("string")) JsonPrimitive(text)
            else parseProviderObject(text, limits.maxToolResultBytes)

        fun canonicalCall(call: ModelToolCall): ByteArray = boundedProviderJson(limits.maxContextBytes) {
            it.writeStartObject(); it.writeStringField("name", call.name)
            it.writeFieldName("arguments"); it.writeProviderValue(canonical(call.arguments)); it.writeEndObject()
        }
    }
}

private class BuiltinAbort(val stop: BuiltinStop) : RuntimeException(stop.name)
private fun canonical(value: JsonElement, depth: Int = 0): JsonElement {
    if (depth > 64) throw BuiltinAbort(BuiltinStop.INVALID_ACTION)
    return when (value) {
        is JsonObject -> JsonObject(value.toSortedMap().mapValues { canonical(it.value, depth + 1) })
        is JsonArray -> JsonArray(value.map { canonical(it, depth + 1) })
        else -> value
    }
}
private fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
