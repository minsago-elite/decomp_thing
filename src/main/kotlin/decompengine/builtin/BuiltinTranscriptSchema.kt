package decompengine.builtin

import decompengine.acp.AcpFilesystemAuditOutcome
import decompengine.acp.AcpFilesystemAuditReason
import decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION
import decompengine.agent.AgentFailureKind
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentStopReason
import decompengine.builtin.provider.ModelFailureKind
import decompengine.builtin.provider.ModelFinishReason
import decompengine.builtin.provider.ModelRole
import kotlinx.serialization.json.*

/**
 * Fixed vocabulary of the built-in journal and invocation archive: every schema-owned object key and
 * every fixed value. Enum values are generated from their enum constants. A drift test walks real
 * journals and archives and requires every schema-owned key and fixed value to appear here.
 */
internal object BuiltinTranscriptSchema {
    /**
     * Parameter schemas of every built-in tool family, generated from the real definitions. Configured
     * process operation IDs and descriptions are operator configuration, so none are included.
     */
    private val toolSchemas: List<JsonObject> by lazy {
        (BuiltinFilesystemDispatcher.DEFINITIONS + BuiltinCapturedContextTools.DEFINITIONS +
            BuiltinTerminalDispatcher.definitionsFor(emptyList())).flatMap { listOf(it.parameters, it.resultSchema) }
    }
    private class Vocabulary(val keys: MutableSet<String> = mutableSetOf(), val strings: MutableMap<String, MutableSet<String>> = mutableMapOf(),
        val literals: MutableMap<String, MutableSet<String>> = mutableMapOf())
    private val tools: Vocabulary by lazy {
        Vocabulary().also { vocabulary ->
            fun walk(element: JsonElement, key: String?) {
                when (element) {
                    is JsonObject -> element.forEach { (child, nested) -> vocabulary.keys += child; walk(nested, child) }
                    is JsonArray -> element.forEach { walk(it, key) }
                    is JsonPrimitive -> if (key != null && element !is JsonNull) {
                        val target = if (element.isString) vocabulary.strings else vocabulary.literals
                        target.getOrPut(key) { mutableSetOf() } += if (element.isString) element.content else element.toString()
                    }
                }
            }
            toolSchemas.forEach { walk(it, null) }
        }
    }

    /** Object keys owned by the journal envelope, record payloads, checkpoints, the archive and built-in tool schemas. */
    val keys: Set<String> get() = schemaKeys + tools.keys
    private val schemaKeys: Set<String> = setOf(
        // Journal envelope.
        "version", "sequence", "previous", "kind", "payload", "sha256",
        // START identity and archive identity.
        "contractVersion", "requestSha256", "accessPolicySha256", "provider", "model", "sourceSha256", "stageSha256",
        "acceptedRevisionSha256", "workflow", "taskId", "promptSha256", "invocation",
        // STATE, RESUME and checkpoints.
        "state", "evidenceSha256", "checkpointHeadSha256", "checkpointRecords", "resumeState", "stateSha256", "resumable",
        "sourceIdentity", "stageIdentity", "acceptedRevision", "loopLimitsSha256", "toolAuthoritySha256", "eventSequence",
        "remainingWallClockNanos", "deadlineEpochMillis", "elapsedWallClockNanos", "usedCallIds", "repeated", "records",
        "contextEntries", "id", "mediaType", "bytes", "description", "included",
        // Context, messages, calls and tool definitions.
        "context", "contextSha256", "messages", "tools", "role", "content", "toolCallId", "toolCalls", "name", "arguments",
        "parameters", "resultSchema", "toolResult",
        // Usage, remaining limits and provider limits.
        "usage", "modelCalls", "toolCalls", "inputTokens", "outputTokens", "outputBytes", "estimated", "remaining", "turns",
        "wallClockNanos", "modelCall", "providerLimits", "maxRequestBytes", "maxResponseBytes", "maxEventBytes", "maxToolCalls",
        "maxOutputTokens", "maxRetries", "connectTimeoutNanos", "requestTimeoutNanos", "streamIdleTimeoutNanos",
        "overallTimeoutNanos", "retryBaseDelayNanos", "maxRetryDelayNanos",
        // Retries, responses, policy, tools and validation.
        "attempt", "delayNanos", "text", "calls", "finishReason", "attempts", "call", "allowed", "callId", "failed",
        "validation", "candidateChanges", "publicationAuthorized", "root", "path", "beforeSha256", "afterSha256",
        // TERMINAL, tool audits and the archive receipt/commitment.
        "stop", "cleanupComplete", "failureKind", "toolAudit", "resultChangesSha256", "filesystem", "restoration",
        "callIdSha256", "methodSha256", "requestedPathSha256", "policyPath", "rootSha256", "pathSha256", "outcome", "reason",
        "toolSha256", "resultSha256", "schemaVersion", "identity", "releaseQualified", "receipt", "commitment", "headSha256",
        "journalComplete", "indeterminate",
    ) + BUILTIN_USAGE_SUBTOTAL_KEYS

    /** Fixed string values carried by a schema key, generated from enum constants and the built-in tool schemas. */
    val values: Map<String, Set<String>> get() = (schemaValues.keys + tools.strings.keys).associateWith {
        schemaValues[it].orEmpty() + tools.strings[it].orEmpty()
    }
    private val schemaValues: Map<String, Set<String>> = mapOf(
        "kind" to (BuiltinJournalKind.entries.map { it.name } + AgentFileChangeKind.entries.map { it.name } +
            ModelFailureKind.entries.map { it.name } + "builtin-invocation-archive").toSet(),
        "state" to (BuiltinLoopState.entries.map { it.name } + "READY_FOR_MODEL").toSet(),
        "stop" to BuiltinStop.entries.map { it.name }.toSet(),
        "validation" to BuiltinCompletion.entries.map { it.name }.toSet(),
        "finishReason" to ModelFinishReason.entries.map { it.name }.toSet(),
        "role" to ModelRole.entries.map { it.name }.toSet(),
        "failureKind" to AgentFailureKind.entries.map { it.name }.toSet(),
        "outcome" to (AgentStopReason.entries.map { "returned-${it.name}" } + AgentFailureKind.entries.map { "failed-${it.name}" } +
            AcpFilesystemAuditOutcome.entries.map { it.name }).toSet(),
        "reason" to AcpFilesystemAuditReason.entries.map { it.name }.toSet(),
        "workflow" to setOf("repair", "reconstruction"),
        "sourceIdentity" to setOf("START.sourceSha256"),
        "stageIdentity" to setOf("START.stageSha256"),
        "acceptedRevision" to setOf("START.acceptedRevisionSha256"),
    )

    /** Fixed non-string literals by key, serialized: record/checkpoint versions and built-in tool schema literals. */
    val literals: Map<String, Set<String>> get() = (fixedNumbers.keys + tools.literals.keys).associateWith {
        fixedNumbers[it].orEmpty() + tools.literals[it].orEmpty()
    }
    private val fixedNumbers: Map<String, Set<String>> = mapOf(
        "version" to setOf("1", "3", "4", BUILTIN_CHECKPOINT_STATE_VERSION.toString()), "schemaVersion" to setOf("1", "2"),
        "contractVersion" to setOf(AGENT_EXECUTION_CONTRACT_VERSION.toString()),
    )

    /** Numeric keys whose values vary per run (counts, sizes, offsets, clocks, configured limits). */
    val variableNumbers: Set<String> = setOf(
        "sequence", "records", "bytes", "checkpointRecords", "eventSequence", "remainingWallClockNanos", "deadlineEpochMillis",
        "elapsedWallClockNanos", "modelCalls", "toolCalls", "inputTokens", "outputTokens", "outputBytes", "turns", "wallClockNanos",
        "modelCall", "maxRequestBytes", "maxResponseBytes", "maxEventBytes", "maxToolCalls", "maxOutputTokens", "maxRetries",
        "connectTimeoutNanos", "requestTimeoutNanos", "streamIdleTimeoutNanos", "overallTimeoutNanos", "retryBaseDelayNanos",
        "maxRetryDelayNanos", "attempt", "delayNanos", "attempts",
    ) + BUILTIN_USAGE_SUBTOTAL_KEYS

    /**
     * Serialized fixed syntax with JSON punctuation: each key as `"key":` and with every literal it can
     * carry, each fixed value as `"value"` and `"key":"value"`. A declared spelling inside any entry would
     * collide with schema-owned bytes, so admission refuses it before any file or tool effect.
     */
    val corpus: List<String> by lazy {
        buildList {
            keys.forEach { key ->
                add("\"$key\":"); listOf("null", "true", "false", "[]", "{}").forEach { add("\"$key\":$it") }
            }
            values.forEach { (key, fixed) -> fixed.forEach { add("\"$it\""); add("\"$key\":\"$it\"") } }
            literals.forEach { (key, fixed) -> fixed.forEach { add("\"$key\":$it") } }
        }.distinct()
    }

    fun collides(spelling: String) = corpus.any { it.contains(spelling) }
}
