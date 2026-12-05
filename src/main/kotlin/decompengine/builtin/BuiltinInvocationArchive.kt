package decompengine.builtin

import decompengine.agent.*
import decompengine.acp.AcpFilesystemAuditRecord
import decompengine.acp.AcpFilesystemAuditOutcome
import decompengine.acp.AcpFilesystemAuditReason
import decompengine.builtin.provider.ModelUsage
import decompengine.builtin.provider.boundedProviderJson
import decompengine.builtin.provider.parseProviderObject
import decompengine.builtin.provider.writeProviderValue
import decompengine.project.agentFileChangeSetSha256
import kotlinx.serialization.json.*

/** Path commitments allow comparison with workflow-owned changes without exporting sensitive names. */
internal fun builtinChangeJson(changes: List<AgentFileChange>): JsonArray {
    check(changes.size <= 100_000)
    return JsonArray(changes.map { change -> buildJsonObject {
        fun path(name: String, value: String) = putJsonObject(name) {
            val bytes = receiptCommitmentBytes(value)
            put("sha256", checkpointHash(bytes)); put("bytes", bytes.size)
        }
        path("root", change.path.rootId); path("path", change.path.relativePath)
        put("kind", change.kind.name); put("beforeSha256", change.beforeSha256); put("afterSha256", change.afterSha256)
        put("bytes", change.sizeBytes)
    } })
}

internal fun builtinCapturedAuditJson(filesystem: List<AcpFilesystemAuditRecord>, restoration: List<AcpFilesystemAuditRecord>,
    context: List<BuiltinContextToolAudit>) = buildJsonObject {
    fun text(value: String) = JsonPrimitive(checkpointHash(receiptCommitmentBytes(value)))
    fun records(values: List<AcpFilesystemAuditRecord>) = JsonArray(values.map { record -> buildJsonObject {
        put("sequence", record.sequence); put("callIdSha256", text(record.sessionId)); put("methodSha256", text(record.method))
        put("requestedPathSha256", record.requestedPathSha256)
        put("policyPath", record.policyPath?.let { path -> buildJsonObject {
            put("rootSha256", text(path.rootId)); put("pathSha256", text(path.relativePath))
        } } ?: JsonNull)
        put("outcome", record.outcome.name); put("reason", record.reason.name)
    } })
    put("filesystem", records(filesystem)); put("restoration", records(restoration))
    put("context", JsonArray(context.map { record -> buildJsonObject {
        put("callIdSha256", text(record.callId)); put("toolSha256", text(record.tool))
        put("resultSha256", record.resultSha256); put("failed", record.failed)
    } }))
}

internal class BuiltinInvocationArchiveIdentity(
    val workflow: String,
    val taskId: String,
    val promptSha256: String,
    val binding: AgentExecutionRequestBinding,
    val journal: BuiltinJournalIdentity,
) {
    init {
        require(workflow in setOf("repair", "reconstruction"))
        require(taskId.matches(Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")))
        require(promptSha256.matches(Regex("[a-f0-9]{64}")))
    }
    fun json() = buildJsonObject {
        put("workflow", workflow); put("taskId", taskId); put("promptSha256", promptSha256)
        put("invocation", BuiltinJournal.identity(journal, binding))
    }
    override fun toString() = "BuiltinInvocationArchiveIdentity(redacted)"
}

internal class BuiltinInvocationArchiveLimits(
    val maximumBytes: Int = 64 * 1024 * 1024,
    val maximumJournalBytes: Long = 64L * 1024 * 1024,
    val maximumRecordBytes: Int = 8 * 1024 * 1024,
    val maximumRecords: Int = 10_000,
) {
    init {
        require(maximumBytes in 1024..128 * 1024 * 1024 && maximumJournalBytes in 1024..128L * 1024 * 1024)
        require(maximumRecordBytes in 512..32 * 1024 * 1024 && maximumRecords in 2..100_000)
    }
}

private const val BUILTIN_ARCHIVE_WRITER_VERSION = 2

/** A portable immutable invocation artifact. Workflow acceptance is deliberately a different artifact. */
internal class BuiltinInvocationArchiveDocument private constructor(raw: ByteArray, val verified: VerifiedBuiltinInvocationArchive) {
    private val raw = raw.copyOf()
    val bytes get() = raw.copyOf()
    val sha256 = checkpointHash(raw)
    val schemaVersion = BUILTIN_ARCHIVE_WRITER_VERSION

    companion object {
        /** [secrets] is the active redaction policy; export never relies on the rules a prefix was written under. */
        fun capture(identity: BuiltinInvocationArchiveIdentity, request: AgentExecutionRequest, receipt: AgentExecutionReceipt,
            configuration: BuiltinJournalConfiguration, secrets: Collection<String>,
            limits: BuiltinInvocationArchiveLimits = BuiltinInvocationArchiveLimits()): BuiltinInvocationArchiveDocument {
            // Sanitized configuration refusal stays distinct from journal/archive verification failure.
            val redactor = BuiltinRedactor(secrets)
            return guarded {
            check(identity.binding == receipt.requestBinding && identity.binding == AgentExecutionRequestBinding.capture(request))
            // Archive-only identifiers (workflow, task, prompt) never pass through START; apply its fail-closed check here.
            val archiveIdentity = identity.json()
            check(redactor.compliant(archiveIdentity))
            check(BuiltinJournal.identity(configuration.identity, identity.binding) == BuiltinJournal.identity(identity.journal, identity.binding))
            val provider = receipt.providerEvidence
            val loop = when (provider) {
                is BuiltinLoopEvidence -> provider
                is BuiltinCapturedExecutionEvidence -> provider.loop
                else -> error("Unsupported provider evidence")
            }
            val evidence = checkNotNull(loop.journal)
            val journal = BuiltinJournal.inspect(configuration, identity.binding, evidence.commitment)
            check(journal.complete == evidence.complete && journal.indeterminate == evidence.indeterminate)
            check(journal.complete) // Suspended checkpoints remain private recovery evidence, not terminal invocation artifacts.
            check(BuiltinJournal.compliantRecords(journal.records, redactor))
            check(BuiltinJournal.compliantCommittedBytes(configuration, journal, evidence.commitment, redactor))
            val returned = (receipt.outcome as? AgentExecutionOutcome.Returned)?.result
            val candidates = when (provider) {
                is BuiltinCapturedExecutionEvidence -> provider.candidateChanges
                is BuiltinLoopEvidence -> provider.candidateChanges
                else -> returned?.changes.orEmpty()
            }
            if (returned != null) check(builtinChangeJson(returned.changes) == builtinChangeJson(candidates))
            val outcome = when (val value = receipt.outcome) {
                is AgentExecutionOutcome.Returned -> "returned-${value.result.stopReason.name}"
                is AgentExecutionOutcome.Failed -> "failed-${value.failure.kind.name}"
            }
            val json = buildJsonObject {
                put("schemaVersion", BUILTIN_ARCHIVE_WRITER_VERSION); put("kind", "builtin-invocation-archive")
                put("identity", archiveIdentity); put("releaseQualified", false)
                putJsonObject("receipt") {
                    put("outcome", outcome); put("stop", loop.stop.name); put("cleanupComplete", loop.cleanupComplete)
                    put("failureKind", (receipt.outcome as? AgentExecutionOutcome.Failed)?.failure?.kind?.name)
                    put("modelCalls", loop.modelCalls); put("toolCalls", loop.toolCalls)
                    putModelUsage(loop.reconciledUsage)
                    put("candidateChanges", builtinChangeJson(candidates))
                    put("toolAudit", (provider as? BuiltinCapturedExecutionEvidence)?.let {
                        builtinCapturedAuditJson(it.filesystemAudit, it.restorationAudit, it.contextAudit)
                    } ?: JsonNull)
                    put("resultChangesSha256", agentFileChangeSetSha256(returned?.changes.orEmpty()))
                    put("journalComplete", evidence.complete); put("indeterminate", evidence.indeterminate)
                }
                putJsonObject("commitment") {
                    put("records", evidence.commitment.records); put("bytes", evidence.commitment.bytes); put("headSha256", evidence.commitment.headSha256)
                }
                put("records", JsonArray(journal.records))
            }
            // Archive envelope and receipt fields are schema-owned too: never rewritten, refused if they match.
            check(redactor.compliant(json))
            val bytes = boundedProviderJson(limits.maximumBytes) { it.writeProviderValue(json) }
            // The tree check cannot see serialization escapes or record separators; scan the exact bytes.
            check(BuiltinJournal.compliantBytes(bytes, redactor))
            BuiltinInvocationArchiveDocument(bytes, verifyBuiltinInvocationArchive(bytes, identity, evidence.commitment, limits))
            }
        }
    }
}

internal class VerifiedBuiltinInvocationArchive(
    val requestSha256: String,
    val promptSha256: String,
    val resultChangesSha256: String,
    val terminalOutcome: String,
    val candidateEvidenceComplete: Boolean,
    val indeterminate: Boolean,
    val candidateChanges: JsonArray,
    val journalCommitment: BuiltinJournalCommitment,
) {
    /** Factory provenance, workflow validation and acceptance are not proven by this artifact. */
    val releaseComplete = false
    override fun toString() = "VerifiedBuiltinInvocationArchive(candidateEvidenceComplete=$candidateEvidenceComplete, releaseComplete=false)"
}

/** Pure verification requires independently supplied workflow identities and the committed journal head. */
internal fun verifyBuiltinInvocationArchive(bytes: ByteArray, identity: BuiltinInvocationArchiveIdentity,
    expectedCommitment: BuiltinJournalCommitment, limits: BuiltinInvocationArchiveLimits = BuiltinInvocationArchiveLimits()): VerifiedBuiltinInvocationArchive = guarded {
    check(bytes.size <= limits.maximumBytes)
    val root = parseProviderObject(bytes.decodeToString(throwOnInvalidSequence = true), limits.maximumBytes)
    check(root.keys == setOf("schemaVersion", "kind", "identity", "releaseQualified", "receipt", "commitment", "records"))
    val reconciled = root["schemaVersion"] == JsonPrimitive(BUILTIN_ARCHIVE_WRITER_VERSION)
    check((reconciled || root["schemaVersion"] == JsonPrimitive(1)) && root["kind"] == JsonPrimitive("builtin-invocation-archive"))
    check(root["identity"] == identity.json() && root["releaseQualified"] == JsonPrimitive(false))
    val committed = root.getValue("commitment").jsonObject
    check(committed.keys == setOf("records", "bytes", "headSha256"))
    val commitment = BuiltinJournalCommitment(committed.getValue("records").jsonPrimitive.int,
        committed.getValue("bytes").jsonPrimitive.long, committed.getValue("headSha256").jsonPrimitive.content)
    check(commitment == expectedCommitment)
    val inspection = BuiltinJournal.inspectRecords(root.getValue("records").jsonArray,
        BuiltinJournal.identity(identity.journal, identity.binding), commitment, limits.maximumRecordBytes, limits.maximumJournalBytes, limits.maximumRecords)
    check(inspection.complete)
    inspection.records.filter { it["kind"] == JsonPrimitive(BuiltinJournalKind.CHECKPOINT.name) }.forEach { record ->
        record.getValue("payload").jsonObject["resumeState"]?.jsonObject?.get("toolAudit")?.let {
            verifyBuiltinArchiveAudit(it, limits.maximumRecords)
        }
    }
    val receipt = root.getValue("receipt").jsonObject
    check(receipt.keys == setOf("outcome", "stop", "cleanupComplete", "modelCalls", "toolCalls", "inputTokens", "outputTokens",
        "estimated", "candidateChanges", "toolAudit", "resultChangesSha256", "journalComplete", "indeterminate", "failureKind") +
        if (reconciled) BUILTIN_USAGE_SUBTOTAL_KEYS else emptySet())
    val stop = BuiltinStop.valueOf(receipt.getValue("stop").jsonPrimitive.content)
    val outcome = receipt.getValue("outcome").jsonPrimitive.content
    val failureKind = receipt.getValue("failureKind").jsonPrimitive.contentOrNull
    val expectedStop = when (stop) {
        BuiltinStop.COMPLETED, BuiltinStop.VALIDATION_REQUIRED -> AgentStopReason.COMPLETED
        BuiltinStop.NO_CHANGE -> AgentStopReason.NO_CHANGES
        BuiltinStop.CANCELLED, BuiltinStop.SUSPENDED -> AgentStopReason.CANCELLED
        BuiltinStop.REFUSED -> AgentStopReason.REFUSED
        BuiltinStop.EXHAUSTED -> AgentStopReason.LIMIT_EXHAUSTED
        else -> null
    }
    if (expectedStop != null) {
        check(outcome == "returned-${expectedStop.name}")
        check(failureKind == null)
    } else {
        check(outcome in AgentFailureKind.entries.map { "failed-${it.name}" })
        check(failureKind == outcome.removePrefix("failed-"))
    }
    val cleanup = receipt.getValue("cleanupComplete").jsonPrimitive.boolean
    check(receipt.getValue("journalComplete") == JsonPrimitive(inspection.complete))
    check(receipt.getValue("indeterminate") == JsonPrimitive(inspection.indeterminate))
    val changes = receipt.getValue("candidateChanges").jsonArray
    check(changes.size <= 100_000)
    val paths = mutableSetOf<Pair<JsonObject, JsonObject>>()
    changes.forEach { element ->
        val change = element.jsonObject
        check(change.keys == setOf("root", "path", "kind", "beforeSha256", "afterSha256", "bytes"))
        fun path(field: String): JsonObject = change.getValue(field).jsonObject.also {
            check(it.keys == setOf("sha256", "bytes") && it.getValue("sha256").jsonPrimitive.content.matches(Regex("[a-f0-9]{64}")))
            check(it.getValue("bytes").jsonPrimitive.long >= 0)
        }
        check(paths.add(path("root") to path("path")))
        val before = change.getValue("beforeSha256").jsonPrimitive.contentOrNull
        val after = change.getValue("afterSha256").jsonPrimitive.contentOrNull
        listOfNotNull(before, after).forEach { check(it.matches(Regex("[a-f0-9]{64}"))) }
        val size = change.getValue("bytes").jsonPrimitive.longOrNull
        check(change["bytes"] == JsonNull || (size != null && size >= 0))
        when (AgentFileChangeKind.valueOf(change.getValue("kind").jsonPrimitive.content)) {
            AgentFileChangeKind.CREATED -> check(before == null && after != null)
            AgentFileChangeKind.MODIFIED -> check(before != null && after != null && before != after)
            AgentFileChangeKind.DELETED -> check(before != null && after == null)
        }
    }
    val resultDigest = receipt.getValue("resultChangesSha256").jsonPrimitive.content
    check(resultDigest.matches(Regex("[a-f0-9]{64}")))
    val terminal = inspection.records.last().getValue("payload").jsonObject
    check(terminal["stop"] == JsonPrimitive(stop.name) && terminal["cleanupComplete"] == JsonPrimitive(cleanup))
    check(terminal["failureKind"] == receipt["failureKind"])
    check(terminal["state"] == JsonPrimitive(BuiltinLoopState.TERMINATED.name))
    check(terminal["candidateChanges"] == changes)
    check(terminal["toolAudit"] == receipt["toolAudit"])
    verifyBuiltinArchiveAudit(receipt.getValue("toolAudit"), limits.maximumRecords)
    check(terminal["resultChangesSha256"] == JsonPrimitive(resultDigest))
    val usage = terminal.getValue("usage").jsonObject
    listOf("modelCalls", "toolCalls", "inputTokens", "outputTokens").forEach { key ->
        check(receipt.getValue(key).jsonPrimitive.long >= 0 && receipt[key] == usage[key])
    }
    check(receipt.getValue("estimated").jsonPrimitive.boolean == usage.getValue("estimated").jsonPrimitive.boolean)
    if (reconciled) check(readModelUsage(receipt) == readModelUsage(usage))
    else check(usage.keys.intersect(BUILTIN_USAGE_SUBTOTAL_KEYS).isEmpty())
    if (outcome.startsWith("failed-")) check(resultDigest == agentFileChangeSetSha256(emptyList()))
    val candidateComplete = inspection.complete && !inspection.indeterminate && cleanup && expectedStop == AgentStopReason.COMPLETED
    verifyBuiltinArchiveActions(inspection.records, receipt, candidateComplete, reconciled, limits.maximumRecordBytes)
    VerifiedBuiltinInvocationArchive(identity.binding.requestSha256, identity.promptSha256, resultDigest, outcome,
        candidateComplete,
        inspection.indeterminate, changes, commitment)
}

/** Rebuild action correlation and successful-invocation accounting without trusting receipt claims. */
private fun verifyBuiltinArchiveActions(records: List<JsonObject>, receipt: JsonObject, candidateComplete: Boolean,
    reconciled: Boolean, maximumRecordBytes: Int) {
    var definitions = emptyMap<String, JsonObject>()
    var definitionVersions = emptyMap<String, JsonElement?>()
    var resultSchemas = emptyMap<String, JsonObject>()
    // Checkpoints establish the format for their segment, even before its first model request.
    // Older non-resumable checkpoints omit a version; their nonempty tool inventory establishes it.
    var segmentVersioned: Boolean? = null
    var mayUpgradeAtResume = false
    fun observeToolFormat(context: JsonObject, checkpointVersion: Boolean? = null): List<JsonObject> {
        val tools = context.getValue("tools").jsonArray.map { it.jsonObject }
        check(tools.all { ("schemaVersion" in it) == ("resultSchema" in it) })
        val versioned = tools.any { "schemaVersion" in it }
        check(tools.all { ("schemaVersion" in it) == versioned })
        if (checkpointVersion != null && tools.isNotEmpty()) check(versioned == checkpointVersion)
        // An empty inventory is format-neutral unless a checkpoint explicitly specifies its version.
        val observed = checkpointVersion ?: versioned.takeIf { tools.isNotEmpty() }
        if (observed != null) {
            check(segmentVersioned == null || segmentVersioned == observed ||
                (segmentVersioned == false && observed && mayUpgradeAtResume))
            segmentVersioned = observed
        }
        mayUpgradeAtResume = false
        return tools
    }
    var proposals = emptyList<JsonObject>()
    var policy: JsonObject? = null
    var activeTool: JsonObject? = null
    val executed = mutableSetOf<String>()
    var modelCalls = 0L
    var policyCalls = 0L
    var attempts = 0
    var inputTokens = 0L
    var outputTokens = 0L
    var reconciledUsage = ModelUsage.ZERO
    var failureRecorded = false
    var finish: String? = null
    var validation: String? = null
    // A migrated schema-3 prefix remains byte-for-byte committed; later records must carry partitions.
    val legacyThrough = records.indexOfLast { record ->
        record["kind"] == JsonPrimitive("CHECKPOINT") &&
            record["payload"]?.jsonObject?.get("resumeState")?.jsonObject?.get("version") == JsonPrimitive(3)
    }
    if (reconciled && legacyThrough >= 0) {
        check(records.getOrNull(legacyThrough + 1)?.get("kind") == JsonPrimitive("RESUME"))
        val aggregate = records[legacyThrough].getValue("payload").jsonObject.getValue("resumeState").jsonObject.getValue("usage").jsonObject
        rebuildLegacyCheckpointUsage(records.subList(0, legacyThrough + 1), aggregate)
    }
    records.forEachIndexed { index, record ->
        val value = record.getValue("payload").jsonObject
        when (BuiltinJournalKind.valueOf(record.getValue("kind").jsonPrimitive.content)) {
            BuiltinJournalKind.MODEL_REQUEST -> {
                check(!failureRecorded)
                modelCalls++; attempts = 1
                val tools = observeToolFormat(value.getValue("context").jsonObject)
                check(tools.map { it.getValue("name").jsonPrimitive.content }.distinct().size == tools.size)
                definitions = tools.associate { it.getValue("name").jsonPrimitive.content to it.getValue("parameters").jsonObject }
                definitionVersions = tools.associate { it.getValue("name").jsonPrimitive.content to it["schemaVersion"] }
                resultSchemas = tools.mapNotNull { tool ->
                    val version = tool["schemaVersion"]
                    check((version == null) == (tool["resultSchema"] == null))
                    val name = tool.getValue("name").jsonPrimitive.content
                    if (version == null) null else {
                        val number = version.jsonPrimitive.int
                        check(number > 0 && version == JsonPrimitive(number))
                        val schema = tool.getValue("resultSchema").jsonObject
                        check(schema["type"] in setOf(JsonPrimitive("string"), JsonPrimitive("object")))
                        validateArchivedResultSchema(schema)
                        BuiltinToolSchemas.registeredResult(name)?.let {
                            check(number == 1 && schema == it)
                        }
                        name to schema
                    }
                }.toMap()
                proposals = emptyList(); policy = null
            }
            BuiltinJournalKind.MODEL_RETRY -> { check(!failureRecorded); modelCalls++; attempts++ }
            BuiltinJournalKind.MODEL_RESPONSE -> {
                check(!failureRecorded)
                if (candidateComplete) check(value.getValue("attempts") == JsonPrimitive(attempts))
                proposals = value.getValue("calls").jsonArray.map { it.jsonObject }
                val usage = value.getValue("usage").jsonObject
                val input = usage.getValue("inputTokens").jsonPrimitive.long
                val output = usage.getValue("outputTokens").jsonPrimitive.long
                check(input >= 0 && output >= 0)
                inputTokens = Math.addExact(inputTokens, input); outputTokens = Math.addExact(outputTokens, output)
                if (reconciled) reconciledUsage += if (index <= legacyThrough) readLegacyResponseUsage(usage) else readModelUsage(usage)
                else check(usage.keys.intersect(BUILTIN_USAGE_SUBTOTAL_KEYS).isEmpty())
                finish = value.getValue("finishReason").jsonPrimitive.content
            }
            BuiltinJournalKind.MODEL_FAILURE -> {
                check(reconciled && !failureRecorded)
                failureRecorded = true
                reconciledUsage += readModelUsage(value.getValue("usage").jsonObject)
            }
            BuiltinJournalKind.CHECKPOINT -> {
                val resumeState = value["resumeState"]?.jsonObject
                val checkpoint = resumeState ?: value
                val format = resumeState?.let {
                    when (it.getValue("version")) {
                        JsonPrimitive(1), JsonPrimitive(2), JsonPrimitive(3), JsonPrimitive(4) -> false
                        JsonPrimitive(BUILTIN_CHECKPOINT_STATE_VERSION) -> true
                        else -> error("Unsupported archived checkpoint version")
                    }
                }
                observeToolFormat(checkpoint.getValue("context").jsonObject, format)
                if (reconciled) {
                    val usage = checkpoint.getValue("usage").jsonObject
                    if (index <= legacyThrough) checkLegacyAggregate(usage, reconciledUsage)
                    else check(readModelUsage(usage) == reconciledUsage)
                }
            }
            BuiltinJournalKind.RESUME -> {
                // A transition is legal only at the start of a genuinely resumed segment,
                // linked to the immediately preceding resumable checkpoint.
                val previous = checkNotNull(records.getOrNull(index - 1))
                check(previous["kind"] == JsonPrimitive("CHECKPOINT"))
                check(value["checkpointHeadSha256"] == previous["sha256"] && value["checkpointRecords"] == JsonPrimitive(index))
                // The journal link alone cannot establish a resumable state. Use the exact same
                // envelope and state-digest gate as live restoration before authorizing migration.
                verifyResumeCheckpointPayload(previous.getValue("payload").jsonObject, maximumRecordBytes)
                check(!mayUpgradeAtResume)
                mayUpgradeAtResume = segmentVersioned == false
            }
            BuiltinJournalKind.POLICY -> { policy = value; policyCalls++ }
            BuiltinJournalKind.TOOL_REQUEST -> {
                val id = value.getValue("id").jsonPrimitive.content
                val name = value.getValue("name").jsonPrimitive.content
                check(executed.add(id) && activeTool == null)
                check(proposals.count { it == value } == 1)
                val admitted = checkNotNull(policy)
                check(admitted["call"] == value && admitted["allowed"] == JsonPrimitive(true))
                validateBuiltinArchivedArguments(checkNotNull(definitions[name]), value.getValue("arguments"))
                activeTool = value; policy = null
            }
            BuiltinJournalKind.TOOL_RESULT -> {
                val call = checkNotNull(activeTool)
                check(value["callId"] == call["id"])
                val version = definitionVersions.getValue(call.getValue("name").jsonPrimitive.content)
                check(value["schemaVersion"] == version)
                val body = value.getValue("content").jsonPrimitive
                check(body.isString)
                check(value["failed"] in setOf(JsonPrimitive(false), JsonPrimitive(true)))
                if (version != null) {
                    check(value["name"] == call["name"])
                    if (value["failed"] == JsonPrimitive(false)) {
                        val schema = resultSchemas.getValue(call.getValue("name").jsonPrimitive.content)
                        val decoded = if (schema["type"] == JsonPrimitive("string")) body
                            else parseProviderObject(body.content, body.content.toByteArray().size.coerceAtLeast(1))
                        validateArchivedResultBody(schema, decoded)
                    }
                } else {
                    // Legacy records committed only a bounded opaque string, not a result contract.
                    // Never infer a version or execute an archive-supplied schema.
                    check(value["name"] == null)
                }
                if (candidateComplete) check(value["failed"] == JsonPrimitive(false))
                activeTool = null
            }
            BuiltinJournalKind.VALIDATION_RESULT -> validation = value.getValue("validation").jsonPrimitive.content
            else -> Unit
        }
    }
    if (reconciled) check(readModelUsage(receipt) == reconciledUsage)
    if (candidateComplete) {
        check(receipt["modelCalls"] == JsonPrimitive(modelCalls) && receipt["toolCalls"] == JsonPrimitive(policyCalls))
        check(receipt["inputTokens"] == JsonPrimitive(inputTokens) && receipt["outputTokens"] == JsonPrimitive(outputTokens))
        check(finish == "STOP" && activeTool == null)
        check(validation == if (receipt["stop"] == JsonPrimitive(BuiltinStop.VALIDATION_REQUIRED.name)) "REQUIRED" else "VALIDATED")
    }
}

/**
 * Strict finite result-schema vocabulary. Walk even unused nested fields before accepting a
 * definition; archived schemas are data, never handed to a general schema evaluator.
 */
private fun validateArchivedResultSchema(schema: JsonObject, depth: Int = 0) {
    check(depth <= 16)
    when (val type = schema.getValue("type")) {
        JsonPrimitive("object") -> {
            check(schema.keys == setOf("type", "properties", "required", "additionalProperties"))
            check(schema["additionalProperties"] == JsonPrimitive(false))
            val properties = schema.getValue("properties").jsonObject
            val required = schema.getValue("required").jsonArray
            check(properties.size <= 1024 && required.all { it is JsonPrimitive && it.isString })
            val names = required.map { it.jsonPrimitive.content }
            check(names.size == names.distinct().size && names.toSet() == properties.keys)
            properties.values.forEach { validateArchivedResultSchema(it.jsonObject, depth + 1) }
        }
        JsonPrimitive("array") -> {
            check(schema.keys == setOf("type", "items"))
            validateArchivedResultSchema(schema.getValue("items").jsonObject, depth + 1)
        }
        JsonPrimitive("string"), JsonPrimitive("integer"), JsonPrimitive("boolean") ->
            check(schema.keys == setOf("type"))
        else -> {
            check(schema.keys == setOf("type"))
            check(type == JsonArray(listOf(JsonPrimitive("string"), JsonPrimitive("null"))) ||
                type == JsonArray(listOf(JsonPrimitive("integer"), JsonPrimitive("null"))))
        }
    }
}

private fun validateArchivedResultBody(schema: JsonObject, value: JsonElement, depth: Int = 0) {
    check(depth <= 16)
    when (val type = schema.getValue("type")) {
        JsonPrimitive("object") -> {
            val properties = schema.getValue("properties").jsonObject
            val fields = value.jsonObject
            check(fields.keys == properties.keys)
            fields.forEach { (key, child) -> validateArchivedResultBody(properties.getValue(key).jsonObject, child, depth + 1) }
        }
        JsonPrimitive("array") -> value.jsonArray.forEach {
            validateArchivedResultBody(schema.getValue("items").jsonObject, it, depth + 1)
        }
        JsonPrimitive("string") -> check(value is JsonPrimitive && value.isString)
        JsonPrimitive("integer") -> {
            // Declared secret redaction may replace a scalar integer with exactly this marker.
            // It never excuses a missing field, malformed JSON, or invalid object/array shape.
            if (value != JsonPrimitive(BUILTIN_REDACTION_MARKER))
                check(value is JsonPrimitive && !value.isString && value.longOrNull != null)
        }
        JsonPrimitive("boolean") -> check(value == JsonPrimitive(true) || value == JsonPrimitive(false))
        else -> if (value != JsonNull)
            validateArchivedResultBody(JsonObject(mapOf("type" to type.jsonArray.first())), value, depth + 1)
    }
}

/** Interpret only the finite schema vocabulary used by built-in tools; never evaluate archive-authored regexes or references. */
private fun validateBuiltinArchivedArguments(schema: JsonObject, value: JsonElement, depth: Int = 0) {
    check(depth <= 16)
    when (schema.getValue("type").jsonPrimitive.content) {
        "object" -> {
            check(schema.keys.all { it in setOf("type", "properties", "required", "additionalProperties") })
            check(schema["additionalProperties"] == JsonPrimitive(false))
            val properties = schema.getValue("properties").jsonObject
            check(properties.size <= 1024)
            val required = schema.getValue("required").jsonArray.map { it.jsonPrimitive.content }
            check(required == required.distinct() && required.all { it in properties })
            val fields = value.jsonObject
            check(required.all { it in fields } && fields.keys.all { it in properties })
            fields.forEach { (key, child) -> validateBuiltinArchivedArguments(properties.getValue(key).jsonObject, child, depth + 1) }
        }
        "string" -> {
            check(schema.keys.all { it in setOf("type", "enum", "minLength", "maxLength") })
            val text = value.jsonPrimitive
            check(text.isString)
            val length = text.content.codePointCount(0, text.content.length)
            val minimum = schema["minLength"]?.jsonPrimitive?.int ?: 0
            val maximum = schema["maxLength"]?.jsonPrimitive?.int ?: Int.MAX_VALUE
            check(minimum >= 0 && maximum >= minimum)
            // Redaction changes length, so a redacted argument keeps only its type and enum obligations.
            check(length in minimum..maximum || BUILTIN_REDACTION_MARKER in text.content)
            schema["enum"]?.jsonArray?.let { allowed -> check(allowed.size in 1..1024 && text in allowed) }
        }
        "integer" -> {
            check(schema.keys.all { it in setOf("type", "minimum", "maximum") })
            val minimum = schema["minimum"]?.jsonPrimitive?.long ?: Long.MIN_VALUE
            val maximum = schema["maximum"]?.jsonPrimitive?.long ?: Long.MAX_VALUE
            check(minimum <= maximum)
            // A provider integer containing a declared secret is persisted as exactly the marker string.
            if (value != JsonPrimitive(BUILTIN_REDACTION_MARKER)) {
                check(!value.jsonPrimitive.isString)
                check(value.jsonPrimitive.long in minimum..maximum)
            }
        }
        else -> error("Unsupported archived tool schema")
    }
}

private fun verifyBuiltinArchiveAudit(value: JsonElement, maximumRecords: Int) {
    if (value == JsonNull) return
    val audit = value.jsonObject
    check(audit.keys == setOf("filesystem", "restoration", "context"))
    fun digest(value: JsonElement) { check(value.jsonPrimitive.content.matches(Regex("[a-f0-9]{64}"))) }
    val callbacks = audit.getValue("restoration").jsonArray + audit.getValue("filesystem").jsonArray
    check(callbacks.size <= maximumRecords)
    callbacks.forEachIndexed { index, element ->
        val record = element.jsonObject
        check(record.keys == setOf("sequence", "callIdSha256", "methodSha256", "requestedPathSha256", "policyPath", "outcome", "reason"))
        check(record["sequence"] == JsonPrimitive(index))
        listOf("callIdSha256", "methodSha256", "requestedPathSha256").forEach { digest(record.getValue(it)) }
        if (record["policyPath"] != JsonNull) {
            val path = record.getValue("policyPath").jsonObject
            check(path.keys == setOf("rootSha256", "pathSha256")); path.values.forEach(::digest)
        }
        AcpFilesystemAuditOutcome.valueOf(record.getValue("outcome").jsonPrimitive.content)
        AcpFilesystemAuditReason.valueOf(record.getValue("reason").jsonPrimitive.content)
    }
    val context = audit.getValue("context").jsonArray
    check(context.size <= maximumRecords)
    context.forEach { element ->
        val record = element.jsonObject
        check(record.keys == setOf("callIdSha256", "toolSha256", "resultSha256", "failed"))
        listOf("callIdSha256", "toolSha256", "resultSha256").forEach { digest(record.getValue(it)) }
        record.getValue("failed").jsonPrimitive.boolean
    }
}
