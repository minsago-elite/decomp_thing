package decompengine.builtin

import decompengine.agent.*
import decompengine.builtin.provider.*
import decompengine.repair.*
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

class BuiltinInvocationArchiveTest {
    @TempDir lateinit var directory: Path
    private val base = mapOf("source.c" to "old".toByteArray())
    private fun request(root: AgentWorkspaceRoot, sensitiveContext: String = "private-secret") = AgentExecutionRequest("repair source $sensitiveContext", listOf(root),
        accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(AgentWorkspacePath(root.id, "source.c"), setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE)))))
    private fun response(calls: List<ModelToolCall> = emptyList(), finish: ModelFinishReason = if (calls.isEmpty()) ModelFinishReason.STOP else ModelFinishReason.TOOL_CALLS,
        text: String = "", usage: ModelUsage = ModelUsage(100, 10, false)) = ModelResponse(text, calls, finish, usage, 1)
    private fun write() = ModelToolCall("write1", "write_text", buildJsonObject { put("root", "project"); put("path", "source.c"); put("content", "candidate") })
    private data class Invocation(val configuration: BuiltinJournalConfiguration, val request: AgentExecutionRequest,
        val receipt: AgentExecutionReceipt, val identity: BuiltinInvocationArchiveIdentity, val secrets: List<String>)
    private fun invocation(name: String = "invocation", ending: String = "done", declaredSecrets: List<String> = listOf("private-secret"),
        echoedProviderState: String = "", firstCalls: List<ModelToolCall> = listOf(write()), checkpointed: Boolean = false): Invocation {
        val root = Files.createDirectory(directory.resolve(name))
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
        val source = BuiltinWorkspaceSnapshot.capture(base.mapKeys { AgentWorkspacePath("project", it.key) })
        val configuration = BuiltinJournalConfiguration(root.resolve("journal.jsonl"), BuiltinJournalIdentity("fixture", "scripted-v1", source.sha256,
            "b".repeat(64), "c".repeat(64)))
        var turns = 0
        val provider = ModelProvider { _, _ ->
            if (turns++ == 0) response(firstCalls, text = echoedProviderState)
            else when (ending) {
                "failed" -> throw ModelProviderException(ModelFailureKind.TRANSPORT, usage = ModelUsage(80, 7, true))
                "refused" -> response(finish = ModelFinishReason.REFUSED, text = echoedProviderState)
                else -> response(text = echoedProviderState, usage = ModelUsage(50, 5, true))
            }
        }
        val checkpoint = if (checkpointed) {
            val path = Files.createDirectory(directory.resolve("$name-checkpoints"))
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
            BuiltinCheckpointConfiguration(path)
        } else null
        val configured = if (checkpointed) object : ModelProvider {
            override val identity = ModelProviderIdentity("fixture", "scripted-v1")
            override fun generate(request: ModelRequest, onEvent: (ModelEvent) -> Unit) = provider.generate(request, onEvent)
        } else provider
        lateinit var request: AgentExecutionRequest
        val execution = CapturedRepairStagingAuthority.executeReceipt(BuiltinCapturedRepairHarness(configured,
            journalConfiguration = configuration, checkpointConfiguration = checkpoint, secrets = declaredSecrets), base, setOf("source.c"), RepairResourceBudget(),
            { root -> request(root, declaredSecrets.joinToString(" ")).also { request = it } }) {}
        val identity = BuiltinInvocationArchiveIdentity("repair", "attempt-1", "d".repeat(64), AgentExecutionRequestBinding.capture(request), configuration.identity)
        return Invocation(configuration, request, execution.receipt, identity, declaredSecrets)
    }
    private fun capture(invocation: Invocation, secrets: List<String> = invocation.secrets,
        identity: BuiltinInvocationArchiveIdentity = invocation.identity) =
        BuiltinInvocationArchiveDocument.capture(identity, invocation.request, invocation.receipt, invocation.configuration, secrets)
    private fun commitment(invocation: Invocation) = assertIs<BuiltinCapturedExecutionEvidence>(invocation.receipt.providerEvidence).loop.journal!!.commitment
    private fun encode(value: JsonObject) = boundedProviderJson(64 * 1024 * 1024) { it.writeProviderValue(value) }
    private fun root(document: BuiltinInvocationArchiveDocument) = Json.parseToJsonElement(document.bytes.decodeToString()).jsonObject

    @Test fun `portable captured artifact verifies without runtime journal paths and never claims release qualification`() {
        val credential = "credential-sentinel-7d2d"
        val endpoint = "https://provider.invalid/v1?token=endpoint-sentinel-13a1"
        val transientToken = "transient-provider-token-b87c"
        val operatorValue = "operator-config-value-291e"
        val escapedProviderSecret = "escaped\nprovider\"token-61ae"
        val privatePathMarker = "operator-config-path-only-041f"
        val declaredSecrets = listOf("private-secret", credential, endpoint, transientToken, operatorValue, escapedProviderSecret)
        val providerEcho = buildJsonObject {
            declaredSecrets.forEachIndexed { index, secret -> put("state-$index", secret) }
            put("escaped", JsonPrimitive(JsonPrimitive(escapedProviderSecret).toString()))
        }.toString()
        val sentinels = declaredSecrets + privatePathMarker + JsonPrimitive(escapedProviderSecret).toString().drop(1).dropLast(1)
        for ((index, ending) in listOf("done", "refused", "failed").withIndex()) {
            val invocation = invocation("runtime-$privatePathMarker-$index", ending, declaredSecrets, providerEcho)
            assertTrue(invocation.configuration.path.toString().contains(privatePathMarker))
            val document = capture(invocation)
            if (ending == "done") {
                assertTrue(document.verified.candidateEvidenceComplete)
                assertEquals("returned-COMPLETED", document.verified.terminalOutcome)
                assertEquals(invocation.receipt.requestBinding.requestSha256, document.verified.requestSha256)
                assertEquals(1, document.verified.candidateChanges.size)
                val audit = root(document).getValue("receipt").jsonObject.getValue("toolAudit").jsonObject
                assertEquals(1, audit.getValue("filesystem").jsonArray.size)
                assertTrue(audit.getValue("restoration").jsonArray.isEmpty())
            } else {
                assertFalse(document.verified.candidateEvidenceComplete)
                assertFalse(document.verified.releaseComplete)
                assertEquals(ending == "failed", document.verified.indeterminate)
            }
            assertFalse(document.verified.releaseComplete)
            val bytes = document.bytes
            val serialized = bytes.decodeToString()
            sentinels.forEach { assertFalse(serialized.contains(it), "archive leaked a sensitive sentinel") }
            fun assertNoSentinel(value: JsonElement) {
                when (value) {
                    is JsonObject -> value.forEach { (key, child) ->
                        sentinels.forEach { assertFalse(key.contains(it), "archive key leaked a sensitive sentinel") }
                        assertNoSentinel(child)
                    }
                    is JsonArray -> value.forEach(::assertNoSentinel)
                    is JsonPrimitive -> if (value.isString) sentinels.forEach {
                        assertFalse(value.content.contains(it), "archive value leaked a sensitive sentinel")
                    }
                }
            }
            assertNoSentinel(Json.parseToJsonElement(serialized))
            val records = Json.parseToJsonElement(serialized).jsonObject.getValue("records").jsonArray
            records.filter { it.jsonObject.getValue("kind").jsonPrimitive.content == BuiltinJournalKind.MODEL_RESPONSE.name }
                .forEach { record ->
                    val embedded = record.jsonObject.getValue("payload").jsonObject.getValue("text").jsonPrimitive.content
                    assertNoSentinel(Json.parseToJsonElement(embedded))
                }
            Files.delete(invocation.configuration.path)
            val restored = verifyBuiltinInvocationArchive(bytes, invocation.identity, commitment(invocation))
            assertEquals(document.verified.resultChangesSha256, restored.resultChangesSha256)
            assertFalse(restored.releaseComplete)
            val copy = document.bytes; copy[0] = 0
            assertEquals('{'.code.toByte(), document.bytes[0])
            assertEquals(checkpointHash(bytes), document.sha256)
        }
    }

    @Test fun `archive round-trips reconciled usage of both successful and failed invocations`() {
        for ((ending, expected) in listOf("done" to ModelUsage(150, 15, true, 50, 5),
            "failed" to ModelUsage(180, 17, true, 80, 7))) {
            val invocation = invocation(ending, ending)
            val document = capture(invocation)
            val root = root(document)
            val receipt = root.getValue("receipt").jsonObject
            assertEquals(JsonPrimitive(2), root["schemaVersion"])
            assertEquals(JsonPrimitive(document.schemaVersion), root["schemaVersion"])
            assertEquals(expected, readModelUsage(receipt))
            val records = root.getValue("records").jsonArray.map { it.jsonObject }
            val terminal = records.last().getValue("payload").jsonObject.getValue("usage").jsonObject
            assertEquals(expected, readModelUsage(terminal))
            if (ending == "failed") {
                // Captured repair wraps the underlying receipt but must retain its failure accounting.
                val shared = assertNotNull(invocation.receipt.usage)
                assertEquals(180L, shared.inputTokens)
                assertEquals(80L, shared.estimatedInputTokens)
                assertEquals(100L, shared.reportedInputTokens)
                val failure = records.single { it["kind"] == JsonPrimitive("MODEL_FAILURE") }
                assertEquals(ModelUsage(80, 7, true), readModelUsage(failure.getValue("payload").jsonObject.getValue("usage").jsonObject))
                assertTrue(document.verified.indeterminate)
            }
            assertEquals(document.verified.terminalOutcome, verifyBuiltinInvocationArchive(document.bytes,
                invocation.identity, commitment(invocation)).terminalOutcome)
            // A consistent total with a forged partition must still disagree with the terminal evidence.
            val forgedReceipt = JsonObject(receipt + mapOf("reportedInputTokens" to JsonPrimitive(0),
                "estimatedInputTokens" to receipt.getValue("inputTokens")))
            val forged = JsonObject(root + ("receipt" to forgedReceipt))
            assertFailsWith<BuiltinJournalException> {
                verifyBuiltinInvocationArchive(encode(forged), invocation.identity, commitment(invocation))
            }
        }
    }

    @Test fun `failed archive binds failure classification to terminal evidence`() {
        val invocation = invocation(ending = "failed")
        val document = capture(invocation)
        val receipt = root(document).getValue("receipt").jsonObject
        assertEquals("PROTOCOL", receipt.getValue("failureKind").jsonPrimitive.content)
        val forged = JsonObject(root(document) + ("receipt" to JsonObject(receipt + ("failureKind" to JsonPrimitive("AUTHENTICATION")))))
        assertFailsWith<BuiltinJournalException> {
            verifyBuiltinInvocationArchive(encode(forged), invocation.identity, commitment(invocation))
        }
    }

    @Test fun `failed and refused turns retain final candidate hashes independently of their result change sets`() {
        for (ending in listOf("failed", "refused")) {
            val invocation = invocation(ending, ending)
            val document = capture(invocation)
            assertFalse(document.verified.candidateEvidenceComplete)
            assertEquals(ending == "failed", document.verified.indeterminate)
            val change = document.verified.candidateChanges.single().jsonObject
            assertEquals(checkpointHash("old".toByteArray()), change.getValue("beforeSha256").jsonPrimitive.content)
            assertEquals(checkpointHash("candidate".toByteArray()), change.getValue("afterSha256").jsonPrimitive.content)
            assertEquals(if (ending == "failed") "failed-PROTOCOL" else "returned-REFUSED", document.verified.terminalOutcome)
            assertFalse(document.verified.releaseComplete)
        }
    }

    @Test fun `task prompt model source and committed journal substitutions are rejected`() {
        val invocation = invocation()
        val document = capture(invocation)
        val identity = invocation.identity
        val identities = listOf(
            BuiltinInvocationArchiveIdentity("repair", "other", identity.promptSha256, identity.binding, identity.journal),
            BuiltinInvocationArchiveIdentity("repair", identity.taskId, "e".repeat(64), identity.binding, identity.journal),
            BuiltinInvocationArchiveIdentity("reconstruction", identity.taskId, identity.promptSha256, identity.binding, identity.journal),
            BuiltinInvocationArchiveIdentity("repair", identity.taskId, identity.promptSha256, identity.binding,
                BuiltinJournalIdentity("fixture", "other-model", identity.journal.sourceSha256, "b".repeat(64), "c".repeat(64))),
        )
        identities.forEach { expected -> assertFailsWith<BuiltinJournalException> {
            verifyBuiltinInvocationArchive(document.bytes, expected, commitment(invocation))
        } }
        assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(document.bytes, identity,
            commitment(invocation).copy(headSha256 = "f".repeat(64))) }
    }

    @Test fun `receipt counts changes outcome and cleanup cannot disagree with the terminal journal`() {
        val invocation = invocation()
        val document = capture(invocation)
        val original = root(document)
        val receipt = original.getValue("receipt").jsonObject
        val changes = mapOf<String, JsonElement>("modelCalls" to JsonPrimitive(99), "toolCalls" to JsonPrimitive(99),
            "inputTokens" to JsonPrimitive(99), "candidateChanges" to JsonArray(emptyList()),
            "resultChangesSha256" to JsonPrimitive("e".repeat(64)), "outcome" to JsonPrimitive("returned-NO_CHANGES"),
            "cleanupComplete" to JsonPrimitive(false), "indeterminate" to JsonPrimitive(true), "toolAudit" to JsonNull)
        changes.forEach { (key, value) ->
            val changed = JsonObject(original + ("receipt" to JsonObject(receipt + (key to value))))
            assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(encode(changed), invocation.identity, commitment(invocation)) }
        }
        assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(encode(JsonObject(original + ("releaseQualified" to JsonPrimitive(true)))),
            invocation.identity, commitment(invocation)) }
    }

    @Test fun `missing reordered duplicate and edited journal records fail exact commitment verification`() {
        val invocation = invocation()
        val document = capture(invocation)
        val original = root(document)
        val records = original.getValue("records").jsonArray
        val variants = listOf(records.dropLast(1), records.reversed(), records + records.last(),
            records.mapIndexed { index, item -> if (index == 1) JsonObject(item.jsonObject + ("kind" to JsonPrimitive("CHECKPOINT"))) else item })
        variants.forEach { variant ->
            assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(encode(JsonObject(original + ("records" to JsonArray(variant)))),
                invocation.identity, commitment(invocation)) }
        }
    }

    @Test fun `rehashed journals reject invalid tool correlation schemas and usage but retain legacy archive verification`() {
        val search = ModelToolCall("search1", "search_text", buildJsonObject {
            put("root", "project"); put("path", "source.c"); put("query", "candidate")
        })
        val invocation = invocation(firstCalls = listOf(write(), search))
        val original = root(capture(invocation))
        for (damage in listOf("result", "schema", "result-version", "result-tool", "result-schema",
            "result-schema-weakened", "result-body", "result-redacted-shape", "usage", "legacy", "legacy-tools")) {
            var previous = "0".repeat(64)
            var totalBytes = 0L
            fun sorted(value: JsonElement): JsonElement = when (value) {
                is JsonObject -> JsonObject(value.toSortedMap().mapValues { sorted(it.value) })
                is JsonArray -> JsonArray(value.map(::sorted))
                else -> value
            }
            val records = original.getValue("records").jsonArray.map { item ->
                var record = JsonObject(item.jsonObject - "sha256" + ("previous" to JsonPrimitive(previous)))
                if (damage == "result" && record["kind"] == JsonPrimitive("TOOL_RESULT")) record = JsonObject(record +
                    ("payload" to JsonObject(record.getValue("payload").jsonObject + ("callId" to JsonPrimitive("other-call")))))
                if (damage in setOf("result-version", "result-tool") && record["kind"] == JsonPrimitive("TOOL_RESULT")) {
                    val changed = if (damage == "result-version") "schemaVersion" to JsonPrimitive(2) else "name" to JsonPrimitive("other")
                    record = JsonObject(record + ("payload" to JsonObject(record.getValue("payload").jsonObject + changed)))
                }
                if (damage in setOf("result-body", "result-redacted-shape") && record["kind"] == JsonPrimitive("TOOL_RESULT") &&
                    record.getValue("payload").jsonObject["callId"] == JsonPrimitive("search1")) {
                    val content = if (damage == "result-body") """{"truncated":false,"matches":[{"line":"not an integer","text":"candidate"}]}"""
                        else """{"truncated":false,"matches":"[REDACTED]"}"""
                    record = JsonObject(record + ("payload" to JsonObject(record.getValue("payload").jsonObject + ("content" to JsonPrimitive(content)))))
                }
                if (damage in setOf("schema", "result-schema", "result-schema-weakened", "legacy-tools") &&
                    record["kind"] == JsonPrimitive("MODEL_REQUEST")) {
                    val payload = record.getValue("payload").jsonObject
                    val context = payload.getValue("context").jsonObject
                    val tools = context.getValue("tools").jsonArray.map { tool ->
                        val definition = tool.jsonObject
                        when {
                            damage == "legacy-tools" -> JsonObject(definition - setOf("schemaVersion", "resultSchema"))
                            damage == "schema" && definition["name"] == JsonPrimitive("write_text") -> JsonObject(definition +
                                ("parameters" to JsonObject(definition.getValue("parameters").jsonObject +
                                    ("\$ref" to JsonPrimitive("https://invalid.example/schema")))))
                            damage == "result-schema" && definition["name"] == JsonPrimitive("search_text") -> JsonObject(definition +
                                ("resultSchema" to JsonObject(definition.getValue("resultSchema").jsonObject +
                                    ("\$ref" to JsonPrimitive("https://invalid.example/schema")))))
                            damage == "result-schema-weakened" && definition["name"] == JsonPrimitive("search_text") ->
                                JsonObject(definition + ("resultSchema" to buildJsonObject { put("type", "string") }))
                            else -> definition
                        }
                    }
                    record = JsonObject(record + ("payload" to JsonObject(payload + ("context" to JsonObject(context + ("tools" to JsonArray(tools)))))))
                }
                if (damage == "legacy-tools") {
                    val value = record.getValue("payload").jsonObject
                    if (record["kind"] == JsonPrimitive("TOOL_RESULT"))
                        record = JsonObject(record + ("payload" to JsonObject(value - setOf("schemaVersion", "name"))))
                    // Old contexts carry no result identities, and definitions lack result schemas.
                    if ("context" in value) {
                        val ctx = value.getValue("context").jsonObject
                        val stripped = JsonObject(ctx + mapOf(
                            "messages" to JsonArray(ctx.getValue("messages").jsonArray.map { JsonObject(it.jsonObject - "toolResult") }),
                            "tools" to JsonArray(ctx.getValue("tools").jsonArray.map { JsonObject(it.jsonObject - setOf("schemaVersion", "resultSchema")) })))
                        record = JsonObject(record + ("payload" to JsonObject(value + ("context" to stripped))))
                    }
                }
                val payload = record.getValue("payload").jsonObject
                if (damage == "usage" && record["kind"] == JsonPrimitive("MODEL_RESPONSE")) {
                    val usage = payload.getValue("usage").jsonObject
                    // Preserve total tokens while falsely marking every token estimated.
                    val changedUsage = JsonObject(usage + mapOf("estimated" to JsonPrimitive(true),
                        "reportedInputTokens" to JsonPrimitive(0), "reportedOutputTokens" to JsonPrimitive(0),
                        "estimatedInputTokens" to usage.getValue("inputTokens"),
                        "estimatedOutputTokens" to usage.getValue("outputTokens")))
                    record = JsonObject(record + ("payload" to JsonObject(payload + ("usage" to changedUsage))))
                }
                if (damage == "legacy" && "usage" in payload) {
                    val aggregate = JsonObject(payload.getValue("usage").jsonObject - BUILTIN_USAGE_SUBTOTAL_KEYS)
                    record = JsonObject(record + ("payload" to JsonObject(payload + ("usage" to aggregate))))
                }
                previous = checkpointHash(encode(sorted(record).jsonObject))
                val signed = JsonObject(record + ("sha256" to JsonPrimitive(previous)))
                totalBytes += encode(sorted(signed).jsonObject).size + 1
                signed
            }
            val expected = BuiltinJournalCommitment(records.size, totalBytes, previous)
            val changed = JsonObject(original + mapOf("records" to JsonArray(records), "commitment" to buildJsonObject {
                put("records", expected.records); put("bytes", expected.bytes); put("headSha256", expected.headSha256)
            }))
            if (damage == "legacy") {
                val legacy = JsonObject(changed + mapOf("schemaVersion" to JsonPrimitive(1),
                    "receipt" to JsonObject(changed.getValue("receipt").jsonObject - BUILTIN_USAGE_SUBTOTAL_KEYS)))
                assertTrue(verifyBuiltinInvocationArchive(encode(legacy), invocation.identity, expected).candidateEvidenceComplete)
            } else if (damage == "legacy-tools") {
                assertTrue(verifyBuiltinInvocationArchive(encode(changed), invocation.identity, expected).candidateEvidenceComplete)
            } else {
                assertFailsWith<BuiltinJournalException>(damage) { verifyBuiltinInvocationArchive(encode(changed), invocation.identity, expected) }
            }
        }
    }

    @Test fun `rehashed checkpoint segments cannot change tool format without a resume`() {
        val search = ModelToolCall("search1", "search_text", buildJsonObject {
            put("root", "project"); put("path", "source.c"); put("query", "candidate")
        })
        val invocation = invocation("checkpoint-format", declaredSecrets = emptyList(),
            firstCalls = listOf(write(), search), checkpointed = true)
        val document = capture(invocation)
        val original = root(document)
        assertTrue(document.verified.candidateEvidenceComplete)
        val records = original.getValue("records").jsonArray
        val firstCheckpoint = records.first { it.jsonObject["kind"] == JsonPrimitive("CHECKPOINT") }.jsonObject
        val state = firstCheckpoint.getValue("payload").jsonObject.getValue("resumeState").jsonObject
        assertEquals(JsonPrimitive(5), state["version"])
        assertTrue(state.getValue("context").jsonObject.getValue("tools").jsonArray.all {
            it.jsonObject["schemaVersion"] == JsonPrimitive(1)
        })
        fun stripContext(context: JsonObject) = JsonObject(context + mapOf(
            "messages" to JsonArray(context.getValue("messages").jsonArray.map { JsonObject(it.jsonObject - "toolResult") }),
            "tools" to JsonArray(context.getValue("tools").jsonArray.map { JsonObject(it.jsonObject - setOf("schemaVersion", "resultSchema")) })))
        fun sorted(value: JsonElement): JsonElement = when (value) {
            is JsonObject -> JsonObject(value.toSortedMap().mapValues { sorted(it.value) })
            is JsonArray -> JsonArray(value.map(::sorted))
            else -> value
        }
        for (damage in listOf("v5-downgrade", "legacy-upgrade-without-resume")) {
            var previous = "0".repeat(64)
            var totalBytes = 0L
            val rebuilt = records.map { item ->
                var record = JsonObject(item.jsonObject - "sha256" + ("previous" to JsonPrimitive(previous)))
                val payload = record.getValue("payload").jsonObject
                val kind = record.getValue("kind").jsonPrimitive.content
                val changed = when {
                    damage == "v5-downgrade" && kind == "MODEL_REQUEST" ->
                        JsonObject(payload + ("context" to stripContext(payload.getValue("context").jsonObject)))
                    damage == "v5-downgrade" && kind == "TOOL_RESULT" -> {
                        val opaque = JsonObject(payload - setOf("schemaVersion", "name"))
                        if (payload["callId"] == JsonPrimitive("search1"))
                            JsonObject(opaque + ("content" to JsonPrimitive("not structured JSON"))) else opaque
                    }
                    damage == "legacy-upgrade-without-resume" && kind == "CHECKPOINT" -> {
                        val current = payload.getValue("resumeState").jsonObject
                        val legacy = JsonObject(current + mapOf("version" to JsonPrimitive(4),
                            "context" to stripContext(current.getValue("context").jsonObject)))
                        JsonObject(payload + mapOf("resumeState" to legacy,
                            "stateSha256" to JsonPrimitive(checkpointStateHash(legacy, 8 * 1024 * 1024))))
                    }
                    else -> payload
                }
                record = JsonObject(record + ("payload" to changed))
                previous = checkpointHash(encode(sorted(record).jsonObject))
                val signed = JsonObject(record + ("sha256" to JsonPrimitive(previous)))
                totalBytes += encode(sorted(signed).jsonObject).size + 1
                signed
            }
            val expected = BuiltinJournalCommitment(rebuilt.size, totalBytes, previous)
            val changed = JsonObject(original + mapOf("records" to JsonArray(rebuilt), "commitment" to buildJsonObject {
                put("records", expected.records); put("bytes", expected.bytes); put("headSha256", expected.headSha256)
            }))
            assertFailsWith<BuiltinJournalException>(damage) {
                verifyBuiltinInvocationArchive(encode(changed), invocation.identity, expected)
            }
        }
    }

    @Test fun `linked legacy resume requires the original checkpoint state digest`() {
        val invocation = invocation("resume-state-digest", declaredSecrets = emptyList(), checkpointed = true)
        val document = capture(invocation)
        assertTrue(document.verified.candidateEvidenceComplete)
        val original = root(document)
        val records = original.getValue("records").jsonArray
        val initialCheckpoint = records.indexOfFirst { it.jsonObject["kind"] == JsonPrimitive("CHECKPOINT") }
        assertTrue(initialCheckpoint > 0)
        val state = records[initialCheckpoint].jsonObject.getValue("payload").jsonObject.getValue("resumeState").jsonObject
        assertEquals(JsonPrimitive(5), state["version"])

        // Project the initial v5 checkpoint into the genuine v4 pre-model encoding. No calls
        // have run yet, so its historical context has no tool observations or call strings.
        val context = state.getValue("context").jsonObject
        val legacyContext = JsonObject(context + ("tools" to JsonArray(context.getValue("tools").jsonArray.map {
            JsonObject(it.jsonObject - setOf("schemaVersion", "resultSchema"))
        })))
        val legacyContextHash = checkpointHash(boundedProviderJson(2 * 1024 * 1024) { out ->
            out.writeStartArray()
            legacyContext.getValue("messages").jsonArray.forEach { element ->
                val message = element.jsonObject
                assertTrue(message.getValue("toolCalls").jsonArray.isEmpty())
                assertEquals(JsonNull, message["toolCallId"])
                out.writeStartObject(); out.writeStringField("role", message.getValue("role").jsonPrimitive.content)
                out.writeStringField("content", message.getValue("content").jsonPrimitive.content)
                out.writeArrayFieldStart("calls"); out.writeEndArray(); out.writeEndObject()
            }
            legacyContext.getValue("tools").jsonArray.forEach { element ->
                val tool = element.jsonObject
                out.writeStartObject(); out.writeStringField("tool", tool.getValue("name").jsonPrimitive.content)
                out.writeStringField("description", tool.getValue("description").jsonPrimitive.content)
                out.writeFieldName("parameters"); out.writeProviderValue(tool.getValue("parameters")); out.writeEndObject()
            }
            out.writeEndArray()
        })
        val legacyState = JsonObject(state + mapOf("version" to JsonPrimitive(4),
            "context" to legacyContext, "contextSha256" to JsonPrimitive(legacyContextHash)))
        val digest = checkpointStateHash(legacyState, 8 * 1024 * 1024)
        fun sorted(value: JsonElement): JsonElement = when (value) {
            is JsonObject -> JsonObject(value.toSortedMap().mapValues { sorted(it.value) })
            is JsonArray -> JsonArray(value.map(::sorted))
            else -> value
        }
        for (damage in listOf("valid", "missing-state-digest", "mismatched-state-digest")) {
            var previous = "0".repeat(64)
            var totalBytes = 0L
            val rebuilt = mutableListOf<JsonObject>()
            fun append(kind: String, payload: JsonObject) {
                val record = buildJsonObject {
                    put("version", 1); put("sequence", rebuilt.size); put("previous", previous)
                    put("kind", kind); put("payload", payload)
                }
                previous = checkpointHash(encode(sorted(record).jsonObject))
                val signed = JsonObject(record + ("sha256" to JsonPrimitive(previous)))
                totalBytes += encode(sorted(signed).jsonObject).size + 1
                rebuilt += signed
            }
            records.forEachIndexed { index, item ->
                val record = item.jsonObject
                if (index == initialCheckpoint) {
                    append("CHECKPOINT", buildJsonObject {
                        put("resumeState", legacyState)
                        if (damage != "missing-state-digest")
                            put("stateSha256", if (damage == "mismatched-state-digest") "0".repeat(64) else digest)
                    })
                    // Link to the actual just-rehashed checkpoint, including its mutated payload.
                    // The outer journal commitment is correct in all three variants.
                    append("RESUME", buildJsonObject {
                        put("checkpointHeadSha256", previous); put("checkpointRecords", rebuilt.size)
                    })
                } else append(record.getValue("kind").jsonPrimitive.content, record.getValue("payload").jsonObject)
            }
            val expected = BuiltinJournalCommitment(rebuilt.size, totalBytes, previous)
            val changed = JsonObject(original + mapOf("records" to JsonArray(rebuilt), "commitment" to buildJsonObject {
                put("records", expected.records); put("bytes", expected.bytes); put("headSha256", expected.headSha256)
            }))
            // Verify the entire outer journal independently before testing the resume-state gate.
            val bound = BuiltinJournal.inspectRecords(JsonArray(rebuilt), invocation.identity.journal.let {
                BuiltinJournal.identity(it, invocation.identity.binding)
            }, expected, 8 * 1024 * 1024, 64L * 1024 * 1024, 10_000)
            assertTrue(bound.complete && !bound.indeterminate, damage)
            if (damage == "valid") {
                assertTrue(verifyBuiltinInvocationArchive(encode(changed), invocation.identity, expected).candidateEvidenceComplete)
            } else assertFailsWith<BuiltinJournalException>(damage) {
                verifyBuiltinInvocationArchive(encode(changed), invocation.identity, expected)
            }
        }
    }

    @Test fun `archive and journal caps plus duplicate or unknown JSON fields fail closed`() {
        val invocation = invocation()
        val document = capture(invocation)
        val limits = listOf(BuiltinInvocationArchiveLimits(maximumBytes = 1024), BuiltinInvocationArchiveLimits(maximumJournalBytes = 1024),
            BuiltinInvocationArchiveLimits(maximumRecordBytes = 512), BuiltinInvocationArchiveLimits(maximumRecords = 2))
        limits.forEach { bound -> assertFailsWith<BuiltinJournalException> {
            verifyBuiltinInvocationArchive(document.bytes, invocation.identity, commitment(invocation), bound)
        } }
        assertFailsWith<BuiltinJournalException> { BuiltinInvocationArchiveDocument.capture(invocation.identity, invocation.request, invocation.receipt,
            invocation.configuration, invocation.secrets, BuiltinInvocationArchiveLimits(maximumBytes = 1024)) }
        val duplicate = document.bytes.decodeToString().replaceFirst("{", "{\"schemaVersion\":1,")
        assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(duplicate.toByteArray(), invocation.identity, commitment(invocation)) }
        assertFailsWith<BuiltinJournalException> { verifyBuiltinInvocationArchive(encode(JsonObject(root(document) + ("extra" to JsonPrimitive(true)))),
            invocation.identity, commitment(invocation)) }
    }

    @Test fun `literal collisions archive provider arguments as markers and inadmissible secrets are refused`() {
        listOf("true", "false", "null", "12345678", "short-1", "prefix[REDACTED]", "********").forEach { refused ->
            assertFailsWith<IllegalArgumentException> {
                BuiltinCapturedRepairHarness(ModelProvider { _, _ -> error("unused") }, secrets = listOf(refused))
            }
            assertFailsWith<IllegalArgumentException> {
                BuiltinAgentHarness(ModelProvider { _, _ -> error("unused") }, { _, _ -> error("unused") }, secrets = listOf(refused))
            }
        }
        val ordinary = invocation("ordinary")
        listOf("true", "12345678").forEach { refused ->
            assertFailsWith<IllegalArgumentException> { capture(ordinary, listOf(refused)) }
        }
        val secret = "-91827364"
        val journalDirectory = Files.createDirectory(directory.resolve("typed-journal"))
        Files.setPosixFilePermissions(journalDirectory, PosixFilePermissions.fromString("rwx------"))
        val configuration = BuiltinJournalConfiguration(journalDirectory.resolve("journal.jsonl"),
            BuiltinJournalIdentity("fixture", "scripted-v1", "a".repeat(64), "b".repeat(64), "c".repeat(64)))
        val request = AgentExecutionRequest("seek evidence", listOf(AgentWorkspaceRoot("project", Path.of("/fixture/project"))),
            emptyList(), AgentAccessPolicy(emptyList()))
        val session = object : BuiltinToolSession {
            override val definitions = listOf(ModelToolDefinition("seek", "Seek a signed position", buildJsonObject {
                put("type", "object"); put("additionalProperties", false)
                putJsonObject("properties") { putJsonObject("position") { put("type", "integer") } }
                putJsonArray("required") { add("position") }
            }, resultSchema = buildJsonObject {
                put("type", "object"); put("additionalProperties", false)
                putJsonObject("properties") { putJsonObject("position") { put("type", "integer") } }
                putJsonArray("required") { add("position") }
            }))
            override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl) = true
            override fun execute(call: ModelToolCall, control: BuiltinExecutionControl) = BuiltinToolResult("""{"position":-9182736455}""")
            override fun changes(control: BuiltinExecutionControl) = emptyList<AgentFileChange>()
            override fun close() = Unit
        }
        var turns = 0
        val provider = ModelProvider { _, _ ->
            if (turns++ == 0) response(listOf(ModelToolCall("seek1", "seek", buildJsonObject { put("position", -9182736455L) })))
            else response()
        }
        val receipt = BuiltinAgentHarness(provider, { _, _ -> session }, secrets = listOf(secret), journalConfiguration = configuration)
            .executeReceipt(request) {}
        val identity = BuiltinInvocationArchiveIdentity("repair", "typed-1", "d".repeat(64), AgentExecutionRequestBinding.capture(request),
            configuration.identity)
        val document = BuiltinInvocationArchiveDocument.capture(identity, request, receipt, configuration, listOf(secret))
        assertTrue(document.verified.candidateEvidenceComplete)
        val serialized = document.bytes.decodeToString()
        assertFalse(serialized.contains("91827364"))
        val requested = Json.parseToJsonElement(serialized).jsonObject.getValue("records").jsonArray
            .single { it.jsonObject["kind"] == JsonPrimitive("TOOL_REQUEST") }.jsonObject.getValue("payload").jsonObject
        assertEquals(JsonPrimitive("[REDACTED]"), requested.getValue("arguments").jsonObject["position"])
        val result = root(document).getValue("records").jsonArray
            .single { it.jsonObject["kind"] == JsonPrimitive("TOOL_RESULT") }.jsonObject.getValue("payload").jsonObject
        assertEquals(JsonPrimitive("[REDACTED]"), Json.parseToJsonElement(result.getValue("content").jsonPrimitive.content).jsonObject["position"])
        val commitment = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).journal!!.commitment
        Files.delete(configuration.path)
        assertTrue(verifyBuiltinInvocationArchive(document.bytes, identity, commitment).candidateEvidenceComplete)
    }

    @Test fun `export refuses a committed prefix written under weaker redaction rules`() {
        val secret = "q\"uoted-token"
        // Two escaping layers: the previous matcher redacted only raw and one-layer spellings.
        val twoLayers = JsonPrimitive(JsonPrimitive(secret).toString()).toString().drop(1).dropLast(1)
        val invocation = invocation("weaker", declaredSecrets = emptyList(), echoedProviderState = "state $twoLayers")
        val before = Files.readAllBytes(invocation.configuration.path)
        assertTrue(before.decodeToString().lines().filter { it.isNotEmpty() }.any { line ->
            Json.parseToJsonElement(line).jsonObject.getValue("payload").jsonObject["text"]?.jsonPrimitive?.content?.contains(twoLayers) == true
        }, "fixture must persist the two-layer spelling under the weaker rules")
        assertFailsWith<BuiltinJournalException> { capture(invocation, listOf(secret)) }
        assertContentEquals(before, Files.readAllBytes(invocation.configuration.path))
        assertTrue(capture(invocation, emptyList()).verified.candidateEvidenceComplete)
    }

    @Test fun `archive-only identifiers and envelope fields carrying a declared secret are refused`() {
        val invocation = invocation()
        val taskSecret = "task-secret-91ab"
        val leaking = BuiltinInvocationArchiveIdentity("repair", taskSecret, invocation.identity.promptSha256,
            invocation.identity.binding, invocation.identity.journal)
        assertFailsWith<BuiltinJournalException> { capture(invocation, invocation.secrets + taskSecret, leaking) }
        // "journalComplete" is an archive receipt key only; fixed syntax is refused at admission, never rewritten.
        assertFalse(Files.readString(invocation.configuration.path).contains("journalComplete"))
        assertFailsWith<IllegalArgumentException> { capture(invocation, invocation.secrets + "journalComplete") }
        assertTrue(capture(invocation).verified.candidateEvidenceComplete)
    }

    @Test fun `export scans the raw committed journal bytes and the serialized archive bytes`() {
        val escaped = "ED]\\tTAIL"
        // Written without the secret declared: the record holds a real tab, its bytes spell the secret.
        val weaker = invocation("bytes-weaker", declaredSecrets = emptyList(), echoedProviderState = "[REDACTED]\tTAIL")
        val before = Files.readAllBytes(weaker.configuration.path)
        assertTrue(before.decodeToString().contains(escaped))
        assertFailsWith<BuiltinJournalException> { capture(weaker, listOf(escaped)) }
        assertContentEquals(before, Files.readAllBytes(weaker.configuration.path))
        val ordinary = invocation("bytes-ordinary")
        val journal = Files.readString(ordinary.configuration.path)
        val archive = capture(ordinary).bytes.decodeToString()
        // Records are newline-separated in the journal and comma-separated in the archive.
        val archiveOnly = "\"version\":1},{\"kind\""
        val journalOnly = "\"version\":1}\n{\"kind\""
        assertTrue(archive.contains(archiveOnly) && !journal.contains(archiveOnly))
        assertTrue(journal.contains(journalOnly) && !archive.contains(journalOnly))
        assertFailsWith<BuiltinJournalException> { capture(ordinary, ordinary.secrets + archiveOnly) }
        assertFailsWith<BuiltinJournalException> { capture(ordinary, ordinary.secrets + journalOnly) }
        assertTrue(capture(ordinary).verified.candidateEvidenceComplete)
    }

    @Test fun `redacted call ids and tool names keep distinct aliases and the archive verifies`() {
        for (scenario in listOf("equal", "different", "overlap")) {
            // "overlap": redacting the ID would yield "[REDACTED]-tail", which spells the extra secret. The alias
            // decision is match-only on the original, so the call still completes under an alias.
            val secrets = listOf("private-one", "private-two", "toolsecret-a", "toolsecret-b") +
                (if (scenario == "overlap") listOf("ED]-tail") else emptyList())
            val firstId = if (scenario == "overlap") "private-one-tail" else "private-one"
            val journalDirectory = Files.createDirectory(directory.resolve("alias-$scenario"))
            Files.setPosixFilePermissions(journalDirectory, PosixFilePermissions.fromString("rwx------"))
            val configuration = BuiltinJournalConfiguration(journalDirectory.resolve("journal.jsonl"),
                BuiltinJournalIdentity("fixture", "scripted-v1", "a".repeat(64), "b".repeat(64), "c".repeat(64)))
            val request = AgentExecutionRequest("note evidence", listOf(AgentWorkspaceRoot("project", Path.of("/fixture/project"))),
                emptyList(), AgentAccessPolicy(emptyList()))
            fun tool(name: String) = ModelToolDefinition(name, "Record a note", buildJsonObject {
                put("type", "object"); put("additionalProperties", false)
                putJsonObject("properties") { putJsonObject("text") { put("type", "string") } }
                putJsonArray("required") { add("text") }
            })
            val session = object : BuiltinToolSession {
                override val definitions = listOf(tool("toolsecret-a"), tool("toolsecret-b"))
                override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl) = true
                override fun execute(call: ModelToolCall, control: BuiltinExecutionControl) = BuiltinToolResult("noted")
                override fun changes(control: BuiltinExecutionControl) = emptyList<AgentFileChange>()
                override fun close() = Unit
            }
            val second = if (scenario != "different") ModelToolCall("private-two", "toolsecret-a", buildJsonObject { put("text", "same") })
                else ModelToolCall("private-two", "toolsecret-b", buildJsonObject { put("text", "other") })
            var turns = 0
            val provider = ModelProvider { _, _ ->
                if (turns++ == 0) response(listOf(ModelToolCall(firstId, "toolsecret-a", buildJsonObject { put("text", "same") }), second))
                else response()
            }
            val receipt = BuiltinAgentHarness(provider, { _, _ -> session }, secrets = secrets, journalConfiguration = configuration)
                .executeReceipt(request) {}
            assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).stop, scenario)
            val identity = BuiltinInvocationArchiveIdentity("repair", "alias-$scenario", "d".repeat(64),
                AgentExecutionRequestBinding.capture(request), configuration.identity)
            val document = BuiltinInvocationArchiveDocument.capture(identity, request, receipt, configuration, secrets)
            assertTrue(document.verified.candidateEvidenceComplete, scenario)
            val serialized = document.bytes.decodeToString()
            secrets.forEach { assertFalse(serialized.contains(it), scenario) }
            val records = Json.parseToJsonElement(serialized).jsonObject.getValue("records").jsonArray.map { it.jsonObject }
            val requests = records.filter { it["kind"] == JsonPrimitive("TOOL_REQUEST") }.map { it.getValue("payload").jsonObject }
            assertEquals(listOf("[REDACTED-call-1]", "[REDACTED-call-2]"), requests.map { it.getValue("id").jsonPrimitive.content }, scenario)
            assertEquals(if (scenario == "different") listOf("[REDACTED-tool-1]", "[REDACTED-tool-2]") else listOf("[REDACTED-tool-1]", "[REDACTED-tool-1]"),
                requests.map { it.getValue("name").jsonPrimitive.content }, scenario)
            assertEquals(listOf("[REDACTED-call-1]", "[REDACTED-call-2]"), records.filter { it["kind"] == JsonPrimitive("TOOL_RESULT") }
                .map { it.getValue("payload").jsonObject.getValue("callId").jsonPrimitive.content }, scenario)
            val commitment = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).journal!!.commitment
            Files.delete(configuration.path)
            assertTrue(verifyBuiltinInvocationArchive(document.bytes, identity, commitment).candidateEvidenceComplete, scenario)
        }
    }

    @Test fun `real journals and archives use only registered fixed vocabulary`() {
        for (ending in listOf("done", "refused", "failed")) {
            val document = capture(invocation("vocabulary-$ending", ending))
            assertBuiltinFixedVocabulary(root(document))
        }
    }
}

/**
 * Drift guard for [BuiltinTranscriptSchema] over real output from built-in tools: every schema-owned
 * key (built-in tool parameter schemas included) must be registered, every string at a key with fixed
 * values must be one of them, every fixed number or boolean must be registered, and every other
 * numeric key must be registered as variable. Tool arguments and hash-keyed counts are content.
 */
internal fun assertBuiltinFixedVocabulary(value: JsonElement) {
    fun walk(element: JsonElement, key: String?) {
        when (element) {
            is JsonObject -> element.forEach { (child, nested) ->
                assertTrue(child in BuiltinTranscriptSchema.keys, "unregistered schema key: $child")
                if (child !in setOf("arguments", "repeated")) walk(nested, child)
            }
            is JsonArray -> element.forEach { walk(it, key) }
            is JsonPrimitive -> if (key != null && element !is JsonNull) {
                val fixed = BuiltinTranscriptSchema.literals[key]
                when {
                    element.isString -> BuiltinTranscriptSchema.values[key]?.let {
                        assertTrue(element.content in it, "unregistered fixed value for $key: ${element.content}")
                    }
                    element.booleanOrNull != null -> fixed?.let { assertTrue(element.toString() in it, "unregistered literal for $key: $element") }
                    fixed != null -> assertTrue(element.toString() in fixed, "unregistered literal for $key: $element")
                    else -> assertTrue(key in BuiltinTranscriptSchema.variableNumbers, "unclassified numeric key: $key")
                }
            }
        }
    }
    walk(value, null)
}
