package decompengine.builtin

import decompengine.agent.*
import decompengine.builtin.provider.*
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.APPEND
import java.nio.file.attribute.PosixFilePermissions
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.*

class BuiltinCheckpointTest {
    @TempDir lateinit var directory: Path
    private val sourcePath = AgentWorkspacePath("project", "source.c")
    private val acceptedRevision = "c".repeat(64)
    private fun request(limits: AgentExecutionLimits = AgentExecutionLimits(), context: List<AgentContextInput> = emptyList()) = AgentExecutionRequest("repair source",
        listOf(AgentWorkspaceRoot("project", directory.resolve("stage"))), context,
        AgentAccessPolicy(listOf(AgentPathRule(sourcePath, setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE)))), limits)
    private fun snapshot(text: String) = BuiltinWorkspaceSnapshot.capture(mapOf(sourcePath to text.toByteArray()))
    private fun fixture(name: String = "fixture", decide: (Int, Int) -> BuiltinCheckpointAction = { _, calls ->
        if (calls == 1) BuiltinCheckpointAction.SUSPEND else BuiltinCheckpointAction.CONTINUE
    }): Fixture {
        Files.createDirectories(directory.resolve("stage"))
        val journalDirectory = Files.createDirectory(directory.resolve("$name-journal"))
        val checkpointDirectory = Files.createDirectory(directory.resolve("$name-checkpoints"))
        listOf(journalDirectory, checkpointDirectory).forEach { Files.setPosixFilePermissions(it, PosixFilePermissions.fromString("rwx------")) }
        val source = directory.resolve("stage/source.c")
        Files.writeString(source, "old")
        return Fixture(source, BuiltinJournalConfiguration(journalDirectory.resolve("journal.jsonl"),
            BuiltinJournalIdentity(BUILTIN_TEST_PROVIDER_IDENTITY.provider, BUILTIN_TEST_PROVIDER_IDENTITY.model,
                snapshot("old").sha256, "b".repeat(64), acceptedRevision)),
            BuiltinCheckpointConfiguration(checkpointDirectory, decide))
    }
    private data class Fixture(val source: Path, val journal: BuiltinJournalConfiguration, val checkpoint: BuiltinCheckpointConfiguration)
    private fun answer(calls: List<ModelToolCall> = emptyList()) = ModelResponse("", calls,
        if (calls.isEmpty()) ModelFinishReason.STOP else ModelFinishReason.TOOL_CALLS, ModelUsage(100, 10, false), 1)
    private fun edit(id: String = "call1", text: String = "candidate") = ModelToolCall(id, "edit", buildJsonObject { put("text", text) })
    private fun harness(fixture: Fixture, provider: ModelProvider, session: Session = Session(fixture.source),
        limits: BuiltinLoopLimits = BuiltinLoopLimits(), secrets: List<String> = emptyList(),
        providerIdentity: ModelProviderIdentity? = BUILTIN_TEST_PROVIDER_IDENTITY) =
        BuiltinAgentHarness(providerIdentity?.let(provider::withBuiltinTestIdentity) ?: provider,
            { _, _ -> session }, limits, secrets, fixture.journal, fixture.checkpoint)
    private fun suspended(fixture: Fixture, request: AgentExecutionRequest = request(), limits: BuiltinLoopLimits = BuiltinLoopLimits(),
        inputTokens: Long = 100, estimated: Boolean = false): BuiltinCheckpointReference {
        val receipt = harness(fixture, ModelProvider { _, _ -> ModelResponse("", listOf(edit()), ModelFinishReason.TOOL_CALLS,
            ModelUsage(inputTokens, 10, estimated), 1) }, limits = limits).executeReceipt(request) {}
        val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence)
        assertEquals(BuiltinStop.SUSPENDED, evidence.stop)
        assertEquals(AgentStopReason.CANCELLED, receipt.requireResult().stopReason)
        assertFalse(evidence.journal!!.complete)
        assertFalse(evidence.journal.indeterminate)
        assertNotNull(receipt.requireResult().session?.resumeReference)
        return assertNotNull(evidence.checkpoint)
    }

    @Test fun `fresh invocation resumes completed tool history from verified staged bytes without repeating the edit`() {
        val fixture = fixture()
        val reference = suspended(fixture, estimated = true)
        assertEquals("candidate", Files.readString(fixture.source))
        val reopened = Session(fixture.source)
        var calls = 0
        val receipt = harness(fixture, ModelProvider { model, _ ->
            calls++
            assertEquals(ModelRole.TOOL, model.messages.last().role)
            assertEquals("call1", model.messages.last().toolCallId)
            assertEquals(ModelToolResultIdentity("edit", 1), model.messages.last().toolResult)
            assertEquals("edited", model.messages.last().content)
            answer()
        }, reopened).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(1, calls); assertEquals(0, reopened.executions); assertTrue(reopened.closed)
        val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence)
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, evidence.stop)
        assertEquals(2, evidence.modelCalls); assertEquals(1, evidence.toolCalls)
        assertEquals(200, evidence.inputTokens); assertEquals(20, evidence.outputTokens)
        assertEquals(ModelUsage(200, 20, true, 100, 10), evidence.reconciledUsage)
        assertTrue(evidence.journal!!.complete); assertFalse(evidence.journal.indeterminate)
        val inspection = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(request()), evidence.journal.commitment)
        assertEquals(1, inspection.records.count { it["kind"] == JsonPrimitive("RESUME") })
        assertEquals(1, inspection.records.count { it["kind"] == JsonPrimitive("TOOL_REQUEST") })
        val checkpoints = inspection.records.filter { it["kind"] == JsonPrimitive("CHECKPOINT") }
        val usage = checkpoints.last().getValue("payload").jsonObject.getValue("resumeState").jsonObject.getValue("usage").jsonObject
        assertEquals(ModelUsage(100, 10, true), readModelUsage(usage))
    }

    // Independent encoder of the v3/v4 context preimage, matching the released
    // unversioned format (including the nested canonical call string).
    private fun legacyContext(context: JsonObject) = buildJsonObject {
        put("messages", JsonArray(context.getValue("messages").jsonArray.map { JsonObject(it.jsonObject - "toolResult") }))
        put("tools", JsonArray(context.getValue("tools").jsonArray.map { JsonObject(it.jsonObject - setOf("schemaVersion", "resultSchema")) }))
    }

    private fun legacyContextHash(context: JsonObject) = checkpointHash(boundedProviderJson(2 * 1024 * 1024) { out ->
        out.writeStartArray()
        context.getValue("messages").jsonArray.forEach { element ->
            val message = element.jsonObject
            out.writeStartObject()
            out.writeStringField("role", message.getValue("role").jsonPrimitive.content)
            out.writeStringField("content", message.getValue("content").jsonPrimitive.content)
            message.getValue("toolCallId").jsonPrimitive.contentOrNull?.let { out.writeStringField("callId", it) }
            out.writeArrayFieldStart("calls")
            message.getValue("toolCalls").jsonArray.forEach { proposal ->
                val call = proposal.jsonObject
                out.writeString(boundedProviderJson(2 * 1024 * 1024) { nested ->
                    nested.writeStartObject(); nested.writeStringField("name", call.getValue("name").jsonPrimitive.content)
                    nested.writeFieldName("arguments"); nested.writeProviderValue(call.getValue("arguments")); nested.writeEndObject()
                }.decodeToString())
                out.writeString(call.getValue("id").jsonPrimitive.content)
            }
            out.writeEndArray(); out.writeEndObject()
        }
        context.getValue("tools").jsonArray.forEach { element ->
            val tool = element.jsonObject
            out.writeStartObject(); out.writeStringField("tool", tool.getValue("name").jsonPrimitive.content)
            out.writeStringField("description", tool.getValue("description").jsonPrimitive.content)
            out.writeFieldName("parameters"); out.writeProviderValue(tool.getValue("parameters")); out.writeEndObject()
        }
        out.writeEndArray()
    })

    @Test fun `legacy v3 and v4 checkpoints migrate committed mixed usage and tool identities without replay`() {
        val initialClock = Clock.fixed(Instant.parse("2026-09-05T00:00:00Z"), ZoneOffset.UTC)
        val originalFixture = fixture("mixed") { _, calls ->
            if (calls == 2) BuiltinCheckpointAction.SUSPEND else BuiltinCheckpointAction.CONTINUE
        }
        val fixture = originalFixture.copy(checkpoint = BuiltinCheckpointConfiguration(originalFixture.checkpoint.directory,
            originalFixture.checkpoint.decide, initialClock))
        val req = request(AgentExecutionLimits(maxInputTokens = 50_000, wallClockTimeout = Duration.ofSeconds(120)))
        var turns = 0
        val original = harness(fixture, ModelProvider { _, _ ->
            val index = ++turns
            ModelResponse("", listOf(edit("call$index", "candidate-$index")), ModelFinishReason.TOOL_CALLS,
                ModelUsage(100, 10, index == 2), 1)
        }, Session(fixture.source, seek = true)).executeReceipt(req) {}
        val originalEvidence = assertIs<BuiltinLoopEvidence>(original.providerEvidence)
        assertEquals(BuiltinStop.SUSPENDED, originalEvidence.stop)
        val records = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(req),
            originalEvidence.journal!!.commitment).records
        val contextHashes = records.filter { it["kind"] == JsonPrimitive("MODEL_REQUEST") }.associate {
            val payload = it.getValue("payload").jsonObject
            payload.getValue("contextSha256") to JsonPrimitive(legacyContextHash(legacyContext(payload.getValue("context").jsonObject)))
        }
        fun legacyFixture(name: String, version: Int, damage: String? = null): Pair<Fixture, BuiltinCheckpointReference> {
            val path = Files.createDirectory(directory.resolve(name))
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
            val legacy = fixture.copy(journal = BuiltinJournalConfiguration(path.resolve("journal.jsonl"), fixture.journal.identity),
                checkpoint = BuiltinCheckpointConfiguration(fixture.checkpoint.directory, { _, _ -> BuiltinCheckpointAction.CONTINUE },
                    Clock.offset(initialClock, Duration.ofSeconds(15))))
            fun oldTrace(entry: JsonObject) = JsonObject(entry + ("evidenceSha256" to
                (contextHashes[entry["evidenceSha256"]] ?: entry.getValue("evidenceSha256"))))
            val commitment = BuiltinJournal.open(legacy.journal, req, emptyList()).use { journal ->
                records.drop(1).forEachIndexed { index, record ->
                    val kind = BuiltinJournalKind.valueOf(record.getValue("kind").jsonPrimitive.content)
                    var payload = record.getValue("payload").jsonObject
                    when (kind) {
                        BuiltinJournalKind.MODEL_REQUEST -> {
                            val context = legacyContext(payload.getValue("context").jsonObject)
                            payload = JsonObject(payload + mapOf("context" to context, "contextSha256" to JsonPrimitive(legacyContextHash(context))))
                        }
                        BuiltinJournalKind.STATE -> {
                            contextHashes[payload["evidenceSha256"]]?.let { payload = JsonObject(payload + ("evidenceSha256" to it)) }
                        }
                        BuiltinJournalKind.MODEL_RESPONSE -> if (version == 3)
                            payload = JsonObject(payload + ("usage" to JsonObject(payload.getValue("usage").jsonObject - BUILTIN_USAGE_SUBTOTAL_KEYS)))
                        BuiltinJournalKind.TOOL_RESULT -> payload = JsonObject(payload - setOf("name", "schemaVersion"))
                        BuiltinJournalKind.CHECKPOINT -> {
                            val state = payload.getValue("resumeState").jsonObject
                            val last = index == records.size - 2
                            var usage = state.getValue("usage").jsonObject
                            if (version == 3) usage = JsonObject(usage - BUILTIN_USAGE_SUBTOTAL_KEYS)
                            if (damage == "usage" && last) usage = JsonObject(usage + ("inputTokens" to JsonPrimitive(201)))
                            var context = legacyContext(state.getValue("context").jsonObject)
                            if (damage == "definition" && last) context = JsonObject(context + ("tools" to JsonArray(
                                context.getValue("tools").jsonArray.map { tool ->
                                    JsonObject(tool.jsonObject + ("description" to JsonPrimitive("different contract")))
                                })))
                            val hash = if (damage == "digest" && last) "f".repeat(64) else legacyContextHash(context)
                            val oldState = JsonObject(state + mapOf("version" to JsonPrimitive(version), "usage" to usage,
                                "context" to context, "contextSha256" to JsonPrimitive(hash),
                                "records" to JsonArray(state.getValue("records").jsonArray.map { oldTrace(it.jsonObject) })))
                            payload = JsonObject(payload + mapOf("resumeState" to oldState,
                                "stateSha256" to JsonPrimitive(checkpointStateHash(oldState, legacy.journal.maximumRecordBytes))))
                        }
                        else -> Unit
                    }
                    journal.append(kind, payload)
                }
                journal.evidence.commitment
            }
            return legacy to BuiltinCheckpointStore(legacy.checkpoint, legacy.journal, req).publish(commitment)
        }
        for ((damage, version) in listOf("usage" to 3, "digest" to 4, "definition" to 4)) {
            val (bad, reference) = legacyFixture("bad-$damage", version, damage)
            val badPrefix = Files.readAllBytes(bad.journal.path)
            val refused = harness(bad, ModelProvider { _, _ -> error("invalid legacy checkpoint must not reach provider") },
                Session(bad.source, seek = true)).resumeReceipt(req, reference, acceptedRevision) {}
            val failure = assertIs<AgentExecutionOutcome.Failed>(refused.outcome)
            if (damage == "usage") assertEquals(AgentFailureKind.PROTOCOL, failure.failure.kind)
            assertContentEquals(badPrefix, Files.readAllBytes(bad.journal.path))
        }

        for (version in 3..4) {
            val (legacy, reference) = legacyFixture("valid-v$version", version)
            val prefix = Files.readAllBytes(legacy.journal.path)
            val reopened = Session(legacy.source, seek = true)
            var resumedTurns = 0
            val resumed = harness(legacy, ModelProvider { model, _ ->
                val results = model.messages.filter { it.role == ModelRole.TOOL }
                assertTrue(model.limits.overallTimeout <= Duration.ofSeconds(105))
                if (resumedTurns++ == 0) {
                    assertEquals(49_800L, model.inputTokenAllowance)
                    assertEquals(listOf("call1", "call2"), results.map { it.toolCallId })
                    assertEquals(List(2) { ModelToolResultIdentity("edit", 1) }, results.map { it.toolResult })
                    answer(listOf(ModelToolCall("call3", "seek", buildJsonObject { put("position", 1) })))
                } else {
                    assertEquals(listOf("call1", "call2", "call3"), results.map { it.toolCallId })
                    assertEquals(ModelToolResultIdentity("seek", 1), results.last().toolResult)
                    answer()
                }
            }, reopened).resumeReceipt(req, reference, acceptedRevision) {}
            val evidence = assertIs<BuiltinLoopEvidence>(resumed.providerEvidence)
            assertEquals(BuiltinStop.VALIDATION_REQUIRED, evidence.stop)
            assertEquals(ModelUsage(400, 40, true, 100, 10), evidence.reconciledUsage)
            assertEquals(3, evidence.toolCalls)
            assertEquals(1, reopened.executions) // Only the new read-only seek, never either edit.
            assertEquals("candidate-2", Files.readString(legacy.source))
            assertContentEquals(prefix, Files.readAllBytes(legacy.journal.path).copyOf(prefix.size))
            val inspection = BuiltinJournal.inspect(legacy.journal, AgentExecutionRequestBinding.capture(req), evidence.journal!!.commitment)
            val checkpoints = inspection.records.filter { it["kind"] == JsonPrimitive("CHECKPOINT") }
                .map { it.getValue("payload").jsonObject.getValue("resumeState").jsonObject }
            assertEquals(JsonPrimitive(version), checkpoints[checkpoints.lastIndex - 1]["version"])
            val migrated = checkpoints.last()
            assertEquals(JsonPrimitive(5), migrated["version"])
            assertEquals(listOf("call1", "call2", "call3"), migrated.getValue("usedCallIds").jsonArray.map { it.jsonPrimitive.content })
            assertTrue(migrated.getValue("deadlineEpochMillis").jsonPrimitive.long <= checkpoints[checkpoints.lastIndex - 1].getValue("deadlineEpochMillis").jsonPrimitive.long)
            assertEquals(ModelUsage(300, 30, true, 100, 10), readModelUsage(migrated.getValue("usage").jsonObject))
            val identity = BuiltinInvocationArchiveIdentity("repair", "attempt-legacy", "d".repeat(64),
                AgentExecutionRequestBinding.capture(req), legacy.journal.identity)
            val archive = BuiltinInvocationArchiveDocument.capture(identity, req, resumed, legacy.journal, emptyList())
            assertTrue(verifyBuiltinInvocationArchive(archive.bytes, identity, evidence.journal.commitment).candidateEvidenceComplete)
            assertEquals(ModelUsage(400, 40, true, 100, 10),
                readModelUsage(Json.parseToJsonElement(archive.bytes.decodeToString()).jsonObject.getValue("receipt").jsonObject))
        }
    }

    @Test fun `checkpoint context entries retain bounded descriptions across resume`() {
        val fixture = fixture("descriptions")
        val req = request(context = listOf(AgentContextInput("opaque", "candidate evidence", description = "Interpret as a source excerpt")))
        val reference = suspended(fixture, req)
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(req, reference, acceptedRevision) {}
        assertEquals("Interpret as a source excerpt", assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).contextEntries.single().description)
        val evidence = assertIs<BuiltinLoopEvidence>(resumed.providerEvidence)
        val checkpointRecord = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(req), evidence.journal!!.commitment)
            .records.first { it["kind"] == JsonPrimitive("CHECKPOINT") }
        val state = checkpointRecord.getValue("payload").jsonObject.getValue("resumeState").jsonObject
        assertEquals(JsonPrimitive(BUILTIN_CHECKPOINT_STATE_VERSION), state.getValue("version"))
        assertEquals(JsonPrimitive(BUILTIN_TEST_PROVIDER_IDENTITY.provider), state.getValue("provider"))
        assertEquals(JsonPrimitive(BUILTIN_TEST_PROVIDER_IDENTITY.model), state.getValue("model"))
        assertEquals(JsonPrimitive(fixture.journal.identity.stageSha256), state.getValue("stageSha256"))
        assertEquals(JsonPrimitive(acceptedRevision), state.getValue("acceptedRevisionSha256"))
    }

    @Test fun `consumed checkpoint cannot launch a second continuation`() {
        val fixture = fixture()
        val reference = suspended(fixture)
        var calls = 0
        val resumed = harness(fixture, ModelProvider { _, _ -> calls++; answer() })
        resumed.resumeReceipt(request(), reference, acceptedRevision) {}.requireResult()
        val rejected = resumed.resumeReceipt(request(), reference, acceptedRevision) {}
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome)
        assertEquals(1, calls)
    }

    @Test fun `reopened source tool schemas request limits identity and accepted revision must match the checkpoint`() {
        for (change in listOf("source", "schemas", "request", "limits", "provider", "model", "stage", "accepted-revision", "missing-provider")) {
            val fixture = fixture(change)
            val reference = suspended(fixture)
            if (change == "source") Files.writeString(fixture.source, "tampered")
            var calls = 0
            val limits = if (change == "limits") BuiltinLoopLimits(maxIdenticalActions = 2) else BuiltinLoopLimits()
            val session = Session(fixture.source, description = if (change == "schemas") "different schema identity" else "edit fixture")
            val requested = if (change == "request") request(AgentExecutionLimits(maxTurns = 2)) else request()
            val requestedProviderIdentity = if (change == "provider") ModelProviderIdentity("other-fixture", "scripted-v1")
                else if (change == "model") ModelProviderIdentity("fixture", "other-model")
                else if (change == "missing-provider") null else BUILTIN_TEST_PROVIDER_IDENTITY
            val requestedFixture = if (change == "stage") fixture.copy(journal = BuiltinJournalConfiguration(fixture.journal.path,
                BuiltinJournalIdentity(fixture.journal.identity.provider, fixture.journal.identity.model,
                    fixture.journal.identity.sourceSha256, "e".repeat(64), fixture.journal.identity.acceptedRevisionSha256),
                fixture.journal.maximumBytes, fixture.journal.maximumRecordBytes, fixture.journal.maximumRecords)) else fixture
            val expectedAccepted = if (change == "accepted-revision") "f".repeat(64) else acceptedRevision
            val beforeJournal = Files.readAllBytes(fixture.journal.path)
            val rejected = harness(requestedFixture, ModelProvider { _, _ -> calls++; answer() }, session, limits,
                providerIdentity = requestedProviderIdentity).resumeReceipt(requested, reference, expectedAccepted) {}
            assertIs<AgentExecutionOutcome.Failed>(rejected.outcome)
            assertEquals(0, calls); assertEquals(0, session.executions)
            assertContentEquals(beforeJournal, Files.readAllBytes(fixture.journal.path), "rejected identity must not modify journal: $change")
            // A failed precondition is not an execution and must not consume the valid checkpoint.
            if (change == "source") Files.writeString(fixture.source, "candidate")
            val corrected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
            assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(corrected.providerEvidence).stop)
            assertEquals(1, calls)
        }
        val freshFixture = fixture("missing-fresh-provider")
        var freshCalls = 0
        val anonymous = harness(freshFixture, ModelProvider { _, _ -> freshCalls++; answer() }, providerIdentity = null)
            .executeReceipt(request()) {}
        assertIs<AgentExecutionOutcome.Failed>(anonymous.outcome)
        assertEquals(0, freshCalls)
        assertFalse(Files.exists(freshFixture.journal.path))
        assertTrue(Files.list(freshFixture.checkpoint.directory).use { !it.findAny().isPresent })
    }

    @Test fun `resume preserves turn tool token repetition and call-id budgets`() {
        for (budget in listOf("turns", "tools", "tokens", "repetition", "call-id")) {
            val fixture = fixture(budget)
            val requestLimits = when (budget) {
                "turns" -> AgentExecutionLimits(maxTurns = 1)
                "tools" -> AgentExecutionLimits(maxToolCalls = 1)
                "tokens" -> AgentExecutionLimits(maxInputTokens = 1700)
                else -> AgentExecutionLimits()
            }
            val req = request(requestLimits)
            val loopLimits = if (budget == "repetition") BuiltinLoopLimits(maxIdenticalActions = 1) else BuiltinLoopLimits()
            val reference = suspended(fixture, req, loopLimits, if (budget == "tokens") 1600 else 100)
            var calls = 0
            val session = Session(fixture.source)
            val receipt = harness(fixture, ModelProvider { _, _ -> calls++; answer(listOf(edit(if (budget == "call-id") "call1" else "call2"))) },
                session, loopLimits).resumeReceipt(req, reference, acceptedRevision) {}
            val stop = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).stop
            assertEquals(if (budget == "call-id") BuiltinStop.INVALID_ACTION else BuiltinStop.EXHAUSTED, stop, budget)
            assertEquals(0, session.executions, budget)
            if (budget == "turns" || budget == "tokens") assertEquals(0, calls, budget)
        }
    }

    @Test fun `a checkpoint changed by redaction publishes no resume reference and the run continues`() {
        for ((name, secret, call) in listOf(Triple("text", "private-secret", edit(text = "private-secret")),
            Triple("alias", "private-one", edit(id = "private-one")))) {
            val fixture = fixture(name)
            var turn = 0
            val receipt = harness(fixture, ModelProvider { _, _ -> if (turn++ == 0) answer(listOf(call)) else answer() },
                secrets = listOf(secret)).executeReceipt(request()) {}
            val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence)
            // The suspend point after the tool call is skipped: the run continues to its own outcome.
            assertEquals(BuiltinStop.VALIDATION_REQUIRED, evidence.stop, name)
            assertEquals(2, evidence.modelCalls, name)
            assertNull(evidence.checkpoint, name); assertNull(receipt.requireResult().session, name)
            val checkpoints = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(request()), evidence.journal!!.commitment)
                .records.filter { it["kind"] == JsonPrimitive("CHECKPOINT") }.map { it.getValue("payload").jsonObject }
            assertEquals(listOf(null, JsonPrimitive(false)), checkpoints.map { it["resumable"] }, name)
            assertFalse(Files.readString(fixture.journal.path).contains(secret), name)
            if (name == "alias") assertTrue(Files.readString(fixture.journal.path).contains("[REDACTED-call-1]"))
        }
    }

    private fun commitment(fixture: Fixture, reference: BuiltinCheckpointReference) =
        BuiltinJournalCommitment(reference.records, Files.size(fixture.journal.path), reference.headSha256)

    @Test fun `inadmissible secrets are refused before a checkpoint can be resumed`() {
        val fixture = fixture()
        val reference = suspended(fixture)
        val before = Files.readAllBytes(fixture.journal.path)
        listOf("true", "false", "null", "12345678", "short-1", "prefix[REDACTED]", "********").forEach { refused ->
            assertFailsWith<IllegalArgumentException> { harness(fixture, ModelProvider { _, _ -> error("unused") }, secrets = listOf(refused)) }
            assertFailsWith<IllegalArgumentException> {
                BuiltinJournal.reopenCheckpoint(fixture.journal, request(), commitment(fixture, reference), listOf(refused))
            }
        }
        assertContentEquals(before, Files.readAllBytes(fixture.journal.path))
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }, secrets = listOf("private-secret"))
            .resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
    }

    @Test fun `typed tool argument collisions persist as markers in a checkpoint never offered for resume`() {
        val fixture = fixture("typed")
        val secret = "-91827364"
        val seek = ModelToolCall("seek1", "seek", buildJsonObject { put("position", -9182736455L) })
        var turn = 0
        val receipt = harness(fixture, ModelProvider { _, _ -> if (turn++ == 0) answer(listOf(seek)) else answer() },
            Session(fixture.source, seek = true), secrets = listOf(secret)).executeReceipt(request()) {}
        val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence)
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, evidence.stop); assertNull(evidence.checkpoint)
        assertFalse(Files.readString(fixture.journal.path).contains("91827364"))
        val checkpoint = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(request()), evidence.journal!!.commitment)
            .records.last { it["kind"] == JsonPrimitive("CHECKPOINT") }.getValue("payload").jsonObject
        assertEquals(JsonPrimitive(false), checkpoint["resumable"])
        val arguments = checkpoint.getValue("resumeState").jsonObject.getValue("context").jsonObject.getValue("messages").jsonArray
            .flatMap { it.jsonObject.getValue("toolCalls").jsonArray }.single().jsonObject.getValue("arguments").jsonObject
        assertEquals(JsonPrimitive("[REDACTED]"), arguments["position"])
    }

    @Test fun `fixed-syntax secrets are refused before resume and spanning syntax fails closed leaving the checkpoint resumable`() {
        val fixture = fixture("schema")
        val reference = suspended(fixture)
        val before = Files.readAllBytes(fixture.journal.path)
        for (secret in listOf("inputTokens", "CHECKPOINT", "\"kind\":\"TERMINAL\"", "\"schemaVersion\":1")) {
            assertFailsWith<IllegalArgumentException> { harness(fixture, ModelProvider { _, _ -> error("unused") }, secrets = listOf(secret)) }
            assertFailsWith<IllegalArgumentException> {
                BuiltinJournal.reopenCheckpoint(fixture.journal, request(), commitment(fixture, reference), listOf(secret))
            }
        }
        // Syntax spanning two fields is not enumerated at admission; the byte scan refuses the prefix instead.
        val spanning = "\"STATE\",\"payload\":{"
        var calls = 0
        val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }, secrets = listOf(spanning))
            .resumeReceipt(request(), reference, acceptedRevision) {}
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
        assertContentEquals(before, Files.readAllBytes(fixture.journal.path))
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
        // A fresh invocation under the spanning secret fails closed without a rewritten or verbatim record.
        val fresh = fixture("schema-fresh")
        val failed = harness(fresh, ModelProvider { _, _ -> answer(listOf(edit())) }, secrets = listOf(spanning)).executeReceipt(request()) {}
        assertIs<AgentExecutionOutcome.Failed>(failed.outcome)
        val written = Files.readString(fresh.journal.path)
        assertFalse(written.contains(spanning)); assertFalse(written.contains("[REDACTED]"))
        val committed = assertIs<BuiltinLoopEvidence>(failed.providerEvidence).journal!!.commitment
        BuiltinJournal.inspect(fresh.journal, AgentExecutionRequestBinding.capture(request()), committed)
    }

    @Test fun `continuation scans the exact committed bytes of the prefix`() {
        val fixture = fixture("bytes")
        val escaped = "ED]\\tTAIL"
        // The record tree holds a real tab; only its serialized bytes spell the secret.
        val reference = assertNotNull(assertIs<BuiltinLoopEvidence>(harness(fixture,
            ModelProvider { _, _ -> answer(listOf(edit(text = "candidate [REDACTED]\tTAIL"))) }).executeReceipt(request()) {}.providerEvidence).checkpoint)
        val before = Files.readAllBytes(fixture.journal.path)
        assertTrue(before.decodeToString().contains(escaped))
        var calls = 0
        val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }, secrets = listOf(escaped))
            .resumeReceipt(request(), reference, acceptedRevision) {}
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
        assertContentEquals(before, Files.readAllBytes(fixture.journal.path))
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
    }

    @Test fun `continuation refuses a committed prefix written under weaker redaction rules`() {
        val fixture = fixture("weaker")
        val secret = "q\"uoted-token"
        // The previous matcher redacted raw and one-layer spellings only, so this prefix is what it would have kept.
        val twoLayers = JsonPrimitive(JsonPrimitive(secret).toString()).toString().drop(1).dropLast(1)
        val reference = assertNotNull(assertIs<BuiltinLoopEvidence>(harness(fixture,
            ModelProvider { _, _ -> answer(listOf(edit(text = "candidate $twoLayers"))) }).executeReceipt(request()) {}.providerEvidence).checkpoint)
        val before = Files.readAllBytes(fixture.journal.path)
        var calls = 0
        val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }, secrets = listOf(secret))
            .resumeReceipt(request(), reference, acceptedRevision) {}
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
        assertContentEquals(before, Files.readAllBytes(fixture.journal.path))
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
    }

    @Test fun `torn journal appended intent and modified commitment prevent continuation`() {
        for (damage in listOf("torn", "intent", "model-intent", "validation-intent", "marker")) {
            val fixture = fixture(damage)
            val reference = suspended(fixture)
            when (damage) {
                "torn" -> Files.write(fixture.journal.path, Files.readAllBytes(fixture.journal.path).dropLast(1).toByteArray())
                "intent", "model-intent", "validation-intent" -> {
                    val store = BuiltinCheckpointStore(fixture.checkpoint, fixture.journal, request())
                    val (journal, _) = BuiltinJournal.reopenCheckpoint(fixture.journal, request(), store.read(reference), emptyList())
                    val kind = when (damage) {
                        "model-intent" -> BuiltinJournalKind.MODEL_REQUEST
                        "validation-intent" -> BuiltinJournalKind.VALIDATION_REQUEST
                        else -> BuiltinJournalKind.TOOL_REQUEST
                    }
                    journal.use { it.append(kind, buildJsonObject { put("id", "uncertain") }) }
                }
                else -> Files.writeString(fixture.checkpoint.directory.resolve(reference.fileName), "damage", APPEND)
            }
            val journalAfterDamage = Files.readAllBytes(fixture.journal.path)
            var calls = 0
            val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
            assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
            assertContentEquals(journalAfterDamage, Files.readAllBytes(fixture.journal.path), "rejected prefix must remain unchanged: $damage")
        }
    }

    @Test fun `crash after durable checkpoint publication leaves a recoverable prefix and releases its lock`() {
        class SimulatedCrash : Error()
        val fixture = fixture(decide = { _, calls -> if (calls == 1) throw SimulatedCrash() else BuiltinCheckpointAction.CONTINUE })
        assertFailsWith<SimulatedCrash> {
            harness(fixture, ModelProvider { _, _ -> answer(listOf(edit())) }).executeReceipt(request()) {}
        }
        val marker = Files.list(fixture.checkpoint.directory).use { paths -> paths.toList().maxBy { it.fileName.toString().split('-')[1].toInt() } }
        val parts = marker.fileName.toString().removeSuffix(".json").split('-')
        val reference = BuiltinCheckpointReference(parts[1].toInt(), parts[2])
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
    }

    @Test fun `snapshot hashes are canonical bounded and distinguish path contents and root identity`() {
        val a = sourcePath
        val b = AgentWorkspacePath("project", "other.c")
        val first = BuiltinWorkspaceSnapshot.capture(linkedMapOf(a to "one".toByteArray(), b to "two".toByteArray()))
        val second = BuiltinWorkspaceSnapshot.capture(linkedMapOf(b to "two".toByteArray(), a to "one".toByteArray()))
        assertEquals(first.sha256, second.sha256)
        assertNotEquals(snapshot("old").sha256, snapshot("new").sha256)
        assertNotEquals(snapshot("old").sha256, BuiltinWorkspaceSnapshot.capture(mapOf(AgentWorkspacePath("other", "source.c") to "old".toByteArray())).sha256)
        assertFailsWith<IllegalArgumentException> { BuiltinWorkspaceSnapshot.capture(mapOf(a to ByteArray(20)), maximumBytes = 10) }
        assertFailsWith<UnsupportedOperationException> { (first.files as MutableList).clear() }
    }

    @Test fun `checkpoint store must be private separate and outside tool authority before any model call`() {
        for (location in listOf("workspace", "journal", "permissions")) {
            val original = fixture(location)
            val config = when (location) {
                "workspace" -> BuiltinCheckpointConfiguration(directory.resolve("stage"))
                "journal" -> BuiltinCheckpointConfiguration(original.journal.path.parent)
                else -> original.checkpoint.also {
                    Files.setPosixFilePermissions(it.directory, PosixFilePermissions.fromString("rwxr-xr-x"))
                }
            }
            var calls = 0
            val rejected = harness(original.copy(checkpoint = config), ModelProvider { _, _ -> calls++; answer() }).executeReceipt(request()) {}
            assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
        }
    }

    @Test fun `expired checkpoint and wrong initial snapshot cannot acquire provider execution`() {
        val fixture = fixture("expiry")
        val policy = fixture.checkpoint.decide
        val paused = fixture.copy(checkpoint = BuiltinCheckpointConfiguration(fixture.checkpoint.directory, policy,
            Clock.fixed(Instant.parse("2026-09-05T00:00:00Z"), ZoneOffset.UTC)))
        val reference = suspended(paused)
        val expired = fixture.copy(checkpoint = BuiltinCheckpointConfiguration(fixture.checkpoint.directory, policy,
            Clock.fixed(Instant.parse("2026-09-07T00:00:00Z"), ZoneOffset.UTC)))
        var calls = 0
        val rejected = harness(expired, ModelProvider { _, _ -> calls++; answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
        val wrong = fixture("initial")
        Files.writeString(wrong.source, "different initial source")
        val initial = harness(wrong, ModelProvider { _, _ -> calls++; answer() }).executeReceipt(request()) {}
        assertIs<AgentExecutionOutcome.Failed>(initial.outcome); assertEquals(0, calls)
    }

    @Test fun `refused same-JVM resume contender leaves the cross-process journal lock held`() {
        val fixture = fixture("contender")
        val reference = suspended(fixture)
        val commitment = BuiltinCheckpointStore(fixture.checkpoint, fixture.journal, request()).read(reference)
        assertEquals("FREE", BuiltinJournalLockProbe.observe(fixture.journal.path, directory))
        // The first resume holds append authority while it is still validating the stage, before RESUME.
        val (first, _) = BuiltinJournal.reopenCheckpoint(fixture.journal, request(), commitment, emptyList())
        first.use {
            assertEquals("LOCKED", BuiltinJournalLockProbe.observe(fixture.journal.path, directory))
            var calls = 0
            val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
            assertIs<AgentExecutionOutcome.Failed>(rejected.outcome); assertEquals(0, calls)
            assertFailsWith<BuiltinJournalException> {
                BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(request()), commitment)
            }
            assertEquals("LOCKED", BuiltinJournalLockProbe.observe(fixture.journal.path, directory),
                "a refused same-JVM contender must not release the first holder's operating-system lock")
        }
        assertEquals("FREE", BuiltinJournalLockProbe.observe(fixture.journal.path, directory))
        val resumed = harness(fixture, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)
    }

    @Test fun `legacy checkpoint schemas and inconsistent usage with a valid commitment are refused`() {
        val identityKeys = setOf("provider", "model", "stageSha256", "acceptedRevisionSha256")
        for (legacy in listOf("schema-1", "schema-2", "version-2-with-identity", "schema-3-mixed-prefix", "invalid-usage")) {
            val fixture = fixture(legacy)
            val reference = suspended(fixture)
            val store = BuiltinCheckpointStore(fixture.checkpoint, fixture.journal, request())
            val (journal, payload) = BuiltinJournal.reopenCheckpoint(fixture.journal, request(), store.read(reference), emptyList())
            val current = payload.getValue("resumeState").jsonObject
            assertEquals(JsonPrimitive(BUILTIN_CHECKPOINT_STATE_VERSION), current["version"])
            val state = when (legacy) {
                "schema-1" -> JsonObject(current.filterKeys { it !in identityKeys + "toolAuthoritySha256" } + ("version" to JsonPrimitive(1)))
                "schema-2" -> JsonObject(current.filterKeys { it !in identityKeys } + ("version" to JsonPrimitive(2)))
                "schema-3-mixed-prefix" -> JsonObject(current + mapOf("version" to JsonPrimitive(3),
                    "usage" to JsonObject(current.getValue("usage").jsonObject - BUILTIN_USAGE_SUBTOTAL_KEYS)))
                "invalid-usage" -> JsonObject(current + ("usage" to JsonObject(
                    current.getValue("usage").jsonObject + ("reportedInputTokens" to JsonPrimitive(99)))))
                else -> JsonObject(current + ("version" to JsonPrimitive(2)))
            }
            val commitment = journal.use {
                it.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject {
                    put("resumeState", state); put("stateSha256", checkpointStateHash(state, fixture.journal.maximumRecordBytes))
                })
                it.evidence.commitment
            }
            val legacyReference = store.publish(commitment)
            val inspection = BuiltinJournal.inspect(fixture.journal, AgentExecutionRequestBinding.capture(request()), commitment)
            assertTrue(inspection.endsAtCheckpoint, "the legacy journal and commitment must be valid: $legacy")
            assertFalse(inspection.indeterminate)
            val before = Files.readAllBytes(fixture.journal.path)
            var calls = 0
            val rejected = harness(fixture, ModelProvider { _, _ -> calls++; answer() }).resumeReceipt(request(), legacyReference, acceptedRevision) {}
            assertIs<AgentExecutionOutcome.Failed>(rejected.outcome, legacy); assertEquals(0, calls, legacy)
            assertContentEquals(before, Files.readAllBytes(fixture.journal.path), "rejected legacy schema must not modify journal: $legacy")
        }
    }

    @Test fun `error paths release the journal lease so the same path can resume`() {
        fun latestCheckpoint(fixture: Fixture): BuiltinCheckpointReference {
            val marker = Files.list(fixture.checkpoint.directory).use { paths -> paths.toList().maxBy { it.fileName.toString().split('-')[1].toInt() } }
            val parts = marker.fileName.toString().removeSuffix(".json").split('-')
            return BuiltinCheckpointReference(parts[1].toInt(), parts[2])
        }
        fun assertReleased(fixture: Fixture, path: String) {
            assertTrue(runCatching { BuiltinJournalLeases.acquire(fixture.journal.path).close() }.isSuccess, "journal lease leaked: $path")
            assertEquals("FREE", BuiltinJournalLockProbe.observe(fixture.journal.path, directory), "journal lock leaked: $path")
        }

        // Tool-session teardown throws an Error after checkpoint publication and before the journal closes.
        val teardown = fixture("teardown-error")
        val failing = Session(teardown.source, closeFailure = AssertionError("session teardown failed"))
        assertFailsWith<AssertionError> {
            harness(teardown, ModelProvider { _, _ -> answer(listOf(edit())) }, failing).executeReceipt(request()) {}
        }
        assertTrue(failing.closed)
        assertReleased(teardown, "session teardown")
        val resumed = harness(teardown, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), latestCheckpoint(teardown), acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(resumed.providerEvidence).stop)

        // The provider throws an Error and teardown throws another: the first failure wins, teardown is suppressed.
        val doubled = fixture("provider-and-teardown-error")
        val providerFailure = AssertionError("provider failed")
        val teardownFailure = AssertionError("session teardown failed after provider failure")
        val failingTeardown = Session(doubled.source, closeFailure = teardownFailure)
        val surfaced = assertFailsWith<AssertionError> {
            harness(doubled, ModelProvider { _, _ -> throw providerFailure }, failingTeardown).executeReceipt(request()) {}
        }
        assertSame(providerFailure, surfaced)
        assertTrue(surfaced.suppressed.any { it === teardownFailure }, "teardown failure must be attached as suppressed")
        assertTrue(failingTeardown.closed)
        assertReleased(doubled, "provider and session teardown")

        // Both factories throw an Error after taking the lease and the channel lock, before ownership transfers.
        val poisoned = object : AbstractList<String>() {
            override val size = 1
            override fun get(index: Int): String = throw AssertionError("secret source failed")
        }
        val reopen = fixture("reopen-error")
        val reference = suspended(reopen)
        val commitment = BuiltinCheckpointStore(reopen.checkpoint, reopen.journal, request()).read(reference)
        assertFailsWith<AssertionError> { BuiltinJournal.reopenCheckpoint(reopen.journal, request(), commitment, poisoned) }
        assertReleased(reopen, "reopenCheckpoint")
        val reopened = harness(reopen, ModelProvider { _, _ -> answer() }).resumeReceipt(request(), reference, acceptedRevision) {}
        assertEquals(BuiltinStop.VALIDATION_REQUIRED, assertIs<BuiltinLoopEvidence>(reopened.providerEvidence).stop)

        // Secret admission runs after the lease and before the journal file exists, so the Error leaves no file.
        val open = fixture("open-error")
        assertFailsWith<AssertionError> { BuiltinJournal.open(open.journal, request(), poisoned) }
        assertFalse(Files.exists(open.journal.path), "a refused open must not create a journal")
        assertTrue(runCatching { BuiltinJournalLeases.acquire(open.journal.path).close() }.isSuccess, "journal lease leaked: open")
    }

    private inner class Session(val source: Path, val description: String = "edit fixture",
        val closeFailure: Throwable? = null, val seek: Boolean = false) : BuiltinToolSession {
        var executions = 0
        var closed = false
        override val definitions = listOf(ModelToolDefinition("edit", description, buildJsonObject {
            put("type", "object"); put("additionalProperties", false)
            putJsonObject("properties") { putJsonObject("text") { put("type", "string") } }
            putJsonArray("required") { add("text") }
        })) + if (!seek) emptyList() else listOf(ModelToolDefinition("seek", "seek a signed position", buildJsonObject {
            put("type", "object"); put("additionalProperties", false)
            putJsonObject("properties") { putJsonObject("position") { put("type", "integer") } }
            putJsonArray("required") { add("position") }
        }))
        override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl) = true
        override fun execute(call: ModelToolCall, control: BuiltinExecutionControl): BuiltinToolResult {
            control.checkpoint(); executions++
            if (call.name == "seek") return BuiltinToolResult("sought")
            Files.writeString(source, call.arguments.getValue("text").jsonPrimitive.content)
            return BuiltinToolResult("edited")
        }
        override fun checkpointSnapshot(control: BuiltinExecutionControl): BuiltinWorkspaceSnapshot {
            control.checkpoint(); return BuiltinWorkspaceSnapshot.capture(mapOf(sourcePath to Files.readAllBytes(source)))
        }
        override fun changes(control: BuiltinExecutionControl) = emptyList<AgentFileChange>()
        override fun close() { closed = true; closeFailure?.let { throw it } }
    }
}
