package decompengine.builtin

import decompengine.agent.*
import decompengine.builtin.provider.*
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.APPEND
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

class BuiltinJournalTest {
    @TempDir lateinit var directory: Path
    private val identity = BuiltinJournalIdentity("fixture", "scripted-v1", "a".repeat(64), "b".repeat(64), "c".repeat(64))
    private fun request(root: Path = Path.of("/fixture/project")) = AgentExecutionRequest("inspect source",
        listOf(AgentWorkspaceRoot("project", root)), emptyList(), AgentAccessPolicy(emptyList()))
    private fun configuration(name: String = "journal.jsonl", bytes: Long = 64L * 1024 * 1024,
        recordBytes: Int = 8 * 1024 * 1024, records: Int = 10_000): BuiltinJournalConfiguration {
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
        return BuiltinJournalConfiguration(directory.resolve(name), identity, bytes, recordBytes, records)
    }
    private fun inspect(configuration: BuiltinJournalConfiguration, commitment: BuiltinJournalCommitment,
        request: AgentExecutionRequest = request()) = BuiltinJournal.inspect(configuration, AgentExecutionRequestBinding.capture(request), commitment)

    @Test fun `durable canonical chain binds trusted identities and replays deterministically`() {
        fun write(name: String): Pair<BuiltinJournalConfiguration, BuiltinJournalCommitment> {
            val configuration = configuration(name)
            val journal = BuiltinJournal.open(configuration, request(), emptyList())
            journal.use {
                it.append(BuiltinJournalKind.CHECKPOINT, if (name == "one") buildJsonObject { put("state", "fixture"); put("remainingTurns", 2) }
                    else buildJsonObject { put("remainingTurns", 2); put("state", "fixture") })
            }
            return configuration to journal.evidence.commitment
        }
        val (first, commitment) = write("one")
        val (second, other) = write("two")
        assertEquals(commitment, other)
        assertContentEquals(Files.readAllBytes(first.path), Files.readAllBytes(second.path))
        val restored = inspect(first, commitment)
        assertTrue(restored.endsAtCheckpoint)
        assertFalse(restored.complete)
        assertFalse(restored.indeterminate)
        assertEquals("a".repeat(64), restored.records.first().getValue("payload").jsonObject.getValue("sourceSha256").jsonPrimitive.content)
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(first.path))
    }

    @Test fun `redaction covers nested keys escaping overlapping secrets and bounded full payloads`() {
        val configuration = configuration()
        val journal = BuiltinJournal.open(configuration, request(), listOf("abcdefgh", "efghijkl", "quo\"ted-1"))
        journal.use {
            it.append(BuiltinJournalKind.CHECKPOINT, it.content(buildJsonObject {
                putJsonObject("abcdefgh") { put("text", "abcdefghijkl and quo\"ted-1"); put("encoded", JsonPrimitive("quo\"ted-1").toString()) }
            }).jsonObject)
        }
        val payload = inspect(configuration, journal.evidence.commitment).records.last().getValue("payload").jsonObject
        val child = payload.getValue("[REDACTED]").jsonObject
        assertEquals("[REDACTED] and [REDACTED]", child.getValue("text").jsonPrimitive.content)
        assertEquals("\"[REDACTED]\"", child.getValue("encoded").jsonPrimitive.content)
        assertFalse(Files.readString(configuration.path).contains("abcdefgh"))
    }

    @Test fun `inadmissible secrets are refused and schema-owned literals never change type`() {
        listOf("true", "false", "null", "12345678", "short-1", "REDACTED", "", "prefix[REDACTED]", "********",
            "ACTED-call-12", "x[REDACTED-tool-3]y", "inputTokens", "CHECKPOINT", "\"kind\":\"TERMINAL\"", "\"schemaVersion\":1",
            "version\":$BUILTIN_CHECKPOINT_STATE_VERSION", "additionalProperties")
            .forEachIndexed { index, secret ->
                val refused = configuration("refused-$index")
                // The sanitized configuration reason survives; it never contains the refused value.
                val failure = assertFailsWith<IllegalArgumentException> { BuiltinJournal.open(refused, request(), listOf(secret)) }
                assertTrue(failure.message!!.startsWith("Declared built-in secrets must"))
                if (secret.isNotEmpty()) assertFalse(failure.message!!.contains(secret))
                assertFalse(Files.exists(refused.path), "refused configuration must not create a journal")
            }
        val numeric = "-91827364"
        val quoted = "q\"t-secret"
        val configuration = configuration()
        val journal = BuiltinJournal.open(configuration, request(), listOf(numeric, quoted))
        var nested = quoted
        repeat(3) { nested = JsonPrimitive(nested).toString() }
        journal.use {
            it.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject { put("nested", it.content(JsonPrimitive(nested))); put("count", 42); put("flag", true) })
            val committed = it.evidence.commitment
            // Designated content is the only place a literal becomes the marker string.
            val arguments = it.content(buildJsonObject {
                put("position", -9182736455L); put("safe", 42); put("flag", true); put("absent", JsonNull)
            }).jsonObject
            assertEquals(JsonPrimitive("[REDACTED]"), arguments["position"])
            assertEquals(JsonPrimitive(42), arguments["safe"]); assertEquals(JsonPrimitive(true), arguments["flag"])
            assertEquals(JsonNull, arguments["absent"])
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.STATE, buildJsonObject { put("count", -9182736455L) }) }
            assertEquals(committed.bytes, Files.size(configuration.path))
        }
        val payload = inspect(configuration, BuiltinJournalCommitment(2, Files.size(configuration.path),
            inspectHead(configuration))).records.last().getValue("payload").jsonObject
        assertEquals(JsonPrimitive(42), payload["count"]); assertEquals(JsonPrimitive(true), payload["flag"])
        val persistedNested = payload.getValue("nested").jsonPrimitive.content
        assertTrue(persistedNested.contains("[REDACTED]"))
        var spelling = quoted
        repeat(4) {
            assertFalse(persistedNested.contains(spelling), "escaped spelling leaked")
            spelling = JsonPrimitive(spelling).toString().drop(1).dropLast(1)
        }
    }

    private fun inspectHead(configuration: BuiltinJournalConfiguration) =
        Json.parseToJsonElement(Files.readAllLines(configuration.path).last()).jsonObject.getValue("sha256").jsonPrimitive.content

    @Test fun `tampered truncated appended and substituted request journals are rejected`() {
        val configuration = configuration()
        val journal = BuiltinJournal.open(configuration, request(), emptyList())
        journal.use { it.append(BuiltinJournalKind.TERMINAL) }
        val expected = journal.evidence.commitment
        val original = Files.readAllBytes(configuration.path)
        assertFailsWith<BuiltinJournalException> { inspect(configuration, expected, request(Path.of("/different/project"))) }
        val otherIdentity = BuiltinJournalConfiguration(configuration.path,
            BuiltinJournalIdentity("fixture", "different", "a".repeat(64), "b".repeat(64), "c".repeat(64)))
        assertFailsWith<BuiltinJournalException> { inspect(otherIdentity, expected) }
        val firstLine = original.indexOf(10).let { original.copyOf(it + 1) }
        listOf(original.copyOf(original.size - 1), original + byteArrayOf(10), firstLine,
            original.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }).forEach { invalid ->
            Files.write(configuration.path, invalid)
            assertFailsWith<BuiltinJournalException> { inspect(configuration, expected) }
        }
        Files.write(configuration.path, original)
        assertTrue(inspect(configuration, expected).complete)
    }

    @Test fun `active writers existing files links unsafe permissions and workspace containment are rejected`() {
        val configuration = configuration()
        val journal = BuiltinJournal.open(configuration, request(), emptyList())
        journal.use {
            assertFailsWith<BuiltinJournalException> { inspect(configuration, it.evidence.commitment) }
            assertFailsWith<BuiltinJournalException> { BuiltinJournal.open(configuration, request(), emptyList()) }
        }
        val linked = configuration("linked")
        Files.createSymbolicLink(linked.path, configuration.path)
        assertFailsWith<BuiltinJournalException> { BuiltinJournal.open(linked, request(), emptyList()) }
        assertFailsWith<BuiltinJournalException> { inspect(linked, journal.evidence.commitment) }
        Files.createLink(directory.resolve("hardlink"), configuration.path)
        assertFailsWith<BuiltinJournalException> { inspect(configuration, journal.evidence.commitment) }
        Files.delete(directory.resolve("hardlink"))
        assertFailsWith<BuiltinJournalException> { BuiltinJournal.open(configuration("contained"), request(directory), emptyList()) }
        val unsafe = configuration("unsafe")
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertFailsWith<BuiltinJournalException> { BuiltinJournal.open(unsafe, request(), emptyList()) }
    }

    @Test fun `record byte total byte and event ceilings fail without extending the committed prefix`() {
        val variants = listOf(configuration("record", 8192, 1024), configuration("total", 1100, 1100),
            configuration("count", records = 2))
        variants.forEachIndexed { index, configuration ->
            val journal = BuiltinJournal.open(configuration, request(), emptyList())
            if (index == 2) journal.append(BuiltinJournalKind.STATE)
            val prefix = journal.evidence.commitment
            journal.use {
                assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.CHECKPOINT,
                    buildJsonObject { put("content", "x".repeat(if (index == 0) 2000 else 700)) }) }
            }
            assertEquals(prefix.bytes, Files.size(configuration.path))
            assertFalse(journal.evidence.complete)
            inspect(configuration, prefix)
        }
    }

    @Test fun `unresolved model tool and validation operations survive terminal failure and forbid checkpoint`() {
        listOf(BuiltinJournalKind.MODEL_REQUEST, BuiltinJournalKind.TOOL_REQUEST, BuiltinJournalKind.VALIDATION_REQUEST).forEachIndexed { index, kind ->
            val configuration = configuration("pending-$index")
            val journal = BuiltinJournal.open(configuration, request(), emptyList())
            journal.use {
                it.append(BuiltinJournalKind.CHECKPOINT)
                it.append(kind)
                it.append(BuiltinJournalKind.TERMINAL, buildJsonObject { put("stop", "TOOL_FAILED") })
            }
            val restored = inspect(configuration, journal.evidence.commitment)
            assertTrue(restored.complete)
            assertTrue(restored.indeterminate)
            assertFalse(restored.endsAtCheckpoint)
        }
        val journal = BuiltinJournal.open(configuration("no-checkpoint"), request(), emptyList())
        journal.use {
            it.append(BuiltinJournalKind.TOOL_REQUEST)
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.CHECKPOINT) }
        }
    }

    @Test fun `loop records full model policy tool validation and terminal evidence with cross-delta redaction`() {
        val configuration = configuration()
        val session = Session()
        var turn = 0
        val provider = ModelProvider { _, emit ->
            if (turn++ == 0) {
                emit(ModelEvent.TextDelta("secret-")); emit(ModelEvent.TextDelta("token"))
                ModelResponse("secret-token", listOf(ModelToolCall("call1", "edit", buildJsonObject { put("text", "secret-token") })),
                    ModelFinishReason.TOOL_CALLS, ModelUsage(100, 10, false), 1)
            } else ModelResponse("done", emptyList(), ModelFinishReason.STOP, ModelUsage(100, 10, false), 1)
        }
        val receipt = BuiltinAgentHarness(provider, { _, _ -> session }, secrets = listOf("secret-token"), journalConfiguration = configuration)
            .executeReceipt(request()) {}
        val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).journal!!
        assertTrue(evidence.complete); assertFalse(evidence.indeterminate)
        assertTrue(session.closed); assertEquals(1, session.executions)
        val restored = inspect(configuration, evidence.commitment)
        val kinds = restored.records.map { it.getValue("kind").jsonPrimitive.content }
        assertEquals(2, kinds.count { it == "MODEL_REQUEST" })
        assertEquals(2, kinds.count { it == "MODEL_RESPONSE" })
        listOf("CHECKPOINT", "POLICY", "TOOL_REQUEST", "TOOL_RESULT", "VALIDATION_REQUEST", "VALIDATION_RESULT", "TERMINAL").forEach {
            assertEquals(1, kinds.count { kind -> kind == it })
        }
        val response = restored.records.first { it["kind"] == JsonPrimitive("MODEL_RESPONSE") }.getValue("payload").jsonObject
        assertEquals("[REDACTED]", response.getValue("text").jsonPrimitive.content)
        assertFalse(Files.readString(configuration.path).contains("secret-token"))
    }

    @Test fun `interrupted tool remains indeterminate and inspection never reexecutes it`() {
        val configuration = configuration()
        val session = Session(fail = true)
        val provider = ModelProvider { _, _ -> ModelResponse("", listOf(ModelToolCall("call1", "edit", buildJsonObject { put("text", "candidate") })),
            ModelFinishReason.TOOL_CALLS, ModelUsage(100, 10, true), 1) }
        val receipt = BuiltinAgentHarness(provider, { _, _ -> session }, journalConfiguration = configuration).executeReceipt(request()) {}
        assertIs<AgentExecutionOutcome.Failed>(receipt.outcome)
        val evidence = assertIs<BuiltinLoopEvidence>(receipt.providerEvidence).journal!!
        assertTrue(evidence.indeterminate)
        assertTrue(inspect(configuration, evidence.commitment).indeterminate)
        assertEquals(1, session.executions)
        assertFalse(Files.readString(configuration.path).contains("private exception"))
    }

    @Test fun `journal capacity prevents provider invocation and failure after an effect cannot become success`() {
        val small = configuration("small", records = 2)
        var calls = 0
        val rejected = BuiltinAgentHarness(ModelProvider { _, _ -> calls++; error("Not reached") }, { _, _ -> Session() },
            journalConfiguration = small).executeReceipt(request()) {}
        assertEquals(0, calls)
        assertIs<AgentExecutionOutcome.Failed>(rejected.outcome)
        assertFalse(assertIs<BuiltinLoopEvidence>(rejected.providerEvidence).journal!!.complete)
        val configuration = configuration("after-effect")
        val session = Session(afterExecute = { Files.writeString(configuration.path, "damage", APPEND) })
        val provider = ModelProvider { _, _ -> ModelResponse("", listOf(ModelToolCall("call1", "edit", buildJsonObject { put("text", "candidate") })),
            ModelFinishReason.TOOL_CALLS, ModelUsage(100, 10, true), 1) }
        val damaged = BuiltinAgentHarness(provider, { _, _ -> session }, journalConfiguration = configuration).executeReceipt(request()) {}
        assertEquals(1, session.executions)
        assertIs<AgentExecutionOutcome.Failed>(damaged.outcome)
        val evidence = assertIs<BuiltinLoopEvidence>(damaged.providerEvidence).journal!!
        assertFalse(evidence.complete); assertTrue(evidence.indeterminate)
        assertFailsWith<BuiltinJournalException> { inspect(configuration, evidence.commitment) }
    }

    @Test fun `redacted identity and colliding redacted keys fail closed`() {
        assertFailsWith<BuiltinJournalException> { BuiltinJournal.open(configuration("identity"), request(), listOf("scripted-v1")) }
        val journal = BuiltinJournal.open(configuration("keys"), request(), listOf("private-one", "private-two"))
        journal.use {
            assertFailsWith<BuiltinJournalException> { it.content(buildJsonObject { put("private-one", 1); put("private-two", 2) }) }
        }
    }

    @Test fun `redaction that would spell a declared secret fails closed before persistence`() {
        // "[REDACTED]alpha-tail" contains the second secret although the original text never did.
        val secrets = listOf("alpha-secret", "ED]alpha-tail")
        val created = configuration("created")
        val journal = BuiltinJournal.open(created, request(), secrets)
        journal.use {
            val prefix = it.evidence.commitment
            assertFailsWith<BuiltinJournalException> { it.content(JsonPrimitive("alpha-secretalpha-tail")) }
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.STATE) }
            assertEquals(prefix.bytes, Files.size(created.path))
        }
        inspect(created, BuiltinJournalCommitment(1, Files.size(created.path), inspectHead(created)))
        // The writer independently refuses a record that already spells a secret, even outside content.
        val defended = configuration("defended")
        val writer = BuiltinJournal.open(defended, request(), secrets)
        writer.use {
            val prefix = it.evidence.commitment
            assertFailsWith<BuiltinJournalException> {
                it.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject { put("text", "[REDACTED]alpha-tail") })
            }
            assertEquals(prefix.bytes, Files.size(defended.path))
        }
        assertFalse(Files.readString(defended.path).contains("alpha-tail"))
    }

    @Test fun `fixed syntax is refused at admission and syntax spanning fields fails closed at write`() {
        // Includes the checkpoint state version and built-in tool schema vocabulary, both generated, not hand-listed.
        for (secret in listOf("inputTokens", "CHECKPOINT", "\"kind\":\"TERMINAL\"", "\"schemaVersion\":1",
            "version\":$BUILTIN_CHECKPOINT_STATE_VERSION", "additionalProperties")) {
            val refused = configuration("fixed-${secret.hashCode()}")
            val failure = assertFailsWith<IllegalArgumentException> { BuiltinJournal.open(refused, request(), listOf(secret)) }
            assertEquals("Declared built-in secrets must not occur in fixed journal or archive syntax", failure.message)
            assertFalse(Files.exists(refused.path))
            assertFailsWith<IllegalArgumentException> {
                BuiltinAgentHarness(ModelProvider { _, _ -> error("unused") }, { _, _ -> error("unused") }, secrets = listOf(secret))
            }
        }
        // Not a single registered unit, so admitted; the frame bytes contain it and the append fails closed.
        val spanning = "\"STATE\",\"payload\":{"
        val configuration = configuration("spanning")
        val journal = BuiltinJournal.open(configuration, request(), listOf(spanning))
        journal.use {
            val prefix = it.evidence.commitment
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.STATE, buildJsonObject { put("state", "fixture") }) }
            assertEquals(prefix.bytes, Files.size(configuration.path))
        }
        val raw = Files.readString(configuration.path)
        assertFalse(raw.contains(spanning)); assertFalse(raw.contains("[REDACTED]"))
        assertEquals(1, inspect(configuration, BuiltinJournalCommitment(1, Files.size(configuration.path), inspectHead(configuration))).records.size)
    }

    @Test fun `committed byte scans stream with a bounded carry instead of buffering the prefix`() {
        val needle = "needle-secret-9"
        val redactor = BuiltinRedactor(listOf(needle))
        fun scan(bytes: ByteArray): BuiltinJournal.Companion.CommittedScan {
            val file = directory.resolve("scan-${bytes.size}-${bytes.contentHashCode()}.bin")
            Files.write(file, bytes)
            return java.nio.channels.FileChannel.open(file, java.nio.file.StandardOpenOption.READ).use {
                BuiltinJournal.scanCommitted(it, bytes.size.toLong(), redactor)
            }
        }
        // A secret straddling the 8 KiB read boundary, and a multibyte character split across it.
        assertFalse(scan(("a".repeat(8190) + needle + "b".repeat(100)).toByteArray()).clean)
        assertTrue(scan(("a".repeat(8191) + "\u00e9" + "b".repeat(100)).toByteArray()).clean)
        assertFailsWith<IllegalStateException> { scan(byteArrayOf(0x61, 0xC3.toByte())) }
        val large = ByteArray(32 * 1024 * 1024) { 'x'.code.toByte() }
        val file = directory.resolve("large-prefix.bin")
        Files.write(file, large)
        val threads = java.lang.management.ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        val before = threads.currentThreadAllocatedBytes
        val scanned = java.nio.channels.FileChannel.open(file, java.nio.file.StandardOpenOption.READ).use {
            BuiltinJournal.scanCommitted(it, large.size.toLong(), redactor)
        }
        val allocated = threads.currentThreadAllocatedBytes - before
        assertTrue(scanned.clean); assertEquals(large.size.toLong(), scanned.bytes)
        assertEquals(decompengine.project.sha256(large), scanned.sha256)
        assertTrue(scanned.carry.length <= needle.length - 1)
        // Fixed buffers plus the carry: allocation does not grow with the 32 MiB prefix.
        assertTrue(allocated < 1024L * 1024, "scan allocated $allocated bytes")
    }

    @Test fun `reopen verifies a large journal under a heap smaller than its history`() {
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
        val configuration = largeReopenConfiguration(directory.resolve("large-reopen"))
        val checkpoint = largeReopenCheckpoint()
        val historicalPayload = buildJsonObject { put("text", "x".repeat(1024 * 1024)) }
        val expected = BuiltinJournal.open(configuration, largeReopenRequest(), emptyList()).use {
            repeat(96) { _ -> it.append(BuiltinJournalKind.STATE, historicalPayload) }
            it.append(BuiltinJournalKind.CHECKPOINT, checkpoint)
            it.evidence.commitment
        }
        // Even the compact strings of the parsed history alone cannot fit in the child heap.
        assertTrue(expected.bytes > 64L * 1024 * 1024)
        val output = directory.resolve("large-reopen.log")
        val process = ProcessBuilder(decompengine.testing.ChildJvm.command("-Xmx64m",
            "-cp", System.getProperty("java.class.path"), BuiltinJournalReopenHeapProbe::class.java.name,
            configuration.path.toString(), expected.records.toString(), expected.bytes.toString(), expected.headSha256))
            .redirectErrorStream(true).redirectOutput(output.toFile()).start()
        try {
            assertTrue(process.waitFor(120, java.util.concurrent.TimeUnit.SECONDS), "reopen probe timed out")
            val proof = Files.readString(output).trim()
            assertEquals(0, process.exitValue(), proof)
            assertTrue(proof.contains("REOPENED records=${expected.records} bytes=${expected.bytes}"))
            println(proof)
            assertTrue(Files.size(configuration.path) > expected.bytes, "reopened journal must retain append authority")
        } finally {
            if (process.isAlive) {
                process.destroyForcibly()
                assertTrue(process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS), "reopen probe survived forced termination")
            }
        }
    }

    @Test fun `reopen verifies historical records even when final checkpoint is clean`() {
        val configuration = configuration("historical")
        val checkpoint = buildJsonObject { put("state", "clean-checkpoint") }
        val expected = BuiltinJournal.open(configuration, request(), emptyList()).use {
            it.append(BuiltinJournalKind.STATE, buildJsonObject { put("text", "historical-private-token") })
            it.append(BuiltinJournalKind.CHECKPOINT, checkpoint)
            it.evidence.commitment
        }
        val original = Files.readString(configuration.path)
        assertFailsWith<BuiltinJournalException> {
            BuiltinJournal.reopenCheckpoint(configuration, request(), expected, listOf("historical-private-token"))
        }
        assertEquals(original, Files.readString(configuration.path))
        // Modify only a historical record, without changing the committed length or final record.
        Files.writeString(configuration.path, original.replace("historical-private-token", "historical-changed-token"))
        assertEquals(expected.bytes, Files.size(configuration.path))
        assertFailsWith<BuiltinJournalException> {
            BuiltinJournal.reopenCheckpoint(configuration, request(), expected, emptyList())
        }
        Files.writeString(configuration.path, original)
        val (journal, payload) = BuiltinJournal.reopenCheckpoint(configuration, request(), expected, emptyList())
        journal.use {
            assertEquals(checkpoint, payload)
            assertEquals(expected, it.evidence.commitment)
            it.append(BuiltinJournalKind.STATE)
        }
        assertFailsWith<BuiltinJournalException> {
            BuiltinJournal.reopenCheckpoint(configuration, request(), journal.evidence.commitment, emptyList())
        }
    }

    @Test fun `reopen retains the byte scan carry for the next append`() {
        val configuration = configuration("reopen-carry")
        val expected = BuiltinJournal.open(configuration, request(), emptyList()).use {
            it.append(BuiltinJournalKind.CHECKPOINT)
            it.evidence.commitment
        }
        // This spelling only occurs when a RESUME frame is joined to the preceding committed frame.
        val spanning = "\"version\":1}\n{\"kind\":\"RESUME\""
        val before = Files.readString(configuration.path)
        val (journal, _) = BuiltinJournal.reopenCheckpoint(configuration, request(), expected, listOf(spanning))
        journal.use {
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.RESUME) }
            assertEquals(expected, it.evidence.commitment)
        }
        assertEquals(before, Files.readString(configuration.path))
    }

    @Test fun `partial provider streams and interrupted completion validation remain unresolved`() {
        val streaming = configuration("streaming")
        val partial = BuiltinAgentHarness(ModelProvider { _, emit ->
            emit(ModelEvent.TextDelta("private-"))
            throw ModelProviderException(ModelFailureKind.TRANSPORT)
        }, { _, _ -> Session() }, secrets = listOf("private-secret"), journalConfiguration = streaming).executeReceipt(request()) {}
        val partialEvidence = assertIs<BuiltinLoopEvidence>(partial.providerEvidence).journal!!
        assertTrue(inspect(streaming, partialEvidence.commitment).indeterminate)
        assertFalse(Files.readString(streaming.path).contains("private-"))
        val validating = configuration("validation")
        val session = object : BuiltinToolSession {
            override val definitions = emptyList<ModelToolDefinition>()
            override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl) = false
            override fun execute(call: ModelToolCall, control: BuiltinExecutionControl): BuiltinToolResult = error("Unexpected")
            override fun changes(control: BuiltinExecutionControl) = emptyList<AgentFileChange>()
            override fun validateCompletion(control: BuiltinExecutionControl): BuiltinCompletion = error("Interrupted validation")
            override fun close() = Unit
        }
        val failed = BuiltinAgentHarness(ModelProvider { _, _ -> ModelResponse("done", emptyList(), ModelFinishReason.STOP,
            ModelUsage(100, 10, false), 1) }, { _, _ -> session }, journalConfiguration = validating).executeReceipt(request()) {}
        assertIs<AgentExecutionOutcome.Failed>(failed.outcome)
        assertTrue(inspect(validating, assertIs<BuiltinLoopEvidence>(failed.providerEvidence).journal!!.commitment).indeterminate)
    }

    private class Session(val fail: Boolean = false, val afterExecute: () -> Unit = {}) : BuiltinToolSession {
        var executions = 0
        var closed = false
        override val definitions = listOf(ModelToolDefinition("edit", "Change fixture", buildJsonObject {
            put("type", "object"); put("additionalProperties", false)
            putJsonObject("properties") { putJsonObject("text") { put("type", "string") } }
            putJsonArray("required") { add("text") }
        }))
        override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl) = true
        override fun execute(call: ModelToolCall, control: BuiltinExecutionControl): BuiltinToolResult {
            executions++; afterExecute()
            if (fail) error("private exception")
            return BuiltinToolResult("secret result")
        }
        override fun changes(control: BuiltinExecutionControl) = emptyList<AgentFileChange>()
        override fun close() { closed = true }
    }

    @Test fun `serialized bytes that would spell a declared secret fail closed before persistence`() {
        // A real tab serializes as backslash-t, so "[REDACTED]<tab>TAIL" is written as bytes containing this secret.
        val escaped = "ED]\\tTAIL"
        val configuration = configuration("serialized")
        val journal = BuiltinJournal.open(configuration, request(), listOf("alpha-secret", escaped))
        journal.use {
            val prefix = it.evidence.commitment
            val text = it.content(JsonPrimitive("alpha-secret\tTAIL"))
            assertEquals(JsonPrimitive("[REDACTED]\tTAIL"), text)
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.CHECKPOINT, buildJsonObject { put("text", text) }) }
            assertEquals(prefix.bytes, Files.size(configuration.path))
        }
        assertFalse(Files.readString(configuration.path).contains(escaped))
        // A spelling that exists only where one frame ends and the next begins.
        val separator = "\"version\":1}\n{\"kind\""
        val joined = configuration("joined")
        BuiltinJournal.open(joined, request(), listOf(separator)).use {
            assertFailsWith<BuiltinJournalException> { it.append(BuiltinJournalKind.STATE) }
        }
        assertEquals(1, Files.readAllLines(joined.path).size)
        assertFalse(Files.readString(joined.path).contains(separator))
    }
}
