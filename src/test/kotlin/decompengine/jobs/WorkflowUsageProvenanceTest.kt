package decompengine.jobs

import decompengine.agent.*
import decompengine.testing.recoveryMatrixTempDirectory
import decompengine.testing.RecoveryMatrixEvidence
import decompengine.web.WorkflowExecutionMeter
import decompengine.web.webRun
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import java.nio.file.Files
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.*

@ExtendWith(RecoveryMatrixEvidence::class)
class WorkflowUsageProvenanceTest {
    @Test fun `web timestamps admit exactly four digit UTC years`() {
        val first = Instant.parse("0000-01-01T00:00:00Z")
        val end = Instant.parse("+10000-01-01T00:00:00Z")
        fun measurement(instant: Instant) = WorkflowLocalMeasurement(instant, listOf("wallClockMs"))

        assertFalse(measurement(first.minusNanos(1)).hasWireTimestamp)
        assertTrue(measurement(first).hasWireTimestamp)
        assertTrue(measurement(end.minusNanos(1)).hasWireTimestamp)
        assertFalse(measurement(end).hasWireTimestamp)
        assertEquals(JsonPrimitive("0000-01-01T00:00:00Z"), localMeasurementJson(measurement(first))["sampledAt"])
        assertEquals(JsonPrimitive("9999-12-31T23:59:59.999999999Z"),
            localMeasurementJson(measurement(end.minusNanos(1)))["sampledAt"])
    }

    @Test fun `expanded meter year preserves a freshly measured zero through reload`() {
        val root = recoveryMatrixTempDirectory("usage-expanded-")
        try {
            val job = JobStore(root).createFromUpload("sample.elf", elfFixture()).id
            val sample = Instant.parse("+10000-01-01T00:00:00Z")
            val meter = WorkflowExecutionMeter(root, true, clock = Clock.fixed(sample, ZoneOffset.UTC))
            val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
            meter.invocation().receipt(AgentExecutionReceipt(binding, AgentExecutionOutcome.Returned(
                AgentExecutionResult(AgentStopReason.COMPLETED, usage = AgentUsage(toolCalls = 0)))))
            WorkflowAttemptStore.open(root).use { store ->
                val version = (store.inspect(job) as WorkflowJobInspection.Available).snapshot.version
                val created = store.create(job, version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                    WorkflowExecutionLimits(60_000u, 60_000u, 1024u, 10u))).attempt
                val started = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
                store.transition(job, started.runId, started.version,
                    WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, usage = meter.usage(42)))
            }
            WorkflowAttemptStore.open(root).use { store ->
                val attempt = (store.inspect(job) as WorkflowJobInspection.Available).snapshot.latestRun!!
                assertEquals(sample, attempt.usage!!.localMeasurement!!.sampledAt)
                val usage = webRun(attempt)["usage"]!!.jsonObject
                assertEquals(JsonPrimitive("0"), usage["toolCalls"])
                assertEquals(JsonPrimitive("42"), usage["wallClockMs"])
                assertFalse("localMeasurement" in usage)
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun `local measurement defensively copies fields before validation`() {
        val sampleTime = Instant.parse("2026-01-02T03:04:05Z")
        val fields = mutableListOf("wallClockMs", "toolCalls")
        val measurement = WorkflowLocalMeasurement(sampleTime, fields)
        fields.clear()
        assertEquals(listOf("wallClockMs", "toolCalls"), measurement.fields)
        assertFailsWith<UnsupportedOperationException> { (measurement.fields as MutableList<String>).clear() }
        assertEquals(JsonArray(listOf(JsonPrimitive("wallClockMs"), JsonPrimitive("toolCalls"))),
            localMeasurementJson(measurement)["fields"])
        assertEquals(WorkflowLocalMeasurement(sampleTime, listOf("wallClockMs", "toolCalls")), measurement)
    }

    @Test fun `meter provenance and nullable counters survive store reload and public projection`() {
        val root = recoveryMatrixTempDirectory("usage-provenance-")
        try {
            val sampleTime = Instant.parse("2026-01-02T03:04:05Z")
            val endTime = Instant.parse("2026-01-02T03:05:00Z")
            var now = sampleTime.minusSeconds(1)
            val clock = object : Clock() {
                override fun getZone() = ZoneOffset.UTC
                override fun withZone(zone: java.time.ZoneId) = Clock.fixed(now, zone)
                override fun instant(): Instant = now
            }
            val job = JobStore(root).createFromUpload("sample.elf", elfFixture()).id
            val run = WorkflowAttemptStore.open(root, clock).use { store ->
                val version = (store.inspect(job) as WorkflowJobInspection.Available).snapshot.version
                val created = store.create(job, version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                    WorkflowExecutionLimits(60_000u, 60_000u, 1024u, 10u))).attempt
                val started = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
                now = sampleTime
                val meter = WorkflowExecutionMeter(root, toolCallsMetered = true, clock = clock)
                val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
                fun record(usage: AgentUsage) = meter.invocation().receipt(AgentExecutionReceipt(binding,
                    AgentExecutionOutcome.Returned(AgentExecutionResult(AgentStopReason.COMPLETED, usage = usage))))
                // Each field is independent: mixed availability, exact signed and unsigned boundaries,
                // a measured zero, and a sum that no longer fits the public counter.
                record(AgentUsage(inputTokens = Long.MAX_VALUE, outputTokens = Long.MAX_VALUE, cachedInputTokens = Long.MAX_VALUE))
                record(AgentUsage(inputTokens = 1, outputTokens = Long.MAX_VALUE, cachedInputTokens = Long.MAX_VALUE, toolCalls = 0))
                record(AgentUsage(outputTokens = 1, cachedInputTokens = 2))
                record(AgentUsage(cachedInputTokens = 1))
                meter.invocation() // An invocation without any usage observations.
                val sampled = meter.usage(0)
                assertEquals(Long.MAX_VALUE.toULong() + 1uL, sampled.inputTokens)
                assertEquals(ULong.MAX_VALUE, sampled.outputTokens)
                assertNull(sampled.cachedInputTokens)
                assertEquals(0uL, sampled.toolCalls)
                now = endTime
                store.transition(job, started.runId, started.version,
                    WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, usage = sampled)).attempt
            }
            val disk = root.resolve(job).resolve("workflow-state.json")
            val json = Json.parseToJsonElement(Files.readString(disk)).jsonObject
            val persistedUsage = json["attempts"]!!.jsonArray.single().jsonObject["usage"]!!.jsonObject
            val provenance = persistedUsage["localMeasurement"]!!.jsonObject
            assertEquals(setOf("source", "sampledAt", "fields"), provenance.keys)
            assertEquals("workflow-execution-meter", provenance["source"]!!.jsonPrimitive.content)
            assertEquals(sampleTime.toString(), provenance["sampledAt"]!!.jsonPrimitive.content)
            assertEquals(listOf("wallClockMs", "toolCalls"), provenance["fields"]!!.jsonArray.map { it.jsonPrimitive.content })

            WorkflowAttemptStore.open(root, Clock.fixed(endTime, ZoneOffset.UTC)).use { reopened ->
                val reloaded = (reopened.inspect(job) as WorkflowJobInspection.Available).snapshot.latestRun!!
                assertEquals(run.usage, reloaded.usage)
                assertEquals(endTime, reloaded.endedAt)
                assertNotEquals(reloaded.endedAt, reloaded.usage!!.localMeasurement!!.sampledAt)
                val api = webRun(reloaded)["usage"]!!.jsonObject
                assertEquals("workflow-execution-meter", api["localMeasurement"]!!.jsonObject["source"]!!.jsonPrimitive.content)
                assertEquals(setOf("source", "sampledAt", "fields"), api["localMeasurement"]!!.jsonObject.keys)
                assertEquals("0", api["toolCalls"]!!.jsonPrimitive.content)
                assertEquals("0", api["wallClockMs"]!!.jsonPrimitive.content)
                assertEquals("9223372036854775808", api["inputTokens"]!!.jsonPrimitive.content)
                assertEquals("18446744073709551615", api["outputTokens"]!!.jsonPrimitive.content)
                assertEquals(JsonNull, api["cachedInputTokens"])
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun `legacy persisted usage without provenance remains readable and missing metrics stay null`() {
        val root = recoveryMatrixTempDirectory("legacy-usage-")
        try {
            val job = JobStore(root).createFromUpload("legacy.elf", elfFixture()).id
            val run = WorkflowAttemptStore.open(root).use { store ->
                val snapshot = (store.inspect(job) as WorkflowJobInspection.Available).snapshot
                val created = store.create(job, snapshot.version,
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WorkflowExecutionLimits(60_000u, 60_000u, 1024u, 10u))).attempt
                val started = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
                store.transition(job, started.runId, started.version,
                    WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                        usage = WorkflowUsage(inputTokens = 9u, toolCalls = null, wallClockMs = null))).attempt
            }
            val stateFile = root.resolve(job).resolve("workflow-state.json")
            val rootJson = Json.parseToJsonElement(Files.readString(stateFile)).jsonObject
            val oldUsage = run.usage!!
            val legacyUsage = buildJsonObject {
                put("inputTokens", oldUsage.inputTokens!!.toString()); put("outputTokens", JsonNull)
                put("cachedInputTokens", JsonNull); put("toolCalls", JsonNull); put("wallClockMs", JsonNull)
            }
            val attemptList = rootJson["attempts"]!!.jsonArray
            val oldAttempt = attemptList.single().jsonObject
            fun seed(attempt: JsonObject) {
                Files.writeString(stateFile, JsonObject(rootJson + ("attempts" to JsonArray(listOf(attempt)))).toString())
            }
            val zeroUsage = JsonObject(legacyUsage + ("toolCalls" to JsonPrimitive("0")))
            val selection = WorkflowLaunchSelection("workflow-reconstruct-evidence", "evidence-only").encode()
            for ((identity, expected) in listOf(
                emptyMap<String, JsonElement>() to JsonNull,
                mapOf("harnessCapabilityId" to JsonPrimitive("agent-acp")) to JsonNull,
                mapOf("harnessCapabilityId" to JsonPrimitive("evidence-only")) to JsonNull,
                mapOf("launchSelection" to selection) to JsonNull,
            )) {
                seed(JsonObject(oldAttempt + identity + ("usage" to zeroUsage)))
                val original = Files.readString(stateFile)
                WorkflowAttemptStore.open(root).use { reopened ->
                    val attempt = (reopened.inspect(job) as WorkflowJobInspection.Available).snapshot.latestRun!!
                    assertEquals(0uL, attempt.usage!!.toolCalls)
                    assertNull(attempt.usage!!.localMeasurement)
                    val api = webRun(attempt)["usage"]!!.jsonObject
                    assertEquals(expected, api["toolCalls"])
                    assertEquals(JsonNull, api["wallClockMs"])
                    assertFalse("localMeasurement" in api)
                }
                assertEquals(original, Files.readString(stateFile))
            }

            // Older stores accepted expanded years. Keep the receipt readable and intact even
            // after an unrelated store mutation, and withhold the unsupported public timestamp.
            val expanded = WorkflowLocalMeasurement(Instant.parse("+10000-01-01T00:00:00Z"), listOf("toolCalls"))
            val historicUsage = JsonObject(zeroUsage + ("localMeasurement" to localMeasurementJson(expanded)))
            seed(JsonObject(oldAttempt + ("usage" to historicUsage)))
            WorkflowAttemptStore.open(root).use { reopened ->
                val attempt = (reopened.inspect(job) as WorkflowJobInspection.Available).snapshot.latestRun!!
                assertEquals(expanded, attempt.usage!!.localMeasurement)
                val api = webRun(attempt)["usage"]!!.jsonObject
                assertEquals(JsonPrimitive("0"), api["toolCalls"])
                assertFalse("localMeasurement" in api)
                reopened.setProgressRetentionPinned(job, attempt.runId, attempt.version, true)
            }
            val rewritten = Json.parseToJsonElement(Files.readString(stateFile)).jsonObject
            assertEquals(historicUsage, rewritten["attempts"]!!.jsonArray.single().jsonObject["usage"])
        } finally { root.toFile().deleteRecursively() }
    }
}
