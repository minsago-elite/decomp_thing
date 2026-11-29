package decompengine.web

import decompengine.agent.*
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class WorkflowExecutionMeterTest {
    @Test fun measurementCarriesOnlyApplicableLocalFields() {
        val time = Instant.parse("2026-09-05T00:00:02Z")
        val meter = WorkflowExecutionMeter(Path.of("reports"), true, clock = Clock.fixed(time, ZoneOffset.UTC))
        val invocation = meter.invocation()
        val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
        fun receipt(usage: AgentUsage) = AgentExecutionReceipt(binding, AgentExecutionOutcome.Returned(
            AgentExecutionResult(AgentStopReason.COMPLETED, usage = usage)))

        invocation.receipt(receipt(AgentUsage(inputTokens = 8)))
        val partial = meter.usage(900)
        assertEquals(time, partial.localMeasurement!!.sampledAt)
        assertEquals(listOf("wallClockMs"), partial.localMeasurement!!.fields)
        assertNull(partial.toolCalls)
        assertEquals(900uL, partial.wallClockMs)

        meter.invocation().receipt(receipt(AgentUsage(inputTokens = 3, outputTokens = 0, toolCalls = 0)))
        val measured = meter.usage(950)
        assertEquals(listOf("wallClockMs", "toolCalls"), measured.localMeasurement!!.fields)
        assertEquals(0uL, measured.toolCalls)
        assertEquals(11uL, measured.inputTokens)
        assertEquals(0uL, measured.outputTokens)
        assertNull(measured.cachedInputTokens)
    }
}
