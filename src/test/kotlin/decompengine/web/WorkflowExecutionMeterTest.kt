package decompengine.web

import decompengine.agent.*
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertNull

class WorkflowExecutionMeterTest {
    @Test fun repeatedToolUpdatesAtTheIdentityCapPreserveExactUsageUntilAnUntrackedIdArrives() {
        val meter = WorkflowExecutionMeter(Path.of("reports"), true)
        val invocation = meter.invocation()
        fun observe(id: Int) {
            invocation.observe(AgentToolEvent(id.toLong(), "tool-$id", "inert", AgentToolStatus.SUCCEEDED))
        }
        repeat(100_000, ::observe)
        observe(0)
        assertEquals(100_000uL, meter.usage(1).toolCalls)
        assertFalse(meter.exceedsToolLimit(100_000uL))

        observe(100_000)
        observe(0)
        val usage = meter.usage(2)
        assertNull(usage.toolCalls)
        assertEquals(listOf("wallClockMs"), usage.localMeasurement!!.fields)
        assertTrue(meter.exceedsToolLimit(100_000uL))
        assertFalse(meter.exceedsToolLimit(100_001uL))
        observe(100_000)
        assertTrue(meter.exceedsToolLimit(100_001uL))
        assertNull(meter.usage(3).toolCalls)
    }

    @Test fun lateEventsCoveredByTheReceiptCeilingDoNotCountTwice() {
        val meter = WorkflowExecutionMeter(Path.of("reports"), true)
        val invocation = meter.invocation()
        val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
        val receipt = AgentExecutionReceipt(binding, AgentExecutionOutcome.Returned(
            AgentExecutionResult(AgentStopReason.COMPLETED, usage = AgentUsage(toolCalls = Int.MAX_VALUE))))
        invocation.receipt(receipt)
        invocation.observe(AgentToolEvent(0, "later", "inert", AgentToolStatus.SUCCEEDED))
        invocation.receipt(receipt)
        assertEquals(Int.MAX_VALUE.toULong(), meter.usage(1).toolCalls)
        assertFalse(meter.exceedsToolLimit(Int.MAX_VALUE.toULong()))
    }

    @Test fun lateEventsReconcileWithTheLargestReceiptInEitherOrder() {
        val meter = WorkflowExecutionMeter(Path.of("reports"), true)
        val invocation = meter.invocation()
        fun event(id: Long) = invocation.observe(AgentToolEvent(id, "tool-$id", "inert", AgentToolStatus.SUCCEEDED))
        val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
        fun report(n: Int) = invocation.receipt(AgentExecutionReceipt(binding, AgentExecutionOutcome.Returned(
            AgentExecutionResult(AgentStopReason.COMPLETED, usage = AgentUsage(toolCalls = n)))))
        event(1); event(2); report(3); report(2); event(2); event(3)
        assertEquals(3uL, meter.usage(1).toolCalls)
        assertFalse(meter.exceedsToolLimit(3uL))
        event(4); report(4)
        assertEquals(4uL, meter.usage(2).toolCalls)
        assertTrue(meter.exceedsToolLimit(3uL))
    }

    @Test fun overflowStaysUnknownAndExhaustedAfterAnotherObservation() {
        val count = WorkflowExecutionMeter.ObservedCount()
        count.add(ULong.MAX_VALUE)
        assertEquals(ULong.MAX_VALUE, count.value())
        count.add(1uL)
        count.add(1uL)
        assertNull(count.value())
        assertTrue(count.exceeds(ULong.MAX_VALUE))
    }

    @Test fun receiptOrderDoesNotChangeEnforcementAtTheIdentityCap() {
        val binding = AgentExecutionRequestBinding(AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64))
        val receipt = AgentExecutionReceipt(binding, AgentExecutionOutcome.Returned(
            AgentExecutionResult(AgentStopReason.COMPLETED, usage = AgentUsage(toolCalls = 100_001))))
        for (receiptFirst in listOf(true, false)) {
            val meter = WorkflowExecutionMeter(Path.of("reports"), true)
            val invocation = meter.invocation()
            fun observe(id: Int) = invocation.observe(AgentToolEvent(id.toLong(), "tool-$id", "inert", AgentToolStatus.SUCCEEDED))
            if (receiptFirst) invocation.receipt(receipt)
            repeat(100_001, ::observe)
            if (!receiptFirst) invocation.receipt(receipt)
            assertNull(meter.usage(1).toolCalls)
            assertTrue(meter.exceedsToolLimit(100_000uL))
            assertFalse(meter.exceedsToolLimit(100_001uL))
            observe(100_000)
            assertTrue(meter.exceedsToolLimit(100_001uL))
            assertNull(meter.usage(2).toolCalls)
        }
    }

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
