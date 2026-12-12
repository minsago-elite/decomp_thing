package decompengine.web

import decompengine.agent.AgentExecutionEvent
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentTaskProgress
import decompengine.agent.AgentToolEvent
import decompengine.agent.AgentWorkflowPhase
import decompengine.agent.AgentWorkflowProgress
import decompengine.agent.AgentWorkflowRunObservation
import decompengine.jobs.WorkflowExecutionLimits
import decompengine.jobs.WorkflowLocalMeasurement
import decompengine.jobs.WorkflowUsage
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.time.Clock
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

internal enum class WorkflowLimitExhaustion { WALL_CLOCK, IDLE, OUTPUT_BYTES, TOOL_CALLS }

/**
 * Observations used to enforce one attempt's recorded limits. Output is the retained byte total of
 * the attempt's own report directory; tool calls and tokens come only from metered agent progress.
 */
internal class WorkflowExecutionMeter(
    private val reportsDirectory: Path,
    private val toolCallsMetered: Boolean,
    private val maximumEntries: Int = 250_000,
    private val nanoTime: () -> Long = System::nanoTime,
    private val clock: Clock = Clock.systemUTC(),
) {
    // Missing observations and unrepresentable sums both project as unknown. Keep overflow
    // sticky so a later small receipt cannot restart a total or bypass a tool-call limit.
    internal class ObservedCount {
        private var sum: ULong? = null
        private var overflow = false

        private var exact = true

        @Synchronized fun add(delta: ULong, exactDelta: Boolean = true) {
            if (!exactDelta) exact = false
            if (overflow) return
            val previous = sum ?: 0uL
            overflow = delta > ULong.MAX_VALUE - previous
            sum = if (overflow) null else previous + delta
        }

        @Synchronized fun value(): ULong? = if (exact) sum else null
        @Synchronized fun exceeds(limit: ULong): Boolean = overflow || (sum ?: 0uL) > limit
    }

    private val toolCalls = ObservedCount()
    private val inputTokens = ObservedCount()
    private val outputTokens = ObservedCount()
    private val cachedInputTokens = ObservedCount()
    private val lastActivity = AtomicLong(nanoTime())

    fun activity() { lastActivity.set(nanoTime()) }
    fun lastActivityNanos(): Long = lastActivity.get()
    fun exceedsToolLimit(limit: ULong): Boolean = toolCallsMetered && toolCalls.exceeds(limit)

    /**
     * One agent invocation. Tool-call identities are unique only within an invocation, so each one
     * deduplicates its own updates and adds its distinct calls to the attempt total. A returned
     * receipt that reports more calls than were observed raises the total to that report.
     */
    inner class Invocation internal constructor() {
        private val identities = HashSet<String>()
        // A receipt can reach the meter before the corresponding events. Its excess
        // covers subsequent distinct IDs until the event count overtakes the receipt.
        private var reportedAhead = 0
        private var counted = 0

        fun observe(event: AgentExecutionEvent) {
            activity()
            if (event is AgentToolEvent) synchronized(this) {
                if (identities.size < 100_000) {
                    if (identities.add(event.toolCallId)) {
                        if (reportedAhead > 0) reportedAhead-- else count(1)
                    }
                } else if (event.toolCallId !in identities) {
                    // Every untracked update counts as an event, including those already covered
                    // by a receipt. Losing the identity makes the public count inexact either way.
                    if (reportedAhead > 0) {
                        reportedAhead--
                        count(0, exactDelta = false)
                    } else count(1, exactDelta = false)
                }
            }
        }

        fun receipt(receipt: AgentExecutionReceipt) {
            activity()
            val usage = (receipt.outcome as? AgentExecutionOutcome.Returned)?.result?.usage ?: return
            usage.toolCalls?.let { reported ->
                synchronized(this) {
                    val extra = (reported - counted).coerceAtLeast(0)
                    reportedAhead += extra // bounded by counted + extra, at most Int.MAX_VALUE
                    count(extra)
                }
            }
            usage.inputTokens?.let { inputTokens.add(it.toULong()) }
            usage.outputTokens?.let { outputTokens.add(it.toULong()) }
            usage.cachedInputTokens?.let { cachedInputTokens.add(it.toULong()) }
        }

        private fun count(calls: Int, exactDelta: Boolean = true) {
            // Receipts report at most Int.MAX_VALUE. Keep the full delta for attempt-level enforcement.
            counted += calls.coerceAtMost(Int.MAX_VALUE - counted)
            toolCalls.add(calls.toULong(), exactDelta)
        }
    }

    fun invocation(): Invocation = Invocation()

    /** Exact retained bytes, or null when the bounded walk could not complete (treated as exhausted). */
    fun outputBytes(): Long? {
        // isDirectory collapses absence, denied reads, links and replaced roots into false. Only
        // known absence is empty output; every other incomplete observation must fail closed.
        val root = try {
            Files.readAttributes(reportsDirectory, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) { return 0L } catch (_: java.io.IOException) { return null }
        if (!root.isDirectory) return null
        var total = 0L
        var entries = 0
        return try {
            Files.walkFileTree(reportsDirectory, object : SimpleFileVisitor<Path>() {
                override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                    if (++entries > maximumEntries) throw WalkLimit()
                    return FileVisitResult.CONTINUE
                }
                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    // The root may have been replaced after its initial metadata read.
                    if (file == reportsDirectory || ++entries > maximumEntries) throw WalkLimit()
                    total = if (Long.MAX_VALUE - total < attrs.size()) Long.MAX_VALUE else total + attrs.size()
                    return FileVisitResult.CONTINUE
                }
                // A vanished entry is no longer retained. Denied/incomplete reads cannot prove a
                // byte total and must not turn an unreadable subtree into zero/partial output.
                override fun visitFileFailed(file: Path, exc: java.io.IOException): FileVisitResult {
                    if (exc is NoSuchFileException) return FileVisitResult.CONTINUE
                    throw exc
                }
            })
            total
        } catch (_: WalkLimit) { null } catch (_: java.io.IOException) { null }
    }

    fun usage(wallClockMillis: Long): WorkflowUsage {
        val observedCalls = if (toolCallsMetered) toolCalls.value() else null
        return WorkflowUsage(
            inputTokens = inputTokens.value(),
            outputTokens = outputTokens.value(),
            cachedInputTokens = cachedInputTokens.value(),
            toolCalls = observedCalls,
            wallClockMs = wallClockMillis.coerceAtLeast(0).toULong(),
            localMeasurement = WorkflowLocalMeasurement(Instant.now(clock), if (observedCalls != null) listOf("wallClockMs", "toolCalls") else listOf("wallClockMs")),
        )
    }

    private class WalkLimit : RuntimeException(null, null, false, false)
}

/** Every agent callback is activity; tool identities and returned usage are metered, then delegated unchanged. */
internal class MeteredWorkflowProgress(
    private val delegate: AgentWorkflowProgress,
    private val meter: WorkflowExecutionMeter,
) : AgentWorkflowProgress {
    override fun beginTask(taskId: String, request: AgentExecutionRequest): AgentTaskProgress {
        meter.activity(); return metered(delegate.beginTask(taskId, request))
    }
    override fun beginTask(taskId: String, request: AgentExecutionRequest, workflowRunId: String): AgentTaskProgress {
        meter.activity(); return metered(delegate.beginTask(taskId, request, workflowRunId))
    }
    override fun phase(phase: AgentWorkflowPhase, taskId: String?, acceptedRevisionSha256: String?) {
        meter.activity(); delegate.phase(phase, taskId, acceptedRevisionSha256)
    }
    override fun runState(observation: AgentWorkflowRunObservation) { meter.activity(); delegate.runState(observation) }

    // Each task is one agent invocation with its own tool-call identity space.
    private fun metered(task: AgentTaskProgress): AgentTaskProgress {
        val invocation = meter.invocation()
        return object : AgentTaskProgress {
            override fun event(event: AgentExecutionEvent) { invocation.observe(event); task.event(event) }
            override fun complete(receipt: AgentExecutionReceipt) { invocation.receipt(receipt); task.complete(receipt) }
        }
    }
}

internal sealed interface BoundedWorkflowResult<out T> {
    data class Returned<T>(val value: T) : BoundedWorkflowResult<T>
    data class Threw(val failure: Throwable) : BoundedWorkflowResult<Nothing>
    data class Exhausted(val limit: WorkflowLimitExhaustion) : BoundedWorkflowResult<Nothing>
}

/**
 * Runs one workflow body on an owned child thread and enforces the attempt's recorded limits.
 * A breached limit or caller interruption interrupts the child, which must stop its own process
 * trees; this never returns while the child is alive. Caller interruption is rethrown after the
 * child stops, so the service records cancellation or interruption rather than an outcome.
 */
internal class BoundedWorkflowExecutor(
    private val pollMillis: Long = 250,
    private val outputPollMillis: Long = 2_000,
    private val reinterruptMillis: Long = 1_000,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    init { require(pollMillis in 1..10_000 && outputPollMillis >= pollMillis && reinterruptMillis >= pollMillis) }

    fun <T> run(limits: WorkflowExecutionLimits, meter: WorkflowExecutionMeter, body: () -> T): Pair<BoundedWorkflowResult<T>, WorkflowUsage> {
        val started = nanoTime()
        var result: BoundedWorkflowResult<T>? = null
        val child = Thread({
            result = try { BoundedWorkflowResult.Returned(body()) } catch (failure: Throwable) { BoundedWorkflowResult.Threw(failure) }
        }, "decomp-web-workflow-child").apply { isDaemon = true }
        meter.activity()
        var lastOutput: Long? = meter.outputBytes()
        child.start()
        var exhausted: WorkflowLimitExhaustion? = null
        var nextOutputCheck = started
        try {
            while (child.isAlive) {
                child.join(pollMillis)
                if (!child.isAlive) break
                val now = nanoTime()
                if (now >= nextOutputCheck) {
                    nextOutputCheck = now + TimeUnit.MILLISECONDS.toNanos(outputPollMillis)
                    val bytes = meter.outputBytes()
                    if (bytes == null || bytes.toULong() > limits.maxOutputBytes) { exhausted = WorkflowLimitExhaustion.OUTPUT_BYTES; break }
                    if (bytes != lastOutput) { if (lastOutput != null) meter.activity(); lastOutput = bytes }
                }
                exhausted = when {
                    elapsed(now, started) > limits.wallClockMs -> WorkflowLimitExhaustion.WALL_CLOCK
                    meter.exceedsToolLimit(limits.maxToolCalls) -> WorkflowLimitExhaustion.TOOL_CALLS
                    elapsed(now, meter.lastActivityNanos()) > limits.idleMs -> WorkflowLimitExhaustion.IDLE
                    else -> null
                }
                if (exhausted != null) break
            }
        } catch (interrupted: InterruptedException) {
            stop(child)
            throw interrupted
        }
        if (exhausted != null) stop(child)
        val finishedAt = nanoTime()
        val usage = meter.usage(TimeUnit.NANOSECONDS.toMillis(finishedAt - started))
        // A body that finished between samples is still held to every declared bound.
        val finished = exhausted?.let { BoundedWorkflowResult.Exhausted(it) } ?: checkNotNull(result)
        val final = if (finished is BoundedWorkflowResult.Exhausted) finished else {
            val output = meter.outputBytes()
            val limit = when {
                elapsed(finishedAt, started) > limits.wallClockMs -> BoundedWorkflowResult.Exhausted(WorkflowLimitExhaustion.WALL_CLOCK)
                meter.exceedsToolLimit(limits.maxToolCalls) ->
                    BoundedWorkflowResult.Exhausted(WorkflowLimitExhaustion.TOOL_CALLS)
                output == null || output.toULong() > limits.maxOutputBytes -> BoundedWorkflowResult.Exhausted(WorkflowLimitExhaustion.OUTPUT_BYTES)
                // Output written since the last sample is activity of unknown time, so it cannot prove idleness.
                output == lastOutput && elapsed(finishedAt, meter.lastActivityNanos()) > limits.idleMs ->
                    BoundedWorkflowResult.Exhausted(WorkflowLimitExhaustion.IDLE)
                else -> null
            }
            limit ?: finished
        }
        return final to usage
    }

    /** Interrupt repeatedly until the child exits; preserve a caller interrupt observed meanwhile. */
    private fun stop(child: Thread) {
        var interrupted = false
        var nextInterrupt = 0L
        while (child.isAlive) {
            val now = nanoTime()
            if (now >= nextInterrupt) { child.interrupt(); nextInterrupt = now + TimeUnit.MILLISECONDS.toNanos(reinterruptMillis) }
            try { child.join(pollMillis) } catch (_: InterruptedException) { interrupted = true }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    private fun elapsed(now: Long, since: Long): ULong = TimeUnit.NANOSECONDS.toMillis(maxOf(0, now - since)).toULong()
}
