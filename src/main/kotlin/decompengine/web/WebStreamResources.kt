package decompengine.web

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

// Each admitted owner can have at most one outstanding interrupt. Platform threads isolate
// blocking JDK channel interruption from both the timer and the virtual-thread scheduler.
internal fun deadlineDeliveries(capacity: Int, name: String) = ThreadPoolExecutor(
    capacity, capacity, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(capacity),
    Thread.ofPlatform().daemon().name(name, 0).factory(),
)

/** Owns bounded stream work independently of HTTP and workflow executors.
 * The router must authenticate before admission. Rejection leaves connection ownership with it.
 * Accepted slots remain charged until both work and successful connection cleanup finish.
 */
internal class WebStreamResources(
    private val maximumConnections: Int = 16,
    private val maximumPerSession: Int = 2,
    private val lifetimeMs: Long = 30_000,
    private val shutdownTimeoutMs: Long = 1000,
    private val interruptWorker: (Thread) -> Unit = Thread::interrupt,
    /** Runs without the stream gate once a stopped resource releases its last reservation late. */
    private val onDrained: () -> Unit = {},
) : AutoCloseable {
    init {
        require(maximumConnections in 1..16 && maximumPerSession in 1..2)
        require(lifetimeMs in 1..30_000 && shutdownTimeoutMs in 0..5000)
    }
    private val gate = Any()
    private var stopped = false
    private val leases = mutableSetOf<Lease>()
    // Virtual-thread executors are only entered after bounded admission. Cleanup has a
    // separate executor so an uncooperative writer cannot prevent its socket being closed.
    private val workers = Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("decomp-web-stream-", 0).factory())
    private val cleanup = Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("decomp-web-stream-close-", 0).factory())
    private val interrupts = deadlineDeliveries(maximumConnections, "decomp-web-stream-interrupt-")
    private val deadlines = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "decomp-web-stream-deadline").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    internal data class Snapshot(val active: Int, val cleanupFailures: Int, val stopped: Boolean)
    internal data class Limits(val maximumConnections: Int, val maximumPerSession: Int, val lifetimeMs: Long)
    internal val limits = Limits(maximumConnections, maximumPerSession, lifetimeMs)
    fun snapshot(): Snapshot = synchronized(gate) {
        Snapshot(leases.size, leases.count { it.cleanupFailed }, stopped)
    }

    fun submit(session: AuthorizedWebSession, connection: AutoCloseable, work: () -> Unit): Lease = synchronized(gate) {
        if (stopped) throw WebAccessDenied(503, "STREAMS_DRAINING", "Event streams are shutting down.")
        if (leases.size >= maximumConnections || leases.count { it.owner == session.sessionId } >= maximumPerSession) {
            throw WebAccessDenied(429, "STREAM_LIMIT", "Event stream capacity is unavailable. Use bounded polling or retry later.")
        }
        val lease = Lease(session.sessionId, connection)
        leases += lease
        try {
            lease.deadline = deadlines.schedule({ lease.close() }, lifetimeMs, TimeUnit.MILLISECONDS)
            workers.execute {
                val run = synchronized(gate) {
                    lease.worker = Thread.currentThread()
                    !lease.cancelled
                }
                try { if (run) work() }
                catch (_: Exception) { /* Transport failure is not a workflow failure or a public diagnostic. */ }
                finally {
                    synchronized(gate) { lease.workDone = true; lease.worker = null }
                    lease.requestCleanup()
                    release(lease)
                }
            }
        } catch (failure: Exception) {
            // No router/body callback has run; keep ownership with the caller on failed admission.
            lease.deadline?.cancel(false)
            leases.remove(lease)
            throw WebAccessDenied(503, "STREAMS_DRAINING", "Event stream admission is unavailable.")
        }
        lease
    }

    internal inner class Lease internal constructor(internal val owner: String, private val connection: AutoCloseable) : AutoCloseable {
        internal var worker: Thread? = null
        private var cleaner: Thread? = null
        internal var deadline: ScheduledFuture<*>? = null
        internal var cancelled = false
        internal var interrupting = false
        internal var workDone = false
        private var cleanupStarted = false
        internal var cleanupDone = false
        internal var cleanupFailed = false

        override fun close() {
            synchronized(gate) {
                if (this !in leases || cancelled) return
                cancelled = true
                // Work and cleanup each have a single-use thread. Retain the lease through delivery.
                val owners = listOfNotNull(worker, cleaner)
                if (owners.isNotEmpty()) {
                    interrupting = true
                    interrupts.execute {
                        try { owners.forEach(interruptWorker) } finally {
                            synchronized(gate) { interrupting = false }
                            release(this)
                        }
                    }
                }
                requestCleanup()
            }
        }

        internal fun requestCleanup() = synchronized(gate) {
            if (cleanupStarted) return@synchronized
            cleanupStarted = true
            try {
                cleanup.execute {
                    var succeeded = false
                    // Closing can block draining unread request input. The lifetime stays armed until it
                    // returns, and a lease that has already ended closes under a pending interrupt.
                    if (synchronized(gate) { cleaner = Thread.currentThread(); cancelled }) Thread.currentThread().interrupt()
                    try { connection.close(); succeeded = true }
                    catch (_: Exception) { /* Retain the reservation if closure could not be established. */ }
                    finally {
                        synchronized(gate) {
                            cleaner = null
                            deadline?.cancel(false)
                            cleanupDone = succeeded; cleanupFailed = !succeeded
                        }
                        release(this)
                    }
                }
            } catch (_: Exception) { cleanupFailed = true; deadline?.cancel(false) }
        }
    }

    private fun release(lease: Lease) {
        val drained = synchronized(gate) {
            lease.workDone && lease.cleanupDone && !lease.interrupting && leases.remove(lease) && stopped && leases.isEmpty()
        }
        // An owner whose bounded shutdown gave up must still learn when the last stream finally ends.
        if (drained) try { onDrained() } catch (_: Exception) { /* The owner reports its own cleanup failure. */ }
    }

    /** A false result preserves outstanding reservations; it must not be reported as clean shutdown. */
    fun shutdown(): Boolean {
        val active = synchronized(gate) { stopped = true; leases.toList() }
        active.forEach { it.close() }
        deadlines.shutdownNow()
        interrupts.shutdown()
        workers.shutdown()
        cleanup.shutdown()
        val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(shutdownTimeoutMs)
        fun await(executor: java.util.concurrent.ExecutorService): Boolean {
            val remaining = (until - System.nanoTime()).coerceAtLeast(0)
            return try { executor.awaitTermination(remaining, TimeUnit.NANOSECONDS) }
            catch (_: InterruptedException) { Thread.currentThread().interrupt(); false }
        }
        val workersStopped = await(workers)
        val cleanupStopped = await(cleanup)
        val deadlinesStopped = await(deadlines)
        return await(interrupts) && workersStopped && cleanupStopped && deadlinesStopped && snapshot().active == 0
    }

    override fun close() { shutdown() }
}

/**
 * Per-request close deadline. A streaming download renews it while it makes progress: each renewal allows another
 * idle interval, never beyond an absolute lifetime, so a stalled or abandoned client releases its descriptors.
 */
internal class WebRequestDeadline(
    private val scheduler: java.util.concurrent.ScheduledExecutorService,
    private val deliveries: Executor,
    private val target: AutoCloseable,
    initialMs: Long,
    private val idleMs: Long = DOWNLOAD_IDLE_MS,
    private val maximumMs: Long = DOWNLOAD_MAXIMUM_MS,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private val started = nanoTime()
    private var lastRenewal = started
    @Volatile var expired = false
        private set
    private var auditAppend = false
    private var pendingInterrupt = false
    private var delivery: CompletableFuture<Void>? = null
    private var generation = 0L
    private var future: ScheduledFuture<*>? = schedule(initialMs)

    // A cancelled future may already be running and waiting for the monitor. Only the
    // current generation may interrupt the owner. The callback must never perform blocking I/O.
    private fun schedule(delayMs: Long): ScheduledFuture<*>? {
        val ticket = ++generation
        return try {
            scheduler.schedule({
                synchronized(this) {
                    if (ticket == generation) {
                        expired = true
                        pendingInterrupt = true
                        if (!auditAppend) {
                            delivery = CompletableFuture.runAsync({
                                val claimed = synchronized(this) { claimInterrupt() }
                                if (claimed) deliverExpiry()
                            }, deliveries)
                        }
                    }
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: java.util.concurrent.RejectedExecutionException) { expired = true; null }
    }

    // Called under the state monitor. Only the claimant may touch the target, outside the monitor.
    private fun claimInterrupt(): Boolean {
        if (!pendingInterrupt || auditAppend) return false
        pendingInterrupt = false
        return true
    }

    private fun deliverExpiry() {
        try { target.close() } catch (_: Exception) {}
    }

    // On return, any already-started delivery has finished. WebAuditLog can drain its flag
    // before opening a channel. Expiry still advances on time while the transaction owns it.
    fun beginAuditAppend() {
        val dispatched = synchronized(this) {
            auditAppend = true
            delivery
        }
        dispatched?.join()
    }

    fun endAuditAppend() {
        val deferred = synchronized(this) {
            auditAppend = false
            claimInterrupt()
        }
        // Runs on the request owner after the durable channel has closed.
        if (deferred) deliverExpiry()
    }

    /** Called after successful progress; renewals are coalesced to at most one per second. */
    fun renew() = synchronized(this) {
        val now = nanoTime()
        if (expired || now - lastRenewal < 1_000_000_000L) return@synchronized
        val remaining = maximumMs - (now - started) / 1_000_000
        if (remaining <= 0 || future?.cancel(false) != true) return@synchronized
        lastRenewal = now
        future = schedule(minOf(idleMs, remaining))
    }

    private fun retire() {
        generation++
        pendingInterrupt = false
        future?.cancel(false)
        future = null
    }

    // Atomic handoff from header parsing. An expired watchdog still owns refusal cleanup.
    @Synchronized fun cancelIfLive(): Boolean {
        if (expired || future == null) return false
        retire()
        return true
    }

    fun cancel() {
        val dispatched = synchronized(this) {
            retire()
            delivery
        }
        // Join even a queued delivery before returning this worker to its admission pool.
        dispatched?.join()
    }

    companion object {
        // Identity-keyed per request: HttpExchange attributes are shared by every exchange of one HttpContext.
        private val active = java.util.Collections.synchronizedMap(java.util.IdentityHashMap<Any, WebRequestDeadline>())
        fun register(exchange: Any, deadline: WebRequestDeadline) { active[exchange] = deadline }
        fun release(exchange: Any) { active.remove(exchange) }
        fun of(exchange: Any): WebRequestDeadline? = active[exchange]
        /** Matches the bootstrap `downloadIdleMs` limit. */
        const val DOWNLOAD_IDLE_MS = 120_000L
        const val DOWNLOAD_MAXIMUM_MS = 60L * 60 * 1000
    }
}
