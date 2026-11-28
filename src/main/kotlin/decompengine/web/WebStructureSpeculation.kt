package decompengine.web

import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Independent projection work started early on helper threads. A first structure read in a fresh JVM
 * is dominated by not-yet-compiled code, so manifest validation and the model and plan parses run side
 * by side instead of one after another (#536).
 *
 * Each task is consumed with [Task.join] exactly where the sequential order performed it, so its result
 * or original exception lands at the same point. Callers decide whether a result may stand in for the
 * sequential step. Closing the scope abandons unconsumed tasks: a pending task never runs, and a
 * running one is interrupted and awaited, so no task outlives the capture that started it.
 */
internal class WebStructureSpeculation private constructor(private val executor: ExecutorService) : AutoCloseable {
    constructor() : this(sharedExecutor)

    private val tasks = ArrayList<Task<*>>()

    fun <T> start(work: () -> T): Task<T> = Task(work).also { tasks += it }

    override fun close() {
        var interrupted = false
        for (task in tasks) interrupted = task.abandon() || interrupted
        if (interrupted) Thread.currentThread().interrupt()
    }

    inner class Task<T> internal constructor(private val work: () -> T) {
        private val state = AtomicInteger(PENDING)
        private val done = CountDownLatch(1)
        @Volatile private var value: Any? = null
        @Volatile private var failure: Throwable? = null
        private val future: Future<*> = executor.submit {
            try {
                if (state.compareAndSet(PENDING, RUNNING)) {
                    try { value = work() } catch (thrown: Throwable) { failure = thrown }
                }
            } finally { done.countDown() }
        }

        /** The task's own result, or its original exception, once it has finished. */
        @Suppress("UNCHECKED_CAST")
        fun join(): T {
            done.await()
            failure?.let { throw it }
            return value as T
        }

        /** Never run, or interrupt and await. Returns whether this thread was interrupted while waiting. */
        internal fun abandon(): Boolean {
            if (state.compareAndSet(PENDING, ABANDONED)) {
                future.cancel(false)
                return false
            }
            if (done.count == 0L) return false
            future.cancel(true)
            var interrupted = false
            while (true) {
                try { done.await(); return interrupted } catch (_: InterruptedException) { interrupted = true }
            }
        }
    }

    private companion object {
        const val PENDING = 0
        const val RUNNING = 1
        const val ABANDONED = 2
        private val threads = AtomicInteger()

        /** Captures are serialized per catalog, and each starts at most three tasks. */
        val sharedExecutor: ExecutorService = ThreadPoolExecutor(4, 4, 30, TimeUnit.SECONDS, LinkedBlockingQueue()) { runnable ->
            Thread(runnable, "structure-speculation-${threads.incrementAndGet()}").apply { isDaemon = true }
        }.apply { allowCoreThreadTimeOut(true) }
    }
}
