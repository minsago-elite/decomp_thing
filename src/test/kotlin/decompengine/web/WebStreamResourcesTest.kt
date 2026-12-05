package decompengine.web

import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WebStreamResourcesTest {
    private fun session(id: String) = AuthorizedWebSession(id, Instant.MAX, Instant.MAX)
    private fun await(latch: CountDownLatch) = assertTrue(latch.await(5, TimeUnit.SECONDS), "Fixture deadline exceeded")
    private fun released(resources: WebStreamResources, expected: Int = 0) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (resources.snapshot().active != expected && System.nanoTime() < deadline) Thread.sleep(5)
        assertEquals(expected, resources.snapshot().active)
    }
    private fun deny(code: String, operation: () -> Unit) = assertEquals(code, assertFailsWith<WebAccessDenied>(block = operation).code)
    private fun uninterruptible(latch: CountDownLatch) {
        while (latch.count > 0) try { latch.await() } catch (_: InterruptedException) { }
    }

    @Test fun `late timer deliveries after renewal and cancellation leave the worker alone`() {
        val callbacks = mutableListOf<Runnable>()
        val scheduler = object : ScheduledThreadPoolExecutor(1) {
            override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
                callbacks.add(command)
                return super.schedule(command, 1, TimeUnit.DAYS)
            }
        }
        try {
            var now = 0L
            var deliveries = 0
            val deadline = WebRequestDeadline(scheduler, Runnable::run, AutoCloseable { deliveries++ }, 1_000, nanoTime = { now })
            now = TimeUnit.SECONDS.toNanos(2)
            deadline.renew()
            assertEquals(2, callbacks.size)
            callbacks.first().run()
            assertFalse(deadline.expired)
            deadline.cancel()
            callbacks.last().run()
            assertFalse(deadline.expired)
            assertEquals(0, deliveries)
        } finally { scheduler.shutdownNow() }
    }

    @Test fun `blocked interrupt delivery leaves the shared timer and an independent expiry running`() {
        val timer = ScheduledThreadPoolExecutor(1)
        val deliveries = deadlineDeliveries(2, "test-interrupt-")
        val blocked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val second = CountDownLatch(1)
        try {
            val first = WebRequestDeadline(timer, deliveries, AutoCloseable {
                blocked.countDown()
                uninterruptible(release)
            }, 0)
            await(blocked)
            val other = WebRequestDeadline(timer, deliveries, AutoCloseable { second.countDown() }, 0)
            await(second)
            timer.submit {}.get(5, TimeUnit.SECONDS)
            assertTrue(first.expired && other.expired)
            assertFalse(first.cancelIfLive())
            other.cancel()
            release.countDown()
            first.cancel()
        } finally {
            release.countDown()
            timer.shutdownNow()
            deliveries.shutdown()
            assertTrue(deliveries.awaitTermination(5, TimeUnit.SECONDS))
        }
    }

    @Test fun `retirement fences queued delivery before the worker can be reused`() {
        val retired = CountDownLatch(1)
        fun <T> observeCancel(future: ScheduledFuture<T>) = object : ScheduledFuture<T> by future {
            override fun cancel(mayInterruptIfRunning: Boolean): Boolean =
                future.cancel(mayInterruptIfRunning).also { retired.countDown() }
        }
        val timer = object : ScheduledThreadPoolExecutor(1) {
            override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
                observeCancel(super.schedule(command, delay, unit))
        }
        val queued = java.util.concurrent.LinkedBlockingQueue<Runnable>()
        val owner = java.util.concurrent.Executors.newSingleThreadExecutor()
        val interrupts = AtomicInteger()
        try {
            val cancelled = owner.submit {
                val worker = Thread.currentThread()
                val deadline = WebRequestDeadline(timer, queued::add, AutoCloseable {
                    interrupts.incrementAndGet()
                    worker.interrupt()
                }, 0)
                // Fence the zero-delay callback so its delivery is already queued.
                timer.submit {}.get(5, TimeUnit.SECONDS)
                assertTrue(deadline.expired)
                deadline.cancel()
                assertFalse(worker.isInterrupted)
            }
            await(retired)
            assertFalse(cancelled.isDone)
            queued.remove().run()
            cancelled.get(5, TimeUnit.SECONDS)
            assertEquals(0, interrupts.get())
            assertFalse(owner.submit<Boolean> { Thread.currentThread().isInterrupted }.get(5, TimeUnit.SECONDS))
        } finally {
            queued.poll()?.run()
            timer.shutdownNow()
            owner.shutdownNow()
        }
    }

    @Test fun `expiry during a durable append is delivered once on release`() {
        val timer = ScheduledThreadPoolExecutor(1)
        val deliveries = deadlineDeliveries(1, "test-interrupt-")
        val calls = AtomicInteger()
        try {
            val deadline = WebRequestDeadline(timer, deliveries, AutoCloseable { calls.incrementAndGet() }, 60_000)
            deadline.beginAuditAppend()
            val expiry = timer.queue.element()
            assertTrue(timer.queue.remove(expiry))
            timer.submit(expiry).get(5, TimeUnit.SECONDS)
            assertTrue(deadline.expired)
            assertEquals(0, calls.get())
            deadline.endAuditAppend()
            deadline.cancel()
            assertEquals(1, calls.get())
        } finally {
            timer.shutdownNow()
            deliveries.shutdown()
            assertTrue(deliveries.awaitTermination(5, TimeUnit.SECONDS))
        }
    }

    @Test fun `global and session admission limits leave rejected connections with the caller`() {
        val resources = WebStreamResources(maximumConnections = 3)
        val finish = CountDownLatch(1)
        val started = CountDownLatch(3)
        val closed = AtomicInteger()
        val rejected = AtomicInteger()
        try {
            for (owner in listOf("a", "a", "b")) resources.submit(session(owner), AutoCloseable { closed.incrementAndGet() }) {
                started.countDown(); finish.await()
            }
            await(started)
            deny("STREAM_LIMIT") { resources.submit(session("a"), AutoCloseable { rejected.incrementAndGet() }) { rejected.incrementAndGet() } }
            deny("STREAM_LIMIT") { resources.submit(session("c"), AutoCloseable { rejected.incrementAndGet() }) { rejected.incrementAndGet() } }
            assertEquals(3, resources.snapshot().active)
            assertEquals(0, rejected.get())
            finish.countDown(); released(resources)
            assertEquals(3, closed.get())
        } finally { finish.countDown(); assertTrue(resources.shutdown()) }
    }

    @Test fun `simultaneous sessions cannot overbook the global connection budget`() {
        val resources = WebStreamResources()
        val callers = java.util.concurrent.Executors.newFixedThreadPool(8)
        val finish = CountDownLatch(1)
        try {
            val admissions = (0 until 32).map { owner -> callers.submit<Boolean> {
                try {
                    resources.submit(session("owner-$owner"), AutoCloseable {}) { finish.await() }
                    true
                } catch (failure: WebAccessDenied) {
                    assertEquals("STREAM_LIMIT", failure.code)
                    false
                }
            } }
            assertEquals(16, admissions.count { it.get(5, TimeUnit.SECONDS) })
            assertEquals(16, resources.snapshot().active)
        } finally { finish.countDown(); callers.shutdownNow(); assertTrue(resources.shutdown()) }
    }

    @Test fun `per session limit applies before global capacity is exhausted`() {
        val resources = WebStreamResources(maximumConnections = 4)
        val finish = CountDownLatch(1)
        try {
            repeat(2) { resources.submit(session("same"), AutoCloseable {}) { finish.await() } }
            deny("STREAM_LIMIT") { resources.submit(session("same"), AutoCloseable {}) {} }
            resources.submit(session("different"), AutoCloseable {}) { finish.await() }
            assertEquals(3, resources.snapshot().active)
        } finally { finish.countDown(); assertTrue(resources.shutdown()) }
    }

    @Test fun `cancellation keeps reservation until an uncooperative writer actually exits`() {
        val resources = WebStreamResources(maximumConnections = 1)
        val started = CountDownLatch(1); val finish = CountDownLatch(1); val closed = CountDownLatch(1)
        try {
            val lease = resources.submit(session("a"), AutoCloseable { closed.countDown() }) {
                started.countDown(); uninterruptible(finish)
            }
            await(started); lease.close(); await(closed)
            deny("STREAM_LIMIT") { resources.submit(session("b"), AutoCloseable {}) {} }
            assertEquals(1, resources.snapshot().active)
            finish.countDown(); released(resources)
            resources.submit(session("b"), AutoCloseable {}) {}
            released(resources)
        } finally { finish.countDown(); assertTrue(resources.shutdown()) }
    }

    @Test fun `blocked cleanup retains its reservation without blocking another connection cleanup`() {
        val resources = WebStreamResources(maximumConnections = 2)
        val closing = CountDownLatch(1); val finish = CountDownLatch(1); val otherClosed = CountDownLatch(1)
        try {
            resources.submit(session("a"), AutoCloseable { closing.countDown(); uninterruptible(finish) }) {}
            await(closing)
            resources.submit(session("b"), AutoCloseable { otherClosed.countDown() }) {}
            await(otherClosed); released(resources, 1)
            finish.countDown(); released(resources)
        } finally { finish.countDown(); assertTrue(resources.shutdown()) }
    }

    @Test fun `deadline interrupts work and closes the connection exactly once`() {
        val resources = WebStreamResources(lifetimeMs = 1000)
        val started = CountDownLatch(1); val interrupted = CountDownLatch(1); val closed = AtomicInteger()
        try {
            val lease = resources.submit(session("a"), AutoCloseable { closed.incrementAndGet() }) {
                started.countDown()
                try { CountDownLatch(1).await() } catch (_: InterruptedException) { interrupted.countDown() }
            }
            await(started); await(interrupted); released(resources)
            repeat(5) { lease.close() }
            assertEquals(1, closed.get())
        } finally { assertTrue(resources.shutdown()) }
    }

    @Test fun `deadline interrupts a cleanup that blocks after its work has finished`() {
        val resources = WebStreamResources(maximumConnections = 1, lifetimeMs = 1000)
        val closing = CountDownLatch(1); val interrupted = CountDownLatch(1)
        try {
            // Stands in for a response close that drains request input its peer never sends.
            resources.submit(session("a"), AutoCloseable {
                closing.countDown()
                try { CountDownLatch(1).await() } catch (_: InterruptedException) { interrupted.countDown() }
            }) {}
            await(closing)
            deny("STREAM_LIMIT") { resources.submit(session("b"), AutoCloseable {}) {} }
            await(interrupted); released(resources)
            assertEquals(0, resources.snapshot().cleanupFailures)
            resources.submit(session("b"), AutoCloseable {}) {}
            released(resources)
        } finally { assertTrue(resources.shutdown()) }
    }

    @Test fun `blocked stream interrupt retains its lease through cleanup and bounded shutdown`() {
        val delivering = CountDownLatch(1)
        val releaseDelivery = CountDownLatch(1)
        val finishWork = CountDownLatch(1)
        val started = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val resources = WebStreamResources(maximumConnections = 1, shutdownTimeoutMs = 20, interruptWorker = {
            delivering.countDown()
            uninterruptible(releaseDelivery)
            it.interrupt()
        })
        try {
            val lease = resources.submit(session("a"), AutoCloseable { closed.countDown() }) {
                started.countDown()
                await(finishWork)
            }
            await(started)
            lease.close()
            await(delivering)
            await(closed)
            finishWork.countDown()
            assertFalse(resources.shutdown())
            assertEquals(1, resources.snapshot().active)
            releaseDelivery.countDown()
            released(resources)
            assertTrue(resources.shutdown())
        } finally {
            finishWork.countDown()
            releaseDelivery.countDown()
            resources.shutdown()
        }
    }

    @Test fun `work failure closes once and permits replacement without exposing diagnostics`() {
        val resources = WebStreamResources(maximumConnections = 1)
        val closed = AtomicInteger()
        try {
            resources.submit(session("a"), AutoCloseable { closed.incrementAndGet() }) { error("PRIVATE_STREAM_FIXTURE") }
            released(resources)
            resources.submit(session("b"), AutoCloseable { closed.incrementAndGet() }) {}
            released(resources)
            assertEquals(2, closed.get())
            assertEquals(0, resources.snapshot().cleanupFailures)
        } finally { assertTrue(resources.shutdown()) }
    }

    @Test fun `cleanup failure retains capacity and cannot report a clean shutdown`() {
        val resources = WebStreamResources(maximumConnections = 1)
        val attempted = CountDownLatch(1)
        resources.submit(session("a"), AutoCloseable { attempted.countDown(); error("PRIVATE_CLOSE_FIXTURE") }) {}
        await(attempted)
        assertFalse(resources.shutdown())
        assertEquals(1, resources.snapshot().active)
        assertEquals(1, resources.snapshot().cleanupFailures)
        deny("STREAMS_DRAINING") { resources.submit(session("b"), AutoCloseable {}) {} }
    }

    @Test fun `shutdown deadline is bounded and late completion can be observed without restarting work`() {
        val resources = WebStreamResources(shutdownTimeoutMs = 20)
        val started = CountDownLatch(1); val finish = CountDownLatch(1); val closed = CountDownLatch(1)
        try {
            resources.submit(session("a"), AutoCloseable { closed.countDown() }) {
                started.countDown(); uninterruptible(finish)
            }
            await(started)
            val before = System.nanoTime()
            assertFalse(resources.shutdown())
            assertTrue(System.nanoTime() - before < TimeUnit.SECONDS.toNanos(2))
            await(closed)
            assertEquals(1, resources.snapshot().active)
            deny("STREAMS_DRAINING") { resources.submit(session("b"), AutoCloseable {}) {} }
            finish.countDown(); released(resources)
            assertTrue(resources.shutdown())
        } finally { finish.countDown(); resources.shutdown() }
    }
}
