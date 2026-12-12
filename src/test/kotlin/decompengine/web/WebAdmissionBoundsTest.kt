package decompengine.web

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Admission is bounded (16 workers, 64 queued requests, 2 responders) and overload is answered, not dropped:
 * a request that finds everything taken receives a stable 429 with retry guidance from a small responder
 * pool, and only when that is also busy is the connection closed. Saturation is established from the
 * server's own executor sample, never from a sleep, so the outcome is deterministic under CI load.
 */
class WebAdmissionBoundsTest {
    @TempDir lateinit var directory: Path
    private val pinned = mutableListOf<Socket>()

    @AfterTest fun closePinned() { pinned.forEach { runCatching { it.close() } }; pinned.clear() }

    /** A complete header block with only part of a declared body: holds a worker inside its handler. */
    private fun pin(port: Int) {
        val socket = Socket("127.0.0.1", port)
        socket.getOutputStream().write(("POST /w/api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
            "Content-Type: application/json\r\nAccept: application/json\r\nContent-Length: 1024\r\n\r\n{\"token\":\"x").toByteArray())
        socket.getOutputStream().flush()
        pinned += socket
    }

    /** An unfinished header block: holds a worker while the JDK parses headers, before any handler runs. */
    private fun slowHeaders(port: Int): Socket = Socket("127.0.0.1", port).also { socket ->
        socket.getOutputStream().write("GET /w/api/v1/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nX-Slow: ".toByteArray())
        socket.getOutputStream().flush()
        pinned += socket
    }

    private class Raw(val status: Int?, val headers: Map<String, String>, val body: String, val failure: String?)

    /** One request over its own connection; a reset or timeout is reported instead of thrown. */
    private fun send(port: Int, request: String, timeoutMs: Int = 4_000): Raw = try {
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = timeoutMs
            socket.getOutputStream().write(request.toByteArray())
            socket.getOutputStream().flush()
            val text = socket.getInputStream().readBytes().decodeToString()
            if (text.isEmpty()) Raw(null, emptyMap(), "", "closed without a response") else {
                val head = text.substringBefore("\r\n\r\n").lines()
                Raw(head.first().split(' ')[1].toInt(),
                    head.drop(1).filter { ':' in it }.associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() },
                    text.substringAfter("\r\n\r\n", ""), null)
            }
        }
    } catch (e: java.net.SocketTimeoutException) { Raw(null, emptyMap(), "", "timeout") }
    catch (e: java.io.IOException) { Raw(null, emptyMap(), "", "${e.javaClass.simpleName}") }

    private fun get(port: Int, timeoutMs: Int = 4_000, path: String = "/w/api/v1/bootstrap", headers: String = "") =
        send(port, "GET $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nAccept: application/json\r\n${headers}Connection: close\r\n\r\n", timeoutMs)

    private fun await(description: String, timeoutMs: Long = 30_000, condition: () -> Boolean) {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (!condition()) {
            check(System.nanoTime() < deadline) { "timed out waiting for $description" }
            Thread.sleep(20)
        }
    }

    private fun awaitServing(port: Int) {
        val deadline = System.nanoTime() + 20_000_000_000L
        var last: Raw
        do { Thread.sleep(100); last = get(port, 2_000) } while (last.status != 401 && System.nanoTime() < deadline)
        assertEquals(401, last.status, "the server did not recover after the load was released (${last.failure})")
    }

    /** Socket-level end of stream: the server closed this connection. */
    private fun closedByServer(socket: Socket, timeoutMs: Int = 10_000): Boolean = try {
        socket.soTimeout = timeoutMs
        socket.getInputStream().readBytes()
        true
    } catch (_: java.net.SocketTimeoutException) { false } catch (_: java.io.IOException) { true }

    /** Keep the peer open even after reading the refusal, so only server-side cleanup can release it. */
    private fun stalledBody(port: Int, chunked: Boolean, headers: String = "", path: String = "/w/api/v1/session"): Socket = Socket("127.0.0.1", port).also { socket ->
        pinned += socket
        val framing = if (chunked) "Transfer-Encoding: chunked\r\n\r\n100000\r\nx" else "Content-Length: 1048576\r\n\r\nx"
        socket.getOutputStream().write(("POST $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n" +
            "Accept: application/json\r\n" + headers + framing).toByteArray())
        socket.getOutputStream().flush()
    }

    private fun assertRefusalClosed(socket: Socket, status: Int, code: String, timeoutMs: Int = 5_000) {
        socket.soTimeout = timeoutMs
        // readBytes must reach EOF without closing the client, not merely receive the response headers.
        val response = socket.getInputStream().readBytes().decodeToString()
        assertEquals(status.toString(), response.substringBefore("\r\n").split(' ')[1], response)
        assertEquals(code, Json.parseToJsonElement(response.substringAfter("\r\n\r\n")).jsonObject
            .getValue("error").jsonObject.getValue("code").jsonPrimitive.content)
        assertFalse(socket.isClosed, "the peer was not released by the test")
    }

    private fun descriptorCount(): Long? = Path.of("/proc/self/fd").takeIf(Files::isDirectory)?.let { descriptors ->
        Files.list(descriptors).use { it.count() }
    }

    private fun awaitDescriptors(baseline: Long?, retainedPeers: Int) {
        if (baseline != null) await("server descriptors recovered while client peers remain open") {
            // The client ends intentionally remain open; allow unrelated JVM housekeeping descriptors.
            descriptorCount()!! <= baseline + retainedPeers + DESCRIPTOR_ALLOWANCE
        }
    }

    private fun server(limits: WebAdmissionLimits = WebAdmissionLimits(requestDeadlineMs = 120_000)) =
        UploadServer("127.0.0.1", 0, directory.resolve("jobs"), uiMode = WebUiMode.SPA, basePath = "/w/",
            admissionLimits = limits).also { it.start() }

    private fun withSaturatedPool(server: UploadServer, checkResponse: () -> Unit) {
        val limits = WebAdmissionLimits()
        val running = CountDownLatch(limits.workerThreads)
        val release = CountDownLatch(1)
        try {
            repeat(limits.workerThreads) {
                server.submitRequestWorkForTest {
                    running.countDown()
                    release.await()
                }
            }
            assertTrue(running.await(20, TimeUnit.SECONDS), "every worker entered its assigned task")
            repeat(limits.queueCapacity) { server.submitRequestWorkForTest {} }
            awaitOccupied(server)
            checkResponse()
        } finally {
            release.countDown()
        }
    }

    /** A completed probe response can precede the executor task's finally block by a short interval. */
    private fun awaitIdle(server: UploadServer) {
        val deadline = System.nanoTime() + 5_000_000_000L
        while (server.admissionSnapshot() != UploadServer.AdmissionSnapshot(0, 0, 0) &&
            System.nanoTime() < deadline) Thread.sleep(10)
        assertEquals(UploadServer.AdmissionSnapshot(0, 0, 0), server.admissionSnapshot(),
            "the baseline probe must release admission before the saturation workload")
    }

    /** Waits on observed occupancy instead of a fixed delay, so a slow host cannot probe before saturation. */
    private fun awaitOccupied(server: UploadServer, responders: Int = 0) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (server.admissionSnapshot().let { it.workers < 16 || it.queued < 64 || it.responders < responders } &&
            System.nanoTime() < deadline) Thread.sleep(10)
        val observed = server.admissionSnapshot()
        assertTrue(observed.workers == 16 && observed.queued == 64 && observed.responders >= responders,
            "pinned requests did not occupy every admission slot: $observed")
    }

    /** Overload must not strand an admission slot: stop drains, releases ownership and a replacement starts. */
    private fun assertReleased(server: UploadServer) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (server.admissionSnapshot().let { it.workers + it.queued + it.responders } != 0 && System.nanoTime() < deadline) Thread.sleep(10)
        assertEquals(UploadServer.AdmissionSnapshot(0, 0, 0), server.admissionSnapshot())
        server.stop()
        UploadServer("127.0.0.1", 0, directory.resolve("jobs"), uiMode = WebUiMode.SPA, basePath = "/w/").also { it.start() }.stop()
    }

    @Test
    fun `a saturated server answers with a stable 429 and retry guidance, then recovers when load is released`() {
        val server = server()
        try {
            val port = server.serverPort
            assertEquals(401, get(port).status, "an idle server answers normally")
            awaitIdle(server)
            withSaturatedPool(server) {
                for (attempt in 1..3) {
                    val response = get(port)
                    assertEquals(429, response.status, "attempt $attempt under overload: ${response.failure}")
                    assertTrue(response.headers.getValue("content-type").startsWith("application/json"))
                    assertEquals("30", response.headers["retry-after"], "retry guidance header")
                    assertEquals("no-store", response.headers["cache-control"])
                    assertEquals("close", response.headers["connection"]?.lowercase())
                    val error = Json.parseToJsonElement(response.body).jsonObject.getValue("error").jsonObject
                    assertEquals("SERVER_BUSY", error.getValue("code").jsonPrimitive.content)
                    assertEquals("true", error.getValue("retryable").jsonPrimitive.content)
                    assertEquals("30000", error.getValue("retryAfterMs").jsonPrimitive.content)
                    assertFalse(response.body.contains("/"), "the overload body is fixed safe text")
                }
                assertEquals(3L, server.capacity.overloadResponses.get())
            }
            awaitServing(port)
            assertReleased(server)
        } finally { closePinned(); runCatching { server.stop() } }
    }

    @Test
    fun `when even the responder tier is busy the connection is closed, never buffered, and the server recovers`() {
        val server = server()
        try {
            val port = server.serverPort
            withSaturatedPool(server) {
                // Two unfinished header blocks overflow to, and occupy, both responder threads.
                repeat(2) { slowHeaders(port) }
                await("both responders occupied") { server.admissionSample().activeResponders == 2 }
                awaitOccupied(server, responders = 2)
                val results = (1..3).map { get(port, 3_000) }
                for (result in results) {
                    assertTrue(result.status == null && result.failure != null && result.failure != "timeout",
                        "expected a closed connection; status=${result.status}, failure=${result.failure}")
                }
                assertTrue(server.capacity.overloadConnectionsClosed.get() >= 3)
            }
            closePinned()
            awaitServing(port)
            assertReleased(server)
        } finally { closePinned(); runCatching { server.stop() } }
    }

    @Test
    fun `expiry during a successful session audit preserves the durable record and releases its worker`() {
        val root = Files.createDirectory(directory.resolve("jobs"))
        val server = UploadServer("127.0.0.1", 0, root, uiMode = WebUiMode.SPA, basePath = "/w/",
            admissionLimits = WebAdmissionLimits(workerThreads = 1, headerDeadlineMs = 60_000, requestDeadlineMs = 30_000))
        val channel = java.util.concurrent.atomic.AtomicReference<java.nio.channels.FileChannel>()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val append: (java.nio.channels.FileChannel, java.nio.ByteBuffer) -> Unit = { file, bytes ->
            channel.set(file)
            entered.countDown()
            check(release.await(15, TimeUnit.SECONDS))
            while (bytes.hasRemaining()) file.write(bytes)
        }
        WebAuditLog::class.java.getDeclaredField("append").apply { isAccessible = true }.set(server.audit, append)
        val timers = UploadServer::class.java.getDeclaredField("requestDeadlines").apply { isAccessible = true }
            .get(server) as java.util.concurrent.ScheduledThreadPoolExecutor
        val caller = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            server.start()
            val port = server.serverPort
            val token = server.issueBrowserBootstrap().token
            val login = caller.submit<Raw> {
                send(port, "POST /w/api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                    "Content-Type: application/json\r\nContent-Length: ${token.length + 12}\r\nConnection: close\r\n\r\n" +
                    "{\"token\":\"$token\"}", 15_000)
            }
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            assertTrue(channel.get().isOpen)
            // Deliver the actual pending request timer on its scheduler while the channel is open.
            // The only other timer belongs to header parsing and has the later 60-second deadline.
            val expiry = checkNotNull(timers.queue.peek())
            assertTrue(timers.queue.remove(expiry))
            timers.submit(expiry).get(5, TimeUnit.SECONDS)
            release.countDown()
            val response = login.get(10, TimeUnit.SECONDS)
            assertEquals(200, response.status)
            awaitIdle(server)
            assertFalse(channel.get().isOpen)
            assertEquals(1L, server.capacity.requestDeadlineClosures.get())
            val page = WebAuditLog(root).read()
            assertTrue(page.complete)
            assertEquals(0L, page.unrecordedEntries)
            val entry = page.entries.single()
            assertEquals(WebAuditAction.SESSION_START, entry.action)
            assertEquals(WebAuditOutcome.ACCEPTED, entry.outcome)
            assertEquals(response.headers.getValue("x-request-id"), entry.requestId)
            val cookie = response.headers.getValue("set-cookie").substringBefore(';')
            assertEquals(200, get(port, path = "/w/api/v1/capacity", headers = "Cookie: $cookie\r\n").status)
            awaitIdle(server)
            assertEquals(0, openDescriptorsUnder(root.resolve(".web-audit")))
        } finally {
            release.countDown()
            caller.shutdownNow()
            server.stop()
        }
    }

    @Test
    fun `ordinary handler expiry releases its resource and the worker serves the next request`() {
        val interrupted = CountDownLatch(1)
        val release = CountDownLatch(1)
        val pause = java.util.concurrent.atomic.AtomicBoolean(false)
        val resource = directory.resolve("handler-resource")
        Files.writeString(resource, "fixture")
        val clock = object : WebAccessClock by SystemWebAccessClock {
            override fun nanoTime(): Long {
                if (pause.compareAndSet(true, false)) {
                    Files.newInputStream(resource).use {
                        try { release.await() } catch (stop: InterruptedException) {
                            interrupted.countDown()
                            throw stop
                        }
                    }
                }
                return System.nanoTime()
            }
        }
        val server = UploadServer("127.0.0.1", 0, directory.resolve("jobs"), uiMode = WebUiMode.SPA,
            basePath = "/w/", admissionLimits = WebAdmissionLimits(workerThreads = 1, requestDeadlineMs = 1_000),
            webAccessClock = clock)
        try {
            server.start()
            val token = server.issueBrowserBootstrap().token
            val port = server.serverPort
            pause.set(true)
            send(port, "POST /w/api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                "Content-Type: application/json\r\nContent-Length: ${token.length + 12}\r\nConnection: close\r\n\r\n" +
                "{\"token\":\"$token\"}")
            assertTrue(interrupted.await(3, TimeUnit.SECONDS), "the handler received its deadline")
            awaitIdle(server)
            assertEquals(0, openDescriptorsUnder(resource))
            assertEquals(1L, server.capacity.requestDeadlineClosures.get())
            assertEquals(401, get(server.serverPort).status)
        } finally {
            release.countDown()
            server.stop()
        }
    }

    @Test
    fun `clients that never finish their headers release every worker at the header deadline`() {
        val server = server(WebAdmissionLimits(headerDeadlineMs = 300))
        try {
            val port = server.serverPort
            val slow = (1..16 + 4).map { slowHeaders(port) }
            await("every unfinished header block to be closed") { server.capacity.headerDeadlineClosures.get() >= 20 }
            slow.forEach { assertTrue(closedByServer(it), "the server closes an unfinished header block") }
            await("idle workers") { server.admissionSample().activeWorkers == 0 }
            assertEquals(401, get(port).status, "freed workers serve new requests")
        } finally { closePinned(); server.stop() }
    }

    @Test
    fun `a stalled upload body is closed at its deadline and releases its worker and staged file handles`() {
        val server = server(WebAdmissionLimits(uploadDeadlineMs = 2_000))
        try {
            val port = server.serverPort
            val token = server.issueBrowserBootstrap().token
            val login = send(port, "POST /w/api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                "Content-Type: application/json\r\nAccept: application/json\r\nContent-Length: ${token.length + 12}\r\nConnection: close\r\n\r\n" +
                "{\"token\":\"$token\"}")
            assertEquals(200, login.status)
            val cookie = login.headers.getValue("set-cookie").substringBefore(';')
            val csrf = Json.parseToJsonElement(login.body).jsonObject.getValue("data").jsonObject.getValue("csrfToken").jsonPrimitive.content
            val upload = Socket("127.0.0.1", port)
            pinned += upload
            upload.getOutputStream().write(("POST /w/api/v1/jobs HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                "Cookie: $cookie\r\nX-CSRF-Token: $csrf\r\nIdempotency-Key: stalled_upload_0123456789\r\nAccept: application/json\r\n" +
                "Content-Type: multipart/form-data; boundary=b\r\nContent-Length: 1048576\r\n\r\n" +
                "--b\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"slow.elf\"\r\n\r\n\u007fELF").toByteArray())
            upload.getOutputStream().flush()
            assertTrue(closedByServer(upload), "the server ends a stalled upload")
            await("the stalled exchange to release its worker") { server.admissionSample().activeWorkers == 0 }
            assertTrue(server.capacity.requestDeadlineClosures.get() >= 1)
            await("no open descriptor under job storage") { openDescriptorsUnder(directory.resolve("jobs")) == 0 }
            await("no retained upload stage") {
                !Files.exists(directory.resolve("jobs")) || Files.list(directory.resolve("jobs")).use { entries ->
                    entries.noneMatch { it.fileName.toString().startsWith(".upload-") }
                }
            }
            assertEquals(401, get(port).status)
        } finally { closePinned(); server.stop() }
    }

    @Test
    fun `header count and byte refusals abort stalled fixed and chunked bodies without peer cleanup`() {
        val server = server(WebAdmissionLimits(workerThreads = 1, queueCapacity = 1, headerDeadlineMs = 1_000,
            requestDeadlineMs = 120_000, maxHeaderCount = 8, maxHeaderBytes = 1024))
        try {
            val port = server.serverPort
            assertEquals(401, get(port).status)
            await("idle worker before descriptor baseline") { server.admissionSample().activeWorkers == 0 }
            val baseline = descriptorCount()
            val excessive = listOf((1..10).joinToString("") { "X-Fill-$it: value\r\n" }, "X-Fill: ${"x".repeat(2048)}\r\n")
            for (headers in excessive) for (chunked in listOf(false, true)) {
                val socket = stalledBody(port, chunked, headers)
                assertRefusalClosed(socket, 431, "HEADERS_TOO_LARGE")
                await("rejected body to release its worker") { server.admissionSample().activeWorkers == 0 }
                awaitDescriptors(baseline, pinned.size)
                // Exercise reuse of the only worker after each interrupt; its interrupt flag must not leak.
                assertEquals(401, get(port).status)
            }
            assertEquals(4L, server.capacity.headerLimitRejections.get())
            assertEquals(4L, server.capacity.headerDeadlineClosures.get())
            assertEquals(0L, server.capacity.requestDeadlineClosures.get(), "refusals use the header watchdog")
            assertEquals(0, openDescriptorsUnder(directory.resolve("jobs")))
        } finally { closePinned(); server.stop() }
    }

    @Test
    fun `authorization refusals abort stalled fixed and chunked bodies at the request deadline`() {
        val limits = WebAdmissionLimits(workerThreads = 1, queueCapacity = 1, requestDeadlineMs = 1_000)
        val server = server(limits)
        try {
            val port = server.serverPort
            assertEquals(401, get(port).status)
            await("idle worker before descriptor baseline") { server.admissionSample().activeWorkers == 0 }
            val baseline = descriptorCount()
            // A well-formed mutation without a session passes the header limits, so the header watchdog is
            // retired. The JDK response close then drains the unfinished body under the request deadline alone.
            val unauthenticated = "Origin: http://127.0.0.1:$port\r\nContent-Type: application/json\r\n"
            // Each framing holds more peers open than the descriptor allowance, so one leak per refusal is caught.
            val peersPerFraming = DESCRIPTOR_ALLOWANCE + 2
            for (chunked in listOf(false, true)) repeat(peersPerFraming) { peer ->
                val framing = if (chunked) "chunked" else "fixed-length"
                // One cutoff per refusal, taken before the request is sent: the deadline is armed later still.
                val cutoff = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limits.requestDeadlineMs + SCHEDULING_TOLERANCE_MS)
                fun remainingMs() = TimeUnit.NANOSECONDS.toMillis(cutoff - System.nanoTime()).toInt().coerceAtLeast(1)
                val socket = stalledBody(port, chunked, unauthenticated, path = "/w/api/v1/agent/preflight")
                try { assertRefusalClosed(socket, 401, "SESSION_REQUIRED", remainingMs()) } catch (_: java.net.SocketTimeoutException) {
                    fail("$framing peer $peer: the server had not closed the stalled peer by the request deadline cutoff")
                }
                assertTrue(System.nanoTime() < cutoff, "$framing peer $peer: the server closed after the request deadline cutoff")
                // The sole worker must already serve again; its interrupt flag must not leak into this request.
                val reuse = get(port, remainingMs())
                assertEquals(401, reuse.status, "$framing peer $peer: worker reuse (${reuse.failure})")
                assertTrue(System.nanoTime() < cutoff, "$framing peer $peer: the worker was reused after the request deadline cutoff")
                await("refused body to release its worker") { server.admissionSample().activeWorkers == 0 }
                awaitDescriptors(baseline, pinned.size)
            }
            assertEquals(2L * peersPerFraming, server.capacity.requestDeadlineClosures.get())
            assertEquals(0L, server.capacity.headerDeadlineClosures.get(), "an admitted request retires the header watchdog")
            assertEquals(0L, server.capacity.headerLimitRejections.get())
            assertEquals(0, openDescriptorsUnder(directory.resolve("jobs")))
        } catch (failure: Throwable) {
            // A request still stalled past its cutoff also fails stop(); report the assertion, not that.
            closePinned(); runCatching { server.stop() }
            throw failure
        }
        closePinned(); server.stop()
    }

    @Test
    fun `overload refusals abort stalled fixed and chunked bodies and release the responder`() {
        val server = server(WebAdmissionLimits(workerThreads = 1, queueCapacity = 1, responderThreads = 1,
            headerDeadlineMs = 1_000, requestDeadlineMs = 120_000))
        try {
            val port = server.serverPort
            assertEquals(401, get(port).status)
            await("idle worker before saturation") { server.admissionSample().activeWorkers == 0 }
            pin(port)
            await("first pinned request to occupy the worker") { server.admissionSample().activeWorkers == 1 }
            pin(port)
            await("one active worker and one queued request") {
                server.admissionSample().let { it.activeWorkers == 1 && it.queuedRequests == 1 }
            }
            val baseline = descriptorCount()
            for (chunked in listOf(false, true)) {
                val socket = stalledBody(port, chunked)
                assertRefusalClosed(socket, 429, "SERVER_BUSY")
                await("refused body to release the responder") { server.admissionSample().activeResponders == 0 }
                awaitDescriptors(baseline, pinned.size - 2)
                assertEquals(429, get(port).status, "the same responder serves another refusal after interruption")
                await("reused responder to finish") { server.admissionSample().activeResponders == 0 }
            }
            assertEquals(2L, server.capacity.headerDeadlineClosures.get())
            assertEquals(0L, server.capacity.requestDeadlineClosures.get())
            closePinned()
            awaitServing(port)
        } finally { closePinned(); server.stop() }
    }

    @Test
    fun `oversized header blocks are refused and capacity reports aggregate outcomes without request content`() {
        val server = server()
        try {
            val port = server.serverPort
            val many = (1..150).joinToString("") { "X-Fill-$it: value\r\n" }
            val refused = get(port, headers = many)
            assertEquals(431, refused.status)
            assertEquals("HEADERS_TOO_LARGE", Json.parseToJsonElement(refused.body).jsonObject.getValue("error").jsonObject
                .getValue("code").jsonPrimitive.content)
            val token = server.issueBrowserBootstrap().token
            val login = send(port, "POST /w/api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                "Content-Type: application/json\r\nAccept: application/json\r\nContent-Length: ${token.length + 12}\r\nConnection: close\r\n\r\n" +
                "{\"token\":\"$token\"}")
            val cookie = login.headers.getValue("set-cookie").substringBefore(';')
            get(port, path = "/w/api/v1/jobs/${"a".repeat(32)}?private=/home/secret", headers = "Cookie: $cookie\r\n")
            // An event stream answers from its own worker after the HTTP handler returned; it is still counted once.
            val stream = send(port, "GET /w/api/v1/jobs/${"b".repeat(32)}/runs/run_missing/events HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n" +
                "Accept: text/event-stream\r\nCookie: $cookie\r\nConnection: close\r\n\r\n")
            assertEquals(404, stream.status, stream.failure)
            await("the stream outcome to be recorded") { reasons(Json.parseToJsonElement(get(port, path = "/w/api/v1/capacity",
                headers = "Cookie: $cookie\r\n").body).jsonObject.getValue("data").jsonObject)["NOT_FOUND"] == 1L }
            val response = get(port, path = "/w/api/v1/capacity", headers = "Cookie: $cookie\r\n")
            assertEquals(200, response.status, response.body)
            val body = Json.parseToJsonElement(response.body).jsonObject
            assertEquals("capacity", body.getValue("kind").jsonPrimitive.content)
            val data = body.getValue("data").jsonObject
            val schema = Json.parseToJsonElement(Files.readString(Path.of("contracts/web/v1/contract.schema.json"))).jsonObject
                .getValue("definitions").jsonObject.getValue("capacity").jsonObject.getValue("properties").jsonObject
            assertEquals(schema.keys, data.keys)
            for (section in listOf("http", "streams", "outcomes")) assertEquals(
                schema.getValue(section).jsonObject.getValue("properties").jsonObject.keys, data.getValue(section).jsonObject.keys, section)
            val http = data.getValue("http").jsonObject
            assertEquals(16, http.getValue("workerLimit").jsonPrimitive.content.toInt())
            assertEquals(64, http.getValue("queueCapacity").jsonPrimitive.content.toInt())
            assertEquals("10000", http.getValue("headerDeadlineMs").jsonPrimitive.content)
            assertEquals("120000", http.getValue("requestDeadlineMs").jsonPrimitive.content)
            val streams = data.getValue("streams").jsonObject
            assertEquals(2, streams.getValue("perSessionLimit").jsonPrimitive.content.toInt())
            val outcomes = data.getValue("outcomes").jsonObject
            assertEquals("1", outcomes.getValue("headerLimitRejections").jsonPrimitive.content)
            assertEquals("0", outcomes.getValue("closedWithoutResponse").jsonPrimitive.content, "no stream is miscounted as unanswered")
            assertTrue(outcomes.getValue("clientErrors").jsonPrimitive.content.toLong() >= 2)
            val reasons = reasons(data)
            assertEquals(1L, reasons["HEADERS_TOO_LARGE"])
            assertTrue(reasons.keys.all { it.matches(Regex("[A-Z][A-Z0-9_]*")) })
            listOf("secret", "/home", "X-Fill", cookie.substringAfter('='), token).forEach { assertFalse(response.body.contains(it), it) }
            assertEquals(401, get(port, path = "/w/api/v1/capacity").status, "capacity is private to a session")
            assertEquals(400, get(port, path = "/w/api/v1/capacity?x=1", headers = "Cookie: $cookie\r\n").status)
        } finally { closePinned(); server.stop() }
    }

    private fun reasons(data: JsonObject): Map<String, Long> = data.getValue("failureReasons").jsonArray.associate {
        it.jsonObject.getValue("code").jsonPrimitive.content to it.jsonObject.getValue("count").jsonPrimitive.content.toLong()
    }

    private companion object {
        /** JVM housekeeping descriptors unrelated to the connections under test. */
        const val DESCRIPTOR_ALLOWANCE = 2
        /**
         * Allowance past the configured request deadline for arming it after header parsing, timer and
         * interrupt delivery, the socket close reaching the peer, and one request through the freed worker.
         */
        const val SCHEDULING_TOLERANCE_MS = 500L
    }

    internal fun openDescriptorsUnder(root: Path): Int {
        val descriptors = Path.of("/proc/self/fd")
        if (!Files.isDirectory(descriptors)) return 0
        val prefix = root.toAbsolutePath().normalize().toString()
        return Files.list(descriptors).use { entries ->
            // Ownership lock files are held for the listener lifetime by design; nothing else may stay open.
            entries.toList().mapNotNull { runCatching { Files.readSymbolicLink(it).toString() }.getOrNull() }
                .count { it.startsWith(prefix) && !it.endsWith("-owner.lock") }
        }
    }
}
