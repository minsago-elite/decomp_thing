package decompengine.web

import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFileKey
import decompengine.jobs.*
import decompengine.project.GeneratedFileEvidence
import decompengine.project.ProjectContentKind
import decompengine.project.ProjectFileRole
import decompengine.repair.StableFileMetadata
import java.nio.file.attribute.FileTime
import decompengine.repair.StableFileDigest
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.*

/** Synthetic store and a controllable verifier; no archive is read and nothing executes. */
class WebSourceArchivesTest {
    private val jobId = "a".repeat(32)
    private val digest = "b".repeat(64)
    private val identity = LinuxFileIdentity(LinuxFileKey(1, 1), 0x8180, 1000, 1000, 1, 1, true, false, false)
    private val snapshot = WebRevisionSourceSnapshot(WebRevisionSourceReference(jobId, "run_1", "revision_1", "c".repeat(64), "version_1"),
        "d".repeat(64), "e".repeat(64), listOf(WebRevisionSourceFile(GeneratedFileEvidence("Makefile", "f".repeat(64), "fixture",
            roles = setOf(ProjectFileRole.BUILD_INPUT), contentKind = ProjectContentKind.UTF8_TEXT), 1)))

    private fun archives(release: CountDownLatch, verified: CountDownLatch, observe: () -> Unit = {},
        shutdownTimeoutMs: Long = 60_000, entered: CountDownLatch = CountDownLatch(0),
        capture: () -> WebRevisionSourceSnapshot = { snapshot },
        checked: () -> WebRevisionSourceSnapshot = { snapshot },
        artifactReads: WebArtifactDownloads = WebArtifactDownloads(),
        read: (() -> Unit) -> Unit = { it() },
        reference: (String, String, String) -> WebRevisionSourceReference = { job, run, revision ->
            snapshot.reference.copy(jobId = job, runId = run, revisionId = revision)
        }): WebSourceArchives {
        val at = Instant.parse("2026-10-25T00:00:00Z")
        val attempt = WorkflowAttempt("run_1", jobId, WorkflowKind.RECONSTRUCT, WorkflowRunState.COMPLETED, "version_1", at, at, at, null, null, null,
            WorkflowExecutionLimits(1u, 1u, 1u, 0u), WorkflowTerminalReason.COMPLETED, null, WorkflowCandidate("revision_1", "c".repeat(64)), null)
        val store = object : WebArtifactStore {
            override fun attempts(jobId: String) = listOf(attempt)
            override fun metadata(jobId: String, runId: String, path: String, cancellationCheck: () -> Unit) =
                StableFileMetadata(10, identity, FileTime.fromMillis(0), emptyList(), FileTime.fromMillis(0))
            override fun stream(jobId: String, runId: String, path: String, expected: StableFileMetadata, declaredSize: (Long) -> Unit,
                consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit): StableFileDigest {
                observe(); read(cancellationCheck); return StableFileDigest(digest, 10, identity, validUtf8 = false)
            }
            override fun revisionCommitments(jobId: String, runId: String, revisionId: String, budget: WebArtifactReadBudget) = null
        }
        return WebSourceArchives({ job, run, revision ->
            val captured = capture()
            WebRevisionSourceSnapshot(captured.reference.copy(jobId = job, runId = run, revisionId = revision),
                captured.manifestSha256, captured.descriptorSha256, captured.files)
        }, { _, _ -> attempt }, store, { _, _ -> null }, { _, _, sha ->
            // Like ZIP extraction, this verifier does not stop when interrupted.
            entered.countDown()
            var waiting = true
            while (waiting) try { assertTrue(release.await(10, TimeUnit.SECONDS)); waiting = false } catch (_: InterruptedException) { }
            verified.countDown()
            val observed = checked()
            WebArchiveSnapshot(ByteArray(0), sha, WebSourceArchivesTestViews.view, kotlinx.serialization.json.JsonObject(emptyMap()),
                observed.descriptorSha256, observed.manifestSha256)
        }, Executors.newSingleThreadExecutor(), reference, shutdownTimeoutMs = shutdownTimeoutMs, artifactReads = artifactReads)
    }

    @Test fun `deadline expiry during status or start hashing closes pinned descriptors and releases shared admission`() {
        val parent = java.nio.file.Files.createDirectories(java.nio.file.Path.of("build/test-tmp/web-archive-deadline").toAbsolutePath())
        val root = java.nio.file.Files.createTempDirectory(parent, "deadline-")
        val scheduler = object : java.util.concurrent.ScheduledThreadPoolExecutor(1) {
            lateinit var expire: Runnable
            override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): java.util.concurrent.ScheduledFuture<*> {
                expire = command
                return super.schedule(command, 1, TimeUnit.DAYS)
            }
        }
        try {
            val store = JobStore(root)
            val job = store.createFromUpload("inert.elf", elfFixture())
            val file = java.nio.file.Files.createDirectories(root.resolve(job.id).resolve("reports/runs/run_1")).resolve("source-tree.zip")
            java.nio.file.Files.write(file, ByteArray(1024 * 1024))
            fun descriptors() = java.nio.file.Files.list(java.nio.file.Path.of("/proc/self/fd")).use { links ->
                links.filter { link -> runCatching { java.nio.file.Files.readSymbolicLink(link) == file }.getOrDefault(false) }.count()
            }
            for (starting in listOf(false, true)) {
                val reads = WebArtifactDownloads()
                val exchange = Any()
                val closed = CountDownLatch(1)
                val deadline = WebRequestDeadline(scheduler, AutoCloseable { closed.countDown() }, 30_000)
                WebRequestDeadline.register(exchange, deadline)
                var chunks = 0
                var expire = true
                val entered = CountDownLatch(1)
                try {
                    archives(CountDownLatch(0), CountDownLatch(1), artifactReads = reads, entered = entered, read = { cancellation ->
                        assertEquals(1, reads.activeCount())
                        store.streamArtifact(job.id, "reports/runs/run_1/source-tree.zip", {}, { _, _ ->
                            chunks++
                            assertTrue(descriptors() > 0, "the real pinned descriptor must be open during the hash")
                            if (expire) scheduler.expire.run()
                        }, cancellation)
                    }).use { archives ->
                        val cancellation = webExchangeCancellation(exchange)
                        assertFailsWith<java.util.concurrent.CancellationException> {
                            if (starting) archives.start(jobId, "run_1", "revision_1", digest, "key-deadline-00000001", "session", cancellation)
                            else archives.status("/", jobId, "run_1", "revision_1", "session", cancellation)
                        }
                        assertTrue(deadline.expired); assertEquals(0, closed.count)
                        assertEquals(1, chunks, "deadline cancellation must stop before a second chunk")
                        assertEquals(0, descriptors()); assertEquals(0, reads.activeCount())
                        assertEquals(1, entered.count, "an expired start must not enqueue verification or bind its key")
                        expire = false
                        // A fresh exchange can read again, including retrying the exact unadmitted key.
                        if (starting) {
                            val started = archives.start(jobId, "run_1", "revision_1", digest, "key-deadline-00000001", "session")
                            assertFalse(started.replayed); awaitTerminal(started.record)
                        } else archives.status("/", jobId, "run_1", "revision_1", "session")
                        assertEquals(0, descriptors()); assertEquals(0, reads.activeCount())
                    }
                } finally { WebRequestDeadline.release(exchange); deadline.cancel() }
            }
        } finally { scheduler.shutdownNow(); root.toFile().deleteRecursively() }
    }

    @Test fun `a deduplicated request binds its own key to the returned operation`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1)
        archives(release, verified).use { archives ->
            val first = archives.start(jobId, "run_1", "revision_1", digest, "key-first-000000001")
            val second = archives.start(jobId, "run_1", "revision_1", digest, "key-second-00000001")
            assertSame(first.record, second.record); assertFalse(second.replayed)
            release.countDown(); assertTrue(verified.await(10, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + 10_000_000_000
            while (!first.record.terminal && System.nanoTime() < deadline) Thread.sleep(5)
            assertEquals("completed", first.record.state)
            // Replaying the second key after completion returns the same operation instead of starting another.
            val replay = archives.start(jobId, "run_1", "revision_1", digest, "key-second-00000001")
            assertSame(first.record, replay.record); assertTrue(replay.replayed)
            assertEquals("IDEMPOTENCY_CONFLICT", assertFailsWith<WebAccessDenied> {
                archives.start(jobId, "run_1", "revision_2", digest, "key-second-00000001") }.code)
        }
    }

    @Test fun `deduplicated key aliases stay bounded and are evicted with their completed operation`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1)
        archives(release, verified).use { archives ->
            val key = "key-alias-00000000"
            val first = archives.start(jobId, "run_1", "revision_1", digest, key).record
            try {
                for (index in 1 until WebSourceArchives.MAXIMUM_KEYS) {
                    val alias = "key-alias-${index.toString().padStart(8, '0')}"
                    val admitted = archives.start(jobId, "run_1", "revision_1", digest, alias)
                    assertSame(first, admitted.record); assertFalse(admitted.replayed)
                }
                val lastAlias = "key-alias-${(WebSourceArchives.MAXIMUM_KEYS - 1).toString().padStart(8, '0')}"
                val extra = "key-capacity-extra-0001"
                assertEquals("ARCHIVE_VERIFICATION_BUSY", assertFailsWith<WebAccessDenied> {
                    archives.start(jobId, "run_1", "revision_1", digest, extra) }.code)
                // Full capacity must not discard existing replay or conflict bindings.
                assertTrue(archives.start(jobId, "run_1", "revision_1", digest, key).replayed)
                assertTrue(archives.start(jobId, "run_1", "revision_1", digest, lastAlias).replayed)
                assertEquals("IDEMPOTENCY_CONFLICT", assertFailsWith<WebAccessDenied> {
                    archives.start(jobId, "run_1", "revision_2", digest, lastAlias) }.code)
                release.countDown(); awaitTerminal(first)
                assertEquals("completed", first.state)
                // A terminal operation can now be evicted to free every alias; the refused key was never bound.
                val next = archives.start(jobId, "run_1", "revision_1", digest, extra)
                assertFalse(next.replayed); assertNotSame(first, next.record)
                assertEquals("OPERATION_NOT_FOUND", assertFailsWith<WebAccessDenied> {
                    archives.operation(jobId, "run_1", "revision_1", first.operationId) }.code)
                assertNotSame(first, archives.start(jobId, "run_1", "revision_1", digest, key).record)
                assertNotSame(first, archives.start(jobId, "run_1", "revision_1", digest, lastAlias).record)
            } finally { release.countDown() }
        }
    }

    @Test fun `a key admitted concurrently for another intent conflicts instead of being overwritten`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1)
        val firstObserving = CountDownLatch(1); val secondAdmitted = CountDownLatch(1)
        var observations = 0
        archives(release, verified, observe = {
            // The first request pauses after its initial key check until the second has been admitted.
            if (synchronized(this) { ++observations } == 1) { firstObserving.countDown(); assertTrue(secondAdmitted.await(10, TimeUnit.SECONDS)) }
        }).use { archives ->
            val key = "key-shared-0000001"
            val first = java.util.concurrent.CompletableFuture.supplyAsync { runCatching { archives.start(jobId, "run_1", "revision_1", digest, key) } }
            assertTrue(firstObserving.await(10, TimeUnit.SECONDS))
            val second = archives.start(jobId, "run_1", "revision_2", digest, key)
            assertFalse(second.replayed); secondAdmitted.countDown()
            val failure = first.get(10, TimeUnit.SECONDS).exceptionOrNull()
            assertEquals("IDEMPOTENCY_CONFLICT", (failure as WebAccessDenied).code)
            assertEquals(second.record, archives.start(jobId, "run_1", "revision_2", digest, key).record)
            release.countDown()
        }
    }

    private fun awaitTerminal(record: WebArchiveVerification) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (!record.terminal && System.nanoTime() < deadline) Thread.sleep(5)
        assertTrue(record.terminal, "verification did not finish")
    }

    @Test fun `metadata loss does not hide the failed operation or its idempotent replay`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1)
        val available = java.util.concurrent.atomic.AtomicBoolean(true)
        val authorized = java.util.concurrent.atomic.AtomicBoolean(true)
        val selectedSource = java.util.concurrent.atomic.AtomicReference(snapshot.reference.sourceSha256)
        archives(release, verified, capture = {
            if (!available.get()) throw WebAccessDenied(503, "SOURCE_REVISION_UNAVAILABLE", "Fixture metadata is unavailable.")
            snapshot
        }, reference = { job, run, revision ->
            if (!authorized.get()) throw WebAccessDenied(404, "REVISION_NOT_FOUND", "Fixture candidate is unavailable.")
            snapshot.reference.copy(jobId = job, runId = run, revisionId = revision, sourceSha256 = selectedSource.get())
        }).use { archives ->
            val key = "key-metadata-loss-0001"
            val record = archives.start(jobId, "run_1", "revision_1", digest, key).record
            available.set(false)
            release.countDown(); awaitTerminal(record)
            assertEquals("failed", record.state)
            assertEquals("REVISION_UNAVAILABLE", record.progress.failureCode)
            assertSame(record, archives.operation(jobId, "run_1", "revision_1", record.operationId))
            val replay = archives.start(jobId, "run_1", "revision_1", digest, key)
            assertTrue(replay.replayed); assertSame(record, replay.record)
            assertEquals("SOURCE_REVISION_UNAVAILABLE", assertFailsWith<WebAccessDenied> {
                archives.start(jobId, "run_1", "revision_1", digest, "key-new-metadata-0001") }.code)
            for ((job, run, revision) in listOf(Triple("f".repeat(32), "run_1", "revision_1"),
                Triple(jobId, "run_2", "revision_1"), Triple(jobId, "run_1", "revision_2"))) {
                assertEquals("OPERATION_NOT_FOUND", assertFailsWith<WebAccessDenied> {
                    archives.operation(job, run, revision, record.operationId) }.code)
                assertEquals("IDEMPOTENCY_CONFLICT", assertFailsWith<WebAccessDenied> {
                    archives.start(job, run, revision, digest, key) }.code)
            }
            selectedSource.set("f".repeat(64))
            assertEquals("SOURCE_REVISION_CHANGED", assertFailsWith<WebAccessDenied> {
                archives.operation(jobId, "run_1", "revision_1", record.operationId) }.code)
            assertEquals("SOURCE_REVISION_CHANGED", assertFailsWith<WebAccessDenied> {
                archives.start(jobId, "run_1", "revision_1", digest, key) }.code)
            selectedSource.set(snapshot.reference.sourceSha256)
            authorized.set(false)
            assertEquals("REVISION_NOT_FOUND", assertFailsWith<WebAccessDenied> {
                archives.operation(jobId, "run_1", "revision_1", record.operationId) }.code)
            assertEquals("REVISION_NOT_FOUND", assertFailsWith<WebAccessDenied> {
                archives.start(jobId, "run_1", "revision_1", digest, key) }.code)
        }
    }

    @Test fun `a manifest observed only by the verifier cannot verify another selected manifest`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1)
        val selected = java.util.concurrent.atomic.AtomicReference(snapshot) // Admission sees B.
        val manifestA = WebRevisionSourceSnapshot(snapshot.reference, "a".repeat(64), snapshot.descriptorSha256, snapshot.files)
        archives(release, verified, capture = { selected.get() }, checked = {
            selected.set(manifestA) // The verifier observes A, with unchanged source inputs and descriptor.
            val observed = selected.get()
            selected.set(snapshot) // B is restored before the coordinator recaptures metadata.
            observed
        }).use { archives ->
            val record = archives.start(jobId, "run_1", "revision_1", digest, "key-manifest-race-0001").record
            release.countDown(); awaitTerminal(record)
            assertEquals(snapshot.metadataVersion, record.metadataVersion)
            assertEquals("failed", record.state)
            assertEquals("REVISION_MISMATCH", record.progress.failureCode)
            val status = archives.status("/", jobId, "run_1", "revision_1")
            val progress = status.getValue("verification") as kotlinx.serialization.json.JsonObject
            assertEquals(kotlinx.serialization.json.JsonPrimitive("failed"), progress.getValue("state"))
            assertEquals(kotlinx.serialization.json.JsonNull, progress.getValue("verifiedAt"))
        }
    }

    @Test fun `interrupted shutdown still waits for verifier cleanup and restores interruption`() {
        for (interruptBeforeClose in listOf(true, false)) {
            val release = CountDownLatch(1); val verified = CountDownLatch(1); val entered = CountDownLatch(1)
            val archives = archives(release, verified, entered = entered)
            archives.start(jobId, "run_1", "revision_1", digest, "key-interrupt-0000001")
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            val result = java.util.concurrent.CompletableFuture<Boolean>()
            val closing = Thread {
                if (interruptBeforeClose) Thread.currentThread().interrupt()
                try { archives.close(); result.complete(Thread.currentThread().isInterrupted) }
                catch (failure: Throwable) { result.completeExceptionally(failure) }
            }.apply { start() }
            try {
                closing.join(100)
                if (!interruptBeforeClose) closing.interrupt()
                closing.join(100)
                assertTrue(closing.isAlive, "interruption must not abandon active verifier cleanup")
                release.countDown()
                assertTrue(result.get(10, TimeUnit.SECONDS))
                assertEquals(0, verified.count)
            } finally { release.countDown(); closing.join(10_000); archives.close() }
        }
    }

    @Test fun `shutdown waits for a running verifier and reports an unfinished one`() {
        val release = CountDownLatch(1); val verified = CountDownLatch(1); val entered = CountDownLatch(1)
        val archives = archives(release, verified, entered = entered)
        archives.start(jobId, "run_1", "revision_1", digest, "key-shutdown-00001")
        assertTrue(entered.await(10, TimeUnit.SECONDS))
        val closing = Thread { archives.close() }.apply { start() }
        closing.join(300)
        assertTrue(closing.isAlive, "close must wait while the verifier still reads storage")
        release.countDown(); closing.join(10_000)
        assertFalse(closing.isAlive); assertEquals(0, verified.count)

        val stuck = CountDownLatch(1)
        val stuckEntered = CountDownLatch(1)
        val bounded = archives(stuck, CountDownLatch(1), shutdownTimeoutMs = 100, entered = stuckEntered)
        val record = bounded.start(jobId, "run_1", "revision_1", digest, "key-shutdown-00002").record
        assertTrue(stuckEntered.await(10, TimeUnit.SECONDS))
        try {
            Thread.currentThread().interrupt()
            assertEquals("SHUTDOWN_INCOMPLETE", assertFailsWith<WebJobServiceException> { bounded.close() }.code)
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals("interrupted", record.state)
        } finally { Thread.interrupted(); stuck.countDown() }
        bounded.close()
    }
}

/** Concurrent polling must only ever observe one transition's complete set of fields. */
class WebSourceArchivesConsistencyTest {
    @Test fun `status and operation projections stay consistent while verifications finish concurrently`() {
        val digest = "b".repeat(64)
        val jobId = "a".repeat(32)
        val identity = LinuxFileIdentity(LinuxFileKey(1, 1), 0x8180, 1000, 1000, 1, 1, true, false, false)
        val snapshot = WebRevisionSourceSnapshot(WebRevisionSourceReference(jobId, "run_1", "revision_1", "c".repeat(64), "version_1"),
            "d".repeat(64), "e".repeat(64), listOf(WebRevisionSourceFile(GeneratedFileEvidence("Makefile", "f".repeat(64), "fixture",
                roles = setOf(ProjectFileRole.BUILD_INPUT), contentKind = ProjectContentKind.UTF8_TEXT), 1)))
        val at = Instant.parse("2026-10-25T00:00:00Z")
        val attempt = WorkflowAttempt("run_1", jobId, WorkflowKind.RECONSTRUCT, WorkflowRunState.COMPLETED, "version_1", at, at, at, null, null, null,
            WorkflowExecutionLimits(1u, 1u, 1u, 0u), WorkflowTerminalReason.COMPLETED, null, WorkflowCandidate("revision_1", "c".repeat(64)), null)
        val store = object : WebArtifactStore {
            override fun attempts(jobId: String) = listOf(attempt)
            override fun metadata(jobId: String, runId: String, path: String, cancellationCheck: () -> Unit) =
                StableFileMetadata(10, identity, FileTime.fromMillis(0), emptyList(), FileTime.fromMillis(0))
            override fun stream(jobId: String, runId: String, path: String, expected: StableFileMetadata, declaredSize: (Long) -> Unit,
                consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit) = StableFileDigest(digest, 10, identity, validUtf8 = false)
            override fun revisionCommitments(jobId: String, runId: String, revisionId: String, budget: WebArtifactReadBudget) = null
        }
        var round = 0
        val archives = WebSourceArchives({ _, _, _ -> snapshot }, { _, _ -> attempt }, store, { _, _ -> null }, { _, _, sha ->
            // Alternate verified and failed outcomes so both terminal shapes are polled.
            if (synchronized(this) { round++ } % 2 == 1) throw IllegalArgumentException("payload differs")
            WebArchiveSnapshot(ByteArray(0), sha, SourceTreeView(emptyList(), null), kotlinx.serialization.json.JsonObject(emptyMap()),
                snapshot.descriptorSha256, snapshot.manifestSha256)
        }, Executors.newSingleThreadExecutor(), { _, _, _ -> snapshot.reference })
        archives.use {
            val stop = java.util.concurrent.atomic.AtomicBoolean(false)
            val problems = java.util.concurrent.ConcurrentLinkedQueue<String>()
            val poller = Thread {
                while (!stop.get()) {
                    val verification = archives.status("/", jobId, "run_1", "revision_1").getValue("verification") as kotlinx.serialization.json.JsonObject
                    val state = (verification.getValue("state") as kotlinx.serialization.json.JsonPrimitive).content
                    val verifiedAt = verification.getValue("verifiedAt") != kotlinx.serialization.json.JsonNull
                    val failure = verification.getValue("failureCode") != kotlinx.serialization.json.JsonNull
                    if (verifiedAt != (state == "verified") || failure != (state == "failed")) problems += verification.toString()
                }
            }.apply { start() }
            repeat(200) { index ->
                val record = archives.start(jobId, "run_1", "revision_1", digest, "key-consistency-${index.toString().padStart(4, '0')}").record
                while (!record.terminal) {
                    val operation = webArchiveOperation(record)
                    val ended = operation.getValue("endedAt") != kotlinx.serialization.json.JsonNull
                    val state = (operation.getValue("state") as kotlinx.serialization.json.JsonPrimitive).content
                    if (ended != (state in setOf("completed", "failed", "interrupted"))) problems += operation.toString()
                }
            }
            stop.set(true); poller.join(10_000)
            assertEquals(emptyList(), problems.toList())
        }
    }
}

private object WebSourceArchivesTestViews {
    val view: SourceTreeView = SourceTreeView(emptyList(), null)
}
