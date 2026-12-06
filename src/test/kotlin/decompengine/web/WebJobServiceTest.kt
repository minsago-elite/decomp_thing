package decompengine.web

import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import kotlinx.serialization.json.*
import org.junit.jupiter.api.extension.ExtendWith
import decompengine.jobs.JobStore
import decompengine.jobs.JobOrganization
import decompengine.jobs.AtomicUploadPublisher
import decompengine.jobs.JobStoreDirectories
import decompengine.jobs.WorkflowAttemptStore
import decompengine.jobs.WorkflowStoreException
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowExecutionLimits
import decompengine.jobs.NewWorkflowAttempt
import decompengine.jobs.WorkflowTransition
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowTerminalReason
import decompengine.jobs.WorkflowCancellationActor
import decompengine.jobs.forceJobStoreDirectory
import decompengine.jobs.prepareJobStoreDirectories
import decompengine.jobs.elfFixture
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@ExtendWith(RecoveryMatrixEvidence::class)
class WebJobServiceTest {
    private class RetentionClock(var now: Instant) : Clock() {
        override fun instant(): Instant = now
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: java.time.ZoneId): Clock = this
    }


    @Test fun `startup recovery produces a one-shot cache seed only when it performs no mutation`() = withStore { store, _ ->
        val completedJob = store.createFromUpload("fixture.elf", elfFixture())
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            // The timestamp guard is tested independently by dashboardStorageStamp; make this
            // observer-handoff test deterministic without sleeping for filesystem timestamp ticks.
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val seed = assertNotNull(service.takeDashboardCollectionSeed())
            assertEquals(listOf(completedJob.id), seed.rows.map { it.jobId })
            assertEquals(seed.rows.sumOf { it.bytes.toLong() } + seed.stamp.retainedBytes, seed.bytes)
            assertEquals(null, service.takeDashboardCollectionSeed(), "Startup observations may be handed off once")
        } finally { service.close() }
    }

    @Test fun `cold start without an audit directory reuses the startup seed after the first audited sign-in`() = withStore { store, root ->
        val jobs = (1..3).map { store.createFromUpload("fixture-$it.elf", elfFixture()) }
        val auditDirectory = root.resolve(WebAuditLog.DIRECTORY)
        assertFalse(Files.exists(auditDirectory, java.nio.file.LinkOption.NOFOLLOW_LINKS), "The cold root starts without audit storage")
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val scans = AtomicInteger()
            val pages = WebJobPages({ scans.incrementAndGet(); service.collectionRecords() },
                checkpointedSource = { checkpoint -> scans.incrementAndGet(); service.collectionRecordsWithProgress(checkpoint) },
                collectionVersion = service::dashboardCollectionVersion,
                collectionStamp = { _, checkpoint -> service.dashboardStorageStamp(Long.MAX_VALUE, checkpoint) },
                collectionSeed = service::takeDashboardCollectionSeed)
            fun ids(page: JsonObject) = page.getValue("items").jsonArray.map { it.jsonObject.getValue("jobId").jsonPrimitive.content }.toSet()

            // The first audited sign-in lazily creates `.web-audit`, changing the root after the seed was stamped.
            assertNotNull(WebAuditLog(root).record(WebAuditActor.browserSession("a".repeat(64)), WebAuditAction.SESSION_START,
                WebAuditTarget(), WebAuditOutcome.ACCEPTED, 200, null, null))
            assertTrue(Files.isDirectory(auditDirectory, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            val started = System.nanoTime()
            val first = pages.page("owner", WebJobQuery(), null)
            val firstPageMicros = (System.nanoTime() - started) / 1_000
            assertEquals(jobs.map { it.id }.toSet(), ids(first))
            assertEquals(0, scans.get(), "The first page after the first audited sign-in must reuse the startup seed")
            println("cold-first-audited-sign-in firstPageMicros=$firstPageMicros collectionScans=${scans.get()}")

            // Job changes remain visible after audit storage exists.
            val external = JobStore(root).createFromUpload("external.elf", elfFixture())
            assertEquals(jobs.map { it.id }.toSet() + external.id, ids(pages.page("owner", WebJobQuery(), null)))
            assertEquals(1, scans.get(), "An external job addition must invalidate the reused image")
        } finally { service.close() }
    }

    @Test fun `a job published while the dashboard stamp is taken is listed by that page`() = withStore { store, root ->
        val existing = store.createFromUpload("fixture.elf", elfFixture())
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val scans = AtomicInteger()
            val pages = WebJobPages({ scans.incrementAndGet(); service.collectionRecords() },
                checkpointedSource = { checkpoint -> scans.incrementAndGet(); service.collectionRecordsWithProgress(checkpoint) },
                collectionVersion = service::dashboardCollectionVersion,
                collectionStamp = { _, checkpoint -> service.dashboardStorageStamp(Long.MAX_VALUE, checkpoint) })
            fun ids() = pages.page("owner", WebJobQuery(), null).getValue("items").jsonArray
                .map { it.jsonObject.getValue("jobId").jsonPrimitive.content }.toSet()
            assertEquals(setOf(existing.id), ids())
            assertEquals(setOf(existing.id), ids())
            assertEquals(1, scans.get(), "The second page reuses the cached image")

            var published: String? = null
            service.dashboardStampBeforeRootRecheck = {
                if (published == null) published = JobStore(root).createFromUpload("raced.elf", elfFixture()).id
            }
            val listed = ids()
            assertEquals(setOf(existing.id, checkNotNull(published)), listed)
            assertEquals(2, scans.get(), "A root change after enumeration must force a rescan")
        } finally { service.dashboardStampBeforeRootRecheck = null; service.close() }
    }

    @Test fun `a job renamed into the root with identical root metadata is listed by that page`() = withStore { store, root ->
        val existing = store.createFromUpload("fixture.elf", elfFixture())
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val scans = AtomicInteger()
            val pages = WebJobPages({ scans.incrementAndGet(); service.collectionRecords() },
                checkpointedSource = { checkpoint -> scans.incrementAndGet(); service.collectionRecordsWithProgress(checkpoint) },
                collectionVersion = service::dashboardCollectionVersion,
                collectionStamp = { _, checkpoint -> service.dashboardStorageStamp(Long.MAX_VALUE, checkpoint) })
            fun ids() = pages.page("owner", WebJobQuery(), null).getValue("items").jsonArray
                .map { it.jsonObject.getValue("jobId").jsonPrimitive.content }.toSet()
            assertEquals(setOf(existing.id), ids())
            assertEquals(1, scans.get())

            // Same-tick rename of an in-root staging directory: the root's link count and size
            // may not change and its times may stay in one tick, so the root stamps compare equal.
            service.dashboardRootStampsEqual = { true }
            assertEquals(setOf(existing.id), ids())
            assertEquals(1, scans.get(), "Identical root metadata with an unchanged inventory still reuses the image")

            var published: String? = null
            service.dashboardStampBeforeRootRecheck = {
                if (published == null) published = JobStore(root).createFromUpload("renamed.elf", elfFixture()).id
            }
            val listed = ids()
            assertEquals(setOf(existing.id, checkNotNull(published)), listed,
                "A job published by rename while root metadata stays identical must be listed")
            assertEquals(2, scans.get(), "The job-id inventory recheck must force a rescan")
        } finally {
            service.dashboardStampBeforeRootRecheck = null
            service.dashboardRootStampsEqual = null
            service.close()
        }
    }

    @Test fun `startup seed preserves the workflow and organization presentation`() = withStore { store, root ->
        val job = store.createFromUpload("fixture.elf", elfFixture())
        val completed = WorkflowAttemptStore.open(root).use { attempts ->
            val current = attempts.inspect(job.id) as decompengine.jobs.WorkflowJobInspection.Available
            val queued = attempts.create(job.id, current.snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, WorkflowExecutionLimits(60_000uL, 10_000uL, 1024uL, 10uL))).attempt
            val running = attempts.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            attempts.transition(job.id, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED)).attempt
        }
        Files.writeString(root.resolve(job.id).resolve(JobOrganization.FILE_NAME),
            JobOrganization("release review", archived = true).toJson().toString())

        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val seed = assertNotNull(service.takeDashboardCollectionSeed())
            val item = seed.rows.single().item
            assertEquals(webJob(service.presentation(job.id)), item,
                "The startup seed must match the ordinary presentation projection")
            assertEquals("completed", item.getValue("status").jsonPrimitive.content)
            assertEquals(completed.runId, item.getValue("latestRunId").jsonPrimitive.content)
            assertEquals("release review", item.getValue("label").jsonPrimitive.content)
            assertEquals("true", item.getValue("archived").jsonPrimitive.content)
            assertEquals(kotlinx.serialization.json.JsonNull, item.getValue("acceptedRevisionId"))
        } finally { service.close() }
    }

    @Test fun `optional organization seed reads have an independent recovery byte allowance`() = withStore { store, root ->
        val job = store.createFromUpload("fixture.elf", elfFixture())
        val receipts = (0 until JobOrganization.MAX_RECEIPTS).map { index ->
            val digest = (index + 1).toString(16).padStart(64, '0')
            decompengine.jobs.JobOrganizationReceipt(digest, digest.reversed(), java.time.Instant.parse("2026-11-08T00:00:00Z"))
        }
        val organization = JobOrganization("organization receipts", archived = true, receipts = receipts).toJson().toString().toByteArray()
        Files.write(root.resolve(job.id).resolve(JobOrganization.FILE_NAME), organization)
        val jobBytes = Files.size(root.resolve(job.id).resolve("job.json"))
        val readLimit = jobBytes + organization.size - 1L
        assertTrue(readLimit > jobBytes && readLimit > organization.size && jobBytes + organization.size > readLimit)

        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage(decompengine.jobs.WorkflowStartupRecoveryLimits(maximumReadBytes = readLimit)) { false }
            val seed = assertNotNull(service.takeDashboardCollectionSeed())
            assertEquals("organization receipts", seed.rows.single().item.getValue("label").jsonPrimitive.content)
            assertEquals("true", seed.rows.single().item.getValue("archived").jsonPrimitive.content)
        } finally { service.close() }
    }

    @Test fun `startup recovery mutation prevents publishing a pre-recovery collection seed`() = withStore { store, _ ->
        val job = store.createFromUpload("fixture.elf", elfFixture())
        WorkflowAttemptStore.open(store.storageRoot).use { attempts ->
            val current = attempts.inspect(job.id) as decompengine.jobs.WorkflowJobInspection.Available
            val queued = attempts.create(job.id, current.snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, WorkflowExecutionLimits(60_000uL, 10_000uL, 1024uL, 10uL))).attempt
            attempts.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start)
        }
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            assertEquals(null, service.takeDashboardCollectionSeed(), "The startup scan planned an interruption write")
            val inspection = service.inspect(job.id) as WebJobInspection.Available
            assertEquals(WorkflowRunState.INTERRUPTED, inspection.presentation.snapshot?.latestRun?.state)
        } finally { service.close() }
    }

    @Test fun `dashboard image revalidates direct job status writes and persisted corruption`() = withStore { store, _ ->
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.initializeExistingStorage()
            val job = service.upload("fixture.elf", elfFixture())
            val pages = WebJobPages(service::collectionRecords,
                checkpointedSource = service::collectionRecordsWithProgress,
                collectionVersion = service::dashboardCollectionVersion,
                // A distant freshness watermark makes this deterministic without sleeping for ctime quiet.
                collectionStamp = { _, checkpoint -> service.dashboardStorageStamp(Long.MAX_VALUE, checkpoint) })
            fun status(page: kotlinx.serialization.json.JsonObject): String = page.getValue("items").jsonArray.single()
                .jsonObject.getValue("status").jsonPrimitive.content
            assertEquals("uploaded", status(pages.page("owner", WebJobQuery(), null)))
            val externalStore = JobStore(store.storageRoot)
            externalStore.updateStatus(job.id, "failed", "external update")
            assertEquals("failed", status(pages.page("owner", WebJobQuery(), null)))

            val jobDirectory = store.storageRoot.resolve(job.id)
            val statePath = jobDirectory.resolve(WorkflowAttemptStore.LISTING_STATE_FILE)
            Files.writeString(statePath, "{")
            val stateFailure = assertFailsWith<WebJobServiceException> { pages.page("owner", WebJobQuery(), null) }
            assertEquals("CORRUPT_WORKFLOW_STATE", stateFailure.code)
            Files.delete(statePath)

            val beforePending = service.dashboardStorageStamp(Long.MAX_VALUE) { }
            val pendingPath = jobDirectory.resolve(WorkflowAttemptStore.LISTING_PENDING_FILE)
            Files.writeString(pendingPath, "{}")
            val afterPending = service.dashboardStorageStamp(Long.MAX_VALUE) { }
            assertTrue(beforePending.digest != afterPending.digest)
            Files.delete(pendingPath)

            Files.writeString(store.storageRoot.resolve(job.id).resolve("job.json"), "{")
            val failure = assertFailsWith<WebJobServiceException> { pages.page("owner", WebJobQuery(), null) }
            assertEquals("CORRUPT_LEGACY_JOB", failure.code)
        } finally { service.close() }
    }

    @Test fun `dashboard image revalidates organization changes and corruption`() = withStore { store, _ ->
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage()
            val job = service.upload("fixture.elf", elfFixture())
            val pages = WebJobPages(service::collectionRecords,
                checkpointedSource = service::collectionRecordsWithProgress,
                collectionVersion = service::dashboardCollectionVersion,
                collectionStamp = { _, checkpoint -> service.dashboardStorageStamp(Long.MAX_VALUE, checkpoint) })
            fun items(query: WebJobQuery = WebJobQuery()) = pages.page("owner", query, null).getValue("items").jsonArray
            assertEquals(1, items().size)

            val organizationPath = store.storageRoot.resolve(job.id).resolve(JobOrganization.FILE_NAME)
            Files.writeString(organizationPath, JobOrganization("triage", archived = true).toJson().toString())
            assertTrue(items().isEmpty(), "A direct archive edit must invalidate the cached default view")
            val archived = items(WebJobQuery(archived = "only")).single().jsonObject
            assertEquals("triage", archived.getValue("label").jsonPrimitive.content)
            assertEquals("true", archived.getValue("archived").jsonPrimitive.content)

            Files.writeString(organizationPath, "{")
            val failure = assertFailsWith<WebJobServiceException> { items() }
            assertEquals("JOB_RECORD_UNAVAILABLE", failure.code)
        } finally { service.close() }
    }

    @Test fun `terminal cancellation receipt invalidates the dashboard generation`() = withStore { store, _ ->
        val job = store.createFromUpload("fixture.elf", elfFixture())
        val limits = WorkflowExecutionLimits(60_000uL, 10_000uL, 1024uL, 10uL)
        val terminal = WorkflowAttemptStore.open(store.storageRoot).use { attempts ->
            val current = attempts.inspect(job.id) as decompengine.jobs.WorkflowJobInspection.Available
            val queued = attempts.create(job.id, current.snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, limits)).attempt
            val running = attempts.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            attempts.transition(job.id, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED)).attempt
        }
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        try {
            service.initializeExistingStorage()
            val before = checkNotNull(service.dashboardCollectionVersion())
            val stampBefore = service.dashboardStorageStamp(Long.MAX_VALUE) { }
            val result = service.requestDurableCancellation(job.id, terminal.runId, terminal.version,
                WorkflowCancellationActor.browserSession("a".repeat(64)), "terminal-cancel-key-0001")
            assertEquals(terminal.state, result.attempt.state)
            assertTrue(checkNotNull(service.dashboardCollectionVersion()) > before)
            assertTrue(stampBefore.digest != service.dashboardStorageStamp(Long.MAX_VALUE) { }.digest)
        } finally { service.close() }
    }

    @Test fun `dashboard collection version changes around uploads and is unavailable during owned workflows`() = withStore { store, _ ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val service = WebJobService(store, JobAnalyzer { _, _ ->
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }, inertReconstructor, Executor { command -> Thread(command, "dashboard-version-test").start() })
        try {
            service.initializeExistingStorage()
            val beforeUpload = checkNotNull(service.dashboardCollectionVersion())
            val job = service.upload("fixture.elf", elfFixture())
            val afterUpload = checkNotNull(service.dashboardCollectionVersion())
            assertTrue(afterUpload > beforeUpload)

            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(null, service.dashboardCollectionVersion())
            release.countDown()
            await { service.dashboardCollectionVersion() != null }
            assertTrue(checkNotNull(service.dashboardCollectionVersion()) > afterUpload)
        } finally {
            release.countDown()
            service.close()
        }
    }

    @Test fun `listing reuses authenticated job JSON bytes only when the later bound permits it`() {
        val id = "a".repeat(32)
        val path = "$id/job.json"
        val payload = "{\"id\":\"fixture\"}".toByteArray()
        var reads = 0
        val reader = memoizeJobJsonListingRead(id) { relative, maximum ->
            reads++
            require(payload.size <= maximum)
            assertEquals(path, relative)
            payload
        }

        val first = reader(path, 1024 * 1024)
        val second = reader(path, 256 * 1024)
        kotlin.test.assertSame(first, second)
        assertEquals(1, reads)
    }

    @Test fun `startup durability refusal preserves its public type and the full private recovery context`() {
        val original = UnsupportedOperationException("PRIVATE directory provider")
        val maintenance = WebJobServiceException("STORE_DURABILITY_UNAVAILABLE", "PRIVATE directory failure", original)
        val recovery = WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE", "PRIVATE recovery context", true, maintenance)
        val reported = assertIs<WebJobServiceException>(webStartupFailure(recovery))
        assertEquals(maintenance.code, reported.code)
        assertEquals(publicWebDiagnosticMessage(reported.code), reported.message)
        assertFalse(reported.message!!.contains("PRIVATE"))
        kotlin.test.assertSame(recovery, reported.cause)
        kotlin.test.assertSame(maintenance, recovery.cause)
        kotlin.test.assertSame(original, maintenance.cause)
        assertTrue(recovery.outcomeUnknown)
        assertTrue(original.suppressed.isEmpty())
        assertTrue(maintenance.suppressed.isEmpty())
        assertTrue(recovery.suppressed.isEmpty())
        for (failure in listOf(original, maintenance,
            WorkflowStoreException("RECOVERY_CANCELLED", "Cancelled", true, maintenance),
            WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE", "Incomplete", true, original))) {
            kotlin.test.assertSame(failure, webStartupFailure(failure))
        }
    }

    @Test fun `a build log that grows past its limit after admission is still the oversized outcome (#536)`() {
        val root = createTempDirectory(Path.of("build/test-tmp/build-log-growth").toAbsolutePath().also { Files.createDirectories(it) }, "case-")
        try {
            val store = JobStore(root)
            val job = store.createFromUpload("fixture.elf", elfFixture()).id
            val runId = WorkflowAttemptStore.open(root).use { attempts ->
                val version = (attempts.inspect(job) as decompengine.jobs.WorkflowJobInspection.Available).snapshot.version
                val queued = attempts.create(job, version, decompengine.jobs.NewWorkflowAttempt(decompengine.jobs.WorkflowKind.RECONSTRUCT,
                    decompengine.jobs.WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)))
                val running = attempts.transition(job, queued.attempt.runId, queued.attempt.version, decompengine.jobs.WorkflowTransition.Start)
                attempts.transition(job, running.attempt.runId, running.attempt.version, decompengine.jobs.WorkflowTransition.Finish(
                    decompengine.jobs.WorkflowRunState.COMPLETED, decompengine.jobs.WorkflowTerminalReason.COMPLETED))
                queued.attempt.runId
            }
            val relative = "reports/runs/$runId/source-tree/reports/build.log"
            val log = root.resolve("$job/$relative")
            Files.createDirectories(log.parent)
            Files.write(log, ByteArray(10) { 'x'.code.toByte() })
            WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
                service.initializeExistingStorage()
                // The real pinned reader: the size is admitted, then the log grows past the limit while it is read.
                fun growAfterAdmission() {
                    var armed = false
                    store.artifactCaptureHooks = JobStore.ArtifactCaptureHooks({ armed = true }) {
                        if (armed) { armed = false; Files.write(log, ByteArray(32), java.nio.file.StandardOpenOption.APPEND) }
                    }
                }
                try {
                    growAfterAdmission()
                    // v1 log content: the oversized flag that the route reports as 413 LOG_TOO_LARGE.
                    val (_, captured, oversized) = service.readRunBuildLog(job, runId, 16)
                    assertTrue(oversized); kotlin.test.assertNull(captured)
                    Files.write(log, ByteArray(10) { 'x'.code.toByte() })
                    growAfterAdmission()
                    // Legacy download: the budget refusal the route maps to 413 LOG_TOO_LARGE.
                    assertIs<decompengine.repair.PostAdmissionGrowthException>(
                        assertFailsWith<decompengine.repair.RepairBudgetExceededException> { service.readArtifact(job, relative, 16) })
                } finally { store.artifactCaptureHooks = null }
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun `API library admits ten thousand sorted identities and counts unrelated entries independently`() {
        val ids = (1..10_000).map { it.toString(16).padStart(32, '0') }
        val unrelated = (1..512).map { "retained-$it" }
        assertEquals(ids, collectWebJobLibraryIds((ids.reversed() + unrelated).asSequence(), {}))
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            collectWebJobLibraryIds((ids + "f".repeat(32)).asSequence(), {})
        }.code)
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            collectWebJobLibraryIds((ids + unrelated + "another-entry").asSequence(), {})
        }.code)
        for ((entries, jobs) in listOf(0 to 1, 10_513 to 1, 2 to 0, 10_512 to 10_001, 1 to 2)) {
            assertFailsWith<IllegalArgumentException> { WebJobLibraryEntryLimits(entries, jobs) }
        }
    }

    @Test fun `API root admission refuses late enumeration failures and counts names that are not jobs`() {
        var returned: List<String>? = null
        val original = java.io.IOException("PRIVATE root enumeration details")
        val failure = assertFailsWith<WebJobServiceException> {
            returned = collectWebJobLibraryIds(sequence { yield("a".repeat(32)); throw original }, {})
        }
        assertEquals("JOB_STORAGE_UNAVAILABLE", failure.code)
        kotlin.test.assertSame(original, failure.cause)
        assertFalse(failure.message!!.contains("PRIVATE"))
        assertEquals(null, returned)
        assertTrue(original.suppressed.isEmpty())
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            collectWebJobLibraryIds(sequenceOf("unknown-a", "unknown-b", "a".repeat(32)), {},
                WebJobLibraryEntryLimits(2, 2))
        }.code)
    }

    @Test fun `collection deadline keeps its exact boundary wrap arithmetic and sticky expiry`() {
        var clock = 5_000_000_000L
        val deadline = WebJobCollectionDeadline(0) { clock }
        deadline.checkpoint()
        clock++
        val failure = assertFailsWith<WebAccessDenied> { deadline.checkpoint() }
        assertEquals(503, failure.status)
        assertEquals("LISTING_LIMIT", failure.code)
        clock = 0
        assertEquals("LISTING_LIMIT", assertFailsWith<WebAccessDenied> { deadline.checkpoint() }.code)
        clock = Long.MIN_VALUE + 1_000_000_000L
        val wrapped = WebJobCollectionDeadline(Long.MAX_VALUE - 2_000_000_000L) { clock }
        wrapped.checkpoint()
        clock = Long.MIN_VALUE + 4_000_000_000L
        assertEquals("LISTING_LIMIT", assertFailsWith<WebAccessDenied> { wrapped.checkpoint() }.code)
    }

    @Test fun `empty root and a reader returning after deadline cannot publish a successful collection`() {
        var clock = 0L
        val deadline = WebJobCollectionDeadline(0) { clock }
        var ids: List<String>? = null
        assertEquals("LISTING_LIMIT", assertFailsWith<WebAccessDenied> {
            ids = collectWebJobLibraryIds(sequence { yield("unknown-entry"); clock = 6_000_000_000L }, deadline::checkpoint)
        }.code)
        assertEquals(null, ids)
        clock = 0
        val readDeadline = WebJobCollectionDeadline(0) { clock }
        val budget = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        var returned: ByteArray? = null
        var reads = 0
        assertEquals("LISTING_LIMIT", assertFailsWith<WebAccessDenied> {
            returned = readWebJobCollectionMetadata(budget, 8, readDeadline::checkpoint) { _, _ ->
                reads++; clock = 6_000_000_000L; ByteArray(1)
            }
        }.code)
        assertEquals(null, returned)
        assertEquals(1, reads)
        assertEquals(1L, budget.readBytes)
    }

    @Test fun `collection metadata shares its byte budget and preserves expiry through per-record catches`() {
        var clock = 0L
        var reads = 0
        val deadline = WebJobCollectionDeadline(0) { clock }
        val interrupted = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        val expired = assertFailsWith<WebAccessDenied> {
            readWebJobCollectionMetadata(interrupted, 8, deadline::checkpoint) { _, check ->
                reads++; clock = 6_000_000_000L; check(); error("expired callback cannot return bytes")
            }
        }
        assertEquals(503, expired.status)
        assertEquals("LISTING_LIMIT", expired.code)
        clock = 0
        assertFailsWith<WebAccessDenied> {
            readWebJobCollectionMetadata(interrupted, 8, deadline::checkpoint) { _, _ -> reads++; ByteArray(1) }
        }
        assertEquals(1, reads)

        val bounded = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        val allowances = mutableListOf<Long>()
        repeat(2) {
            readWebJobCollectionMetadata(bounded, 8, {}) { allowance, check ->
                allowances += allowance; check(); ByteArray(4)
            }
        }
        assertEquals(listOf(8L, 4L), allowances)
        assertEquals(8L, bounded.readBytes)
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            readWebJobCollectionMetadata(bounded, 8, {}) { _, _ -> error("exhausted bytes cannot start a reader") }
        }.code)
        val incomplete = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        val original = java.io.IOException("PRIVATE physical failure")
        val failed = assertFailsWith<WebJobServiceException> {
            readWebJobCollectionMetadata(incomplete, 8, {}) { _, _ -> throw original }
        }
        kotlin.test.assertSame(original, failed.cause)
        assertFalse(failed.message!!.contains("PRIVATE"))
        assertEquals("JOB_STORAGE_UNAVAILABLE", assertFailsWith<WebJobServiceException> {
            readWebJobCollectionMetadata(incomplete, 8, {}) { _, _ -> error("failed physical reads cannot resume") }
        }.code)
    }

    @Test fun `SPA startup admits the existing ten thousand job library without relaxing legacy or byte profiles`() {
        val legacy = startupRecoveryLimitsForWeb(WebUiMode.LEGACY)
        val library = startupRecoveryLimitsForWeb(WebUiMode.SPA)
        assertEquals(decompengine.jobs.WorkflowStartupRecoveryLimits(), legacy)
        assertEquals(4096, legacy.maximumEntries)
        assertEquals(decompengine.jobs.WorkflowStartupRecoveryProfile.WEB_LIBRARY, library.profile)
        assertEquals(10_512, library.maximumEntries)
        assertEquals(10_000, library.profile.maximumJobs)
        assertEquals(legacy.maximumReadBytes, library.maximumReadBytes)
        assertEquals(legacy.maximumPlanBytes, library.maximumPlanBytes)
        assertFailsWith<IllegalArgumentException> { decompengine.jobs.WorkflowStartupRecoveryLimits(maximumEntries = 4097) }
        val ids = (1..10_000).map { it.toString(16).padStart(32, '0') }
        val prepared = mutableListOf<String>()
        var maintenance = 0
        val admitted = decompengine.jobs.WorkflowStartupRecoveryBudget(library)
        decompengine.jobs.executeWorkflowStartupRecovery((ids.reversed() + listOf("root-lock", "staging")).asSequence(), admitted,
            prepare = { prepared += it; null }, beforeChanges = { maintenance++ })
        assertEquals(ids, prepared)
        assertEquals(10_002, admitted.entries)
        assertEquals(10_000, admitted.jobs)
        assertEquals(0L, admitted.readBytes)
        assertEquals(0L, admitted.planBytes)
        assertEquals(1, maintenance)
        for ((limits, names) in listOf(legacy to ids.take(4097), library to (ids + "f".repeat(32)),
            library to (1..10_513).map { "unknown-$it" })) {
            val refused = decompengine.jobs.WorkflowStartupRecoveryBudget(limits)
            assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> {
                decompengine.jobs.executeWorkflowStartupRecovery(names.asSequence(), refused,
                    prepare = { error("complete admission precedes metadata reads") },
                    beforeChanges = { error("refused admission cannot begin maintenance") })
            }.code)
            assertFalse(refused.changesStarted)
        }
    }

    @Test fun `dashboard enumerates every root entry before reading and retains compact ordered rows`() {
        val a = "a".repeat(32); val b = "b".repeat(32); val c = "c".repeat(32)
        val events = mutableListOf<String>()
        val names = listOf(b, "retained-layout", a, c)
        val root = sequence { for (name in names) { events += "root-$name"; yield(name) } }
        val budget = WebDashboardReadBudget(WebDashboardReadLimits(4, 64, 4096))
        val first = dashboardFixtureJob(a)
        val second = dashboardFixtureJob(b, createdAt = "2026-10-20T00:00:01Z")
        val rows = collectWebDashboardRows(root, budget) { id ->
            assertEquals(names.map { "root-$it" }, events.take(4))
            events += "inspect-$id"
            budget.read(64) { _, check -> check(); ByteArray(3) }
            if (id == c) WebJobInspection.Unavailable(WebJobDiagnostic(c, "CORRUPT_LEGACY_JOB", "Retained record is unavailable."))
            else {
                budget.read(64) { _, check -> check(); ByteArray(2) }
                val job = if (id == a) first else second
                val snapshot = decompengine.jobs.WorkflowJobSnapshot(id, "version_fixture",
                    decompengine.jobs.LegacyWorkflowObservation("ab".repeat(32), "uploaded", false), emptyList(), null)
                dashboardFixtureRow(job, snapshot)
            }
        }
        assertEquals(listOf("inspect-$a", "inspect-$b", "inspect-$c"), events.drop(4))
        assertEquals(listOf(b, a), rows.jobs.map { it.id })
        kotlin.test.assertSame(second, rows.jobs.first())
        kotlin.test.assertSame(first, rows.jobs.last())
        assertEquals(listOf(c), rows.unavailable.map { it.jobId })
        assertEquals(4, budget.entries)
        assertEquals(13L, budget.readBytes)
        assertEquals(3, budget.retainedRows)
    }

    @Test fun `dashboard unknown-entry exhaustion and late enumeration failure cannot read a partial listing`() {
        var inspections = 0
        val exhausted = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        val failure = assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequenceOf("unknown-a", "unknown-b", "unknown-c"), exhausted) {
                inspections++; error("root admission must finish before inspection")
            }
        }
        assertEquals("STORE_LIMIT", failure.code)
        assertEquals(2, exhausted.entries)
        val original = java.io.IOException("PRIVATE enumeration details")
        val incomplete = assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequence { yield("a".repeat(32)); throw original }, WebDashboardReadBudget()) {
                inspections++; error("incomplete enumeration cannot inspect known rows")
            }
        }
        assertEquals("JOB_STORAGE_UNAVAILABLE", incomplete.code)
        kotlin.test.assertSame(original, incomplete.cause)
        assertFalse(incomplete.message!!.contains("PRIVATE"))
        assertEquals(0, inspections)
        assertTrue(original.suppressed.isEmpty())
    }

    @Test fun `dashboard exact byte allowance and incomplete physical reads latch refusal before another read`() {
        val bounded = WebDashboardReadBudget(WebDashboardReadLimits(2, 5, 4096))
        val allowances = mutableListOf<Long>()
        for (size in listOf(3, 2)) bounded.read(64) { allowance, check ->
            allowances += allowance; check(); ByteArray(size)
        }
        val exhausted = assertFailsWith<WebJobServiceException> {
            bounded.read(64) { _, _ -> error("an exhausted allowance cannot perform another physical read") }
        }
        assertEquals("STORE_LIMIT", exhausted.code)
        assertEquals(listOf(5L, 2L), allowances)
        assertEquals(5L, bounded.readBytes)
        assertFailsWith<WebJobServiceException> { bounded.read(64) { _, _ -> error("a refused budget cannot read again") } }

        val incomplete = WebDashboardReadBudget(WebDashboardReadLimits(2, 8, 4096))
        val original = java.io.IOException("PRIVATE failure after physical bytes were read")
        var inspections = 0
        var physicalAllowance = 0L
        val failed = assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequenceOf("a".repeat(32), "b".repeat(32)), incomplete) { id ->
                inspections++
                try {
                    incomplete.read(64) { allowance, _ -> physicalAllowance += allowance; throw original }
                } catch (_: WebJobServiceException) { /* Model the ordinary per-record diagnostic catch. */ }
                WebJobInspection.Unavailable(WebJobDiagnostic(id, "JOB_RECORD_UNAVAILABLE", "Retained record is unavailable."))
            }
        }
        assertEquals("JOB_STORAGE_UNAVAILABLE", failed.code)
        kotlin.test.assertSame(original, failed.cause)
        assertEquals(8L, physicalAllowance)
        assertEquals(1, inspections)
        assertEquals(0, incomplete.retainedRows)
        assertTrue(original.suppressed.isEmpty())
    }

    @Test fun `dashboard charges both workflow inspection and legacy presentation before returning any rows`() {
        val budget = WebDashboardReadBudget(WebDashboardReadLimits(2, 15, 4096))
        var reads = 0
        var completed = 0
        var returned: WebDashboardRows? = null
        val failure = assertFailsWith<WebJobServiceException> {
            returned = collectWebDashboardRows(sequenceOf("a".repeat(32), "b".repeat(32)), budget) { id ->
                repeat(2) {
                    budget.read(64) { allowance, _ ->
                        reads++
                        if (allowance < 4) throw decompengine.repair.RepairBudgetExceededException("PRIVATE oversized metadata")
                        ByteArray(4)
                    }
                }
                completed++
                dashboardFixtureRow(dashboardFixtureJob(id))
            }
        }
        assertEquals("STORE_LIMIT", failure.code)
        assertFalse(failure.message!!.contains("PRIVATE"))
        assertEquals(4, reads)
        assertEquals(1, completed)
        assertEquals(12L, budget.readBytes)
        assertEquals(1, budget.retainedRows)
        assertEquals(null, returned)
    }

    @Test fun `dashboard retention accounts full UTF16 fields and refuses instead of truncating rows`() {
        val id = "a".repeat(32)
        val job = dashboardFixtureJob(id, statusMessage = "\ud83d\ude00".repeat(30))
        val exact = WebDashboardReadBudget(WebDashboardReadLimits(1, 8, 234))
        val rows = collectWebDashboardRows(sequenceOf(id), exact) { dashboardFixtureRow(job) }
        // id32 + filename9 + status8 + two timestamps40 + message60 + path50 + ELF category strings35.
        assertEquals(234L, exact.retainedTextUnits)
        kotlin.test.assertSame(job, rows.jobs.single())
        assertEquals(60, rows.jobs.single().statusMessage!!.length)
        val short = WebDashboardReadBudget(WebDashboardReadLimits(1, 8, 233))
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequenceOf(id), short) { dashboardFixtureRow(job) }
        }.code)
        assertEquals(0, short.retainedRows)
        assertEquals("STORE_LIMIT", assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequenceOf(id), WebDashboardReadBudget(WebDashboardReadLimits(1, 8, 1))) {
                WebJobInspection.Unavailable(WebJobDiagnostic(id, "JOB_RECORD_UNAVAILABLE", "Retained record is unavailable."))
            }
        }.code)
        assertFailsWith<IllegalArgumentException> { WebDashboardReadLimits(4097) }
        assertFailsWith<IllegalArgumentException> { WebDashboardReadLimits(maximumReadBytes = 64L * 1024 * 1024 + 1) }
        assertFailsWith<IllegalArgumentException> { WebDashboardReadLimits(maximumRetainedTextUnits = 16L * 1024 * 1024 + 1) }
    }

    @Test fun `dashboard cancellation before or during the last read cannot return a successful collection`() {
        val id = "a".repeat(32)
        var cancelled = true
        assertEquals("SERVICE_STOPPED", assertFailsWith<WebJobServiceException> {
            collectWebDashboardRows(sequenceOf(id), WebDashboardReadBudget(cancellation = { cancelled })) {
                error("a cancelled listing cannot inspect")
            }
        }.code)
        for (duringRead in listOf(true, false)) {
            cancelled = false
            val budget = WebDashboardReadBudget(cancellation = { cancelled })
            val stopped = assertFailsWith<WebJobServiceException> {
                collectWebDashboardRows(sequenceOf(id), budget) {
                    if (duringRead) budget.read(64) { _, _ -> cancelled = true; ByteArray(1) }
                    cancelled = true
                    dashboardFixtureRow(dashboardFixtureJob(id))
                }
            }
            assertEquals("SERVICE_STOPPED", stopped.code)
            assertEquals(0, budget.retainedRows)
        }
        Thread.currentThread().interrupt()
        try {
            val interrupted = assertFailsWith<WebJobServiceException> { WebDashboardReadBudget().checkpoint() }
            assertEquals("SERVICE_STOPPED", interrupted.code)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally { Thread.interrupted() }
    }

    private fun dashboardFixtureJob(id: String, createdAt: String = "2026-10-20T00:00:00Z", statusMessage: String? = null) =
        decompengine.jobs.Job(id, "fixed.elf", "uploaded", createdAt, statusMessage = statusMessage,
            sizeBytes = 64, binaryPath = Path.of("fixture/$id/input.elf"),
            metadata = decompengine.binary.ElfMetadata("ELF64", "little", 1u, "System V", "executable", "x86-64",
                0uL, 64u, 0u, 0u, 0u))

    private fun dashboardFixtureRow(job: decompengine.jobs.Job, snapshot: decompengine.jobs.WorkflowJobSnapshot? = null) =
        WebJobInspection.Available(WebJobPresentation(job, snapshot, WebReportContext(Path.of("fixture/reports"))))

    @Test fun `terminal publication already admitted completes before shutdown can publish its signal`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempted = CountDownLatch(1)
        val committed = java.util.concurrent.atomic.AtomicBoolean(false)
        val stopping = java.util.concurrent.atomic.AtomicBoolean(false)
        val fence = WebCompletionPublicationFence {
            assertTrue(committed.get(), "a shutdown signal cannot overtake an admitted terminal publication")
            stopping.set(true)
        }
        val publication = java.util.concurrent.FutureTask {
            fence.publishCompletion {
                assertFalse(stopping.get())
                entered.countDown()
                check(release.await(45, TimeUnit.SECONDS))
                assertFalse(stopping.get())
                committed.set(true)
            }
        }
        val shutdown = java.util.concurrent.FutureTask { attempted.countDown(); fence.signalShutdown() }
        val publisher = Thread(publication, "pure-terminal-publication-fence").apply { isDaemon = true }
        val stopper = Thread(shutdown, "pure-terminal-shutdown-fence").apply { isDaemon = true }
        try {
            publisher.start()
            assertTrue(entered.await(15, TimeUnit.SECONDS))
            stopper.start()
            assertTrue(attempted.await(15, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
            val blockedStates = setOf(Thread.State.BLOCKED, Thread.State.WAITING)
            while (stopper.state !in blockedStates &&
                stopper.isAlive && System.nanoTime() < deadline) Thread.yield()
            assertTrue(stopper.state in blockedStates)
            assertFalse(stopping.get())
            assertFalse(shutdown.isDone)
            release.countDown()
            publication.get(15, TimeUnit.SECONDS)
            shutdown.get(15, TimeUnit.SECONDS)
            assertTrue(committed.get())
            assertTrue(stopping.get())
        } finally {
            release.countDown()
            publisher.join(5000)
            stopper.join(5000)
        }
        assertFalse(publisher.isAlive)
        assertFalse(stopper.isAlive)
    }

    @Test fun `launch permits are bounded and a shutdown signal either refuses a grant or interrupts its holder`() {
        val stopping = java.util.concurrent.atomic.AtomicBoolean(false)
        val fence = WebCompletionPublicationFence(1) { stopping.set(true) }
        val held = assertNotNull(fence.grantLaunch { "first" })
        assertNull(fence.grantLaunch { error("a permit beyond capacity must not prepare") })
        fence.releaseLaunch(held)

        val preparing = CountDownLatch(1)
        val release = CountDownLatch(1)
        val interrupted = java.util.concurrent.atomic.AtomicBoolean(false)
        val launch = java.util.concurrent.FutureTask {
            val permit = checkNotNull(fence.grantLaunch {
                preparing.countDown()
                check(release.await(15, TimeUnit.SECONDS))
                assertFalse(stopping.get(), "shutdown cannot publish while a grant is being prepared")
                "prepared"
            })
            try { Thread.sleep(15_000) } catch (_: InterruptedException) { interrupted.set(true) }
            finally { fence.releaseLaunch(permit) }
            permit.prepared
        }
        val launcher = Thread(launch, "pure-launch-permit-holder").apply { isDaemon = true }
        val stopper = Thread({ fence.signalShutdown() }, "pure-launch-permit-shutdown").apply { isDaemon = true }
        try {
            launcher.start()
            assertTrue(preparing.await(15, TimeUnit.SECONDS))
            stopper.start()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
            while (stopper.state != Thread.State.WAITING && stopper.isAlive && System.nanoTime() < deadline) Thread.yield()
            assertEquals(Thread.State.WAITING, stopper.state)
            assertFalse(stopping.get())
            release.countDown()
            assertEquals("prepared", launch.get(15, TimeUnit.SECONDS))
            stopper.join(15_000)
            assertTrue(interrupted.get(), "shutdown must interrupt the holder of a permit granted before its signal")
            assertTrue(stopping.get())
            assertNull(fence.grantLaunch { error("no permit may be prepared after the shutdown signal") })
        } finally {
            release.countDown()
            launcher.interrupt()
            launcher.join(5000)
            stopper.join(5000)
        }
        assertFalse(launcher.isAlive)
        assertFalse(stopper.isAlive)
    }

    @Test fun `shutdown first makes the fenced legacy terminal decision fail without changing prior failures`() {
        var stopping = false
        var writes = 0
        val fence = WebCompletionPublicationFence { stopping = true }
        fence.signalShutdown()
        val selected = fence.publishCompletion {
            selectWebLegacyCompletion("complete", "authored completion", stopping).also { writes++ }
        }
        assertEquals("failed" to "Server stopped before the operation reported completion", selected)
        assertEquals("failed" to "authored failure", selectWebLegacyCompletion("failed", "authored failure", true))
        assertEquals("complete" to "authored completion", selectWebLegacyCompletion("complete", "authored completion", false))
        assertEquals(1, writes)
    }

    @Test fun `terminal publication failure releases its fence without mutating retained failure graphs`() {
        var signalled = false
        val fence = WebCompletionPublicationFence { signalled = true }
        val original = IllegalStateException("authored terminal publication failure").apply {
            addSuppressed(IllegalArgumentException("retained diagnostic"))
        }
        val retained = original.suppressed
        val failure = assertFailsWith<IllegalStateException> { fence.publishCompletion { throw original } }
        kotlin.test.assertSame(original, failure)
        kotlin.test.assertContentEquals(retained, original.suppressed)
        fence.signalShutdown()
        assertTrue(signalled)
    }

    @Test fun `startup hook precedes construction and normal shutdown reaches the published owner`() {
        val events = mutableListOf<String>()
        val owner = Any()
        lateinit var shutdown: () -> Unit
        lateinit var cancelled: () -> Boolean
        val returned = startWebServerLifecycle(registerShutdown = { action ->
            events += "register"
            shutdown = action
            val remove: () -> Unit = { events += "remove" }
            remove
        }, create = { cancellation ->
            events += "construct"
            cancelled = cancellation
            assertFalse(cancellation())
            owner
        }, start = { events += "start" }, stop = { events += "stop" })
        kotlin.test.assertSame(owner, returned)
        assertEquals(listOf("register", "construct", "start"), events)
        shutdown()
        assertTrue(cancelled())
        assertEquals(listOf("register", "construct", "start", "stop"), events)
    }

    @Test fun `shutdown during construction prevents start and cleans only a late published owner`() {
        for (failConstruction in listOf(false, true)) {
            lateinit var shutdown: () -> Unit
            var constructions = 0
            var starts = 0
            var stops = 0
            var removals = 0
            val original = IllegalStateException("authored constructor cancellation")
            val failure = assertFailsWith<IllegalStateException> {
                startWebServerLifecycle(registerShutdown = { action ->
                    shutdown = action
                    val remove: () -> Unit = { removals++ }
                    remove
                }, create = { cancellation ->
                    constructions++
                    shutdown()
                    assertTrue(cancellation())
                    if (failConstruction) throw original
                    Any()
                }, start = { starts++ }, stop = { stops++ })
            }
            if (failConstruction) kotlin.test.assertSame(original, failure)
            else assertEquals("Web server startup cancelled", failure.message)
            assertEquals(1, constructions)
            assertEquals(0, starts)
            assertEquals(if (failConstruction) 0 else 1, stops)
            assertEquals(1, removals)
        }
    }

    @Test fun `startup cleanup failures use fresh bounded wrappers without growing the original failure graph`() {
        val original = IllegalStateException("authored start failure").apply { addSuppressed(IllegalArgumentException("retained")) }
        val retained = original.suppressed
        val removal = IllegalArgumentException("authored hook cleanup failure")
        val stop = IllegalStateException("authored owner cleanup failure")
        var first: Throwable? = null
        repeat(2) {
            var starts = 0
            var stops = 0
            val failure = assertFailsWith<IllegalStateException> {
                startWebServerLifecycle(registerShutdown = {
                    val remove: () -> Unit = { throw removal }
                    remove
                }, create = { Any() }, start = { starts++; throw original }, stop = { stops++; throw stop })
            }
            kotlin.test.assertSame(original, failure.cause)
            kotlin.test.assertContentEquals(arrayOf<Throwable>(removal, stop), failure.suppressed)
            kotlin.test.assertContentEquals(retained, original.suppressed)
            assertEquals(1, starts)
            assertEquals(1, stops)
            if (first != null) assertTrue(first !== failure)
            first = failure
        }
    }

    @Test fun `cancelled or refused hook registration cannot construct a startup owner`() {
        var constructions = 0
        var removals = 0
        val cancelled = assertFailsWith<IllegalStateException> {
            startWebServerLifecycle(registerShutdown = { action ->
                action()
                val remove: () -> Unit = { removals++ }
                remove
            }, create = { constructions++; Any() }, start = { error("cancelled startup must not run") },
                stop = { error("no owner exists to stop") })
        }
        assertEquals("Web server startup cancelled", cancelled.message)
        assertEquals(0, constructions)
        assertEquals(1, removals)
        val original = IllegalStateException("authored registration refusal")
        val refused = assertFailsWith<IllegalStateException> {
            startWebServerLifecycle(registerShutdown = { throw original }, create = { constructions++; Any() },
                start = { error("unregistered startup must not run") }, stop = { error("no owner exists to stop") })
        }
        kotlin.test.assertSame(original, refused)
        assertEquals(0, constructions)
    }

    @Test
    fun `recovery inspection excludes a live multipart stage and resumes after publication`() = withStore { store, root ->
        val boundary = "recovery-overlap"
        val body = "--$boundary\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"active.elf\"\r\n\r\n".toByteArray() +
            elfFixture() + "\r\n--$boundary--\r\n".toByteArray()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val callers = Executors.newSingleThreadExecutor()
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            service.initializeExistingStorage()
            val input = object : java.io.FilterInputStream(body.inputStream()) {
                private fun waitForRelease() {
                    entered.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                }
                override fun read(): Int { waitForRelease(); return super.read() }
                override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                    waitForRelease()
                    return super.read(bytes, offset, length)
                }
            }
            try {
                val uploaded = callers.submit<decompengine.jobs.Job> {
                    input.use { service.uploadMultipart(it, "multipart/form-data; boundary=$boundary") }
                }
                assertTrue(entered.await(10, TimeUnit.SECONDS))
                val stage = Files.newDirectoryStream(root, ".upload-stream-v1-*").use { it.toList().single() }
                val before = Files.readAllBytes(stage.resolve("input.elf"))
                assertEquals(1, store.recoveryInventory().retainedUploadStages)
                val failure = assertFailsWith<WebJobServiceException> { service.recoveryInventory() }
                assertEquals("RECOVERY_INSPECTION_BUSY", failure.code)
                assertEquals(failure.code, publicWebDiagnosticCode(failure.code))
                assertEquals("Recovery inspection is paused while uploads are in progress. Refresh after uploads finish.",
                    publicWebDiagnosticMessage(failure.code))
                kotlin.test.assertContentEquals(before, Files.readAllBytes(stage.resolve("input.elf")))
                assertTrue(Files.isDirectory(stage))
                release.countDown()
                val job = uploaded.get(10, TimeUnit.SECONDS)
                assertEquals(job.id, service.get(job.id).id)
                assertFalse(Files.exists(stage))
                val settled = service.recoveryInventory()
                assertTrue(settled.inventoryComplete)
                assertEquals(0, settled.retainedUploadStages)
                assertEquals(0, settled.retainedMetadataFiles)
                assertEquals(0L, settled.observedBytes)
            } finally {
                release.countDown()
                callers.shutdownNow()
                assertTrue(callers.awaitTermination(10, TimeUnit.SECONDS))
            }
        }
    }

    @Test fun `scheduler reads preserve absent storage and distinguish shutdown and unknown executor metrics`() = withStore { _, root ->
        val absent = root.resolve("absent")
        lateinit var ownedService: WebJobService
        WebJobService(JobStore(absent), JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            ownedService = service
            assertPassiveStatusReadsWithoutServiceMonitor(service)
            assertFailsWith<WebJobServiceException> { service.schedulerSnapshot() }
            service.initializeExistingStorage()
            assertPassiveStatusReadsWithoutServiceMonitor(service)
            val sample = assertIs<WebSchedulerSnapshot.Available>(service.schedulerSnapshot())
            assertEquals(0, sample.activeWorkers)
            assertEquals(0, sample.queuedTasks)
            assertEquals(2, sample.workerLimit)
            assertEquals(32, sample.queueCapacity)
            service.beginShutdown()
            assertPassiveStatusReadsWithoutServiceMonitor(service)
            assertTrue(assertIs<WebSchedulerSnapshot.Available>(service.schedulerSnapshot()).stopping)
            assertFalse(Files.exists(absent))
        }
        assertPassiveStatusReadsWithoutServiceMonitor(ownedService)
        WebJobService(JobStore(absent), JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor, Executor { error("Unexpected task") }).use { service ->
            service.initializeExistingStorage()
            assertPassiveStatusReadsWithoutServiceMonitor(service)
            assertIs<WebSchedulerSnapshot.Unavailable>(service.schedulerSnapshot())
            assertFalse(Files.exists(absent))
        }
    }

    @Test fun `retained report bytes deny upload before reading body and leave status readable`() = withStore { store, root ->
        val job = store.createFromUpload("quota.elf", elfFixture())
        val reports = Files.createDirectories(root.resolve(job.id).resolve("reports"))
        val retained = Files.createFile(reports.resolve("large-report"))
        java.nio.channels.FileChannel.open(retained, java.nio.file.StandardOpenOption.WRITE).use {
            it.position(WebUploadStorage.RESERVATION_BYTES)
            it.write(java.nio.ByteBuffer.wrap(byteArrayOf(0)))
        }
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
            maximumRetainedStorageBytes = WebUploadStorage.RESERVATION_BYTES).use { service ->
            service.initializeExistingStorage()
            val unread = object : java.io.InputStream() {
                override fun read(): Int = error("Quota refusal must precede request consumption")
            }
            assertEquals("UPLOAD_STORAGE", assertFailsWith<WebJobServiceException> {
                service.uploadMultipart(unread, "multipart/form-data; boundary=test")
            }.code)
            assertEquals(job.id, service.get(job.id).id)
            assertEquals(listOf(job.id), service.list().map { it.id })
            assertTrue(Files.exists(retained))
        }
    }

    @Test fun `stalled listings cannot convoy same-job or colliding-stripe contenders onto unrelated requests`() = withStore { _, root ->
        fun stripe(id: String) = (id.hashCode() and Int.MAX_VALUE) % 64
        val ids = (1..1024).map { it.toString(16).padStart(32, '0') }
        val stalledId = ids.first()
        val collidingId = ids.drop(1).first { stripe(it) == stripe(stalledId) }
        val otherId = ids.first { stripe(it) != stripe(stalledId) }
        val nextIds = (listOf(stalledId, collidingId, otherId) + ids.filter {
            it !in setOf(stalledId, collidingId, otherId)
        }).iterator()
        val store = JobStore(root, AtomicUploadPublisher, newJobId = { nextIds.next() })
        val stalled = store.createFromUpload("stalled.elf", elfFixture())
        val colliding = store.createFromUpload("colliding.elf", elfFixture())
        val other = store.createFromUpload("other.elf", elfFixture())
        assertEquals(stripe(stalled.id), stripe(colliding.id))
        assertTrue(stripe(stalled.id) != stripe(other.id))
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            service.initializeExistingStorage()
            val listings = listOf<(WebJobService) -> List<String>>(
                { value -> value.dashboardRows().jobs.map { it.id } },
                { value -> value.collectionRecords().map { (it.getValue("jobId") as kotlinx.serialization.json.JsonPrimitive).content }.toList() },
            )
            // Count the stalled record's physical reads: workflow inspection, then legacy presentation.
            val recordReads = mutableListOf<String>()
            service.listingReadObserver = { relative -> if (relative.startsWith("${stalled.id}/")) recordReads += relative }
            service.dashboardRows()
            assertTrue(recordReads.size >= 2, "Expected separate workflow and presentation reads: $recordReads")
            val scenarios = listings.flatMap { listing -> listOf(1, recordReads.size).flatMap { readNumber ->
                listOf(null, stalled.id, colliding.id).map { contender -> Triple(listing, readNumber, contender) }
            } }
            for ((listing, stalledRead, contender) in scenarios) {
                val expected = store.jobIds().sorted()
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                val reads = AtomicInteger()
                service.listingReadObserver = { relative ->
                    if (relative.startsWith("${stalled.id}/") && reads.incrementAndGet() == stalledRead) {
                        entered.countDown()
                        check(release.await(20, TimeUnit.SECONDS))
                    }
                }
                val callers = Executors.newFixedThreadPool(2)
                try {
                    val pending = callers.submit<List<String>> { listing(service) }
                    assertTrue(entered.await(5, TimeUnit.SECONDS), "The listing did not reach its stalled record read")
                    // Exercise the monitor-to-stripe path before the third job's requests. These
                    // detail and command-admission reads must finish while the listing stays parked.
                    // The old listing-held stripe deterministically times out here for both contenders.
                    if (contender != null) callers.submit<Unit> {
                        assertEquals(contender, service.get(contender).id)
                        assertIs<decompengine.jobs.WorkflowJobInspection.Available>(service.inspectDurableJob(contender))
                        assertFalse(service.durableStartRouteAvailable(contender))
                    }.get(5, TimeUnit.SECONDS)
                    // The listing is parked inside a physical record read; unrelated work must not wait for it.
                    val status = callers.submit<Pair<String, String>> {
                        service.get(other.id).id to (service.inspect(other.id) as WebJobInspection.Available).presentation.job.id
                    }.get(5, TimeUnit.SECONDS)
                    assertEquals(other.id to other.id, status)
                    callers.submit<WebSchedulerSnapshot> { service.schedulerSnapshot() }.get(5, TimeUnit.SECONDS)
                    val uploaded = callers.submit<String> { service.upload("concurrent.elf", elfFixture()).id }.get(5, TimeUnit.SECONDS)
                    assertEquals(uploaded, service.get(uploaded).id)
                    assertFalse(pending.isDone, "The stalled listing must still be in progress")
                    release.countDown()
                    // The listing enumerated its library before the upload; it neither fails nor invents rows.
                    assertEquals(expected, pending.get(5, TimeUnit.SECONDS).sorted())
                } finally {
                    release.countDown()
                    service.listingReadObserver = {}
                    callers.shutdownNow()
                    assertTrue(callers.awaitTermination(5, TimeUnit.SECONDS))
                }
            }
        }
    }

    @Test fun `large nested build recordings do not make the seeded job library unavailable`() = withStore { store, root ->
        val job = store.createFromUpload("synthetic-history.elf", elfFixture())
        val limits = decompengine.jobs.WorkflowExecutionLimits(60_000uL, 15_000uL, 1_048_576uL, 16uL)
        val history = mutableListOf<decompengine.jobs.WorkflowAttempt>()
        var previous: String? = null
        decompengine.jobs.WorkflowAttemptStore.open(root).use { owner ->
            var snapshot = assertIs<decompengine.jobs.WorkflowJobInspection.Available>(owner.inspect(job.id)).snapshot
            repeat(55) { index ->
                val queued = owner.create(job.id, snapshot.version,
                    decompengine.jobs.NewWorkflowAttempt(decompengine.jobs.WorkflowKind.RECONSTRUCT, limits, previousRunId = previous))
                val running = owner.transition(job.id, queued.attempt.runId, queued.attempt.version,
                    decompengine.jobs.WorkflowTransition.Start)
                val state = when (index % 3) {
                    0 -> decompengine.jobs.WorkflowRunState.COMPLETED
                    1 -> decompengine.jobs.WorkflowRunState.FAILED
                    else -> decompengine.jobs.WorkflowRunState.INTERRUPTED
                }
                val reason = when (state) {
                    decompengine.jobs.WorkflowRunState.COMPLETED -> decompengine.jobs.WorkflowTerminalReason.COMPLETED
                    decompengine.jobs.WorkflowRunState.FAILED -> decompengine.jobs.WorkflowTerminalReason.FAILED
                    else -> decompengine.jobs.WorkflowTerminalReason.PROCESS_INTERRUPTED
                }
                val candidate = if (state == decompengine.jobs.WorkflowRunState.COMPLETED)
                    decompengine.jobs.WorkflowCandidate("revision_fixture_$index", "a".repeat(64)) else null
                val finished = owner.transition(job.id, running.attempt.runId, running.attempt.version,
                    decompengine.jobs.WorkflowTransition.Finish(state, reason, candidate,
                        decompengine.jobs.WorkflowUsage(inputTokens = ULong.MAX_VALUE)))
                snapshot = finished.snapshot
                previous = finished.attempt.runId
                history += finished.attempt
            }
        }
        assertEquals(55, history.size)
        val log = root.resolve(job.id).resolve("reports/runs/${history[3].runId}/source-tree/reports/build.log")
        Files.createDirectories(log.parent)
        Files.write(log, ByteArray(2_000_000) { 'x'.code.toByte() } + byteArrayOf(0xff.toByte(), 0x0a))

        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            service.initializeExistingStorage()
            val rows = service.collectionRecords().toList()
            assertEquals(1, rows.size)
            assertEquals(job.id, rows.single().getValue("jobId").toString().trim('"'))
            assertTrue(rows.single().toString().toByteArray(Charsets.UTF_8).size <= 4096)
            val page = WebJobPages(service::collectionRecords).page("fixture-owner", WebJobQuery(), null)
            assertEquals(job.id, page.getValue("items").jsonArray.single().jsonObject.getValue("jobId").jsonPrimitive.content)
            assertEquals(listOf(job.id), service.dashboardRows().jobs.map { it.id })
        }
    }

    @Test fun `listings remain available across retained progress cleanup`() {
        for (api in listOf(false, true)) for (mode in listOf("recent", "active", "pinned", "protected", "publication-pending", "invalid-duration")) withStore { store, _ ->
        val job = store.createFromUpload("retained.elf", elfFixture())
        lateinit var owner: WorkflowAttemptStore
        val clock = RetentionClock(Instant.parse("2026-09-05T00:00:00Z"))
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
            attemptStoreFactory = { path -> WorkflowAttemptStore.open(path, clock).also { owner = it } }).use { service ->
            service.initializeExistingStorage()
            val version = (service.inspectDurableJob(job.id) as decompengine.jobs.WorkflowJobInspection.Available).snapshot.version
            val queued = owner.create(job.id, version, decompengine.jobs.NewWorkflowAttempt(
                decompengine.jobs.WorkflowKind.EXPLORE,
                decompengine.jobs.WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u))).attempt
            val running = owner.transition(job.id, queued.runId, queued.version, decompengine.jobs.WorkflowTransition.Start).attempt
            val finished = if (mode == "active") running else owner.transition(job.id, running.runId, running.version,
                decompengine.jobs.WorkflowTransition.Finish(decompengine.jobs.WorkflowRunState.COMPLETED,
                    decompengine.jobs.WorkflowTerminalReason.NO_CHANGES,
                    candidate = if (mode == "publication-pending") decompengine.jobs.WorkflowCandidate("revision_candidate", "ab".repeat(32)) else null)).attempt
            if (mode == "pinned") owner.setProgressRetentionPinned(job.id, finished.runId, finished.version, true)
            if (mode in setOf("pinned", "protected", "publication-pending")) {
                clock.now = clock.now.plus(java.time.Duration.ofDays(2))
            }
            var cleanups = 0
            service.listingReadObserver = { relative ->
                if (relative == "${job.id}/workflow-state.json") {
                    if (mode == "invalid-duration") assertFailsWith<decompengine.jobs.WorkflowStoreException> {
                        owner.expireProgressJournal(job.id, finished.runId, false, java.time.Duration.ZERO)
                    } else assertEquals(decompengine.jobs.ProgressRetentionResult.RETAINED,
                        owner.expireProgressJournal(job.id, finished.runId, mode == "protected"))
                    cleanups++
                }
            }
            if (mode == "invalid-duration") {
                if (api) assertEquals("JOB_RECORD_UNAVAILABLE", assertFailsWith<WebJobServiceException> {
                    service.collectionRecords().toList()
                }.code) else {
                    val rows = service.dashboardRows()
                    assertTrue(rows.jobs.isEmpty())
                    assertEquals(listOf(job.id), rows.unavailable.map { it.jobId })
                    assertEquals(listOf("JOB_RECORD_UNAVAILABLE"), rows.unavailable.map { it.code })
                }
            } else if (api) assertEquals(1, service.collectionRecords().count())
            else assertEquals(listOf(job.id), service.dashboardRows().jobs.map { it.id })
            assertEquals(1, cleanups)
        }
    }

    }

    @Test fun `listings refuse durable commands crossing either workflow or presentation metadata capture`() {
        for (api in listOf(false, true)) for (lastRead in listOf(false, true)) withStore { store, _ ->
            val job = store.createFromUpload("durable.elf", elfFixture())
            lateinit var owner: WorkflowAttemptStore
            WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
                attemptStoreFactory = { path -> WorkflowAttemptStore.open(path).also { owner = it } }).use { service ->
                service.initializeExistingStorage()
                val version = (service.inspectDurableJob(job.id) as decompengine.jobs.WorkflowJobInspection.Available).snapshot.version
                var physicalReads = 0
                service.listingReadObserver = { relative -> if (relative.startsWith("${job.id}/")) physicalReads++ }
                service.dashboardRows()
                val crossedRead = if (lastRead) physicalReads else 1
                assertTrue(physicalReads >= 2)
                physicalReads = 0
                service.listingReadObserver = { relative ->
                    if (relative.startsWith("${job.id}/") && ++physicalReads == crossedRead) {
                        owner.create(job.id, version, decompengine.jobs.NewWorkflowAttempt(
                            decompengine.jobs.WorkflowKind.EXPLORE,
                            decompengine.jobs.WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)))
                    }
                }
                if (api) {
                    assertEquals("JOB_RECORD_UNAVAILABLE", assertFailsWith<WebJobServiceException> {
                        service.collectionRecords().toList()
                    }.code)
                } else {
                    val rows = service.dashboardRows()
                    assertTrue(rows.jobs.isEmpty())
                    assertEquals(listOf(job.id), rows.unavailable.map { it.jobId })
                    assertEquals(listOf("JOB_RECORD_UNAVAILABLE"), rows.unavailable.map { it.code })
                }
                service.listingReadObserver = {}
                assertEquals(listOf("queued"), service.dashboardRows().jobs.map { it.status })
                assertEquals(listOf("queued"), service.collectionRecords().map {
                    it.getValue("status").toString().trim('"')
                }.toList())
            }
        }
    }

    @Test fun `workflow epoch refusal emits only its fixed bounded diagnostic and sink failure preserves listing result`() {
        for (throwingSink in listOf(false, true)) withStore { store, _ ->
            val job = store.createFromUpload("epoch-diagnostic.elf", elfFixture())
            lateinit var owner: WorkflowAttemptStore
            val emitted = java.util.concurrent.CopyOnWriteArrayList<String>()
            val received = CountDownLatch(1)
            val secret = "PRIVATE_DIAGNOSTIC_CANARY"
            WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
                attemptStoreFactory = { path -> WorkflowAttemptStore.open(path).also { owner = it } },
                listingRefusalDiagnosticOutput = { line ->
                    if (throwingSink) error(secret)
                    emitted += line
                    received.countDown()
                }).use { service ->
                service.initializeExistingStorage()
                var changed = false
                service.listingReadObserver = { relative ->
                    if (!changed && relative.startsWith("${job.id}/")) {
                        changed = true
                        val version = (owner.inspect(job.id) as decompengine.jobs.WorkflowJobInspection.Available).snapshot.version
                        owner.create(job.id, version, decompengine.jobs.NewWorkflowAttempt(
                            decompengine.jobs.WorkflowKind.EXPLORE,
                            decompengine.jobs.WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)))
                    }
                }
                val rows = service.dashboardRows()
                assertTrue(rows.jobs.isEmpty())
                assertEquals(listOf("JOB_RECORD_UNAVAILABLE"), rows.unavailable.map { it.code })
                if (!throwingSink) {
                    assertTrue(received.await(5, TimeUnit.SECONDS), "Workflow epoch refusal diagnostic was not delivered")
                    assertEquals(listOf("web-listing-refusal boundary=workflow_epoch"), emitted)
                    assertTrue(emitted.single().length <= 160)
                    assertFalse(emitted.single().contains(secret))
                    assertFalse(emitted.single().contains(job.id))
                }
            }
        }
    }

    @Test fun `record inspection refusal attributes only the finite organization stage`() = withStore { store, root ->
        val job = store.createFromUpload("organization-diagnostic.elf", elfFixture())
        val emitted = java.util.concurrent.CopyOnWriteArrayList<String>()
        val received = CountDownLatch(1)
        Files.writeString(root.resolve(job.id).resolve(decompengine.jobs.JobOrganization.FILE_NAME),
            "{\"privateCanary\":\"/private/path\"}")
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
            listingRefusalDiagnosticOutput = { line -> emitted += line; received.countDown() }).use { service ->
            service.initializeExistingStorage()
            val result = service.dashboardRows()
            assertTrue(result.jobs.isEmpty())
            assertEquals(listOf("JOB_RECORD_UNAVAILABLE"), result.unavailable.map { it.code })
            assertTrue(received.await(5, TimeUnit.SECONDS), "record refusal diagnostic was not delivered")
            assertEquals(listOf("web-listing-refusal boundary=organization"), emitted)
            assertFalse(emitted.single().contains("privateCanary"))
            assertFalse(emitted.single().contains("/private/path"))
            assertFalse(emitted.single().contains(job.id))
        }
    }

    @Test fun `successful recent retention no-op emits no listing refusal diagnostic`() = withStore { store, _ ->
        val job = store.createFromUpload("recent-retention.elf", elfFixture())
        lateinit var owner: WorkflowAttemptStore
        val lines = java.util.concurrent.CopyOnWriteArrayList<String>()
        val barrier = CountDownLatch(1)
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor,
            attemptStoreFactory = { path -> WorkflowAttemptStore.open(path).also { owner = it } },
            listingRefusalDiagnosticOutput = { lines += it }).use { service ->
            service.initializeExistingStorage()
            val queued = owner.create(job.id, (owner.inspect(job.id) as decompengine.jobs.WorkflowJobInspection.Available).snapshot.version,
                decompengine.jobs.NewWorkflowAttempt(decompengine.jobs.WorkflowKind.EXPLORE,
                    decompengine.jobs.WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u))).attempt
            val running = owner.transition(job.id, queued.runId, queued.version, decompengine.jobs.WorkflowTransition.Start).attempt
            val terminal = owner.transition(job.id, running.runId, running.version,
                decompengine.jobs.WorkflowTransition.Finish(decompengine.jobs.WorkflowRunState.COMPLETED,
                    decompengine.jobs.WorkflowTerminalReason.NO_CHANGES)).attempt
            assertEquals(decompengine.jobs.ProgressRetentionResult.RETAINED,
                service.expireProgressJournal(job.id, terminal.runId, protectedFromRetention = false))
            assertEquals(listOf(job.id), service.dashboardRows().jobs.map { it.id })
            // A fixed event on the same FIFO executor drains any earlier work before asserting absence.
            recordWebListingRefusal(WebListingRefusalBoundary.SERVICE_EPOCH) { line -> lines += line; barrier.countDown() }
            assertTrue(barrier.await(5, TimeUnit.SECONDS), "diagnostic queue barrier was not delivered")
            assertEquals(listOf("web-listing-refusal boundary=service_epoch"), lines)
        }
    }

    @Test fun `listings refuse recovered legacy rows crossed by admission even when the task has already finished`() {
        for (api in listOf(false, true)) for (completeBeforeResume in listOf(false, true)) withStore { store, _ ->
            val job = store.createFromUpload("recovered.elf", elfFixture())
            store.updateStatus(job.id, "analyzing", "Historical legacy work")
            val tasks = ConcurrentLinkedQueue<Runnable>()
            WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor, Executor { tasks.add(it) }).use { service ->
                service.initializeExistingStorage()
                assertTrue(service.presentation(job.id).legacyInterrupted)
                val physicalReads = AtomicInteger()
                service.listingReadObserver = { relative -> if (relative.startsWith("${job.id}/")) physicalReads.incrementAndGet() }
                service.dashboardRows()
                val finalRead = physicalReads.get()
                assertTrue(finalRead >= 2, "Expected workflow and presentation reads")
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                physicalReads.set(0)
                service.listingReadObserver = { relative ->
                    if (relative.startsWith("${job.id}/") && physicalReads.incrementAndGet() == finalRead) {
                        entered.countDown()
                        check(release.await(20, TimeUnit.SECONDS))
                    }
                }
                val callers = Executors.newFixedThreadPool(2)
                try {
                    val pending = callers.submit<Unit> {
                        if (api) {
                            assertEquals("JOB_RECORD_UNAVAILABLE", assertFailsWith<WebJobServiceException> {
                                service.collectionRecords().toList()
                            }.code)
                        } else {
                            val rows = service.dashboardRows()
                            assertTrue(rows.jobs.isEmpty(), "A crossed row must not be presented as failed or interrupted")
                            assertEquals(listOf(job.id), rows.unavailable.map { it.jobId })
                            assertEquals(listOf("JOB_RECORD_UNAVAILABLE"), rows.unavailable.map { it.code })
                        }
                    }
                    assertTrue(entered.await(5, TimeUnit.SECONDS), "Listing did not reach its final presentation read")
                    assertIs<WebWorkflowAdmission.Started>(callers.submit<WebWorkflowAdmission> {
                        service.start(job.id, WebWorkflow.EXPLORE)
                    }.get(5, TimeUnit.SECONDS))
                    if (completeBeforeResume) tasks.remove().run()
                    assertFalse(pending.isDone)
                    release.countDown()
                    pending.get(5, TimeUnit.SECONDS)
                    // Refusal is per observation, not a latched service failure. A fresh listing
                    // sees the live queued task (or its completion), never a recovered interruption.
                    service.listingReadObserver = {}
                    assertEquals(listOf(if (completeBeforeResume) "complete" else "queued"),
                        service.dashboardRows().jobs.map { it.status })
                    assertEquals(listOf(if (completeBeforeResume) "completed" else "queued"),
                        service.collectionRecords().map { it.getValue("status").toString().trim('"') }.toList())
                    assertFalse(service.presentation(job.id).legacyInterrupted)
                } finally {
                    release.countDown()
                    service.listingReadObserver = {}
                    callers.shutdownNow()
                    assertTrue(callers.awaitTermination(5, TimeUnit.SECONDS))
                }
            }
        }
    }

    @Test
    fun `startup reconciles orphan staging under ownership and releases lease when cleanup refuses storage`() = withStore { store, root ->
        val orphan = Files.createDirectory(root.resolve(".upload-stream-v1-123"), java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
            java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")))
        Files.writeString(orphan.resolve("input.elf"), "incomplete")
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            service.initializeExistingStorage()
            assertFalse(Files.exists(orphan))
            assertTrue(service.list().isEmpty())
            // Reads do not repeat maintenance after startup.
            Files.createDirectory(orphan, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")))
            Files.writeString(orphan.resolve("unexpected.txt"), "preserve")
            assertTrue(service.list().isEmpty())
            assertTrue(Files.exists(orphan))
        }
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            val failure = assertFailsWith<decompengine.jobs.WorkflowStoreException> { service.initializeExistingStorage() }
            assertEquals("UPLOAD_STAGING_RECOVERY_REQUIRED", failure.code)
        }
        assertEquals("preserve", Files.readString(orphan.resolve("unexpected.txt")))
        decompengine.jobs.WorkflowAttemptStore.open(root).use { /* failed startup did not retain ownership */ }
    }

    @Test
    fun `upload and reads stay inert and explicit adapters share the same stored job`() = withStore { store, _ ->
        val operations = mutableListOf<String>()
        WebJobService(store, JobAnalyzer { job, _ -> operations += "explore:${job.id}" },
            JobReconstructor { job, _ -> operations += "reconstruct:${job.id}" }, Executor(Runnable::run)).use { service ->
            val job = service.upload("fixture.elf", elfFixture())
            assertEquals(job, service.get(job.id))
            assertEquals(listOf(job), service.list())
            assertTrue(operations.isEmpty())
            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
            assertEquals("complete", store.get(job.id).status)
            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.RECONSTRUCT))
            assertEquals(listOf("explore:${job.id}", "reconstruct:${job.id}"), operations)
        }
    }

    @Test
    fun `concurrent starts admit exactly one workflow for a job`() = withStore { store, _ ->
        val tasks = ConcurrentLinkedQueue<Runnable>()
        val executions = AtomicInteger()
        WebJobService(store, JobAnalyzer { _, _ -> executions.incrementAndGet() }, inertReconstructor,
            Executor { tasks.add(it) }).use { service ->
            val job = service.upload("concurrent.elf", elfFixture())
            val callers = Executors.newFixedThreadPool(8)
            try {
                val start = CountDownLatch(1)
                val results = (1..8).map {
                    callers.submit<WebWorkflowAdmission> {
                        check(start.await(5, TimeUnit.SECONDS))
                        service.start(job.id, WebWorkflow.EXPLORE)
                    }
                }
                start.countDown()
                val admissions = results.map { it.get(5, TimeUnit.SECONDS) }
                assertEquals(1, admissions.count { it is WebWorkflowAdmission.Started })
                assertEquals(7, admissions.count { it == WebWorkflowAdmission.AlreadyRunning })
                assertEquals(1, tasks.size)
                tasks.remove().run()
                assertEquals(1, executions.get())
                assertEquals("complete", service.get(job.id).status)
            } finally {
                callers.shutdownNow()
            }
        }
    }

    @Test
    fun `worker rejection releases admission and supports a deliberate later retry`() = withStore { store, _ ->
        val submissions = AtomicInteger()
        val executions = AtomicInteger()
        val executor = Executor { task ->
            if (submissions.getAndIncrement() == 0) throw RejectedExecutionException("private detail")
            task.run()
        }
        WebJobService(store, JobAnalyzer { _, _ -> executions.incrementAndGet() }, inertReconstructor, executor).use { service ->
            val job = service.upload("capacity.elf", elfFixture())
            assertEquals(WebWorkflowAdmission.Unavailable, service.start(job.id, WebWorkflow.EXPLORE))
            assertEquals("failed", service.get(job.id).status)
            assertEquals(0, executions.get())
            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
            assertEquals(1, executions.get())
        }
    }

    @Test
    fun `unexpected submission failure preserves its cause and releases a retryable job`() = withStore { store, _ ->
        val submissions = AtomicInteger()
        val executor = Executor { task ->
            if (submissions.getAndIncrement() == 0) throw AssertionError("submission fixture")
            task.run()
        }
        WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor, executor).use { service ->
            val job = service.upload("submission.elf", elfFixture())
            val failure = assertFailsWith<AssertionError> { service.start(job.id, WebWorkflow.EXPLORE) }
            assertEquals("submission fixture", failure.message)
            assertEquals("failed", service.get(job.id).status)
            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
            assertEquals("complete", service.get(job.id).status)
        }
    }

    @Test
    fun `owned workers and waiting workflows are independently bounded`() = withStore { store, _ ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executed = AtomicInteger()
        WebJobService(store, JobAnalyzer { _, _ ->
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            executed.incrementAndGet()
        }, inertReconstructor, workers = 1, queueCapacity = 1).use { service ->
            val jobs = (1..3).map { service.upload("bounded-$it.elf", elfFixture()) }
            try {
                assertIs<WebWorkflowAdmission.Started>(service.start(jobs[0].id, WebWorkflow.EXPLORE))
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertIs<WebWorkflowAdmission.Started>(service.start(jobs[1].id, WebWorkflow.EXPLORE))
                assertEquals(WebWorkflowAdmission.Unavailable, service.start(jobs[2].id, WebWorkflow.EXPLORE))
                assertEquals("queued", service.get(jobs[1].id).status)
                val sample = assertIs<WebSchedulerSnapshot.Available>(service.schedulerSnapshot())
                assertEquals(1, sample.activeWorkers)
                assertEquals(1, sample.workerLimit)
                assertEquals(1, sample.queuedTasks)
                assertEquals(1, sample.queueCapacity)
                assertFalse(sample.stopping)
                release.countDown()
                // A worker can create its reports directory outside the service monitor.
                // Descriptor-bound inspection may refuse that changing path for one sample;
                // wait for a successful terminal snapshot, without treating refusal as completion.
                await { jobs.take(2).all {
                    (service.inspect(it.id) as? WebJobInspection.Available)?.presentation?.job?.status == "complete"
                } }
                jobs.take(2).forEach { assertEquals("complete", service.get(it.id).status) }
                assertEquals(2, executed.get())
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `close revokes borrowed pending tasks and late delivery is inert`() = withStore { store, root ->
        val tasks = mutableListOf<Runnable>()
        var executions = 0
        val service = WebJobService(store, JobAnalyzer { _, _ -> executions++ }, inertReconstructor, Executor(tasks::add))
        val job = service.upload("pending.elf", elfFixture())
        assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
        service.close()
        val metadata = root.resolve(job.id).resolve("job.json")
        val before = Files.readString(metadata)
        assertEquals("failed", store.get(job.id).status)
        tasks.single().run()
        assertEquals(before, Files.readString(metadata))
        assertEquals(0, executions)
        assertEquals(WebWorkflowAdmission.Unavailable, service.start(job.id, WebWorkflow.EXPLORE))
    }

    @Test
    fun `failed initial state transition cannot strand active job ownership`() = withStore { store, root ->
        val tasks = mutableListOf<Runnable>()
        WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor, Executor(tasks::add)).use { service ->
            val job = service.upload("damaged.elf", elfFixture())
            service.start(job.id, WebWorkflow.EXPLORE)
            val metadata = root.resolve(job.id).resolve("job.json")
            val before = Files.readString(metadata)
            Files.writeString(metadata, "{")
            assertFailsWith<Exception> { tasks.removeAt(0).run() }
            Files.writeString(metadata, before)
            assertIs<WebWorkflowAdmission.Started>(service.start(job.id, WebWorkflow.EXPLORE))
            tasks.removeAt(0).run()
            assertEquals("complete", service.get(job.id).status)
        }
    }

    @Test
    fun `shutdown continues revoking tasks after one damaged record`() = withStore { store, root ->
        val tasks = mutableListOf<Runnable>()
        var executions = 0
        val service = WebJobService(store, JobAnalyzer { _, _ -> executions++ }, inertReconstructor, Executor(tasks::add))
        val jobs = (1..2).map { service.upload("pending-$it.elf", elfFixture()) }
        jobs.forEach { service.start(it.id, WebWorkflow.EXPLORE) }
        Files.writeString(root.resolve(jobs[0].id).resolve("job.json"), "{")
        assertFailsWith<Exception> { service.close() }
        assertEquals("failed", store.get(jobs[1].id).status)
        tasks.forEach(Runnable::run)
        assertEquals(0, executions)
    }

    @Test
    fun `workflow failure stores a safe diagnostic without raw exception content`() = withStore { store, root ->
        WebJobService(store, JobAnalyzer { _, _ -> error("/private/operator SECRET_FIXTURE") }, inertReconstructor,
            Executor(Runnable::run)).use { service ->
            val job = service.upload("failed.elf", elfFixture())
            service.start(job.id, WebWorkflow.EXPLORE)
            assertEquals("failed", service.get(job.id).status)
            val persisted = Files.readString(root.resolve(job.id).resolve("job.json"))
            assertFalse(persisted.contains("SECRET_FIXTURE"))
            assertFalse(persisted.contains("/private/operator"))
        }
    }

    @Test
    fun `streamed upload confirms new store ancestors under ownership before publication`() = withStore { _, root ->
        val storage = root.resolve("new-store/nested/jobs")
        val confirmed = mutableListOf<Path>()
        val store = JobStore(storage, AtomicUploadPublisher, storeDirectories = JobStoreDirectories { selected ->
            decompengine.jobs.prepareJobStoreDirectories(selected) { directory ->
                if (confirmed.isEmpty()) {
                    assertEquals("OWNERSHIP_CONFLICT", assertFailsWith<WorkflowStoreException> {
                        WorkflowAttemptStore.open(selected)
                    }.code)
                    assertFalse(Files.newDirectoryStream(selected, ".upload-*").use { it.iterator().hasNext() })
                }
                forceJobStoreDirectory(directory)
                confirmed.add(directory)
            }
        })
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            service.initializeExistingStorage()
            assertFalse(Files.exists(storage))
            val boundary = "directory-confirmation"
            val binary = elfFixture()
            val body = "--$boundary\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"confirmed.elf\"\r\n\r\n".toByteArray() +
                binary + "\r\n--$boundary--\r\n".toByteArray()
            val job = body.inputStream().use { service.uploadMultipart(it, "multipart/form-data; boundary=$boundary") }
            val chain = generateSequence(storage.toRealPath()) { it.parent }.toList()
            assertEquals(chain, confirmed)
            kotlin.test.assertContentEquals(binary, Files.readAllBytes(job.binaryPath))
            assertEquals(listOf(job.id), service.list().map { it.id })
            assertEquals(chain, confirmed, "reads must not repeat initialization maintenance")
            println("job-store-directory-confirmation " + kotlinx.serialization.json.buildJsonObject {
                put("schemaVersion", kotlinx.serialization.json.JsonPrimitive(1))
                put("fixtureOnly", kotlinx.serialization.json.JsonPrimitive(true))
                put("ancestorCount", kotlinx.serialization.json.JsonPrimitive(chain.size))
                put("provider", kotlinx.serialization.json.JsonPrimitive(storage.fileSystem.provider().javaClass.name))
                put("filesystemTypes", kotlinx.serialization.json.JsonArray(chain.map { Files.getFileStore(it).type() }
                    .distinct().sorted().map { kotlinx.serialization.json.JsonPrimitive(it) }))
                for (name in listOf("java.runtime.version", "os.name", "os.arch")) {
                    put(name, kotlinx.serialization.json.JsonPrimitive(System.getProperty(name, "unavailable").take(128)))
                }
                put("underOwnership", kotlinx.serialization.json.JsonPrimitive(true))
                put("inputBytesPreserved", kotlinx.serialization.json.JsonPrimitive(true))
            })
        }
    }

    @Test
    fun `directory confirmation refusal preserves jobs releases ownership and retries before upload bytes`() = withStore { ordinary, root ->
        val prior = ordinary.createFromUpload("prior.elf", elfFixture())
        val metadata = root.resolve(prior.id).resolve("job.json")
        val before = Files.readAllBytes(metadata)
        val input = Files.readAllBytes(prior.binaryPath)
        val confirmed = mutableListOf<Path>()
        var refuse = true
        val store = JobStore(root, AtomicUploadPublisher, storeDirectories = JobStoreDirectories { selected ->
            prepareJobStoreDirectories(selected) { directory ->
                if (refuse && directory == root.toRealPath().parent) {
                    throw UnsupportedOperationException("PRIVATE-directory-provider-canary")
                }
                forceJobStoreDirectory(directory)
                confirmed.add(directory)
            }
        })
        WebJobService(store, JobAnalyzer { _, _ -> error("Unexpected execution") }, inertReconstructor).use { service ->
            val unread = object : java.io.InputStream() {
                override fun read(): Int = error("Directory refusal must precede request consumption")
            }
            val failure = assertFailsWith<WebJobServiceException> {
                service.uploadMultipart(unread, "multipart/form-data; boundary=unread")
            }
            assertEquals("STORE_DURABILITY_UNAVAILABLE", failure.code)
            assertEquals(failure.code, publicWebDiagnosticCode(failure.code))
            assertEquals(failure.message, publicWebDiagnosticMessage(failure.code))
            assertFalse(publicWebDiagnosticMessage(failure.code).contains("PRIVATE"))
            assertEquals(listOf(root.toRealPath()), confirmed)
            kotlin.test.assertContentEquals(before, Files.readAllBytes(metadata))
            kotlin.test.assertContentEquals(input, Files.readAllBytes(prior.binaryPath))
            assertFalse(Files.newDirectoryStream(root, ".upload-*").use { it.iterator().hasNext() })
            WorkflowAttemptStore.open(root).use { /* failed admission did not retain the root lease */ }
            refuse = false
            val boundary = "directory-retry"
            val body = "--$boundary\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"retry.elf\"\r\n\r\n".toByteArray() +
                elfFixture() + "\r\n--$boundary--\r\n".toByteArray()
            val uploaded = body.inputStream().use { service.uploadMultipart(it, "multipart/form-data; boundary=$boundary") }
            assertEquals(listOf(root.toRealPath()) + generateSequence(root.toRealPath()) { it.parent }.toList(), confirmed)
            assertEquals(setOf(prior.id, uploaded.id), service.list().map { it.id }.toSet())
            kotlin.test.assertContentEquals(before, Files.readAllBytes(metadata))
            kotlin.test.assertContentEquals(input, Files.readAllBytes(prior.binaryPath))
        }
    }

    /** Latches exercise only metadata reads on the existing fixture's service instance. */
    private fun assertPassiveStatusReadsWithoutServiceMonitor(service: WebJobService) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val expected = java.util.concurrent.atomic.AtomicReference<Pair<Result<WebSchedulerSnapshot>, WebProgressRetentionStatus>>()
        val callers = java.util.concurrent.Executors.newFixedThreadPool(2)
        val holder = callers.submit {
            synchronized(service) {
                expected.set(runCatching { service.schedulerSnapshot() } to service.progressRetentionStatus())
                entered.countDown()
                check(release.await(20, TimeUnit.SECONDS))
            }
        }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val actual = callers.submit<Pair<Result<WebSchedulerSnapshot>, WebProgressRetentionStatus>> {
                runCatching { service.schedulerSnapshot() } to service.progressRetentionStatus()
            }.get(5, TimeUnit.SECONDS)
            val captured = expected.get()
            assertEquals(captured.second, actual.second)
            if (captured.first.isFailure) {
                assertEquals(assertIs<WebJobServiceException>(captured.first.exceptionOrNull()).code,
                    assertIs<WebJobServiceException>(actual.first.exceptionOrNull()).code)
            } else {
                val sample = actual.first.getOrThrow()
                when (val previous = captured.first.getOrThrow()) {
                    is WebSchedulerSnapshot.Available -> assertEquals(previous.copy(sampledAt = sample.sampledAt), sample)
                    is WebSchedulerSnapshot.Unavailable -> assertEquals(previous.copy(sampledAt = sample.sampledAt), sample)
                }
            }
        } finally {
            release.countDown()
            try { holder.get(5, TimeUnit.SECONDS) }
            finally {
                callers.shutdownNow()
                assertTrue(callers.awaitTermination(10, TimeUnit.SECONDS))
            }
        }
    }

    @Test fun `upload admission refuses the job beyond library capacity but replays an admitted key`() = withStore { store, root ->
        val service = WebJobService(store, JobAnalyzer { _, _ -> }, inertReconstructor)
        val type = "multipart/form-data; boundary=capacity_fixture"
        fun body(name: String = "fixture.elf") = ("--capacity_fixture\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"$name\"\r\n\r\n").toByteArray() +
            elfFixture() + "\r\n--capacity_fixture--\r\n".toByteArray()
        fun jobEntries() = Files.list(root).use { entries -> entries.filter { it.fileName.toString().matches(Regex("[0-9a-f]{32}")) }.count() }
        try {
            service.initializeExistingStorage()
            val limit = WebJobLibraryEntryLimits().maximumJobs
            // Admission counts root identities only, so placeholder identities model a full library cheaply.
            repeat(limit - 1) { index -> Files.createDirectory(root.resolve("%032x".format(index + 1))) }
            assertEquals(limit - 1L, jobEntries())

            val admitted = service.uploadMultipartReceipt(body().inputStream(), type, "capacity-key-admitted-0001")
            assertFalse(admitted.replayed)
            assertEquals(limit.toLong(), jobEntries(), "The upload reaching exactly the capacity is admitted")

            val refused = assertFailsWith<WebJobServiceException> {
                service.uploadMultipartReceipt(body("other.elf").inputStream(), type, "capacity-key-refused-00002")
            }
            assertEquals("JOB_LIBRARY_FULL", refused.code)
            assertEquals(JOB_LIBRARY_FULL_MESSAGE, refused.message)
            assertTrue(refused.message!!.contains("Delete jobs"), "The refusal names the recovery action")
            assertEquals("JOB_LIBRARY_FULL", assertFailsWith<WebJobServiceException> { service.upload("legacy.elf", elfFixture()) }.code)
            assertEquals("JOB_LIBRARY_FULL", assertFailsWith<WebJobServiceException> { service.uploadMultipart(body().inputStream(), type) }.code)
            assertEquals(limit.toLong(), jobEntries(), "Capacity plus one never publishes a job")
            assertFalse(Files.list(root).use { it.anyMatch { path -> path.fileName.toString().startsWith(".upload-") } })
            assertEquals("JOB_LIBRARY_FULL", publicWebDiagnosticCode("JOB_LIBRARY_FULL"))
            assertEquals(JOB_LIBRARY_FULL_MESSAGE, publicWebDiagnosticMessage("JOB_LIBRARY_FULL"))
            assertEquals("JOB_LIBRARY_FULL", publicWebFailureCode("JOB_LIBRARY_FULL"))

            val replay = service.uploadMultipartReceipt(body().inputStream(), type, "capacity-key-admitted-0001")
            assertTrue(replay.replayed, "An idempotent retry of an admitted upload replays at capacity")
            assertEquals(admitted.job.id, replay.job.id)
            assertEquals(limit.toLong(), jobEntries())
        } finally { service.close() }
    }

    private fun await(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition() && System.nanoTime() < deadline) Thread.sleep(10)
        assertTrue(condition(), "Workflow did not reach its expected state within five seconds")
    }

    private fun withStore(block: (JobStore, Path) -> Unit) {
        val temporaryRoot = Files.createDirectories(Path.of("build/test-tmp/web-job-service").toAbsolutePath())
        val root = createTempDirectory(temporaryRoot, "web-job-service-")
        try {
            block(JobStore(root), root)
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private val inertReconstructor = JobReconstructor { _, _ -> }
}
