package decompengine.jobs

import decompengine.testing.ChildJvm
import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import org.junit.jupiter.api.extension.ExtendWith
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.io.path.exists
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertNull
import kotlin.test.assertTrue

@ExtendWith(RecoveryMatrixEvidence::class)
class WorkflowAttemptStoreTest {
    @Test fun `optimistic listing capture neither pins ownership nor returns data across close`() = withRoot { root ->
        val job = upload(root)
        val owner = WorkflowAttemptStore.open(root, CLOCK)
        try {
            var reads = 0
            assertCode("STORE_CLOSED") {
                owner.inspectForListing(job, { relative, maximum ->
                    Files.readAllBytes(root.resolve(relative)).also { reads++; assertTrue(it.size <= maximum) }
                }) { captured ->
                    // No lifetime read lock may span this callback: close and lease handoff must
                    // complete, but the old capture must never be returned to the listing caller.
                    owner.close()
                    WorkflowAttemptStore.open(root, CLOCK).use { replacement ->
                        assertEquals(job, replacement.available(job).jobId)
                    }
                    captured
                }
            }
            assertEquals(1, reads, "Lifecycle refusal must not retry physical reads")
        } finally { owner.close() }
    }

    @Test fun `optimistic listings refuse recovery and failed command epochs without retrying metadata`() {
        for (recovery in listOf(false, true)) withRoot { root ->
            val job = upload(root)
            WorkflowAttemptStore.open(root, CLOCK).use { owner ->
                val before = owner.available(job)
                var reads = 0
                assertCode("JOB_RECORD_UNAVAILABLE") {
                    owner.inspectForListing(job, { relative, maximum ->
                        Files.readAllBytes(root.resolve(relative)).also { reads++; assertTrue(it.size <= maximum) }
                    }) { captured ->
                        if (recovery) owner.recoverForStartup() else assertCode("VERSION_CONFLICT") {
                            owner.create(job, "stale_version", NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
                        }
                        captured
                    }
                }
                assertEquals(1, reads, "Epoch refusal must not retry physical reads")
                assertEquals(before, owner.available(job))
                assertEquals(before, owner.inspectForListing(job, { relative, _ ->
                    Files.readAllBytes(root.resolve(relative))
                }) { it })
            }
        }
    }

    @Test fun `optimistic listing survives real recent and protected retention no-ops`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { owner ->
            val queued = owner.create(job, owner.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val running = owner.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val finished = owner.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.NO_CHANGES)).attempt
            for ((protect, pin, label) in listOf(
                Triple(false, false, "recent unpinned"),
                Triple(true, false, "protected"),
                Triple(false, true, "pinned"),
            )) {
                if (pin) owner.setProgressRetentionPinned(job, finished.runId, finished.version, true)
                val snapshotBefore = owner.available(job).snapshot
                assertEquals(pin, snapshotBefore.attempts.single { it.runId == finished.runId }.progressRetentionPinned, label)
                val metadataBefore = listOf(jobJson(root, job).readBytes(), stateJson(root, job).readBytes())
                var reads = 0
                var captured: WorkflowJobInspection.Available? = null
                var refusal: WorkflowStoreException? = null
                try {
                    owner.inspectForListing(job, { relative, maximum ->
                        Files.readAllBytes(root.resolve(relative)).also { bytes ->
                            reads++
                            assertTrue(bytes.size <= maximum)
                        }
                    }) { listing ->
                        assertEquals(ProgressRetentionResult.RETAINED,
                            owner.expireProgressJournal(job, finished.runId, protect))
                        listing.also { captured = it }
                    }
                } catch (failure: WorkflowStoreException) { refusal = failure }
                assertEquals(snapshotBefore, captured?.snapshot, label)
                assertEquals(2, reads, "$label listing must not retry either metadata read")
                assertEquals(metadataBefore[0].toList(), jobJson(root, job).readBytes().toList(), label)
                assertEquals(metadataBefore[1].toList(), stateJson(root, job).readBytes().toList(), label)
                assertEquals(null, refusal, "$label no-op retention must preserve the listing epoch")
            }
        }
    }

    @Test fun `retention guard failures preserve their errors and invalidate listing captures`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { owner ->
            val queued = owner.create(job, owner.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val running = owner.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val finished = owner.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.NO_CHANGES)).attempt
            for ((runId, retention, code) in listOf(
                Triple(finished.runId, java.time.Duration.ZERO, "PROGRESS_RETENTION_FAILED"),
                Triple(finished.runId, java.time.Duration.ofSeconds(-1), "PROGRESS_RETENTION_FAILED"),
                Triple("run_missing", AgentProgressJournalRetention.DEFAULT_TERMINAL_RETENTION, "RUN_NOT_FOUND"),
            )) {
                val before = owner.available(job).snapshot
                val metadata = listOf(jobJson(root, job).readBytes(), stateJson(root, job).readBytes())
                var reads = 0
                assertCode("JOB_RECORD_UNAVAILABLE") {
                    owner.inspectForListing(job, { relative, maximum ->
                        Files.readAllBytes(root.resolve(relative)).also { reads++; assertTrue(it.size <= maximum) }
                    }) { captured ->
                        val failure = assertFailsWith<WorkflowStoreException> {
                            owner.expireProgressJournal(job, runId, false, retention)
                        }
                        assertEquals(code, failure.code)
                        assertEquals(code == "PROGRESS_RETENTION_FAILED", failure.outcomeUnknown)
                        if (code == "PROGRESS_RETENTION_FAILED") assertTrue(failure.cause is IllegalArgumentException)
                        captured
                    }
                }
                assertEquals(2, reads, "guard refusal must not retry metadata")
                assertEquals(before, owner.available(job).snapshot)
                assertContentEquals(metadata[0], jobJson(root, job).readBytes())
                assertContentEquals(metadata[1], stateJson(root, job).readBytes())
            }
        }
    }

    @Test fun `pre-filesystem clock errors and cancellation invalidate listing captures`() {
        for (injected in listOf(AssertionError("synthetic clock error"),
            java.util.concurrent.CancellationException("synthetic clock cancellation"))) withRoot { root ->
            val job = upload(root)
            val original = WorkflowAttemptStore.open(root, CLOCK)
            val queued = original.create(job, original.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val running = original.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val finished = original.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.NO_CHANGES)).attempt
            original.close()
            val clock = object : Clock() {
                override fun instant(): Instant = throw injected
                override fun getZone() = ZoneOffset.UTC
                override fun withZone(zone: java.time.ZoneId): Clock = this
            }
            WorkflowAttemptStore.open(root, clock).use { owner ->
                val failure = assertFailsWith<WorkflowStoreException> {
                    owner.inspectForListing(job, { relative, maximum ->
                        Files.readAllBytes(root.resolve(relative)).also { assertTrue(it.size <= maximum) }
                    }) { captured ->
                        val retentionFailure = assertFailsWith<Throwable> {
                            owner.expireProgressJournal(job, finished.runId, false)
                        }
                        if (injected is java.util.concurrent.CancellationException) {
                            val wrapped = assertIs<WorkflowStoreException>(retentionFailure)
                            assertEquals("PROGRESS_RETENTION_FAILED", wrapped.code)
                            assertSame(injected, wrapped.cause)
                        } else assertSame(injected, retentionFailure)
                        captured
                    }
                }
                assertEquals("JOB_RECORD_UNAVAILABLE", failure.code)
                val nextCapture = owner.inspectForListing(job, { relative, maximum ->
                    Files.readAllBytes(root.resolve(relative)).also { assertTrue(it.size <= maximum) }
                }) { it }
                assertIs<WorkflowJobInspection.Available>(nextCapture)
            }
        }
    }

    @Test fun `successful early retention does not restore epoch after nested same-stripe mutation`() = withRoot { root ->
        val job = upload(root)
        val start = Instant.parse("2026-09-05T00:00:00Z")
        var now = start
        var onInstant: (() -> Unit)? = null
        val clock = object : Clock() {
            override fun instant(): Instant {
                onInstant?.let { callback -> onInstant = null; callback() }
                return now
            }
            override fun getZone() = ZoneOffset.UTC
            override fun withZone(zone: java.time.ZoneId): Clock = this
        }
        WorkflowAttemptStore.open(root, clock).use { owner ->
            val queued = owner.create(job, owner.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val running = owner.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val finished = owner.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.NO_CHANGES)).attempt
            onInstant = {
                owner.setProgressRetentionPinned(job, finished.runId, finished.version, true)
            }
            val refused = assertFailsWith<WorkflowStoreException> {
                owner.inspectForListing(job, { relative, maximum ->
                    Files.readAllBytes(root.resolve(relative)).also { assertTrue(it.size <= maximum) }
                }) { captured ->
                    assertEquals(ProgressRetentionResult.RETAINED, owner.expireProgressJournal(
                        job, finished.runId, false, java.time.Duration.ofDays(365)))
                    captured
                }
            }
            assertEquals("JOB_RECORD_UNAVAILABLE", refused.code)
            assertTrue(owner.withAttemptSnapshot(job, finished.runId) { it.progressRetentionPinned })
            val fresh = owner.inspectForListing(job, { relative, maximum ->
                Files.readAllBytes(root.resolve(relative)).also { assertTrue(it.size <= maximum) }
            }) { it }
            assertIs<WorkflowJobInspection.Available>(fresh)
        }
    }

    @Test fun `descriptor read requests keep the buffer bound and a single overflow byte`() {
        assertEquals(8L, decompengine.acp.boundedDescriptorReadRequest(7, 0, 16 * 1024))
        assertEquals(3L, decompengine.acp.boundedDescriptorReadRequest(8, 4, 3))
        assertEquals(1L, decompengine.acp.boundedDescriptorReadRequest(8, 8, 16 * 1024))
        assertEquals(1L, decompengine.acp.boundedDescriptorReadRequest(0, 0, 16 * 1024))
        assertEquals(1L, decompengine.acp.boundedDescriptorReadRequest(Int.MAX_VALUE, Int.MAX_VALUE.toLong(), 16 * 1024))
        assertEquals(16L * 1024, decompengine.acp.boundedDescriptorReadRequest(Int.MAX_VALUE, 0, 16 * 1024))
        assertFailsWith<IllegalArgumentException> { decompengine.acp.boundedDescriptorReadRequest(7, 8, 16 * 1024) }
        assertFailsWith<IllegalArgumentException> { decompengine.acp.boundedDescriptorReadRequest(7, 0, 0) }
        val startup = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(maximumReadBytes = 4))
        assertEquals(4L, startup.readAllowance(64))
        startup.chargeRead(4)
        assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> { startup.readAllowance(64) }.code)
    }

    @Test fun `reconciliation evidence reservations share prior reads and latch partial outcome limits`() {
        val budget = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(2, 8, 8))
        budget.chargeRead(4) // Metadata admission consumed half the operation's allowance.
        budget.beginChanges()
        budget.reserveEvidence(3)
        assertEquals(7L, budget.readBytes); assertEquals(3L, budget.planBytes)
        val failure = assertFailsWith<WorkflowStoreException> { budget.reserveEvidence(2) }
        assertEquals("STORE_LIMIT", failure.code); assertTrue(failure.outcomeUnknown)
        kotlin.test.assertSame(failure, assertFailsWith<WorkflowStoreException> { budget.checkpoint() })
        assertEquals(7L, budget.readBytes, "a refused capture was admitted")
        val retained = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(2, 8, 2))
        retained.beginChanges()
        assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> { retained.reserveEvidence(3) }.code)
        assertFailsWith<WorkflowStoreException> { retained.checkpoint() }
    }

    @Test fun `committed reconstruction reconciliation is budgeted and preserves measured runtime usage`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS)).attempt
            val started = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val interrupted = store.transition(job, started.runId, started.version,
                WorkflowTransition.Finish(WorkflowRunState.INTERRUPTED, WorkflowTerminalReason.PROCESS_INTERRUPTED)).attempt
            val candidate = WorkflowCandidate("revision_recovered", SHA)
            val before = stateJson(root, job).readBytes()
            val bounded = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(maximumPlanBytes = 1))
            val refused = assertFailsWith<WorkflowStoreException> {
                store.reconcileCommittedReconstruction(job, interrupted.runId, candidate, bounded)
            }
            assertEquals("STORE_LIMIT", refused.code)
            assertContentEquals(before, stateJson(root, job).readBytes(), "a refused replacement must not change attempt state")

            val reconciled = store.reconcileCommittedReconstruction(job, interrupted.runId, candidate,
                WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits()))
            assertEquals(WorkflowRunState.COMPLETED, reconciled.attempt.state)
            assertEquals(candidate, reconciled.attempt.candidate)
            assertNull(reconciled.attempt.usage, "usage is unavailable after the process died before its final sample")
            val usage = WorkflowUsage(inputTokens = 12u, outputTokens = 7u, wallClockMs = 19u)
            val measured = store.recordCommittedReconstructionUsage(job, interrupted.runId, reconciled.attempt.version,
                candidate, usage)
            assertEquals(usage, measured.attempt.usage)
            assertEquals(measured.attempt, (store.available(job).snapshot.latestRun))
        }
    }

    @Test fun `reconciliation cancellation is latched between capture units`() {
        var cancelled = false
        val budget = WorkflowStartupRecoveryBudget(cancellation = { cancelled })
        budget.beginChanges(); budget.reserveEvidence(2)
        cancelled = true
        val failure = assertFailsWith<WorkflowStoreException> { budget.reserveEvidence(2) }
        assertEquals("RECOVERY_CANCELLED", failure.code); assertTrue(failure.outcomeUnknown)
        cancelled = false
        assertEquals("RECOVERY_CANCELLED", assertFailsWith<WorkflowStoreException> { budget.checkpoint() }.code)
        assertEquals(2L, budget.readBytes)
    }

    @Test fun `publication recovery uses aggregate byte and entry limits independent of metadata reads`() {
        val budget = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(
            maximumReadBytes = 8,
            maximumPublicationRecoveryEntries = 2,
            maximumPublicationRecoveryBytes = 5,
        ))
        budget.chargeRead(8)
        budget.publicationRecoveryEntry()
        budget.publicationRecoveryBytes(3)
        budget.publicationRecoveryEntry()
        budget.publicationRecoveryBytes(2)
        assertEquals(2, budget.publicationRecoveryEntries)
        assertEquals(5L, budget.publicationRecoveryBytes)
        assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> {
            budget.publicationRecoveryEntry()
        }.code)
        assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> {
            budget.publicationRecoveryBytes(1)
        }.code)
        assertEquals(8L, budget.readBytes, "publication accounting is a separate shared startup budget")
    }

    @Test fun `startup reader exhaustion retains the configured limit classification`() {
        val exhausted = decompengine.repair.RepairBudgetExceededException("authored private byte-count details")
        val limited = workflowStartupReadFailure(exhausted)
        assertEquals("STORE_LIMIT", limited.code)
        assertFalse(limited.outcomeUnknown)
        assertFalse(limited.message!!.contains("private byte-count"))
        kotlin.test.assertSame(exhausted, limited.cause)
        val io = IOException("authored private I/O details")
        val incomplete = workflowStartupReadFailure(io)
        assertEquals("STARTUP_RECOVERY_INCOMPLETE", incomplete.code)
        assertFalse(incomplete.outcomeUnknown)
        assertFalse(incomplete.message!!.contains("private I/O"))
        kotlin.test.assertSame(io, incomplete.cause)
        assertTrue(exhausted.suppressed.isEmpty())
        assertTrue(io.suppressed.isEmpty())
    }

    @Test fun `startup prepares every bounded record before any recovery mutation`() {
        val events = mutableListOf<String>()
        val budget = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(3, 8, 8))
        val a = "a".repeat(32)
        val b = "b".repeat(32)
        executeWorkflowStartupRecovery(sequenceOf(b, "retained-layout", a), budget, prepare = { id ->
            events += "inspect-$id"
            budget.chargeRead(2)
            WorkflowStartupRecoveryMutation(2) { events += "write-$id" }
        }, beforeChanges = { events += "maintenance" })
        assertEquals(listOf("inspect-$a", "inspect-$b", "maintenance", "write-$a", "write-$b"), events)
        assertEquals(3, budget.entries)
        assertEquals(4L, budget.readBytes)
        assertEquals(4L, budget.planBytes)
        assertTrue(budget.changesStarted)
    }

    @Test fun `late invalid records and complete root or byte exhaustion cannot begin recovery changes`() {
        val ids = listOf("a".repeat(32), "b".repeat(32))
        var writes = 0
        var maintenance = 0
        val invalid = WorkflowStoreException("CORRUPT_LEGACY_JOB", "authored invalid final record")
        val budget = WorkflowStartupRecoveryBudget()
        val failure = assertFailsWith<WorkflowStoreException> {
            executeWorkflowStartupRecovery(ids.asSequence(), budget, prepare = { id ->
                if (id == ids.last()) throw invalid
                WorkflowStartupRecoveryMutation(1) { writes++ }
            }, beforeChanges = { maintenance++ })
        }
        kotlin.test.assertSame(invalid, failure)
        assertFalse(budget.changesStarted)
        assertEquals(0, writes)
        assertEquals(0, maintenance)
        val rootLimit = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(2, 8, 8))
        assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> {
            executeWorkflowStartupRecovery(sequenceOf("unknown-a", "unknown-b", "unknown-c"), rootLimit,
                prepare = { error("root admission must precede record reads") }, beforeChanges = { maintenance++ })
        }.code)
        for (readLimited in listOf(true, false)) {
            val bounded = WorkflowStartupRecoveryBudget(WorkflowStartupRecoveryLimits(2,
                if (readLimited) 3 else 8, if (readLimited) 8 else 3))
            assertEquals("STORE_LIMIT", assertFailsWith<WorkflowStoreException> {
                executeWorkflowStartupRecovery(ids.asSequence(), bounded, prepare = {
                    bounded.chargeRead(2)
                    WorkflowStartupRecoveryMutation(2) { writes++ }
                }, beforeChanges = { maintenance++ })
            }.code)
            assertFalse(bounded.changesStarted)
        }
        assertEquals(0, writes)
        assertEquals(0, maintenance)
    }

    @Test fun `startup cancellation distinguishes before changes from admitted or completed mutations`() {
        val id = "a".repeat(32)
        var cancelled = true
        var writes = 0
        val before = WorkflowStartupRecoveryBudget(cancellation = { cancelled })
        val early = assertFailsWith<WorkflowStoreException> {
            executeWorkflowStartupRecovery(sequenceOf(id), before,
                prepare = { error("cancelled inspection must not run") }, beforeChanges = { error("cancelled maintenance must not run") })
        }
        assertEquals("RECOVERY_CANCELLED", early.code)
        assertFalse(early.outcomeUnknown)
        for (cancelAfterWrite in listOf(false, true)) {
            cancelled = false
            val budget = WorkflowStartupRecoveryBudget(cancellation = { cancelled })
            val late = assertFailsWith<WorkflowStoreException> {
                executeWorkflowStartupRecovery(sequenceOf(id), budget,
                    prepare = { WorkflowStartupRecoveryMutation(0) { writes++; cancelled = true } },
                    beforeChanges = { if (!cancelAfterWrite) cancelled = true })
            }
            assertEquals("RECOVERY_CANCELLED", late.code)
            assertTrue(late.outcomeUnknown)
        }
        assertEquals(1, writes)
        for (original in listOf(WorkflowStoreException("PERSISTENCE_FAILED", "authored later publication failure"),
            IOException("authored directory confirmation failure"))) {
            val budget = WorkflowStartupRecoveryBudget()
            var completed = 0
            val failed = assertFailsWith<WorkflowStoreException> {
                executeWorkflowStartupRecovery(sequenceOf("a".repeat(32), "b".repeat(32)), budget,
                    prepare = { name -> WorkflowStartupRecoveryMutation(0) {
                        if (name.startsWith("b")) throw original
                        completed++
                    } }, beforeChanges = {})
            }
            assertTrue(failed.outcomeUnknown)
            kotlin.test.assertSame(original, failed.cause)
            assertEquals(1, completed)
            assertTrue(original.suppressed.isEmpty())
        }
        val interrupted = WorkflowStartupRecoveryBudget()
        Thread.currentThread().interrupt()
        try {
            val failure = assertFailsWith<WorkflowStoreException> { interrupted.checkpoint() }
            assertEquals("RECOVERY_CANCELLED", failure.code)
            assertFalse(failure.outcomeUnknown)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally { Thread.interrupted() }
    }

    @Test fun `startup snapshot projection interrupts only active work and preserves acceptance and legacy provenance`() {
        val job = "a".repeat(32)
        val now = CLOCK.instant()
        val reference = WorkflowAcceptanceReference(job, "run_done", "revision_accepted", SHA,
            "graph_node", "artifact_accepted", "cd".repeat(32))
        val terminal = WorkflowAttempt(runId = "run_done", jobId = job, workflow = WorkflowKind.RECONSTRUCT,
            state = WorkflowRunState.COMPLETED, version = "version_done", createdAt = now.minusSeconds(30),
            startedAt = now.minusSeconds(20), endedAt = now.minusSeconds(10), previousRunId = null,
            inputRevisionId = null, harnessCapabilityId = null, limits = LIMITS,
            terminalReason = WorkflowTerminalReason.COMPLETED, usage = null,
            candidate = WorkflowCandidate("revision_accepted", SHA), acceptedRevision = reference, progressRetentionPinned = true)
        val active = terminal.copy(runId = "run_live", state = WorkflowRunState.RUNNING, version = "version_live",
            endedAt = null, previousRunId = terminal.runId, terminalReason = null, candidate = null,
            acceptedRevision = null, progressRetentionPinned = false)
        val current = WorkflowJobSnapshot(job, "version_job", LegacyWorkflowObservation(SHA, "queued", false),
            listOf(terminal, active), reference)
        var ids = 0
        var clocks = 0
        val recovered = assertNotNull(recoveredWorkflowSnapshot(current, { clocks++; now }, { "${it}_${++ids}" }))
        kotlin.test.assertSame(terminal, recovered.attempts.first())
        kotlin.test.assertSame(reference, recovered.acceptedRevision)
        assertEquals(current.pinAudit, recovered.pinAudit)
        assertEquals(current.cancellationReceipts, recovered.cancellationReceipts)
        assertEquals(SHA, recovered.legacy.originalJobSha256)
        assertEquals("queued", recovered.legacy.status)
        assertTrue(recovered.legacy.recoveredInterrupted)
        assertEquals(WorkflowRunState.INTERRUPTED, recovered.latestRun!!.state)
        assertEquals(WorkflowTerminalReason.PROCESS_INTERRUPTED, recovered.latestRun!!.terminalReason)
        assertEquals(now, recovered.latestRun!!.endedAt)
        assertEquals(2, ids)
        assertEquals(1, clocks)
        assertEquals(WorkflowRunState.RUNNING, current.latestRun!!.state)
        assertFalse(current.legacy.recoveredInterrupted)
    }

    @Test fun `already reconciled startup snapshots need no rewrite clock or replacement identity`() {
        val current = WorkflowJobSnapshot("a".repeat(32), "version_job", LegacyWorkflowObservation(SHA, "queued", true),
            emptyList(), null)
        assertNull(recoveredWorkflowSnapshot(current, { error("unchanged records do not read the clock") },
            { error("unchanged records do not allocate replacement identities") }))
        assertFailsWith<IllegalArgumentException> { WorkflowStartupRecoveryLimits(4097) }
        assertFailsWith<IllegalArgumentException> { WorkflowStartupRecoveryLimits(maximumReadBytes = 64L * 1024 * 1024 + 1) }
        assertFailsWith<IllegalArgumentException> { WorkflowStartupRecoveryLimits(maximumPlanBytes = 64L * 1024 * 1024 + 1) }
    }

    @Test
    fun `legacy records remain readable without inventing attempts or changing original bytes`() = withRoot { root ->
        val job = upload(root)
        val original = jobJson(root, job).readBytes()
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val inspected = store.available(job)
            assertEquals("fixture.elf", inspected.legacyJob.displayFilename)
            assertTrue(inspected.snapshot.attempts.isEmpty())
            assertNull(inspected.snapshot.acceptedRevision)
            assertFalse(stateJson(root, job).exists())
            store.recoverAfterRestart(job)
            assertFalse(stateJson(root, job).exists())
            val created = store.create(job, inspected.snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
            assertEquals(WorkflowRunState.QUEUED, created.attempt.state)
            assertNull(created.attempt.startedAt)
            assertNull(created.attempt.acceptedRevision)
        }
        assertContentEquals(original, jobJson(root, job).readBytes())
    }

    @Test
    fun `attempt identities workflow inputs and prior terminal outcomes survive retry and reopen`() = withRoot { root ->
        val job = upload(root)
        lateinit var first: WorkflowAttempt
        lateinit var second: WorkflowAttempt
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, "revision_input", "harness_acp"))
            val running = store.transition(job, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Start)
            val finished = store.transition(job, running.attempt.runId, running.attempt.version,
                WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.LIMIT_EXHAUSTED,
                    WorkflowCandidate("candidate_partial", SHA), WorkflowUsage(inputTokens = ULong.MAX_VALUE)))
            first = finished.attempt
            second = store.create(job, finished.snapshot.version,
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, "revision_input", "harness_acp", first.runId)).attempt
            assertNotEquals(first.runId, second.runId)
            assertEquals(first, store.available(job).snapshot.attempts.first())
            assertFalse(first.publicationPending)
        }
        WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
            val before = reopened.available(job).snapshot
            assertEquals(first, before.attempts.first())
            assertEquals(second, before.attempts.last())
            val recovered = reopened.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertEquals(first, recovered.snapshot.attempts.first())
            assertEquals(WorkflowRunState.INTERRUPTED, recovered.snapshot.attempts.last().state)
            assertEquals(WorkflowTerminalReason.PROCESS_INTERRUPTED, recovered.snapshot.attempts.last().terminalReason)
            assertNull(recovered.snapshot.acceptedRevision)
        }
    }

    @Test
    fun `completed candidate publication and canonical acceptance remain separate across restart`() = withRoot { root ->
        val job = upload(root)
        lateinit var completed: WorkflowMutation
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            completed = completeCandidate(store, job)
            assertTrue(completed.attempt.publicationPending)
            assertNull(completed.snapshot.acceptedRevision)
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val recovered = store.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertEquals(completed.snapshot, recovered.snapshot)
            assertTrue(recovered.diagnostics.any { it.code == "PUBLICATION_PENDING" })
            val wrong = acceptance(job, completed.attempt).copy(revisionId = "another_revision")
            assertCode("ACCEPTANCE_BINDING_CONFLICT") { store.recordAcceptedRevision(job, completed.attempt.runId, completed.snapshot.version, completed.attempt.version, wrong) }
            val accepted = store.recordAcceptedRevision(job, completed.attempt.runId, completed.snapshot.version, completed.attempt.version, acceptance(job, completed.attempt))
            assertFalse(accepted.attempt.publicationPending)
            assertEquals(accepted.attempt.acceptedRevision, accepted.snapshot.acceptedRevision)
            val revisionBefore = stateJson(root, job).readBytes()
            store.recoverAfterRestart(job)
            assertContentEquals(revisionBefore, stateJson(root, job).readBytes())
            assertCode("VERSION_CONFLICT") { store.recordAcceptedRevision(job, completed.attempt.runId, completed.snapshot.version, completed.attempt.version, acceptance(job, completed.attempt)) }
            val retry = store.create(job, accepted.snapshot.version, NewWorkflowAttempt(WorkflowKind.VALIDATE, LIMITS, accepted.attempt.candidate!!.revisionId, previousRunId = accepted.attempt.runId))
            assertEquals(accepted.snapshot.acceptedRevision, retry.snapshot.acceptedRevision)
            assertNull(retry.attempt.acceptedRevision)
        }
    }

    @Test
    fun `CAS prevents competing starts and state changes without losing the winner`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val initial = store.available(job).snapshot
            val startResults = race {
                store.create(job, initial.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
            }
            assertEquals(1, startResults.count { it is WorkflowMutation })
            assertEquals(1, startResults.count { it is WorkflowStoreException && it.code == "VERSION_CONFLICT" })
            val queued = (startResults.single { it is WorkflowMutation } as WorkflowMutation).attempt
            val transitionResults = race { number ->
                store.transition(job, queued.runId, queued.version, if (number == 0) WorkflowTransition.Start else WorkflowTransition.RequestCancellation)
            }
            assertEquals(1, transitionResults.count { it is WorkflowMutation })
            assertEquals(1, transitionResults.count { it is WorkflowStoreException && it.code == "VERSION_CONFLICT" })
            val winner = transitionResults.single { it is WorkflowMutation } as WorkflowMutation
            assertEquals(winner.attempt, store.available(job).snapshot.latestRun)
            assertEquals(1, store.available(job).snapshot.attempts.size)
        }
    }

    @Test
    fun `transition guards reject terminal rewrites wrong jobs and unstarted completion`() = withRoot { root ->
        val job = upload(root)
        val another = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
            assertCode("RUN_NOT_FOUND") { store.transition(another, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Start) }
            assertCode("INVALID_TRANSITION") { store.transition(job, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED)) }
            val cancelling = store.transition(job, queued.attempt.runId, queued.attempt.version, WorkflowTransition.RequestCancellation)
            assertCode("INVALID_TRANSITION") { store.transition(job, cancelling.attempt.runId, cancelling.attempt.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED)) }
            val cancelled = store.transition(job, cancelling.attempt.runId, cancelling.attempt.version, WorkflowTransition.Finish(WorkflowRunState.CANCELLED, WorkflowTerminalReason.CANCELLED))
            assertNull(cancelled.attempt.startedAt)
            assertNotNull(cancelled.attempt.endedAt)
            assertCode("INVALID_TRANSITION") { store.transition(job, cancelled.attempt.runId, cancelled.attempt.version, WorkflowTransition.Start) }
            assertCode("INVALID_PREVIOUS_RUN") { store.create(another, store.available(another).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS, previousRunId = cancelled.attempt.runId)) }
        }
    }

    @Test
    fun `legacy active records are interrupted without fabricating workflow type or run identity`() = withRoot { root ->
        val job = upload(root)
        JobStore(root).updateStatus(job, "analyzing", "synthetic historical operation")
        val original = jobJson(root, job).readBytes()
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val originalSnapshot = store.available(job).snapshot
            assertCode("RECOVERY_REQUIRED") { store.create(job, originalSnapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)) }
            val recovered = store.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertTrue(recovered.snapshot.legacy.recoveredInterrupted)
            assertTrue(recovered.snapshot.attempts.isEmpty())
            assertTrue(recovered.diagnostics.any { it.code == "LEGACY_INTERRUPTED" })
            assertNull(recovered.snapshot.acceptedRevision)
            store.create(job, recovered.snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
        }
        assertContentEquals(original, jobJson(root, job).readBytes())
    }

    @Test
    fun `malformed legacy and workflow records stay isolated and keep their original bytes`() = withRoot { root ->
        val valid = upload(root)
        val badLegacy = upload(root)
        val badWorkflow = upload(root)
        val unknownSchema = upload(root)
        jobJson(root, badLegacy).writeText("{\"id\":\"$badLegacy\",\"id\":\"duplicate\"}")
        stateJson(root, badWorkflow).writeText("{\"schemaVersion\":1,")
        stateJson(root, unknownSchema).writeText("{\"schemaVersion\":42}")
        val originals = listOf(jobJson(root, badLegacy), stateJson(root, badWorkflow), stateJson(root, unknownSchema)).associateWith(Path::readBytes)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val report = store.recoverAll()
            assertEquals(4, report.size)
            assertTrue(report.single { it.jobId == valid } is WorkflowJobInspection.Available)
            assertEquals("CORRUPT_LEGACY_JOB", (report.single { it.jobId == badLegacy } as WorkflowJobInspection.Unavailable).diagnostic.code)
            assertEquals("CORRUPT_WORKFLOW_STATE", (report.single { it.jobId == badWorkflow } as WorkflowJobInspection.Unavailable).diagnostic.code)
            assertEquals("UNSUPPORTED_WORKFLOW_SCHEMA", (report.single { it.jobId == unknownSchema } as WorkflowJobInspection.Unavailable).diagnostic.code)
        }
        originals.forEach { (path, bytes) -> assertContentEquals(bytes, path.readBytes()) }
    }

    @Test
    fun `corrupt accepted pointer cannot detach accepted history or silently confer acceptance`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val complete = completeCandidate(store, job)
            store.recordAcceptedRevision(job, complete.attempt.runId, complete.snapshot.version, complete.attempt.version, acceptance(job, complete.attempt))
        }
        val parsed = Json.parseToJsonElement(stateJson(root, job).readText()).jsonObject
        stateJson(root, job).writeText(JsonObject(parsed + ("acceptedRevision" to kotlinx.serialization.json.JsonNull)).toString())
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertEquals("CORRUPT_WORKFLOW_STATE", (store.inspect(job) as WorkflowJobInspection.Unavailable).diagnostic.code)
        }
    }

    @Test
    fun `ownership lease excludes another server and releases only on close`() = withRoot { root ->
        upload(root)
        val owner = WorkflowAttemptStore.open(root, CLOCK)
        assertCode("OWNERSHIP_CONFLICT") { WorkflowAttemptStore.open(root, CLOCK) }
        val process = ProcessBuilder(
            *ChildJvm.command().toTypedArray(), "-cp", System.getProperty("java.class.path"),
            WorkflowAttemptStoreLockProbe::class.java.name, root.toString(),
        ).redirectErrorStream(true).start()
        try {
            assertTrue(process.waitFor(10, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue(), process.inputStream.readBytes().decodeToString())
        } finally { process.destroyForcibly(); owner.close() }
        WorkflowAttemptStore.open(root, CLOCK).use { reopened -> assertTrue(reopened.recoverAll().isNotEmpty()) }
        assertCode("STORE_CLOSED") { owner.recoverAll() }
    }

    @Test
    fun `crashes at every persistence boundary retain a complete old or new state and prior acceptance`() {
        WorkflowStoreFaultPoint.entries.forEach { point -> withRoot { root ->
            val job = upload(root)
            lateinit var accepted: WorkflowMutation
            WorkflowAttemptStore.open(root, CLOCK).use { store ->
                val complete = completeCandidate(store, job)
                accepted = store.recordAcceptedRevision(job, complete.attempt.runId, complete.snapshot.version, complete.attempt.version, acceptance(job, complete.attempt))
            }
            val original = jobJson(root, job).readBytes()
            WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { if (it == point) throw SimulatedCrash() }).use { store ->
                assertFailsWith<SimulatedCrash> { store.create(job, accepted.snapshot.version, NewWorkflowAttempt(WorkflowKind.VALIDATE, LIMITS)) }
                assertCode("RECOVERY_REQUIRED") { store.inspect(job) }
            }
            WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
                val before = reopened.available(job).snapshot
                val published = point in setOf(WorkflowStoreFaultPoint.AFTER_RENAME, WorkflowStoreFaultPoint.AFTER_DIRECTORY_FSYNC)
                assertEquals(if (published) 2 else 1, before.attempts.size)
                assertEquals(accepted.attempt, before.attempts.first())
                assertEquals(accepted.snapshot.acceptedRevision, before.acceptedRevision)
                val recovered = reopened.recoverAfterRestart(job) as WorkflowJobInspection.Available
                assertTrue(recovered.snapshot.attempts.all { it.state.terminal })
                assertEquals(accepted.snapshot.acceptedRevision, recovered.snapshot.acceptedRevision)
                assertFalse(root.resolve(job).resolve("workflow-state.pending.json").exists())
            }
            assertContentEquals(original, jobJson(root, job).readBytes())
        } }
    }

    @Test
    fun `ordinary precommit failure preserves state postcommit failure returns success and uncertain rename requires reopen`() = withRoot { root ->
        val job = upload(root)
        lateinit var initial: WorkflowJobSnapshot
        WorkflowAttemptStore.open(root, CLOCK).use { initial = it.available(job).snapshot }
        WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { if (it == WorkflowStoreFaultPoint.AFTER_TEMP_FSYNC) throw IOException("synthetic failure") }).use { store ->
            val failure = assertCode("PERSISTENCE_FAILED") { store.create(job, initial.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)) }
            assertFalse(failure.outcomeUnknown)
            assertEquals(initial, store.available(job).snapshot)
        }
        WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { if (it == WorkflowStoreFaultPoint.BEFORE_RENAME) throw IOException("synthetic rename failure") }).use { store ->
            val failure = assertCode("PERSISTENCE_FAILED") { store.create(job, initial.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)) }
            assertTrue(failure.outcomeUnknown)
            assertCode("RECOVERY_REQUIRED") { store.inspect(job) }
            assertTrue(root.resolve(job).resolve("workflow-state.pending.json").exists())
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertEquals(initial, store.available(job).snapshot)
            val recovered = store.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertEquals(initial, recovered.snapshot)
            assertFalse(root.resolve(job).resolve("workflow-state.pending.json").exists())
        }
        WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { if (it == WorkflowStoreFaultPoint.AFTER_RENAME) throw IOException("synthetic failure") }).use { store ->
            val failure = assertCode("PERSISTENCE_FAILED") { store.create(job, initial.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)) }
            assertTrue(failure.outcomeUnknown)
            assertCode("RECOVERY_REQUIRED") { store.inspect(job) }
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store -> store.recoverAfterRestart(job) }
        WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { if (it == WorkflowStoreFaultPoint.AFTER_DIRECTORY_FSYNC) throw IOException("synthetic postcommit failure") }).use { store ->
            val next = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
            assertEquals(next.snapshot, store.available(job).snapshot)
        }
    }

    @Test
    fun `deep malformed records and reserved nonregular entries fail without following upload paths`() = withRoot { root ->
        val job = upload(root)
        stateJson(root, job).writeText("[".repeat(40) + "0" + "]".repeat(40))
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertTrue(store.inspect(job) is WorkflowJobInspection.Unavailable)
        }
        Files.delete(stateJson(root, job))
        Files.createDirectory(stateJson(root, job))
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertEquals("INVALID_STORAGE_ENTRY", (store.inspect(job) as WorkflowJobInspection.Unavailable).diagnostic.code)
        }
    }

    @Test
    fun `attempt read transaction excludes lifecycle publication through local evidence capture`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS)).attempt
            val entered = CountDownLatch(1); val release = CountDownLatch(1)
            val mutationStarted = CountDownLatch(1); val mutationDone = CountDownLatch(1)
            val executor = Executors.newFixedThreadPool(2)
            try {
                val read = executor.submit<WorkflowAttempt> {
                    store.withAttemptSnapshot(job, queued.runId) { attempt ->
                        entered.countDown(); check(release.await(5, TimeUnit.SECONDS))
                        // The local evidence is captured before the durable state lock is released.
                        assertTrue(stateJson(root, job).readText().contains(queued.version))
                        attempt
                    }
                }
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val mutation = executor.submit<WorkflowMutation> {
                    mutationStarted.countDown()
                    try { store.transition(job, queued.runId, queued.version, WorkflowTransition.Start) }
                    finally { mutationDone.countDown() }
                }
                assertTrue(mutationStarted.await(5, TimeUnit.SECONDS))
                assertFalse(mutationDone.await(100, TimeUnit.MILLISECONDS))
                release.countDown()
                assertEquals(queued, read.get(5, TimeUnit.SECONDS))
                val running = mutation.get(5, TimeUnit.SECONDS).attempt
                assertEquals(WorkflowRunState.RUNNING, running.state)
                assertNotEquals(queued.version, running.version)
                assertEquals(running, store.withAttemptSnapshot(job, queued.runId) { it })
            } finally { release.countDown(); executor.shutdownNow() }
        }
    }

    @Test
    fun `failed snapshot callback releases transaction and foreign run never invokes callback`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS)).attempt
            assertFailsWith<IOException> { store.withAttemptSnapshot(job, queued.runId) { throw IOException("inert read failure") } }
            var called = false
            assertCode("RUN_NOT_FOUND") { store.withAttemptSnapshot(job, "run_missing") { called = true } }
            assertFalse(called)
            val executor = Executors.newSingleThreadExecutor()
            try {
                val result = executor.submit<WorkflowMutation> { store.transition(job, queued.runId, queued.version, WorkflowTransition.Start) }
                assertEquals(WorkflowRunState.RUNNING, result.get(5, TimeUnit.SECONDS).attempt.state)
            } finally { executor.shutdownNow() }
        }
    }

    @Test
    fun `storage close waits for an active snapshot and rejects reads after ownership release`() = withRoot { root ->
        val job = upload(root)
        val store = WorkflowAttemptStore.open(root, CLOCK)
        val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS)).attempt
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        val closeStarted = CountDownLatch(1); val closeDone = CountDownLatch(1)
        val executor = Executors.newFixedThreadPool(2)
        try {
            val read = executor.submit<WorkflowAttempt> { store.withAttemptSnapshot(job, queued.runId) {
                entered.countDown(); check(release.await(5, TimeUnit.SECONDS)); it
            } }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val closing = executor.submit {
                closeStarted.countDown()
                try { store.close() } finally { closeDone.countDown() }
            }
            assertTrue(closeStarted.await(5, TimeUnit.SECONDS))
            assertFalse(closeDone.await(100, TimeUnit.MILLISECONDS))
            release.countDown()
            assertEquals(queued, read.get(5, TimeUnit.SECONDS))
            closing.get(5, TimeUnit.SECONDS)
            assertCode("STORE_CLOSED") { store.withAttemptSnapshot(job, queued.runId) { error("must not execute") } }
            WorkflowAttemptStore.open(root, CLOCK).use { assertEquals(queued, it.withAttemptSnapshot(job, queued.runId) { attempt -> attempt }) }
        } finally { release.countDown(); executor.shutdownNow(); store.close() }
    }

    @Test fun `durable progress pin survives lifecycle transitions and restart and blocks expiry`() = withRoot { root ->
        val job = upload(root)
        lateinit var finished: WorkflowAttempt
        lateinit var journal: Path
        lateinit var original: ByteArray
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            assertFalse(stateJson(root, job).readText().contains("progressRetentionPinned"))
            val pinned = store.setProgressRetentionPinned(job, queued.runId, queued.version, true).attempt
            assertEquals(queued.copy(version = pinned.version, progressRetentionPinned = true), pinned)
            val running = store.transition(job, pinned.runId, pinned.version, WorkflowTransition.Start).attempt
            finished = store.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.NO_CHANGES)).attempt
            assertTrue(finished.progressRetentionPinned)
            val reports = root.resolve("$job/reports/runs/${finished.runId}")
            AgentProgressJournal(reports, "explore").use { }
            journal = reports.resolve(AgentProgressJournal.FILE_NAME)
            original = journal.readBytes()
        }
        WorkflowAttemptStore.open(root, Clock.offset(CLOCK, java.time.Duration.ofHours(24))).use { store ->
            assertEquals(finished, store.withAttemptSnapshot(job, finished.runId) { it })
            assertEquals(ProgressRetentionResult.RETAINED, store.expireProgressJournal(job, finished.runId, false))
            assertContentEquals(original, journal.readBytes())
            val unpinned = store.setProgressRetentionPinned(job, finished.runId, finished.version, false).attempt
            assertEquals(finished.copy(version = unpinned.version, progressRetentionPinned = false), unpinned)
            assertEquals(ProgressRetentionResult.EXPIRED, store.expireProgressJournal(job, finished.runId, false))
            assertEquals(unpinned, store.withAttemptSnapshot(job, unpinned.runId) { it })
        }
    }

    @Test fun `pin mutations use run CAS and no-op pins do not rewrite metadata`() = withRoot { root ->
        val job = upload(root)
        val another = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val original = stateJson(root, job).readBytes()
            assertEquals(queued, store.setProgressRetentionPinned(job, queued.runId, queued.version, false).attempt)
            assertContentEquals(original, stateJson(root, job).readBytes())
            assertCode("RUN_NOT_FOUND") { store.setProgressRetentionPinned(another, queued.runId, queued.version, true) }
            val results = race { index ->
                if (index == 0) store.setProgressRetentionPinned(job, queued.runId, queued.version, true)
                else store.transition(job, queued.runId, queued.version, WorkflowTransition.Start)
            }
            assertEquals(1, results.count { it is WorkflowMutation })
            assertEquals(1, results.count { it is WorkflowStoreException && it.code == "VERSION_CONFLICT" })
            assertCode("VERSION_CONFLICT") { store.setProgressRetentionPinned(job, queued.runId, queued.version, false) }
        }
    }

    @Test fun `malformed optional progress pins never become an unpinned default`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val run = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            val original = stateJson(root, job).readText()
            for (value in listOf("null", "1", "\"true\"", "{}")) {
                val parsed = Json.parseToJsonElement(original).jsonObject
                val attempts = parsed.getValue("attempts") as kotlinx.serialization.json.JsonArray
                stateJson(root, job).writeText(JsonObject(parsed + ("attempts" to kotlinx.serialization.json.JsonArray(
                    attempts.map { JsonObject(it.jsonObject + ("progressRetentionPinned" to Json.parseToJsonElement(value))) }
                ))).toString())
                assertEquals("CORRUPT_WORKFLOW_STATE", (store.inspect(job) as WorkflowJobInspection.Unavailable).diagnostic.code)
                assertCode("CORRUPT_WORKFLOW_STATE") { store.expireProgressJournal(job, run.runId, false) }
            }
            stateJson(root, job).writeText(original)
            assertFalse(store.withAttemptSnapshot(job, run.runId) { it.progressRetentionPinned })
            assertEquals(original, stateJson(root, job).readText())
        }
    }

    @Test fun `uncertain pin publication preserves the committed pin after reopen`() = withRoot { root ->
        val job = upload(root)
        var crash = false
        lateinit var run: WorkflowAttempt
        WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector { point ->
            if (crash && point == WorkflowStoreFaultPoint.AFTER_RENAME) throw SimulatedCrash()
        }).use { store ->
            run = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS)).attempt
            crash = true
            assertFailsWith<SimulatedCrash> { store.setProgressRetentionPinned(job, run.runId, run.version, true) }
            assertCode("RECOVERY_REQUIRED") { store.inspect(job) }
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val recovered = store.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertTrue(recovered.snapshot.attempts.single().progressRetentionPinned)
        }
    }

    @Test fun `repair publication keeps older completed repairs without a nonce or binding unpublished`() = withRoot { root ->
        val job = upload(root)
        val metadata = stateJson(root, job)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val created = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS)).attempt
            val running = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
            store.transition(job, running.runId, running.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED,
                WorkflowTerminalReason.COMPLETED, WorkflowCandidate("source_$SHA", SHA)))
        }
        val document = Json.parseToJsonElement(metadata.readText()).jsonObject
        val oldAttempt = JsonObject(document.getValue("attempts").jsonArray.single().jsonObject - "repairPublicationNonce")
        val legacy = JsonObject(document + ("attempts" to JsonArray(listOf(oldAttempt)))).toString()
        metadata.writeText(legacy)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val recovered = (store.recoverAfterRestart(job) as WorkflowJobInspection.Available).snapshot.attempts.single()
            assertEquals(WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED, recovered.recoveryDisposition)
            assertNull(recovered.repairPublicationNonce)
            assertNull(recovered.repairBinding)
        }
        assertEquals(legacy, metadata.readText())
    }

    @Test fun `repair publication commits its binding with completion at every crash boundary`() {
        for (boundary in WorkflowStoreFaultPoint.entries) withRoot { root ->
            val job = upload(root)
            var armed = false
            lateinit var binding: WorkflowRepairBinding
            WorkflowAttemptStore.open(root, CLOCK, WorkflowStoreFaultInjector {
                if (armed && it == boundary) throw SimulatedCrash()
            }).use { store ->
                val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS)).attempt
                val run = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
                val owner = decompengine.repair.RepairPublicationOwner(job, run.runId, assertNotNull(run.repairPublicationNonce))
                val invocation = decompengine.repair.RepairValidationInvocation("validation_" + "a".repeat(32),
                    "run_00000001", "root_" + "b".repeat(24), SHA, SHA, SHA, SHA)
                binding = assertNotNull(WorkflowRepairBinding.from(run,
                    decompengine.repair.RepairPublicationCommitment(owner, SHA, invocation, SHA)))
                val finish = WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    WorkflowCandidate("source_$SHA", SHA), repairBinding = binding)
                assertFailsWith<IllegalArgumentException> {
                    store.transition(job, run.runId, run.version, finish.copy(candidate = WorkflowCandidate("different", SHA)))
                }
                armed = true
                assertFailsWith<SimulatedCrash> { store.transition(job, run.runId, run.version, finish) }
            }
            WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
                val inspection = reopened.recoverAfterRestart(job) as WorkflowJobInspection.Available
                val attempt = inspection.snapshot.attempts.single()
                val committed = boundary in setOf(WorkflowStoreFaultPoint.AFTER_RENAME, WorkflowStoreFaultPoint.AFTER_DIRECTORY_FSYNC)
                assertEquals(if (committed) WorkflowRunState.COMPLETED else WorkflowRunState.INTERRUPTED, attempt.state)
                assertEquals(binding.takeIf { committed }, attempt.repairBinding)
                assertNull(attempt.acceptedRevision)
            }
        }
    }

    @Test fun `repair receipt persists its exact graph run and only that run can be acknowledged`() = withRoot { root ->
        val job = upload(root)
        val candidate = WorkflowCandidate("source_$SHA", SHA)
        val usage = WorkflowUsage(null, null, null, null, 5uL)
        lateinit var runId: String
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS)).attempt
            runId = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt.runId
            assertFailsWith<IllegalArgumentException> {
                store.prepareRepairPublication(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    usage, graphRunId = "newest-run")
            }
            store.prepareRepairPublication(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                usage, graphRunId = "run_00000002")
            // The receipt is immutable: the same decision cannot be re-prepared for another run.
            assertCode("PUBLICATION_ATTEMPT_CONFLICT") {
                store.prepareRepairPublication(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    usage, graphRunId = "run_00000001")
            }
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            // A process death after the decision leaves the receipt on the interrupted attempt.
            val interrupted = (store.recoverAfterRestart(job) as WorkflowJobInspection.Available).snapshot.attempts.single()
            assertEquals(WorkflowRunState.INTERRUPTED, interrupted.state)
            assertEquals("run_00000002", assertNotNull(interrupted.repairPublicationReceipt).graphRunId)
            assertCode("PUBLICATION_ATTEMPT_CONFLICT") {
                store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    graphRunId = "run_00000001")
            }
            val committed = store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED,
                WorkflowTerminalReason.COMPLETED, graphRunId = "run_00000002").attempt
            assertEquals("run_00000002", committed.repairGraphRunId)
            assertNull(committed.repairPublicationReceipt)
            assertEquals(usage, committed.usage)
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val reread = store.available(job).snapshot.attempts.single()
            assertEquals(WorkflowRunState.COMPLETED, reread.state)
            assertEquals("run_00000002", reread.repairGraphRunId)
            // Replaying the acknowledgement is idempotent for the same run and refused for any other.
            store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                graphRunId = "run_00000002")
            assertCode("PUBLICATION_ATTEMPT_CONFLICT") {
                store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    graphRunId = "run_00000003")
            }
        }
    }

    @Test fun `bound receipt without its own run field takes the binding run and an explicit mismatch stays corrupt`() = withRoot { root ->
        val job = upload(root)
        val metadata = stateJson(root, job)
        val candidate = WorkflowCandidate("source_$SHA", SHA)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS)).attempt
            val run = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val owner = decompengine.repair.RepairPublicationOwner(job, run.runId, assertNotNull(run.repairPublicationNonce))
            val invocation = decompengine.repair.RepairValidationInvocation("validation_" + "a".repeat(32),
                "run_00000003", "root_" + "b".repeat(24), SHA, SHA, SHA, SHA)
            val binding = assertNotNull(WorkflowRepairBinding.from(run,
                decompengine.repair.RepairPublicationCommitment(owner, SHA, invocation, SHA)))
            store.prepareRepairPublication(job, run.runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                WorkflowUsage(null, null, null, null, 5uL), binding)
        }
        val current = Json.parseToJsonElement(metadata.readText()).jsonObject
        fun withReceipt(change: (JsonObject) -> JsonObject): String {
            val attempt = current.getValue("attempts").jsonArray.single().jsonObject
            val receipt = change(attempt.getValue("repairPublicationReceipt").jsonObject)
            return JsonObject(current + ("attempts" to JsonArray(listOf(JsonObject(attempt + ("repairPublicationReceipt" to receipt)))))).toString()
        }
        assertEquals("run_00000003", current.getValue("attempts").jsonArray.single().jsonObject
            .getValue("repairPublicationReceipt").jsonObject.getValue("graphRunId").jsonPrimitive.content)

        // The format written before the receipt had its own field: the run is named only by the binding.
        val prior = withReceipt { JsonObject(it - "graphRunId") }
        metadata.writeText(prior)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val receipt = assertNotNull(store.available(job).snapshot.attempts.single().repairPublicationReceipt)
            assertEquals("run_00000003", receipt.graphRunId)
            assertEquals("run_00000003", assertNotNull(receipt.binding).graphRunId)
        }
        assertEquals(prior, metadata.readText(), "reading a prior-format record must not rewrite it")

        // An explicit field that disagrees with the binding is still a corrupt record.
        metadata.writeText(withReceipt { JsonObject(it + ("graphRunId" to JsonPrimitive("run_00000004"))) })
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertIs<WorkflowJobInspection.Unavailable>(store.inspect(job))
        }
    }

    @Test fun `acknowledged bound attempt without its own run field replays only for its binding run`() = withRoot { root ->
        val job = upload(root)
        val metadata = stateJson(root, job)
        val candidate = WorkflowCandidate("source_$SHA", SHA)
        lateinit var runId: String
        lateinit var binding: WorkflowRepairBinding
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS)).attempt
            val run = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            runId = run.runId
            val owner = decompengine.repair.RepairPublicationOwner(job, run.runId, assertNotNull(run.repairPublicationNonce))
            val invocation = decompengine.repair.RepairValidationInvocation("validation_" + "a".repeat(32),
                "run_00000003", "root_" + "b".repeat(24), SHA, SHA, SHA, SHA)
            binding = assertNotNull(WorkflowRepairBinding.from(run,
                decompengine.repair.RepairPublicationCommitment(owner, SHA, invocation, SHA)))
            store.prepareRepairPublication(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                WorkflowUsage(null, null, null, null, 5uL), binding)
            assertEquals("run_00000003", store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED,
                WorkflowTerminalReason.COMPLETED, binding = binding).attempt.repairGraphRunId)
        }
        val current = Json.parseToJsonElement(metadata.readText()).jsonObject
        val attempt = current.getValue("attempts").jsonArray.single().jsonObject
        assertNotNull(attempt["repairGraphRunId"])
        val prior = JsonObject(current + ("attempts" to JsonArray(listOf(JsonObject(attempt - "repairGraphRunId"))))).toString()
        metadata.writeText(prior)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val acknowledged = store.available(job).snapshot.attempts.single()
            assertEquals(WorkflowRunState.COMPLETED, acknowledged.state)
            assertEquals(binding, acknowledged.repairBinding)
            // Restart replays the acknowledgement with the run it captured from the committed graph.
            store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                binding = binding, graphRunId = "run_00000003")
            assertCode("PUBLICATION_ATTEMPT_CONFLICT") {
                store.reconcileCommittedRepair(job, runId, candidate, WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                    binding = binding, graphRunId = "run_00000004")
            }
        }
        assertEquals(prior, metadata.readText(), "an idempotent replay must not rewrite the record")
    }

    private fun completeCandidate(store: WorkflowAttemptStore, job: String): WorkflowMutation {
        val queued = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS))
        val running = store.transition(job, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Start)
        return store.transition(job, running.attempt.runId, running.attempt.version,
            WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, WorkflowCandidate("revision_candidate", SHA)))
    }
    private fun acceptance(job: String, attempt: WorkflowAttempt): WorkflowAcceptanceReference =
        WorkflowAcceptanceReference(job, attempt.runId, attempt.candidate!!.revisionId, SHA, "graph_node", "acceptance_artifact", "cd".repeat(32))
    private fun WorkflowAttemptStore.available(job: String): WorkflowJobInspection.Available = inspect(job) as WorkflowJobInspection.Available
    private fun upload(root: Path): String = JobStore(root).createFromUpload("fixture.elf", elfFixture()).id
    private fun jobJson(root: Path, job: String): Path = root.resolve(job).resolve("job.json")
    private fun stateJson(root: Path, job: String): Path = root.resolve(job).resolve("workflow-state.json")
    private fun withRoot(action: (Path) -> Unit) {
        val root = createTempDirectory("workflow-store-")
        try { action(root) } finally { root.toFile().deleteRecursively() }
    }
    private fun assertCode(code: String, action: () -> Unit): WorkflowStoreException = assertFailsWith<WorkflowStoreException>(block = action).also { assertEquals(code, it.code) }
    private fun race(action: (Int) -> WorkflowMutation): List<Any> {
        val begin = CountDownLatch(1)
        val executor = Executors.newFixedThreadPool(2)
        try {
            val futures = (0..1).map { number -> executor.submit<Any> {
                check(begin.await(5, TimeUnit.SECONDS))
                try { action(number) } catch (failure: WorkflowStoreException) { failure }
            } }
            begin.countDown()
            return futures.map { it.get(10, TimeUnit.SECONDS) }
        } finally { executor.shutdownNow() }
    }
    private class SimulatedCrash : Error("synthetic process termination")
    private companion object {
        val CLOCK: Clock = Clock.fixed(Instant.parse("2026-09-05T00:00:00Z"), ZoneOffset.UTC)
        val LIMITS = WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)
        val SHA = "ab".repeat(32)
    }
}

/** Separate JVM test probe; it never starts execution or mutates job state. */
object WorkflowAttemptStoreLockProbe {
    @JvmStatic fun main(args: Array<String>) {
        try {
            WorkflowAttemptStore.open(Path.of(args.single())).use { error("storage ownership was unexpectedly acquired") }
        } catch (failure: WorkflowStoreException) {
            check(failure.code == "OWNERSHIP_CONFLICT")
        }
    }
}
