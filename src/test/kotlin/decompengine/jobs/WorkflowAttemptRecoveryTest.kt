package decompengine.jobs

import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import org.junit.jupiter.api.extension.ExtendWith
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@ExtendWith(RecoveryMatrixEvidence::class)
class WorkflowAttemptRecoveryTest {
    @Test
    fun `legacy recovery intent keeps its fixed pre-selection digest`() {
        assertEquals("435d8872b6905a732a552f058b54ff7b0c5b2ec6d68e2ea20cc45b47ab479146",
            workflowRecoveryIntentSha256("version_legacy_1", "run_legacy_1", WorkflowRecoveryMode.RETRY, null))
    }

    @Test
    fun `retry and resume records survive reopen and replay before every CAS guard`() = withRoot { root ->
        val job = upload(root)
        lateinit var retry: WorkflowAttempt
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val failed = failedAttempt(store, job)
            val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, previousRunId = failed.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY))
            assertNull(store.replayRecovery(job, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, KEY))
            retry = store.createIdempotent(job, store.available(job).snapshot.version, request, KEY, failed.version).attempt
            assertEquals(failed.runId, retry.previousRunId); assertEquals(WorkflowRecoveryMode.RETRY, retry.recovery!!.mode)
            assertNotEquals(failed.runId, retry.runId)
            val before = state(root, job).readBytes()
            // Server-selected limits/harness are not replay identity; caller intent is.
            val replay = store.replayRecovery(job, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, KEY)!!
            assertTrue(replay.replayed); assertEquals(retry, replay.attempt)
            assertCode("IDEMPOTENCY_CONFLICT") { store.replayRecovery(job, failed.runId, failed.version, WorkflowRecoveryMode.RESUME, null, KEY) }
            assertCode("IDEMPOTENCY_CONFLICT") { store.replayRecovery(job, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, "revision_x", KEY) }
            // A plain start reusing the recovery key is different intent, not a second attempt.
            assertCode("IDEMPOTENCY_CONFLICT") { store.replayStart(job, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS), KEY, failed.version) }
            assertContentEquals(before, state(root, job).readBytes())
            assertFalse(state(root, job).readText().contains(KEY))
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val reopened = store.available(job).snapshot.attempts.single { it.runId == retry.runId }
            assertEquals(retry.recovery, reopened.recovery)
            val resume = WorkflowAttemptRecovery(WorkflowRecoveryMode.RESUME, WorkflowResumeRestoration.AGENT_SESSION, SHA)
            store.transition(job, reopened.runId, reopened.version, WorkflowTransition.Finish(WorkflowRunState.CANCELLED, WorkflowTerminalReason.CANCELLED))
            val cancelled = store.available(job).snapshot.attempts.last()
            val resumed = store.createIdempotent(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS,
                previousRunId = cancelled.runId, recovery = resume), "operator_resume_request_1234", cancelled.version).attempt
            assertEquals(resume, resumed.recovery)
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            assertEquals(WorkflowResumeRestoration.AGENT_SESSION, store.available(job).snapshot.attempts.last().recovery!!.restores)
        }
    }

    @Test
    fun `recovery links only the latest unsuccessful attempt through a keyed command`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val failed = failedAttempt(store, job)
            val retry = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, previousRunId = failed.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY))
            assertCode("INVALID_PREVIOUS_RUN") { store.create(job, store.available(job).snapshot.version, retry) }
            store.createIdempotent(job, store.available(job).snapshot.version, retry, KEY, failed.version)
            val successor = store.available(job).snapshot.attempts.last()
            store.transition(job, successor.runId, successor.version, WorkflowTransition.Start)
            val running = store.available(job).snapshot.attempts.last()
            store.transition(job, running.runId, running.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED))
            // The superseded predecessor and the completed successor both refuse a new linked recovery.
            assertCode("INVALID_PREVIOUS_RUN") { store.createIdempotent(job, store.available(job).snapshot.version, retry, "operator_second_key_1234", failed.version) }
            val completed = store.available(job).snapshot.attempts.last()
            assertCode("INVALID_PREVIOUS_RUN") { store.createIdempotent(job, store.available(job).snapshot.version,
                retry.copy(previousRunId = completed.runId), "operator_third_key_12345", completed.version) }
            assertEquals(2, store.available(job).snapshot.attempts.size)
        }
    }

    @Test
    fun `recorded launch selection is preserved through retry and startup recovery`() = withRoot { root ->
        val job = upload(root)
        val selected = WorkflowLaunchSelection("workflow-reconstruct-agent", "agent")
        lateinit var predecessor: WorkflowAttempt
        lateinit var successor: WorkflowAttempt
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val created = store.create(job, store.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, launchSelection = selected)).attempt
            val running = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
            predecessor = store.transition(job, running.runId, running.version,
                WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED)).attempt
            assertEquals(selected, predecessor.launchSelection)
            val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, previousRunId = predecessor.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY), launchSelection = selected)
            successor = store.createIdempotent(job, store.available(job).snapshot.version, request, KEY, predecessor.version).attempt
            assertEquals(selected, successor.launchSelection)
            val replay = store.replayRecovery(job, predecessor.runId, predecessor.version, WorkflowRecoveryMode.RETRY, null, KEY)!!
            assertTrue(replay.replayed); assertEquals(successor, replay.attempt)
        }
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val recovered = store.recoverAfterRestart(job) as WorkflowJobInspection.Available
            assertEquals(WorkflowRunState.INTERRUPTED, recovered.snapshot.latestRun!!.state)
            assertEquals(selected, recovered.snapshot.latestRun!!.launchSelection)
            val before = state(root, job).readBytes()
            assertEquals(successor.runId, store.replayRecovery(job, predecessor.runId, predecessor.version,
                WorkflowRecoveryMode.RETRY, null, KEY)!!.attempt.runId)
            assertContentEquals(before, state(root, job).readBytes())
        }
    }

    @Test
    fun `selected retry and resume retain selection in successor and receipt without changing recovery intent`() = withRoot { root ->
        val job = upload(root)
        val selected = WorkflowLaunchSelection("workflow-reconstruct-agent", "agent")
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val first = store.create(job, store.available(job).snapshot.version,
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, launchSelection = selected)).attempt
            val failed = store.transition(job, first.runId, first.version, WorkflowTransition.Start).let { started ->
                store.transition(job, started.attempt.runId, started.attempt.version,
                    WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED)).attempt
            }
            val retryRequest = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, previousRunId = failed.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY), launchSelection = selected)
            val retry = store.createIdempotent(job, store.available(job).snapshot.version, retryRequest, KEY, failed.version).attempt
            assertEquals(selected, retry.launchSelection)
            val retryReceipt = checkNotNull(retry.startReceipt)
            assertEquals(selected, retryReceipt.launchSelection)
            assertEquals(workflowRecoveryIntentSha256(failed.version, failed.runId, WorkflowRecoveryMode.RETRY, null),
                retryReceipt.intentSha256)

            val retryFailed = store.transition(job, retry.runId, retry.version, WorkflowTransition.Finish(
                WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED)).attempt
            val resumeRequest = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, previousRunId = retryFailed.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RESUME, WorkflowResumeRestoration.AGENT_SESSION, SHA),
                launchSelection = selected)
            val resume = store.createIdempotent(job, store.available(job).snapshot.version, resumeRequest,
                "selected_resume_request_1234", retryFailed.version).attempt
            assertEquals(selected, resume.launchSelection)
            val resumeReceipt = checkNotNull(resume.startReceipt)
            assertEquals(selected, resumeReceipt.launchSelection)
            assertEquals(workflowRecoveryIntentSha256(retryFailed.version, retryFailed.runId, WorkflowRecoveryMode.RESUME, null),
                resumeReceipt.intentSha256)
            val replay = store.replayRecovery(job, retryFailed.runId, retryFailed.version, WorkflowRecoveryMode.RESUME, null,
                "selected_resume_request_1234")!!
            assertTrue(replay.replayed)
            assertEquals(resume, replay.attempt)
        }
    }

    @Test
    fun `invalid persisted or constructed recovery provenance is refused`() = withRoot { root ->
        assertFailsWith<IllegalArgumentException> { WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY, WorkflowResumeRestoration.PROJECT_EVIDENCE, SHA) }
        assertFailsWith<IllegalArgumentException> { WorkflowAttemptRecovery(WorkflowRecoveryMode.RESUME, WorkflowResumeRestoration.PROJECT_EVIDENCE, null) }
        assertFailsWith<IllegalArgumentException> { WorkflowAttemptRecovery(WorkflowRecoveryMode.RESUME, null, SHA) }
        assertFailsWith<IllegalArgumentException> { NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY)) }
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val failed = failedAttempt(store, job)
            store.createIdempotent(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS,
                previousRunId = failed.runId, recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY)), KEY, failed.version)
        }
        val original = state(root, job).readText()
        for (corrupt in listOf(
            original.replace("\"mode\": \"retry\"", "\"mode\": \"restart\""),
            original.replace("\"restores\": null", "\"restores\": \"agent-session\""),
            original.replace("\"checkpointSha256\": null", "\"checkpointSha256\": \"$SHA\", \"workspace\": \"private\""),
        )) {
            assertNotEquals(original, corrupt)
            state(root, job).writeText(corrupt)
            WorkflowAttemptStore.open(root, CLOCK).use { store ->
                assertTrue(store.inspect(job) is WorkflowJobInspection.Unavailable)
            }
        }
        state(root, job).writeText(original)
        WorkflowAttemptStore.open(root, CLOCK).use { store -> assertTrue(store.inspect(job) is WorkflowJobInspection.Available) }
    }

    @Test
    fun `fresh startup admits bounded cleanup of only the interrupted evidence resume stage`() = withRoot { root ->
        val job = upload(root)
        val directory = root.resolve(job)
        val successor = WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, harnessCapabilityId = "evidence-only")
            val queued = store.create(job, store.available(job).snapshot.version, request).attempt
            val started = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val failed = store.transition(job, started.runId, started.version, WorkflowTransition.Finish(
                WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED,
                evidenceModel = WorkflowEvidenceModel(job, started.runId, SHA, SHA, 1, SHA))).attempt
            val resume = request.copy(previousRunId = failed.runId, recovery = WorkflowAttemptRecovery(
                WorkflowRecoveryMode.RESUME, WorkflowResumeRestoration.PROJECT_EVIDENCE, SHA))
            val next = store.createIdempotent(job, store.available(job).snapshot.version, resume, KEY, failed.version).attempt
            store.transition(job, next.runId, next.version, WorkflowTransition.Start).attempt
        }
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val stage = Files.createTempDirectory(directory, evidenceContinuationStagePrefix(successor.runId), mode)
        val output = Files.createDirectory(stage.resolve("output"), mode)
        val partial = Files.createDirectories(output.resolve("source-tree/src")).resolve("partial.c")
        partial.writeText("private unfinished output")
        val preserved = listOf(
            directory.resolve(".resume-${successor.previousRunId}-12345"),
            directory.resolve(".resume-${successor.runId}-notes"),
            directory.resolve("reports/runs/${successor.previousRunId}"),
            directory.resolve("reports/runs/${successor.runId}"),
        ).map { Files.createDirectories(it).resolve("keep").also { file -> file.writeText("retained") } }
        val before = state(root, job).readBytes()
        WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
            assertCode("STORE_LIMIT") { reopened.recoverForStartup(WorkflowStartupRecoveryLimits(maximumPlanBytes = 1)) }
            assertContentEquals(before, state(root, job).readBytes())
            assertEquals("private unfinished output", partial.readText())
            Files.setPosixFilePermissions(stage, PosixFilePermissions.fromString("rwxr-x---"))
            assertCode("STARTUP_RECOVERY_INCOMPLETE") { reopened.recoverForStartup() }
            Files.setPosixFilePermissions(stage, PosixFilePermissions.fromString("rwx------"))
            val deep = output.resolve("deep")
            Files.createDirectories((1..64).fold(deep) { path, _ -> path.resolve("d") })
            assertCode("STORE_LIMIT") { reopened.recoverForStartup() }
            assertContentEquals(before, state(root, job).readBytes())
            assertEquals("private unfinished output", partial.readText())
            assertTrue(deep.toFile().deleteRecursively())
            reopened.recoverForStartup()
            assertEquals(WorkflowRunState.INTERRUPTED, reopened.available(job).snapshot.latestRun!!.state)
            assertTrue(Files.notExists(stage))
            preserved.forEach { assertEquals("retained", it.readText()) }
            val reconciled = state(root, job).readBytes()
            reopened.recoverForStartup()
            assertContentEquals(reconciled, state(root, job).readBytes())
        }
    }

    private fun failedAttempt(store: WorkflowAttemptStore, job: String): WorkflowAttempt {
        val created = store.create(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS)).attempt
        val started = store.transition(job, created.runId, created.version, WorkflowTransition.Start).attempt
        return store.transition(job, started.runId, started.version, WorkflowTransition.Finish(WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED)).attempt
    }
    private fun WorkflowAttemptStore.available(job: String) = inspect(job) as WorkflowJobInspection.Available
    private fun upload(root: Path) = JobStore(root).createFromUpload("authored-header.elf", elfFixture()).id
    private fun state(root: Path, job: String) = root.resolve(job).resolve("workflow-state.json")
    private fun assertCode(code: String, operation: () -> Unit) =
        assertEquals(code, assertFailsWith<WorkflowStoreException> { operation() }.code)
    private fun withRoot(operation: (Path) -> Unit) {
        val root = createTempDirectory("workflow-attempt-recovery-")
        try { operation(root) } finally { root.toFile().deleteRecursively() }
    }
    private companion object {
        val CLOCK: Clock = Clock.fixed(Instant.parse("2026-09-05T00:00:00Z"), ZoneOffset.UTC)
        val LIMITS = WorkflowExecutionLimits(60_000uL, 15_000uL, 1_048_576uL, 16uL)
        const val KEY = "operator_recover_request_1234"
        val SHA = "c".repeat(64)
    }
}
