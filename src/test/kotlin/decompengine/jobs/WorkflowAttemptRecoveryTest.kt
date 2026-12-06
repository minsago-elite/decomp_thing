package decompengine.jobs

import decompengine.acp.LinuxFilesystemSyscalls as Fs
import decompengine.project.ContinuationBuildStage
import decompengine.project.GeneratedCProjectBuilder
import decompengine.testing.ChildJvm
import decompengine.web.DurableWebWorkflowContext
import decompengine.web.DurableWebWorkflowOutcome
import decompengine.web.publishEvidenceContinuation
import java.io.IOException
import java.util.concurrent.TimeUnit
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
        val successor = WorkflowAttemptStore.open(root, CLOCK).use { startEvidenceResume(it, job) }
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val stage = Files.createTempDirectory(directory, evidenceContinuationStagePrefix(successor.runId), mode)
        val output = Files.createDirectory(stage.resolve("output"), mode)
        val partial = Files.createDirectories(output.resolve("source-tree/src")).resolve("partial.c")
        partial.writeText("private unfinished output")
        val preserved = listOf(
            directory.resolve(evidenceContinuationStagePrefix(successor.previousRunId!!) + "12345"),
            directory.resolve(".resume-${successor.runId}-12345"),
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
            // A late launch can take the stage lock between inventory and the mutation pass.
            Fs.openRoot(stage).use { holder ->
                reopened.recoverForStartup(beforeChanges = { assertTrue(Fs.tryExclusiveLock(holder)) })
                assertEquals("private unfinished output", partial.readText())
            }
            reopened.recoverForStartup()
            assertEquals(WorkflowRunState.INTERRUPTED, reopened.available(job).snapshot.latestRun!!.state)
            assertTrue(Files.notExists(stage))
            preserved.forEach { assertEquals("retained", it.readText()) }
            val reconciled = state(root, job).readBytes()
            reopened.recoverForStartup()
            assertContentEquals(reconciled, state(root, job).readBytes())
        }
    }

    @Test
    fun `completed build between inventory and deletion defers the entire changed stage`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val run = startEvidenceResume(store, job)
            val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            val stage = Files.createTempDirectory(root.resolve(job), evidenceContinuationStagePrefix(run.runId), mode)
            val output = Files.createDirectory(stage.resolve("output"), mode)
            val keep = output.resolve("keep").also { it.writeText("keep") }
            val tree = Files.createDirectory(output.resolve("src"))
            val source = tree.resolve("partial.c").also { it.writeText("first") }
            val late = tree.resolve("late.c")
            fun completedBuild(change: () -> Unit) {
                store.recoverForStartup(beforeChanges = {
                    Fs.openRoot(stage).use { supervisor ->
                        assertTrue(Fs.tryExclusiveLock(supervisor))
                        val marker = Files.createDirectory(stage.resolve(".build-active"))
                        change()
                        Files.delete(marker)
                    }
                })
                assertEquals("keep", keep.readText())
                assertEquals(WorkflowRunState.INTERRUPTED, store.available(job).snapshot.latestRun!!.state)
            }
            completedBuild { late.writeText("new") } // Extra regular file leaves directory link counts unchanged.
            assertEquals("first", source.readText())
            assertEquals("new", late.readText())
            completedBuild { Files.move(late, tree.resolve("renamed.c")) } // Same count, different names.
            assertEquals("new", tree.resolve("renamed.c").readText())
            completedBuild {
                val replacement = tree.resolve("replacement").also { it.writeText("replacement") }
                Files.move(replacement, source, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            }
            assertEquals("replacement", source.readText()) // Same names, different inode.
            store.recoverForStartup()
            assertTrue(Files.notExists(stage))
        }
    }

    @Test
    fun `inventory and deletion observe the descriptor identity after the marker handoff`() = withRoot { root ->
        val job = upload(root)
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val run = startEvidenceResume(store, job)
            val snapshot = store.available(job).snapshot
            val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            // Exercise each open separately so equal stale counts on both passes cannot mask a failure.
            for (handoff in 1..2) {
                val stage = Files.createTempDirectory(root.resolve(job), evidenceContinuationStagePrefix(run.runId), mode)
                Files.createDirectory(stage.resolve("output"), mode)
                var opens = 0
                val recovery = EvidenceContinuationRecovery(root, WorkflowStartupRecoveryBudget()) { parent, name ->
                    if (++opens != handoff) Fs.openDirectoryAt(parent, name) else {
                        Fs.openRoot(stage).use { supervisor ->
                            assertTrue(Fs.tryExclusiveLock(supervisor))
                            val marker = Files.createDirectory(stage.resolve(".build-active"))
                            // btrfs can report nlink=1 even with subdirectories. Vary mode too so a
                            // cached identity is observably stale on both btrfs and link-counting filesystems.
                            Files.setPosixFilePermissions(stage, PosixFilePermissions.fromString("r-x------"))
                            Fs.openDirectoryAt(parent, name).also { opened ->
                                Files.setPosixFilePermissions(stage, mode.value())
                                Files.delete(marker)
                                assertNotEquals(opened.identity, Fs.identity(opened.fd))
                            }
                        }
                    }
                }
                checkNotNull(recovery.prepare(snapshot)).invoke()
                assertEquals(2, opens)
                assertTrue(Files.notExists(stage))
            }
        }
    }

    @Test
    fun `new store defers the outstanding Make writer after the worker JVM exits and retries interrupted cleanup`() = withRoot { root ->
        val job = upload(root)
        val successor = WorkflowAttemptStore.open(root, CLOCK).use { startEvidenceResume(it, job) }
        val jobDir = root.resolve(job)
        val published = Files.createDirectories(jobDir.resolve("reports/runs/${successor.previousRunId}")).resolve("keep")
        published.writeText("published")
        val log = root.resolve("worker.log")
        val worker = ProcessBuilder(ChildJvm.command(
            "-Djna.boot.library.path=${System.getProperty("jna.boot.library.path")}",
            "-Ddecompengine.oracle.nativeLibraryDirectory=${System.getProperty("decompengine.oracle.nativeLibraryDirectory")}",
            "-cp", System.getProperty("java.class.path"), ContinuationBuildCrashProbe::class.java.name, root.toString(), job,
        )).redirectErrorStream(true).redirectOutput(log.toFile()).start()
        var supervisor: ProcessHandle? = null
        try {
            fun stagePath() = Files.list(jobDir).use { paths -> paths.filter {
                it.fileName.toString().startsWith(evidenceContinuationStagePrefix(successor.runId))
            }.toList().singleOrNull() }
            await("private build stage", log) { stagePath() != null }
            val stage = checkNotNull(stagePath())
            val tree = stage.resolve("output/source-tree")
            val writerPid = tree.resolve("writer.pid")
            await("Make writer", log) { Files.exists(writerPid) && writerPid.readText().trim().toLongOrNull() != null }
            val writer = ProcessHandle.of(writerPid.readText().trim().toLong()).orElseThrow()
            supervisor = worker.children().use { it.toList().single() }
            // Pause the trusted supervisor to deterministically separate store lease release from tree exit.
            signal(supervisor, "STOP")
            val status = Path.of("/proc", supervisor.pid().toString(), "status")
            await("paused supervisor", log) { Files.readAllLines(status).any { it.startsWith("State:") && "(stopped)" in it } }
            assertCode("OWNERSHIP_CONFLICT") { WorkflowAttemptStore.open(root) }
            worker.destroyForcibly()
            assertTrue(worker.waitFor(10, TimeUnit.SECONDS))
            val marker = stage.resolve(".build-active")
            WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
                reopened.recoverForStartup()
                assertEquals(WorkflowRunState.INTERRUPTED, reopened.available(job).snapshot.latestRun!!.state)
                assertTrue(Files.isDirectory(marker))
                assertTrue(writer.isAlive)
                tree.resolve("release-writer").writeText("continue")
                await("write after service restart", log) { tree.resolve("partial").readText().trim() == "released" }
            }
            signal(supervisor, "CONT")
            await("tree reaped and stage released", log) {
                !writer.isAlive && Fs.openRoot(stage).use(ContinuationBuildStage::claimQuiet)
            }
            WorkflowAttemptStore.open(root, CLOCK).use { reopened ->
                val failure = assertFailsWith<WorkflowStoreException> {
                    reopened.recoverForStartup(cancellation = { Files.notExists(tree.resolve("partial")) })
                }
                assertEquals("RECOVERY_CANCELLED", failure.code)
                assertTrue(failure.outcomeUnknown)
                assertTrue(Files.isDirectory(stage))
            }
            WorkflowAttemptStore.open(root, CLOCK).use { it.recoverForStartup() }
            assertTrue(Files.notExists(stage))
            assertEquals("published", published.readText())
        } finally {
            if (supervisor?.isAlive == true) runCatching { signal(supervisor, "CONT") }
            if (worker.isAlive) { worker.destroyForcibly(); worker.waitFor(10, TimeUnit.SECONDS) }
        }
    }

    @Test
    fun `failed runtime deletion remains recoverable after a newer retry and unproven build stays private`() = withRoot { root ->
        val job = upload(root)
        val jobDir = root.resolve(job)
        val files = JobStore(root)
        lateinit var stage: Path
        val failed = WorkflowAttemptStore.open(root, CLOCK).use { store ->
            val run = startEvidenceResume(store, job)
            val reports = files.runReportsDirectory(job, run.runId)
            Files.createDirectories(reports.parent)
            val context = DurableWebWorkflowContext(files.get(job), run, reports)
            val cleanupFailure = assertFailsWith<IOException> {
                publishEvidenceContinuation(context, removeOutput = { throw IOException("interrupted deletion") }) { output, _ ->
                    stage = output.toRealPath().parent
                    output.resolve("partial").writeText("retained")
                    throw IOException("generation interrupted")
                }
            }
            assertEquals("interrupted deletion", cleanupFailure.message)
            assertTrue(Files.notExists(reports))
            val failed = store.transition(job, run.runId, run.version, WorkflowTransition.Finish(
                WorkflowRunState.FAILED, WorkflowTerminalReason.INFRASTRUCTURE_FAILED)).attempt
            store.createIdempotent(job, store.available(job).snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS,
                harnessCapabilityId = "evidence-only", previousRunId = failed.runId,
                recovery = WorkflowAttemptRecovery(WorkflowRecoveryMode.RETRY)), "successor_retry_after_failure", failed.version)
            failed
        }
        val unowned = Files.createDirectories(jobDir.resolve(evidenceContinuationStagePrefix(failed.previousRunId!!) + "1234"))
        // A supervisor killed before reporting ECHILD can release its lock and leave this marker.
        val marker = Files.createDirectory(stage.resolve(".build-active"))
        WorkflowAttemptStore.open(root, CLOCK).use { it.recoverForStartup() }
        assertEquals("retained", stage.resolve("output/partial").readText())
        Files.delete(marker) // Test fixture supplies the missing quiescence evidence.
        WorkflowAttemptStore.open(root, CLOCK).use { store ->
            store.recoverForStartup()
            assertEquals(failed, store.available(job).snapshot.attempts.single { it.runId == failed.runId })
        }
        assertTrue(Files.notExists(stage))
        assertTrue(Files.isDirectory(unowned))
    }

    private fun await(reason: String, log: Path, complete: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
        while (!complete() && System.nanoTime() < deadline) Thread.sleep(10)
        assertTrue(complete(), "$reason: ${log.readText()}")
    }

    private fun signal(handle: ProcessHandle, signal: String) {
        val command = ProcessBuilder("/bin/kill", "-$signal", handle.pid().toString()).start()
        check(command.waitFor(5, TimeUnit.SECONDS) && command.exitValue() == 0)
    }

    private fun startEvidenceResume(store: WorkflowAttemptStore, job: String): WorkflowAttempt {
        val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, harnessCapabilityId = "evidence-only")
        val queued = store.create(job, store.available(job).snapshot.version, request).attempt
        val started = store.transition(job, queued.runId, queued.version, WorkflowTransition.Start).attempt
        val failed = store.transition(job, started.runId, started.version, WorkflowTransition.Finish(
            WorkflowRunState.FAILED, WorkflowTerminalReason.FAILED,
            evidenceModel = WorkflowEvidenceModel(job, started.runId, SHA, SHA, 1, SHA))).attempt
        val resume = request.copy(previousRunId = failed.runId, recovery = WorkflowAttemptRecovery(
            WorkflowRecoveryMode.RESUME, WorkflowResumeRestoration.PROJECT_EVIDENCE, SHA))
        val next = store.createIdempotent(job, store.available(job).snapshot.version, resume, KEY, failed.version).attempt
        return store.transition(job, next.runId, next.version, WorkflowTransition.Start).attempt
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

/** The real build launcher and stage publisher in a separately killable store owner. */
internal object ContinuationBuildCrashProbe {
    @JvmStatic fun main(args: Array<String>) {
        val root = Path.of(args[0])
        val jobs = JobStore(root)
        val job = jobs.get(args[1])
        WorkflowAttemptStore.open(root).use { store ->
            val run = (store.inspect(job.id) as WorkflowJobInspection.Available).snapshot.latestRun!!
            val reports = jobs.runReportsDirectory(job.id, run.runId)
            Files.createDirectories(reports.parent)
            publishEvidenceContinuation(DurableWebWorkflowContext(job, run, reports)) { output, owner ->
                val project = output.resolve("source-tree")
                Files.createDirectories(project.resolve("src"))
                project.resolve("src/main.c").writeText("int main(void) { return 0; }")
                project.resolve("Makefile").writeText("all:\n\t@exec 3>partial; echo $$$$ > writer.pid; " +
                    "while test ! -f release-writer; do sleep 0.02; done; echo released >&3; exec sleep 90\n")
                GeneratedCProjectBuilder.build(project, buildStage = owner)
                DurableWebWorkflowOutcome.Completed()
            }
        }
    }
}
