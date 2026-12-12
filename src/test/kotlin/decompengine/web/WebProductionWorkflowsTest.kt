package decompengine.web

import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentToolEvent
import decompengine.agent.AgentToolStatus
import decompengine.agent.AgentWorkflowProgress
import decompengine.agent.AgentWorkspaceRoot
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.jobs.*
import decompengine.project.sha256
import decompengine.project.ReconstructionOutputWorkspace
import decompengine.repair.DeclarativeRepairIndexProfile
import decompengine.repair.ModuleRevisionGraph
import decompengine.repair.open
import decompengine.repair.RepairPublicationOwner
import decompengine.repair.RepairPublicationCommitment
import decompengine.repair.RepairValidationObservedOutcome
import decompengine.repair.repairValidationPublishedTextArtifact
import decompengine.repair.RepairEvidence
import decompengine.repair.RepairHistoryReadStatus
import decompengine.repair.RepairIndexLayout
import decompengine.repair.RepairModuleEvidence
import decompengine.repair.RepairPublicationMode
import decompengine.repair.RepairRunStatus
import decompengine.repair.RepairValidationAssurance
import decompengine.repair.RepairValidationProof
import decompengine.repair.RevisionRepairMetadata
import decompengine.repair.readProjectRecordedRepairHistory
import decompengine.repair.repairCandidateSourceSha256
import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import decompengine.validation.ProcessInput
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.extension.ExtendWith
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Clock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.*

/** Inert engines only: no binary, Ghidra, sandbox or model agent runs in these controls. */
@ExtendWith(RecoveryMatrixEvidence::class)
class WebProductionWorkflowsTest {
    @Test
    fun `legacy report root enumeration uses the publication recovery budget`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("report-entry-budget.elf", elfFixture())
        val reports = store.reportsDirectory(job.id)
        repeat(600) { index -> reports.resolve("ordinary-$index.txt").writeText("retained report") }
        val engines = FakeEngines()

        service(store, listOf(ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList()))).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(
                maximumEntries = 512,
                maximumPublicationRecoveryEntries = 1_024,
            )) { false }
        }
    }

    @Test
    fun `startup publication inventory enforces its entry allowance across report roots`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val jobs = List(2) { index -> store.createFromUpload("aggregate-$index.elf", elfFixture()) }
        val orderedIds = store.jobIds().sorted()
        orderedIds.forEachIndexed { rootIndex, id ->
            val reports = store.reportsDirectory(id)
            repeat(250) { entry -> reports.resolve("retained-$rootIndex-$entry.txt").writeText("retained") }
        }
        // Put transaction evidence in the later root. Startup must stop during its bounded
        // enumeration, before considering the incomplete directory trustworthy or recoverable.
        val pendingRoot = store.reportsDirectory(orderedIds.last())
        val pendingEvidence = pendingRoot.resolve(ReconstructionOutputWorkspace.PUBLICATION)
        pendingEvidence.writeText("pending publication fixture")
        val expectedEvidence = pendingEvidence.readBytes()
        val visitedEntries = AtomicInteger()
        val startup = service(store, emptyList())
        try {
            val failure = assertFailsWith<decompengine.jobs.WorkflowStoreException> {
                startup.initializeExistingStorage(
                    WorkflowStartupRecoveryLimits(maximumPublicationRecoveryEntries = 400),
                    { false },
                    { visitedEntries.incrementAndGet() },
                )
            }
            assertEquals("STORE_LIMIT", failure.code)
            assertEquals(400, visitedEntries.get(), "the aggregate limit is charged before retaining the next name")
            assertContentEquals(expectedEvidence, pendingEvidence.readBytes(),
                "startup exhaustion must leave the unresolved transaction evidence intact")
        } finally { startup.close() }
    }

    @Test
    fun `startup treats retained input switch marker as recovery evidence`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("input-switch-recovery.elf", elfFixture())
        val reports = store.reportsDirectory(job.id)
        val marker = reports.resolve(ReconstructionOutputWorkspace.SWITCH)
        marker.writeText("incomplete switch transaction")
        val before = marker.readBytes()
        val startup = service(store, emptyList())
        try {
            assertFails {
                startup.initializeExistingStorage(
                    WorkflowStartupRecoveryLimits(),
                    { false },
                )
            }
            assertContentEquals(before, marker.readBytes(), "startup refusal must preserve unresolved switch evidence")
        } finally { startup.close() }
    }

    @Test
    fun `startup cancellation during publication enumeration preserves pending evidence`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("cancel-inventory.elf", elfFixture())
        val reports = store.reportsDirectory(job.id)
        repeat(2_000) { entry -> reports.resolve("retained-$entry.txt").writeText("retained") }
        val pendingEvidence = reports.resolve(ReconstructionOutputWorkspace.PUBLICATION)
        pendingEvidence.writeText("pending publication fixture")
        val expectedEvidence = pendingEvidence.readBytes()
        val visitedEntries = AtomicInteger()
        val cancelled = AtomicBoolean()
        val startup = service(store, emptyList())
        try {
            val failure = assertFailsWith<decompengine.jobs.WorkflowStoreException> {
                startup.initializeExistingStorage(
                    WorkflowStartupRecoveryLimits(maximumPublicationRecoveryEntries = 10_000),
                    { cancelled.get() },
                    { if (visitedEntries.incrementAndGet() == 32) cancelled.set(true) },
                )
            }
            assertEquals("RECOVERY_CANCELLED", failure.code)
            assertEquals(32, visitedEntries.get(), "cancellation must stop enumeration before the complete listing is retained")
            assertContentEquals(expectedEvidence, pendingEvidence.readBytes(),
                "cancelled inventory must preserve unresolved publication evidence")
        } finally { startup.close() }
    }

    @Test
    fun `repair publication binds identical projects to the live dispatch and refuses a copied graph`() = withRoot { root ->
        val source = root.resolve("template")
        writeSourceTree(source, "identical")
        val jobStore = JobStore(root.resolve("jobs"))
        val job = jobStore.createFromUpload("same.elf", elfFixture())
        val engines = FakeEngines()
        val adapter = RepairWorkflowAdapter(engines, FAST, "agent-acp")
        fun run(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome.Completed =
            assertIs<DurableWebWorkflowOutcome.Completed>(adapter.execute(context))
        fun contextFor(runId: String, nonce: String): DurableWebWorkflowContext {
            val reports = root.resolve(runId)
            val initial = context(root, reports, WebWorkflowDefaults.REPAIR)
            return initial.copy(job = job, inputSourceTree = source, attempt = initial.attempt.copy(jobId = job.id,
                workflow = WorkflowKind.REPAIR, runId = runId, repairPublicationNonce = nonce))
        }
        val first = contextFor("run_first", "publication_first")
        val second = contextFor("run_second", "publication_second")
        engines.ownedRepair = ::commitFixtureObservation
        val a = assertNotNull(run(first).binding)
        val b = assertNotNull(run(second).binding)
        assertEquals(a.sourceSha256, b.sourceSha256)
        assertEquals(a.graphRunId, b.graphRunId)
        assertEquals(a.receiptSha256, b.receiptSha256)
        assertNotEquals(a.invocationId, b.invocationId)
        assertNotEquals(a.graphSha256, b.graphSha256)

        val copied = root.resolve("copied")
        copyWebSourceTree(first.reportsDirectory.resolve("source-tree"), copied)
        ModuleRevisionGraph.open(copied, PROFILE).use { graph ->
            assertNull(graph.capturePublication(a.graphRunId))
        }
        val stale = assertNotNull(engines.lastPublication)
        engines.ownedRepair = { _, _ -> stale }
        val third = contextFor("run_third", "publication_third")
        assertNull(assertIs<DurableWebWorkflowOutcome.Failed>(adapter.execute(third)).candidate)
        assertFalse(third.reportsDirectory.resolve("source-tree").exists())
    }

    @Test
    fun `repair publication survives service restart without publishing acceptance or executing again`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("pipeline.elf", elfFixture())
        val engines = FakeEngines().also { it.ownedRepair = ::commitFixtureObservation }
        val binding = service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "binding_reconstruct_01").attempt
            val repair = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId,
                    "agent-acp"), "binding_repair_start_01").attempt
            assertEquals(WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED, repair.recoveryDisposition)
            val result = assertNotNull(repair.repairBinding)
            val graph = readProjectRecordedRepairHistory(store.runReportsDirectory(job.id, repair.runId).resolve("source-tree"))
            assertEquals(assertNotNull(graph.snapshot).graphSha256, result.graphSha256)
            result
        }
        val metadata = root.resolve(job.id).resolve("workflow-state.json")
        val before = metadata.readBytes()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val stored = assertNotNull(service.presentation(job.id).snapshot).attempts.last()
            assertEquals(binding, stored.repairBinding)
            assertNull(stored.acceptedRevision)
            assertNull(service.startupReconciliation(), "production has no registered acceptance publisher")
        }
        assertContentEquals(before, metadata.readBytes())
        assertEquals(2, engines.calls.get())
    }

    @Test
    fun `prepared owner binding survives a lost repair publication acknowledgement`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("binding-crash.elf", elfFixture())
        val faultArmed = AtomicBoolean(false)
        val publicationWrites = AtomicInteger()
        val engines = FakeEngines().also {
            it.ownedRepair = { project, owner ->
                commitFixtureObservation(project, owner).also { faultArmed.set(true) }
            }
        }
        val factory: (Path) -> WorkflowAttemptStore = { storage ->
            WorkflowAttemptStore.open(storage, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (faultArmed.get() && point == WorkflowStoreFaultPoint.BEFORE_RENAME &&
                    publicationWrites.incrementAndGet() == 2 && faultArmed.compareAndSet(true, false)) {
                    throw java.io.IOException("lost terminal acknowledgement")
                }
            })
        }
        val runId = service(store, adapters(engines), storeFaultInjector = factory).use { service ->
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "bound_crash_reconstruct").attempt
            val repair = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId,
                    "agent-acp"), "bound_crash_repair").attempt
            assertTrue(store.runReportsDirectory(job.id, repair.runId).resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
            repair.runId
        }
        val prepared = WorkflowAttemptStore.open(store.storageRoot).use { owner ->
            val attempt = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.attempts.last()
            assertNotNull(attempt.repairPublicationReceipt)
        }
        assertNotNull(prepared.binding)
        service(store, adapters(engines)).use { reopened ->
            reopened.initializeExistingStorage()
            val recovered = reopened.getAttempt(job.id, runId)
            assertEquals(WorkflowRunState.COMPLETED, recovered.state)
            assertEquals(prepared.binding, recovered.repairBinding)
            assertEquals(prepared.usage, recovered.usage)
            assertNull(recovered.repairPublicationReceipt)
            assertNull(recovered.acceptedRevision)
            assertFalse(store.runReportsDirectory(job.id, runId).resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
        }
        assertEquals(2, engines.calls.get())
    }

    @Test
    fun `publication requested after the service stop signal is rejected before its decision`() = withRoot { root ->
        for (workflow in listOf(WorkflowKind.RECONSTRUCT, WorkflowKind.REPAIR)) {
            val store = JobStore(root.resolve("stop-first-${workflow.wireName}"))
            val job = store.createFromUpload("stop-first.elf", elfFixture())
            val enteredStage = CountDownLatch(1)
            val releaseStage = CountDownLatch(1)
            val hold = AtomicBoolean(false)
            fun holdStage() { if (hold.get()) { enteredStage.countDown(); check(releaseStage.await(10, TimeUnit.SECONDS)) } }
            val engines = FakeEngines().apply {
                reconstructBody = { reports, _, _ -> holdStage(); writeSourceTree(reports.resolve("source-tree"), "base") }
                repairBody = { project -> holdStage(); acceptRepairGraph(project) }
            }
            // One output sample at the start only: a metering walk that races the refused stage's removal counts
            // as an exhausted limit and would interrupt the pre-decision abort this control observes.
            val unsampled = BoundedWorkflowExecutor(pollMillis = 10, outputPollMillis = 10_000)
            val registered = listOf<DurableWebWorkflowAdapter>(
                ReconstructWorkflowAdapter(engines, unsampled, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList()),
                RepairWorkflowAdapter(engines, unsampled, "agent-acp"),
            )
            val worker = Executors.newSingleThreadExecutor()
            // The selected input (repair only) is produced inline; only the held attempt runs on the worker.
            val service = service(store, registered, Executor { command -> if (hold.get()) worker.execute(command) else command.run() })
            val runId = try {
                service.initializeExistingStorage()
                fun start(request: NewWorkflowAttempt, key: String) =
                    service.requestDurableStart(job.id, version(service, job.id), request, key).attempt
                val reconstruct = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY)
                val started = if (workflow == WorkflowKind.RECONSTRUCT) {
                    hold.set(true)
                    start(reconstruct, "stop_first_reconstruct")
                } else {
                    val selected = assertNotNull(start(reconstruct, "stop_first_input_tree").candidate)
                    hold.set(true)
                    start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, selected.revisionId, "agent-acp"),
                        "stop_first_repair_run")
                }
                assertTrue(enteredStage.await(15, TimeUnit.SECONDS), "$workflow did not reach its staged build")
                // Shutdown publishes this signal before it interrupts ordinary workers: the worker's own
                // interrupt flag and execution meter are still clean when it asks to publish.
                service.signalShutdown()
                releaseStage.countDown()
                worker.shutdown()
                assertTrue(worker.awaitTermination(20, TimeUnit.SECONDS), "$workflow did not return after the stop signal")
                started.runId
            } finally {
                releaseStage.countDown()
                worker.shutdownNow()
                worker.awaitTermination(5, TimeUnit.SECONDS)
                runCatching { service.close() }
            }
            val reports = store.runReportsDirectory(job.id, runId)
            assertFalse(reports.resolve("source-tree").exists(), "$workflow published output after the stop signal")
            assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(), "$workflow left a publication journal")
            service(store, adapters(engines)).use { reopened ->
                reopened.initializeExistingStorage()
                val stopped = reopened.getAttempt(job.id, runId)
                assertEquals(WorkflowRunState.INTERRUPTED, stopped.state, "$workflow completed after shutdown had already won")
                assertEquals(WorkflowTerminalReason.PROCESS_INTERRUPTED, stopped.terminalReason)
                assertNull(stopped.candidate)
            }
        }
    }

    @Test
    fun `publication admitted before the service stop signal keeps its committed outcome`() = withRoot { root ->
        for (workflow in listOf(WorkflowKind.RECONSTRUCT, WorkflowKind.REPAIR)) {
            val store = JobStore(root.resolve("admit-first-${workflow.wireName}"))
            val job = store.createFromUpload("admit-first.elf", elfFixture())
            val admitted = CountDownLatch(1)
            val releaseDecision = CountDownLatch(1)
            val hold = AtomicBoolean(false)
            val engines = FakeEngines()
            // Hold each worker between its granted permit and the output decision that follows it.
            val held = adapters(engines).map { adapter ->
                object : DurableWebWorkflowAdapter by adapter {
                    override fun execute(context: DurableWebWorkflowContext) = adapter.execute(context.copy(admitPublication = {
                        checkNotNull(context.admitPublication) { "the service must supply the final publication permit" }.invoke()
                        if (hold.get()) { admitted.countDown(); check(releaseDecision.await(10, TimeUnit.SECONDS)) }
                    }))
                }
            }
            val worker = Executors.newSingleThreadExecutor()
            // The selected input (repair only) is produced inline; only the held attempt runs on the worker.
            val service = service(store, held, Executor { command -> if (hold.get()) worker.execute(command) else command.run() })
            val runId = try {
                service.initializeExistingStorage()
                fun start(request: NewWorkflowAttempt, key: String) =
                    service.requestDurableStart(job.id, version(service, job.id), request, key).attempt
                val reconstruct = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY)
                val started = if (workflow == WorkflowKind.RECONSTRUCT) {
                    hold.set(true)
                    start(reconstruct, "admit_first_reconstruct")
                } else {
                    val selected = assertNotNull(start(reconstruct, "admit_first_input_tree").candidate)
                    hold.set(true)
                    start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, selected.revisionId, "agent-acp"),
                        "admit_first_repair_run")
                }
                assertTrue(admitted.await(15, TimeUnit.SECONDS), "$workflow did not request its publication permit")
                service.signalShutdown()
                releaseDecision.countDown()
                worker.shutdown()
                assertTrue(worker.awaitTermination(20, TimeUnit.SECONDS), "$workflow did not finish its admitted decision")
                started.runId
            } finally {
                releaseDecision.countDown()
                worker.shutdownNow()
                worker.awaitTermination(5, TimeUnit.SECONDS)
                runCatching { service.close() }
            }
            val reports = store.runReportsDirectory(job.id, runId)
            assertTrue(reports.resolve("source-tree/reports/build_contract.json").exists(), "$workflow lost its admitted publication")
            assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(),
                "$workflow must acknowledge its admitted decision before shutdown releases storage")
            service(store, adapters(engines)).use { reopened ->
                reopened.initializeExistingStorage()
                val kept = reopened.getAttempt(job.id, runId)
                assertEquals(WorkflowRunState.COMPLETED, kept.state, "$workflow lost a decision admitted before the stop signal")
                assertEquals(WorkflowTerminalReason.COMPLETED, kept.terminalReason)
                assertNotNull(kept.candidate)
            }
        }
    }

    @Test
    fun `lost repair acknowledgement recovers its exact graph run when run timestamps overlap the attempt`() = withRoot { root ->
        data class Case(val label: String, val bound: Boolean, val copiedPredecessor: Boolean, val attemptClockSkew: java.time.Duration)
        val cases = listOf(
            // The attempt's clock reads earlier than the graph's: the copied predecessor run and the
            // dispatched run both start inside the attempt's window.
            Case("unbound-predecessor-in-window", bound = false, copiedPredecessor = true, java.time.Duration.ofHours(-1)),
            // The graph's clock stepped backward: the dispatched run starts before its own attempt.
            Case("unbound-run-before-attempt", bound = false, copiedPredecessor = false, java.time.Duration.ofHours(1)),
            Case("bound-run-before-attempt", bound = true, copiedPredecessor = false, java.time.Duration.ofHours(1)),
        )
        for (case in cases) {
            val store = JobStore(root.resolve(case.label))
            val job = store.createFromUpload("overlap.elf", elfFixture())
            val faultArmed = AtomicBoolean(false)
            val publicationWrites = AtomicInteger()
            val engines = FakeEngines().apply {
                reconstructBody = { reports, _, _ ->
                    val tree = reports.resolve("source-tree")
                    writeSourceTree(tree, "base")
                    if (case.copiedPredecessor) acceptRepairBaseline(tree)
                }
                if (case.bound) ownedRepair = { project, owner -> commitFixtureObservation(project, owner).also { faultArmed.set(true) } }
                else repairBody = { project -> acceptRepairGraph(project); faultArmed.set(true) }
            }
            val attemptClock = Clock.offset(Clock.systemUTC(), case.attemptClockSkew)
            fun storeFactory(loseAcknowledgement: Boolean): (Path) -> WorkflowAttemptStore = { storage ->
                WorkflowAttemptStore.open(storage, attemptClock, WorkflowStoreFaultInjector { point ->
                    if (loseAcknowledgement && faultArmed.get() && point == WorkflowStoreFaultPoint.BEFORE_RENAME &&
                        publicationWrites.incrementAndGet() == 2 && faultArmed.compareAndSet(true, false)) {
                        throw java.io.IOException("lost terminal acknowledgement")
                    }
                })
            }
            val runId = service(store, adapters(engines, acceptTestOnly = !case.bound), storeFaultInjector = storeFactory(true)).use { service ->
                service.initializeExistingStorage()
                val input = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                        harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "overlap_reconstruct_01").attempt
                val repair = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId,
                        "agent-acp"), "overlap_repair_start_1").attempt
                assertTrue(store.runReportsDirectory(job.id, repair.runId).resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(),
                    "${case.label}: the lost acknowledgement must retain the decided repair journal")
                repair.runId
            }
            val project = store.runReportsDirectory(job.id, runId).resolve("source-tree")
            val graph = assertNotNull(readProjectRecordedRepairHistory(project).snapshot)
            val attemptStarted = WorkflowAttemptStore.open(store.storageRoot).use { owner ->
                (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.attempts.single { it.runId == runId }
            }
            val prepared = assertNotNull(attemptStarted.repairPublicationReceipt)
            val started = assertNotNull(attemptStarted.startedAt).toEpochMilli()
            assertNotEquals(1, graph.runs.count { it.startedEpochMillis >= started },
                "${case.label}: the fixture must make a start-time window ambiguous or empty")

            service(store, adapters(engines, acceptTestOnly = !case.bound), storeFaultInjector = storeFactory(false)).use { reopened ->
                reopened.initializeExistingStorage()
                val recovered = reopened.getAttempt(job.id, runId)
                assertEquals(WorkflowRunState.COMPLETED, recovered.state, case.label)
                assertEquals(prepared.candidate, recovered.candidate, case.label)
                assertEquals(prepared.usage, recovered.usage, case.label)
                assertEquals(prepared.binding, recovered.repairBinding, case.label)
                assertEquals(case.bound, recovered.repairBinding != null, case.label)
                assertNull(recovered.repairPublicationReceipt, case.label)
                assertFalse(store.runReportsDirectory(job.id, runId).resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(), case.label)
            }
            assertEquals(2, engines.calls.get(), "${case.label}: restart executed an engine")
        }
    }

    @Test
    fun `recovered repair attempt records the exact dispatched graph run and its acceptance ignores start times`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("exact-run.elf", elfFixture())
        val engines = FakeEngines().apply {
            // The selected input already carries an accepted predecessor run in its repair graph.
            reconstructBody = { reports, _, _ ->
                val tree = reports.resolve("source-tree"); writeSourceTree(tree, "base"); acceptRepairBaseline(tree)
            }
        }
        // The attempt store's clock runs ahead, so the dispatched run starts before its own attempt.
        val ahead = Clock.offset(Clock.systemUTC(), java.time.Duration.ofHours(1))
        service(store, adapters(engines, acceptTestOnly = true), storeFaultInjector = { WorkflowAttemptStore.open(it, ahead) }).use { service ->
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "exact_run_reconstruct").attempt
            val repaired = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId, "agent-acp"),
                "exact_run_repair_01").attempt
            assertEquals(WorkflowRunState.COMPLETED, repaired.state)
            assertEquals("run_00000002", repaired.repairGraphRunId, "the copied predecessor run must not be selected")
            val project = store.runReportsDirectory(job.id, repaired.runId).resolve("source-tree")
            assertEquals(acceptedHeadCandidate(project), repaired.candidate)
            assertNotNull(repaired.acceptedRevision, "acceptance binds the recorded run, not a start-time window")
        }
    }

    @Test
    fun `repair publication refuses a recorded graph whose dispatched run is unnamed or not the outcome`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val workflowContext = context(root, root.resolve("unused").createDirectories(),
            WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "selected") }
        fun refused(label: String, graphRunId: String?) {
            val reports = root.resolve(label).createDirectories()
            val engines = object : WebWorkflowEngines by FakeEngines() {
                override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
                    owner: RepairPublicationOwner?): WebRepairResult {
                    acceptRepairGraph(project)
                    return WebRepairResult(RepairRunStatus.FULLY_ACCEPTED, null, true, graphRunId)
                }
            }
            // One output sample at the start only: a metering walk that races the refused stage's removal counts
            // as an exhausted limit and would interrupt the abort this control observes.
            val unsampled = BoundedWorkflowExecutor(pollMillis = 10, outputPollMillis = 10_000)
            val result = RepairWorkflowAdapter(engines, unsampled, "agent-acp").execute(workflowContext.copy(reportsDirectory = reports,
                inputSourceTree = input))
            assertNull(assertIs<DurableWebWorkflowOutcome.Failed>(result, label).candidate)
            assertFalse(reports.resolve("source-tree").exists(), "$label: an unidentified graph run must be refused before the decision")
        }
        refused("unnamed-run", null)
        refused("absent-run", "run_00000009")
    }

    @Test
    fun `restart repair graph capture is charged and cancellable and keeps the decided journal`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("capture-cancel.elf", elfFixture())
        val faultArmed = AtomicBoolean(false)
        val publicationWrites = AtomicInteger()
        val engines = FakeEngines().apply { repairBody = { project -> acceptRepairGraph(project); faultArmed.set(true) } }
        val runId = service(store, adapters(engines), storeFaultInjector = { storage ->
            WorkflowAttemptStore.open(storage, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (faultArmed.get() && point == WorkflowStoreFaultPoint.BEFORE_RENAME &&
                    publicationWrites.incrementAndGet() == 2 && faultArmed.compareAndSet(true, false)) {
                    throw java.io.IOException("lost terminal acknowledgement")
                }
            })
        }).use { service ->
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "capture_cancel_input").attempt
            service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId, "agent-acp"),
                "capture_cancel_repair").attempt.runId
        }
        val journal = store.runReportsDirectory(job.id, runId).resolve(ReconstructionOutputWorkspace.PUBLICATION)
        assertTrue(journal.exists())
        // No acceptance publisher is registered, so the only graph capture at startup is the acknowledgement's.
        var cancelledInsideCapture = false
        service(store, adapters(engines)).use { reopened ->
            val failure = assertFailsWith<WorkflowStoreException> {
                reopened.initializeExistingStorage(WorkflowStartupRecoveryLimits()) {
                    if (!cancelledInsideCapture) cancelledInsideCapture = Thread.currentThread().stackTrace.any {
                        it.className.startsWith("decompengine.repair.") && it.className.contains("History")
                    }
                    cancelledInsideCapture
                }
            }
            assertEquals("RECOVERY_CANCELLED", failure.code)
        }
        assertTrue(cancelledInsideCapture, "startup cancellation must be consulted while the repair graph is captured")
        assertTrue(journal.exists(), "a cancelled acknowledgement must keep its decided journal")
        // The capture is also charged: an allowance that covers every metadata read but not the graph refuses.
        val metadata = Files.size(root.resolve("${job.id}/job.json")) + Files.size(root.resolve("${job.id}/workflow-state.json"))
        service(store, adapters(engines)).use { reopened ->
            val failure = assertFailsWith<WorkflowStoreException> {
                reopened.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = 2 * metadata + 512)) { false }
            }
            assertEquals("STORE_LIMIT", failure.code)
        }
        assertTrue(journal.exists(), "an exhausted acknowledgement must keep its decided journal")
        service(store, adapters(engines)).use { reopened ->
            reopened.initializeExistingStorage()
            assertEquals(WorkflowRunState.COMPLETED, reopened.getAttempt(job.id, runId).state)
            assertFalse(journal.exists())
        }
    }

    @Test
    fun `clean library startup stays within a metadata budget that admits each record once`() = withRoot { root ->
        val store = JobStore(root)
        val engines = FakeEngines()
        val jobs = List(6) { store.createFromUpload("clean-$it.elf", elfFixture()) }
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            jobs.forEachIndexed { index, job ->
                val completed = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                        harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "clean_library_start_$index").attempt
                assertEquals(WorkflowRunState.COMPLETED, completed.state)
            }
        }
        val metadata = jobs.sumOf { Files.size(root.resolve("${it.id}/job.json")) + Files.size(root.resolve("${it.id}/workflow-state.json")) }
        val smallestRecord = jobs.minOf { Files.size(root.resolve("${it.id}/job.json")) }
        // Near the budget: the admitted scan fits with less than one further job record to spare, so any
        // second read of a clean job's metadata would exhaust the allowance.
        val allowance = metadata + smallestRecord / 2
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            val reconciliation = assertNotNull(service.startupReconciliation())
            assertEquals(jobs.size, reconciliation.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
            assertEquals(jobs.size, reconciliation.dispositions.values.sum())
            assertEquals(0, reconciliation.publishedAcceptances)
            jobs.forEach { assertEquals(WorkflowRunState.COMPLETED, service.presentation(it.id).snapshot!!.latestRun!!.state) }
        }
        assertEquals(jobs.size, engines.calls.get(), "restart executed an engine")
    }

    @Test
    fun `artifact presence during an output publication is contention instead of absence`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("presence.elf", elfFixture())
        service(store, adapters(FakeEngines())).use { service ->
            service.initializeExistingStorage()
            val attempt = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "presence_reconstruct_1").attempt
            val artifacts = WebJobArtifactStore(service)
            val contract = "source-tree/reports/build_contract.json"
            assertTrue(artifacts.present(job.id, attempt.runId, contract))
            assertFalse(artifacts.present(job.id, attempt.runId, "source-tree/reports/absent.json"))
            // A publisher owns the attempt's output. Between its backup and install renames a replaced member
            // has no name, so only the read lease can tell that window from a missing artifact.
            ReconstructionOutputWorkspace.open(store.runReportsDirectory(job.id, attempt.runId), store.get(job.id).binaryPath).use {
                assertFailsWith<WebArtifactPublicationBusy> { artifacts.present(job.id, attempt.runId, contract) }
                assertFailsWith<WebArtifactPublicationBusy> { artifacts.present(job.id, attempt.runId, "source-tree/reports/absent.json") }
                // Members no publication replaces stay answerable while the publisher holds the output.
                assertFalse(artifacts.present(job.id, attempt.runId, "exploration.json"))
            }
            assertTrue(artifacts.present(job.id, attempt.runId, contract))
        }
    }

    @Test
    fun `restart accepts bound repair records written before the run identity had its own field`() = withRoot { root ->
        // 40ea77280 named the dispatched run only inside the binding. Two retained shapes must still open:
        // a prepared receipt whose acknowledgement was lost, and an acknowledged attempt whose journal remains.
        for ((label, lostAt) in listOf("prepared-receipt" to WorkflowStoreFaultPoint.BEFORE_RENAME,
            "acknowledged-attempt" to WorkflowStoreFaultPoint.AFTER_RENAME)) {
            val store = JobStore(root.resolve(label))
            val job = store.createFromUpload("prior-format.elf", elfFixture())
            val faultArmed = AtomicBoolean(false)
            val publicationWrites = AtomicInteger()
            val engines = FakeEngines().also {
                it.ownedRepair = { project, owner -> commitFixtureObservation(project, owner).also { faultArmed.set(true) } }
            }
            val runId = service(store, adapters(engines), storeFaultInjector = { storage ->
                WorkflowAttemptStore.open(storage, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                    if (faultArmed.get() && point == lostAt && publicationWrites.incrementAndGet() == 2 &&
                        faultArmed.compareAndSet(true, false)) throw java.io.IOException("interrupted terminal acknowledgement")
                })
            }).use { service ->
                service.initializeExistingStorage()
                val input = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                        harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "prior_format_input_1").attempt
                service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId, "agent-acp"),
                    "prior_format_repair_1").attempt.runId
            }
            val journal = store.runReportsDirectory(job.id, runId).resolve(ReconstructionOutputWorkspace.PUBLICATION)
            assertTrue(journal.exists(), "$label: the interrupted acknowledgement must retain the decided journal")

            // Rewrite the record into the prior format: no run identity outside the binding.
            val state = store.storageRoot.resolve(job.id).resolve("workflow-state.json")
            val document = kotlinx.serialization.json.Json.parseToJsonElement(state.readText()).jsonObject
            var binding: JsonObject? = null
            val priorAttempts = document.getValue("attempts").jsonArray.map { element ->
                val attempt = element.jsonObject
                if (attempt.getValue("runId").jsonPrimitive.content != runId) attempt else {
                    val receipt = attempt["repairPublicationReceipt"]?.jsonObject
                    if (label == "prepared-receipt") {
                        assertEquals("running", attempt.getValue("state").jsonPrimitive.content, label)
                        binding = assertNotNull(assertNotNull(receipt, label)["binding"], label).jsonObject
                        assertNotNull(receipt["graphRunId"], "$label: the fixture must start from the current format")
                    } else {
                        assertEquals("completed", attempt.getValue("state").jsonPrimitive.content, label)
                        assertNull(receipt, label)
                        binding = assertNotNull(attempt["repairBinding"], label).jsonObject
                        assertNotNull(attempt["repairGraphRunId"], "$label: the fixture must start from the current format")
                    }
                    JsonObject((attempt - "repairGraphRunId") + (receipt?.let {
                        mapOf("repairPublicationReceipt" to JsonObject(it - "graphRunId"))
                    } ?: emptyMap()))
                }
            }
            state.writeText(JsonObject(document + ("attempts" to kotlinx.serialization.json.JsonArray(priorAttempts))).toString())
            assertTrue(state.readText().contains("\"graphRunId\""), "$label: the binding still names its run")
            assertFalse(state.readText().contains("repairGraphRunId"), label)

            service(store, adapters(engines)).use { reopened ->
                reopened.initializeExistingStorage()
                val recovered = reopened.getAttempt(job.id, runId)
                assertEquals(WorkflowRunState.COMPLETED, recovered.state, label)
                assertEquals(assertNotNull(binding).getValue("graphRunId").jsonPrimitive.content,
                    assertNotNull(recovered.repairBinding, label).graphRunId, label)
                assertNull(recovered.repairPublicationReceipt, label)
                assertFalse(journal.exists(), "$label: the journal is removed once its outcome is durable")
            }
            assertEquals(2, engines.calls.get(), "$label: restart executed an engine")
        }
    }

    @Test
    fun `clean library startup still refuses a job record bound to another location`() = withRoot { root ->
        val store = JobStore(root)
        val engines = FakeEngines()
        val jobs = List(3) { store.createFromUpload("validated-$it.elf", elfFixture()) }
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            jobs.forEachIndexed { index, job ->
                assertEquals(WorkflowRunState.COMPLETED, service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                        harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "validated_library_$index").attempt.state)
            }
        }
        // A clean root (no transaction residue) whose record names a binary outside its own job directory.
        val moved = jobs[1]
        val record = root.resolve("${moved.id}/job.json")
        val payload = kotlinx.serialization.json.Json.parseToJsonElement(record.readText()).jsonObject
        record.writeText(JsonObject(payload + ("binary_path" to
            kotlinx.serialization.json.JsonPrimitive(root.resolve("elsewhere/input.elf").toString()))).toString())
        val metadata = jobs.sumOf { Files.size(root.resolve("${it.id}/job.json")) + Files.size(root.resolve("${it.id}/workflow-state.json")) }
        val smallestRecord = jobs.minOf { Files.size(root.resolve("${it.id}/job.json")) }
        // Seeding is optional work and must not be what validates a record. The allowance admits each record
        // once, so the refusal comes from the bytes the mandatory scan already captured.
        val seedProperty = "decomp.web.dashboardSeedDisabled"
        val previous = System.getProperty(seedProperty)
        System.setProperty(seedProperty, "true")
        try {
            service(store, adapters(engines)).use { service ->
                val failure = assertFailsWith<WebJobServiceException> {
                    service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = metadata + smallestRecord / 2)) { false }
                }
                assertEquals("JOB_STORAGE_UNAVAILABLE", failure.code)
            }
        } finally {
            if (previous == null) System.clearProperty(seedProperty) else System.setProperty(seedProperty, previous)
        }
        assertEquals(jobs.size, engines.calls.get(), "restart executed an engine")
    }

    @Test
    fun `restart charges a committed build contract to the startup budget and keeps the decided journal`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("contract-budget.elf", elfFixture())
        val faultArmed = AtomicBoolean(false)
        val publicationWrites = AtomicInteger()
        val contractPadding = 256 * 1024
        val engines = FakeEngines().apply {
            // A graphless tree: its candidate is the build contract, here far larger than the job's metadata.
            reconstructBody = { reports, _, _ ->
                val tree = reports.resolve("source-tree")
                writeSourceTree(tree, "base")
                tree.resolve("reports/build_contract.json").writeText(
                    """{"schemaVersion":3,"sourceRevisionSha256":"${sha256("base".toByteArray())}"${" ".repeat(contractPadding)}}""")
            }
            repairBody = { project -> project.resolve("code.c").writeText("repaired without a graph"); faultArmed.set(true) }
        }
        val runId = service(store, adapters(engines), storeFaultInjector = { storage ->
            WorkflowAttemptStore.open(storage, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (faultArmed.get() && point == WorkflowStoreFaultPoint.BEFORE_RENAME &&
                    publicationWrites.incrementAndGet() == 2 && faultArmed.compareAndSet(true, false)) {
                    throw java.io.IOException("lost terminal acknowledgement")
                }
            })
        }).use { service ->
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "contract_budget_input").attempt
            service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId, "agent-acp"),
                "contract_budget_repair").attempt.runId
        }
        val reports = store.runReportsDirectory(job.id, runId)
        val journal = reports.resolve(ReconstructionOutputWorkspace.PUBLICATION)
        assertTrue(journal.exists(), "the lost acknowledgement must retain the decided journal")
        val contract = Files.size(reports.resolve("source-tree/reports/build_contract.json"))
        val metadata = Files.size(root.resolve("${job.id}/job.json")) + Files.size(root.resolve("${job.id}/workflow-state.json"))
        assertTrue(contract > 4 * metadata + contractPadding / 2, "the contract must dominate every metadata reread")
        // Enough for every metadata read of this restart, but not for the committed contract.
        val allowance = 4 * metadata + contractPadding / 2
        service(store, adapters(engines)).use { reopened ->
            val failure = assertFailsWith<WorkflowStoreException> {
                reopened.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            }
            assertEquals("STORE_LIMIT", failure.code)
        }
        assertTrue(journal.exists(), "an uncharged contract read must not let recovery finish past its budget")
        WorkflowAttemptStore.open(store.storageRoot).use { owner ->
            val retained = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.attempts.single { it.runId == runId }
            assertNotEquals(WorkflowRunState.COMPLETED, retained.state)
            assertNotNull(retained.repairPublicationReceipt, "the receipt stays with its unacknowledged journal")
        }
        // Cancellation is consulted inside the contract read as well.
        var cancelledInsideContract = false
        service(store, adapters(engines)).use { reopened ->
            val failure = assertFailsWith<WorkflowStoreException> {
                reopened.initializeExistingStorage(WorkflowStartupRecoveryLimits()) {
                    if (!cancelledInsideContract) cancelledInsideContract = Thread.currentThread().stackTrace.any {
                        it.methodName.contains("reconstructionCandidate")
                    }
                    cancelledInsideContract
                }
            }
            assertEquals("RECOVERY_CANCELLED", failure.code)
        }
        assertTrue(cancelledInsideContract, "startup cancellation must be consulted while the contract is read")
        assertTrue(journal.exists())
        service(store, adapters(engines)).use { reopened ->
            reopened.initializeExistingStorage()
            val recovered = reopened.getAttempt(job.id, runId)
            assertEquals(WorkflowRunState.COMPLETED, recovered.state)
            assertEquals(baseCandidate(), recovered.candidate)
            assertFalse(journal.exists())
        }
    }

    @Test
    fun `a malformed repair graph never falls back to its readable build contract`() = withRoot { root ->
        val graphless = root.resolve("graphless").also { writeSourceTree(it, "contract") }
        val contractDigest = sha256("contract".toByteArray())
        // Explicitly graphless: no recorded history at all, and no run named.
        assertEquals(RepairHistoryReadStatus.NOT_RECORDED, readProjectRecordedRepairHistory(graphless).status)
        assertEquals(WorkflowCandidate(webSourceRevisionId(contractDigest), contractDigest),
            assertNotNull(captureRepairPublication(graphless, null, null, allowTestOnly = true)).candidate)
        assertNull(captureRepairPublication(graphless, "run_00000001", null, allowTestOnly = true),
            "a named run cannot be verified without its graph")

        // The same readable contract beside a graph that cannot be read as recorded history.
        val malformed = root.resolve("malformed").also { writeSourceTree(it, "contract"); acceptRepairGraph(it) }
        val revisions = malformed.resolve("reports/repair-revisions")
        Files.list(revisions).use { entries -> entries.filter { Files.isRegularFile(it) }.forEach { it.writeText("{ not a repair graph") } }
        assertEquals(RepairHistoryReadStatus.UNAVAILABLE, readProjectRecordedRepairHistory(malformed).status)
        assertNotNull(reconstructionCandidate(malformed), "the fixture's contract itself stays readable")
        assertNull(captureRepairPublication(malformed, null, null, allowTestOnly = true),
            "an unverifiable graph is not the absence of a graph")

        // Through the adapter the publication is refused before its decision.
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports, WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "selected") }
        val engines = object : WebWorkflowEngines by FakeEngines() {
            override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
                owner: RepairPublicationOwner?): WebRepairResult {
                acceptRepairGraph(project)
                Files.list(project.resolve("reports/repair-revisions")).use { entries ->
                    entries.filter { Files.isRegularFile(it) }.forEach { it.writeText("{ not a repair graph") }
                }
                return WebRepairResult(RepairRunStatus.FULLY_ACCEPTED, null, true, null)
            }
        }
        val unsampled = BoundedWorkflowExecutor(pollMillis = 10, outputPollMillis = 10_000)
        val result = RepairWorkflowAdapter(engines, unsampled, "agent-acp").execute(workflowContext.copy(inputSourceTree = input))
        assertNull(assertIs<DurableWebWorkflowOutcome.Failed>(result).candidate)
        assertFalse(reports.resolve("source-tree").exists(), "a malformed graph must be refused before the decision")
    }

    /** Inert owner-side graph metadata. The receipt is deliberately opaque to a binding producer. */
    private fun commitFixtureObservation(project: Path, owner: RepairPublicationOwner): RepairPublicationCommitment =
        ModuleRevisionGraph.open(project, PROFILE).use { graph ->
            graph.enableRunContract()
            graph.retainRegressionInputs(INPUTS)
            val run = graph.beginRun(1, 60_000, owner)
            val binary = sha256("original".toByteArray())
            graph.bindOriginalBinary(binary)
            graph.bindExpectedObservations(sha256("expected".toByteArray()))
            val invocation = graph.validationInvocation(null)
            val receipt = "{}"
            val path = project.resolve("reports/fixture.validation.json")
            path.writeText(receipt)
            val artifact = repairValidationPublishedTextArtifact(path, receipt)
            val proof = RepairValidationProof(invocation.sourceRevisionSha256, invocation.profileSha256,
                invocation.indexSha256, invocation.regressionCorpusSha256, binary, sha256("rebuilt".toByteArray()),
                sha256("runtime".toByteArray()), artifact.sha256, true, RepairValidationAssurance.STRICT_CONTAINED)
            graph.recordValidationObservation(invocation, proof, RepairValidationObservedOutcome.BEHAVIOR_CHECKED, artifact, null)
            assertNull(graph.capturePublication(run.id))
            graph.acceptAssessedBaseline(proof, RepairEvidence("valid", "fixture baseline"))
            graph.synchronizeRepairHistory()
            assertNotNull(graph.capturePublication(run.id))
        }

    @Test
    fun `explore enforces wall-clock, idle and output limits and stops its child before returning`() = withRoot { root ->
        val engines = FakeEngines()
        val running = AtomicBoolean()
        fun outcome(limits: WorkflowExecutionLimits, body: (Path) -> Unit): DurableWebWorkflowOutcome {
            engines.exploreBody = { reports -> running.set(true); try { body(reports) } finally { running.set(false) } }
            val reports = Files.createTempDirectory(root, "reports-")
            val result = ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true).execute(context(root, reports, limits))
            assertFalse(running.get(), "the explore child was still running after its adapter returned")
            return result
        }
        // Steady output keeps it active, so only the wall clock can stop it.
        val wall = outcome(WorkflowExecutionLimits(300uL, 300uL, 1_048_576uL, 0uL)) { reports ->
            var index = 0
            while (true) { reports.resolve("tick-${index++}").writeText("x"); Thread.sleep(20) }
        }
        assertLimitExhausted(wall)
        val idle = outcome(WorkflowExecutionLimits(60_000uL, 150uL, 1_048_576uL, 0uL)) { Thread.sleep(60_000) }
        assertLimitExhausted(idle)
        val output = outcome(WorkflowExecutionLimits(60_000uL, 60_000uL, 1024uL, 0uL)) { reports ->
            reports.resolve("large.bin").toFile().writeBytes(ByteArray(4096)); Thread.sleep(60_000)
        }
        assertLimitExhausted(output)
        // Output written by a body that returns before the next sample is still bounded.
        assertLimitExhausted(outcome(WorkflowExecutionLimits(60_000uL, 60_000uL, 1024uL, 0uL)) { reports ->
            reports.resolve("late.bin").toFile().writeBytes(ByteArray(4096))
        })
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(outcome(WebWorkflowDefaults.EXPLORE) { reports ->
            reports.resolve("exploration.json").writeText("{}")
        })
        assertNull(completed.candidate); assertNull(completed.usage?.toolCalls); assertNotNull(completed.usage?.wallClockMs)
        val failed = assertIs<DurableWebWorkflowOutcome.Failed>(outcome(WebWorkflowDefaults.EXPLORE) { error("inert failure") })
        assertEquals(WorkflowTerminalReason.FAILED, failed.reason)
    }

    @Test
    fun `completed exploration samples keep a long healthy exploration active`() = withRoot { root ->
        val engines = FakeEngines()
        // No report is written until the end; only per-sample progress shows activity.
        engines.exploreBody = { reports -> repeat(15) { Thread.sleep(20); engines.activity() }; reports.resolve("exploration.json").writeText("{}") }
        val limits = WorkflowExecutionLimits(60_000uL, 100uL, 1_048_576uL, 0uL)
        assertIs<DurableWebWorkflowOutcome.Completed>(ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true).execute(context(root, root.resolve("active"), limits)))
        engines.exploreBody = { reports -> Thread.sleep(300); reports.resolve("exploration.json").writeText("{}") }
        assertLimitExhausted(ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true).execute(context(root, root.resolve("idle"), limits)))
    }

    @Test
    fun `time limits are rechecked when a body finishes between samples`() = withRoot { root ->
        val engines = FakeEngines()
        engines.exploreBody = { Thread.sleep(100) }
        // The default 250 ms poll never samples while this body runs.
        val sparse = BoundedWorkflowExecutor()
        val wall = ExploreWorkflowAdapter(engines, sparse, allowTestOnlyExecution = true).execute(context(root, root.resolve("wall"),
            WorkflowExecutionLimits(10uL, 10uL, 1_048_576uL, 0uL)))
        assertLimitExhausted(wall)
        val idle = ExploreWorkflowAdapter(engines, sparse, allowTestOnlyExecution = true).execute(context(root, root.resolve("idle"),
            WorkflowExecutionLimits(60_000uL, 10uL, 1_048_576uL, 0uL)))
        assertLimitExhausted(idle)
        // Output written before returning is activity of unknown time, so it cannot prove idleness.
        engines.exploreBody = { reports -> Thread.sleep(100); reports.resolve("exploration.json").writeText("{}") }
        assertIs<DurableWebWorkflowOutcome.Completed>(ExploreWorkflowAdapter(engines, sparse, allowTestOnlyExecution = true).execute(context(root, root.resolve("active"),
            WorkflowExecutionLimits(60_000uL, 10uL, 1_048_576uL, 0uL))))
    }

    @Test
    fun `reconstruction limit is admitted before a candidate can replace accepted output`() = withRoot { root ->
        val reports = root.resolve("reports").createDirectories()
        val context = context(root, reports, WorkflowExecutionLimits(60_000uL, 60_000uL, 2048uL, 10uL))
        ReconstructionOutputWorkspace.open(reports, context.job.binaryPath).use {
            reports.resolve("source-tree").createDirectories().resolve("accepted.c").writeText("accepted generation")
        }
        val engines = FakeEngines().apply {
            reconstructBody = { candidate, _, _ ->
                writeSourceTree(candidate.resolve("source-tree"), "candidate")
                candidate.resolve("source-tree/large-output.bin").writeBytes(ByteArray(4096) { 7 })
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines,
            BoundedWorkflowExecutor(pollMillis = 500, outputPollMillis = 1000),
            WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())

        assertLimitExhausted(adapter.execute(context))
        assertEquals("accepted generation", reports.resolve("source-tree/accepted.c").readText())
        assertFalse(reports.resolve("source-tree/large-output.bin").exists())
        assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
    }

    @Test
    fun `reconstruction wall limit interrupts workspace admission blocked by a reader`() = withRoot { root ->
        val reports = root.resolve("reader-blocked-reconstruction").createDirectories()
        val limits = WorkflowExecutionLimits(200uL, 200uL, 1024uL * 1024uL, 10uL)
        val workflowContext = context(root, reports, limits)
        ReconstructionOutputWorkspace.open(reports, workflowContext.job.binaryPath).close()
        val readerReady = CountDownLatch(1)
        val releaseReader = CountDownLatch(1)
        val readerFailure = AtomicReference<Throwable?>()
        val reader = Thread({
            try {
                ReconstructionOutputWorkspace.withReadLease(reports) {
                    readerReady.countDown()
                    check(releaseReader.await(5, TimeUnit.SECONDS))
                }
            } catch (failure: Throwable) { readerFailure.set(failure) }
        }, "publication-read-lease-fixture").apply { isDaemon = true }
        val engines = FakeEngines()
        engines.reconstructBody = { _, _, _ -> error("engine must not run before workspace admission") }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList())
        val result = AtomicReference<DurableWebWorkflowOutcome?>()
        val executionFailure = AtomicReference<Throwable?>()
        val caller = Thread({
            try { result.set(adapter.execute(workflowContext)) }
            catch (failure: Throwable) { executionFailure.set(failure) }
        }, "bounded-workspace-admission-fixture").apply { isDaemon = true }

        reader.start()
        try {
            assertTrue(readerReady.await(5, TimeUnit.SECONDS))
            caller.start()
            caller.join(5_000)
            assertFalse(caller.isAlive, "workflow deadline must cancel an exclusive-lease wait")
            assertNull(executionFailure.get())
            assertLimitExhausted(checkNotNull(result.get()))
            assertEquals(0, engines.calls.get(), "reconstruction must not begin without its exclusive lease")
        } finally {
            releaseReader.countDown()
            caller.join(5_000)
            reader.join(5_000)
        }
        assertFalse(caller.isAlive)
        assertFalse(reader.isAlive)
        assertNull(readerFailure.get())
    }

    @Test
    fun `repair wall limit interrupts read lease admission blocked by a publisher`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val limits = WorkflowExecutionLimits(200uL, 200uL, 1024uL * 1024uL, 10uL)
        val workflowContext = context(root, reports, limits)
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use {
            writeSourceTree(input, "selected generation")
        }
        val writer = ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath)
        val engines = FakeEngines().apply { repairBody = { error("repair must not start before read lease admission") } }
        val adapter = RepairWorkflowAdapter(engines, FAST, "agent-acp")
        val result = AtomicReference<DurableWebWorkflowOutcome?>()
        val executionFailure = AtomicReference<Throwable?>()
        val caller = Thread({
            try { result.set(adapter.execute(workflowContext.copy(inputSourceTree = input))) }
            catch (failure: Throwable) { executionFailure.set(failure) }
        }, "bounded-repair-read-admission-fixture").apply { isDaemon = true }

        try {
            caller.start()
            caller.join(5_000)
            assertFalse(caller.isAlive, "workflow deadline must cancel a read-lease wait")
            assertNull(executionFailure.get())
            assertLimitExhausted(checkNotNull(result.get()))
            assertEquals(0, engines.calls.get(), "repair must not run before its selected input is leased")
        } finally {
            writer.close()
            caller.join(5_000)
        }
        assertFalse(caller.isAlive)
        ReconstructionOutputWorkspace.withReadLease(selectedRoot) { assertTrue(input.resolve("code.c").exists()) }
    }

    @Test
    fun `repair publishes staged tree atomically for source readers`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports, WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "before") }
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engines = FakeEngines().apply { repairBody = { project ->
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            Files.writeString(project.resolve("code.c"), "complete published tree")
        } }
        val adapter = RepairWorkflowAdapter(engines, FAST, "agent-acp")
        val result = AtomicReference<DurableWebWorkflowOutcome?>()
        val caller = Thread({ result.set(adapter.execute(workflowContext.copy(inputSourceTree = input))) }, "staged-repair-fixture")
        caller.start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val readDone = CountDownLatch(1)
            val observed = AtomicReference<String?>()
            val reader = Thread({
                try { ReconstructionOutputWorkspace.withReadLease(reports) { observed.set(Files.readString(reports.resolve("source-tree/code.c"))) } }
                catch (_: decompengine.project.ReconstructionOutputReadUnavailableException) { observed.set("unavailable") }
                finally { readDone.countDown() }
            }, "repair-source-reader-fixture")
            reader.start()
            assertFalse(readDone.await(100, TimeUnit.MILLISECONDS), "reader must not see a partial staged tree")
            release.countDown()
            assertTrue(readDone.await(5, TimeUnit.SECONDS))
            reader.join(5_000)
            caller.join(5_000)
            assertEquals("complete published tree", observed.get())
            assertTrue(result.get() is DurableWebWorkflowOutcome.Completed)
        } finally { release.countDown(); caller.join(5_000) }
    }

    @Test
    fun `incomplete repair recovery fails without candidate or published tree`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports, WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "selected") }
        val engines = FakeEngines().apply { repairRecoveryComplete = false }
        val result = RepairWorkflowAdapter(engines, FAST, "agent-acp").execute(workflowContext.copy(inputSourceTree = input))
        assertTrue(result is DurableWebWorkflowOutcome.Failed)
        assertNull((result as DurableWebWorkflowOutcome.Failed).candidate)
        assertFalse(reports.resolve("source-tree").exists())
    }

    @Test
    fun `completed repair publishes candidate tree`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports, WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "selected") }
        val result = RepairWorkflowAdapter(FakeEngines(), FAST, "agent-acp").execute(workflowContext.copy(inputSourceTree = input))
        assertTrue(result is DurableWebWorkflowOutcome.Completed)
        assertEquals("repaired", Files.readString(reports.resolve("source-tree/code.c")))
        assertNotNull((result as DurableWebWorkflowOutcome.Completed).candidate)
    }

    @Test
    fun `failed web repair copy preserves stale source file and directory access times`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports,
            WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use {
            writeSourceTree(input, "selected")
        }
        val oldAtime = java.time.Instant.ofEpochSecond(1_234_567_890L, 123_456_789)
        val reportsSource = input.resolve("reports")
        java.nio.file.Files.getFileAttributeView(input, java.nio.file.attribute.BasicFileAttributeView::class.java)
            .setTimes(null, java.nio.file.attribute.FileTime.from(oldAtime), null)
        java.nio.file.Files.getFileAttributeView(reportsSource, java.nio.file.attribute.BasicFileAttributeView::class.java)
            .setTimes(null, java.nio.file.attribute.FileTime.from(oldAtime), null)
        data class SourceMetadata(
            val root: decompengine.acp.LinuxDirectoryMetadata,
            val code: decompengine.acp.LinuxFileState,
            val reports: decompengine.acp.LinuxDirectoryMetadata,
            val contract: decompengine.acp.LinuxFileState,
        )
        val sourceBefore = LinuxFilesystemSyscalls.openAbsolutePathOrNull(input)!!.use { rootPath ->
            LinuxFilesystemSyscalls.openDirectoryFrom(rootPath).use { sourceRoot ->
                val rootState = LinuxFilesystemSyscalls.directoryMetadata(sourceRoot)
                val codeState = LinuxFilesystemSyscalls.openRegularFileAtOrNull(sourceRoot.fd, "code.c")!!.use {
                    LinuxFilesystemSyscalls.setAccessTime(it, oldAtime.epochSecond, oldAtime.nano)
                    LinuxFilesystemSyscalls.fileState(it)
                }
                val reportsState = LinuxFilesystemSyscalls.openDirectoryAt(sourceRoot.fd, "reports").use { reportsDir ->
                    val directoryState = LinuxFilesystemSyscalls.directoryMetadata(reportsDir)
                    val contractState = LinuxFilesystemSyscalls.openRegularFileAtOrNull(reportsDir.fd, "build_contract.json")!!.use {
                        LinuxFilesystemSyscalls.setAccessTime(it, oldAtime.epochSecond, oldAtime.nano)
                        LinuxFilesystemSyscalls.fileState(it)
                    }
                    directoryState to contractState
                }
                SourceMetadata(rootState, codeState, reportsState.first, reportsState.second)
            }
        }
        assertEquals(oldAtime.epochSecond, sourceBefore.root.accessTimeSeconds)
        assertEquals(oldAtime.epochSecond, sourceBefore.code.accessTimeSeconds)
        assertEquals(oldAtime.epochSecond, sourceBefore.reports.accessTimeSeconds)
        assertEquals(oldAtime.epochSecond, sourceBefore.contract.accessTimeSeconds)
        val engines = FakeEngines().apply { repairBody = { error("fixture failure after private source copy") } }

        val result = RepairWorkflowAdapter(engines, FAST, "agent-acp")
            .execute(workflowContext.copy(inputSourceTree = input))

        assertTrue(result is DurableWebWorkflowOutcome.Failed)
        LinuxFilesystemSyscalls.openAbsolutePathOrNull(input)!!.use { rootPath ->
            LinuxFilesystemSyscalls.openDirectoryFrom(rootPath).use { sourceRoot ->
                assertEquals(sourceBefore.root, LinuxFilesystemSyscalls.directoryMetadata(sourceRoot))
                LinuxFilesystemSyscalls.openRegularFileAtOrNull(sourceRoot.fd, "code.c")!!.use { sourceFile ->
                    assertEquals(sourceBefore.code, LinuxFilesystemSyscalls.fileState(sourceFile))
                }
                LinuxFilesystemSyscalls.openDirectoryAt(sourceRoot.fd, "reports").use { reportsDir ->
                    assertEquals(sourceBefore.reports, LinuxFilesystemSyscalls.directoryMetadata(reportsDir))
                    LinuxFilesystemSyscalls.openRegularFileAtOrNull(reportsDir.fd, "build_contract.json")!!.use { contract ->
                        assertEquals(sourceBefore.contract, LinuxFilesystemSyscalls.fileState(contract))
                    }
                }
            }
        }
    }

    @Test
    fun `pre decision publication rejection cannot return a repair candidate`() = withRoot { root ->
        val selectedRoot = root.resolve("selected-input").createDirectories()
        val reports = root.resolve("repair-attempt").createDirectories()
        val workflowContext = context(root, reports, WorkflowExecutionLimits(30_000uL, 30_000uL, 64uL * 1024uL * 1024uL, 10uL))
        val input = selectedRoot.resolve("source-tree")
        ReconstructionOutputWorkspace.open(selectedRoot, workflowContext.job.binaryPath).use { writeSourceTree(input, "selected") }
        val adapter = RepairWorkflowAdapter(FakeEngines(), FAST, "agent-acp", publicationAdmission = { _, _ ->
            throw InterruptedException("fixture cancellation before publication decision")
        })

        val result = adapter.execute(workflowContext.copy(inputSourceTree = input))

        assertTrue(result is DurableWebWorkflowOutcome.Failed)
        assertNull((result as DurableWebWorkflowOutcome.Failed).candidate)
        assertFalse(reports.resolve("source-tree").exists())
    }

    @Test
    fun `cancellation after output publication cannot interrupt candidate finalization`() = withRoot { root ->
        val enteredFinalization = java.util.concurrent.CountDownLatch(1)
        val releaseFinalization = java.util.concurrent.CountDownLatch(1)
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "published") }
            afterReconstructPublication = {
                enteredFinalization.countDown()
                check(releaseFinalization.await(10, TimeUnit.SECONDS))
            }
        }
        val reports = root.resolve("post-publish-cancel").createDirectories()
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList())
        val result = AtomicReference<DurableWebWorkflowOutcome?>()
        val failure = AtomicReference<Throwable?>()
        val caller = Thread {
            try { result.set(adapter.execute(context(root, reports, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE))) }
            catch (caught: Throwable) { failure.set(caught) }
        }
        caller.start()
        assertTrue(enteredFinalization.await(5, TimeUnit.SECONDS), "publication did not reach child-side finalization")
        try {
            caller.interrupt()
            Thread.sleep(25)
            assertTrue(caller.isAlive, "the admitted publication must finish candidate finalization")
            assertTrue(reports.resolve("source-tree/reports/build_contract.json").exists(), "published tree must remain available")
        } finally {
            releaseFinalization.countDown()
        }
        caller.join(5_000)
        assertFalse(caller.isAlive)
        assertNull(failure.get())
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(result.get())
        val digest = sha256("published".toByteArray())
        assertEquals(WorkflowCandidate(webSourceRevisionId(digest), digest), completed.candidate)
    }

    @Test
    fun `durable cancellation after reconstruction publication completes the committed attempt`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("cancel-after-publication.elf", elfFixture())
        val enteredFinalization = CountDownLatch(1)
        val releaseFinalization = CountDownLatch(1)
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "published") }
            afterReconstructPublication = {
                enteredFinalization.countDown()
                check(releaseFinalization.await(10, TimeUnit.SECONDS))
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList())
        val worker = Executors.newSingleThreadExecutor()
        val service = service(store, listOf(adapter), Executor { command -> worker.execute(command) })
        try {
            service.initializeExistingStorage()
            val started = service.requestDurableStart(
                job.id,
                version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY),
                "cancel_after_publication_key",
            )
            val runId = started.attempt.runId
            assertTrue(enteredFinalization.await(5, TimeUnit.SECONDS), "publication did not reach child-side finalization")
            val committed = service.getAttempt(job.id, runId)
            assertEquals(WorkflowRunState.COMPLETED, committed.state,
                "the attempt receipt must commit before the publication journal can be cleaned")
            val cancellation = service.cancelDurable(job.id, committed.runId, committed.version)
            assertEquals(WorkflowRunState.COMPLETED, cancellation.state,
                "cancellation after the durable publication commit cannot rewrite the outcome")
            try {
                assertEquals(WorkflowRunState.COMPLETED, service.getAttempt(job.id, runId).state,
                    "workflow completion is durable while child-side finalization is held")
                assertTrue(store.runReportsDirectory(job.id, runId, create = false)
                    .resolve("source-tree/reports/build_contract.json").exists(), "accepted generation disappeared after cancellation")
            } finally {
                releaseFinalization.countDown()
            }
            worker.shutdown()
            assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS), "durable workflow did not finish after finalization was released")
            val terminal = service.getAttempt(job.id, runId)
            assertEquals(WorkflowRunState.COMPLETED, terminal.state)
            assertEquals(WorkflowTerminalReason.COMPLETED, terminal.terminalReason)
            assertNull(terminal.acceptedRevision, "evidence-only publication is not an accepted source revision")
            assertNotNull(terminal.usage, "runtime completion must retain the final usage sample committed after publication")
            val contract = store.runReportsDirectory(job.id, runId, create = false)
                .resolve("source-tree/reports/build_contract.json")
            assertTrue(contract.exists())
        } finally {
            releaseFinalization.countDown()
            worker.shutdownNow()
            worker.awaitTermination(5, TimeUnit.SECONDS)
            service.close()
        }
    }

    @Test
    fun `reconstruction candidate receipt read preserves committed atime`() = withRoot { root ->
        val sourceTree = root.resolve("candidate-source-tree").createDirectories()
        val contract = sourceTree.resolve("reports/build_contract.json")
        contract.parent.createDirectories()
        val sourceSha = sha256("candidate-source".toByteArray())
        contract.writeText("""{"schemaVersion":3,"sourceRevisionSha256":"$sourceSha"}""")
        val oldAtime = java.nio.file.attribute.FileTime.fromMillis(1_000)
        Files.setAttribute(contract, "basic:lastAccessTime", oldAtime, LinkOption.NOFOLLOW_LINKS)
        val before = Files.readAttributes(contract, java.nio.file.attribute.BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS).lastAccessTime()

        assertEquals(WorkflowCandidate(webSourceRevisionId(sourceSha), sourceSha), reconstructionCandidate(sourceTree))
        val after = Files.readAttributes(contract, java.nio.file.attribute.BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS).lastAccessTime()
        assertEquals(before, after, "reading the candidate receipt must not invalidate committed tree metadata")
    }

    @Test
    fun `retention pin during reconstruction publication does not stale its terminal write`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("pin-during-publication.elf", elfFixture())
        val enteredBuild = CountDownLatch(1)
        val releaseBuild = CountDownLatch(1)
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ ->
                enteredBuild.countDown()
                check(releaseBuild.await(10, TimeUnit.SECONDS))
                writeSourceTree(reports.resolve("source-tree"), "pin-race")
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList())
        val worker = Executors.newSingleThreadExecutor()
        val service = service(store, listOf(adapter), Executor { command -> worker.execute(command) })
        try {
            service.initializeExistingStorage()
            val started = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "pin_during_publication_key")
            assertTrue(enteredBuild.await(5, TimeUnit.SECONDS), "reconstruction did not enter its staged build")
            val running = service.getAttempt(job.id, started.attempt.runId)
            val pinned = service.setProgressRetentionPinned(job.id, running.runId, running.version, true)
            assertTrue(pinned.progressRetentionPinned)
            releaseBuild.countDown()
            worker.shutdown()
            assertTrue(worker.awaitTermination(10, TimeUnit.SECONDS), "reconstruction did not finish after publication admission")
            val completed = service.getAttempt(job.id, started.attempt.runId)
            assertEquals(WorkflowRunState.COMPLETED, completed.state,
                "terminalReason=${completed.terminalReason}, candidate=${completed.candidate}, recovery=${completed.recovery}")
            assertTrue(completed.progressRetentionPinned)
            assertNotNull(completed.candidate)
            assertNotNull(completed.usage)
        } finally {
            releaseBuild.countDown()
            worker.shutdownNow()
            worker.awaitTermination(5, TimeUnit.SECONDS)
            service.close()
        }
    }

    @Test
    fun `service shutdown after reconstruction publication preserves committed outcome`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("shutdown-after-publication.elf", elfFixture())
        val enteredFinalization = CountDownLatch(1)
        val releaseFinalization = CountDownLatch(1)
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "published") }
            afterReconstructPublication = {
                enteredFinalization.countDown()
                releaseFinalization.await()
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList())
        val service = service(store, listOf(adapter), executor = null)
        val shutdownFailure = AtomicReference<Throwable?>()
        try {
            service.initializeExistingStorage()
            val started = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "shutdown_after_publication_key")
            assertTrue(enteredFinalization.await(5, TimeUnit.SECONDS), "publication did not reach child-side finalization")
            val closer = Thread {
                try { service.close() } catch (failure: Throwable) { shutdownFailure.set(failure) }
            }
            closer.start()
            try {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                var stopped = false
                while (!stopped && System.nanoTime() < deadline) {
                    try { service.schedulerSnapshot() }
                    catch (_: WebJobServiceException) { stopped = true }
                    if (!stopped) Thread.yield()
                }
                assertTrue(stopped, "shutdown did not publish its stop signal")
            } finally {
                releaseFinalization.countDown()
            }
            closer.join(10_000)
            assertFalse(closer.isAlive, "service shutdown did not finish after publication finalization")
            assertNull(shutdownFailure.get(), "completed publication should be recorded before storage ownership is released")

            service(store, listOf(adapter)).use { reopened ->
                reopened.initializeExistingStorage()
                val completed = reopened.getAttempt(job.id, started.attempt.runId)
                assertEquals(WorkflowRunState.COMPLETED, completed.state)
                assertEquals(WorkflowTerminalReason.COMPLETED, completed.terminalReason)
                assertNotNull(completed.candidate, "shutdown must not discard the committed candidate")
                assertTrue(store.runReportsDirectory(job.id, started.attempt.runId, create = false)
                    .resolve("source-tree/reports/build_contract.json").exists())
            }
        } finally {
            releaseFinalization.countDown()
            runCatching { service.close() }
        }
    }

    @Test
    fun `service startup recovers a pending publication from its original run directory`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("pending-publication.elf", elfFixture())
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ ->
                writeSourceTree(reports.resolve("source-tree"), "initial")
                reports.resolve("source-tree.zip").writeText("initial archive")
            }
        }
        var rootSyncs = 0
        val faultingAdapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList(), workspaceOpener = { reports, input ->
                ReconstructionOutputWorkspace.openWithParentSyncForTest(reports, input) { directory ->
                    java.nio.channels.FileChannel.open(directory, java.nio.file.StandardOpenOption.READ).use { it.force(true) }
                    if (directory == reports && ++rootSyncs == 6) throw java.io.IOException("decision sync interruption")
                }
            })
        val first = service(store, listOf(faultingAdapter))
        val started = try {
            first.initializeExistingStorage()
            val started = first.requestDurableStart(job.id, version(first, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "pending_publication_start_key")
            assertFailsWith<WebJobServiceException> { first.getAttempt(job.id, started.attempt.runId) }
            started
        } finally {
            first.close()
        }
        val reports = store.runReportsDirectory(job.id, started.attempt.runId)
        assertTrue(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())

        service(store, listOf(ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList()))).use { reopened ->
            reopened.initializeExistingStorage()
            assertTrue(reports.resolve("source-tree.zip").exists())
            assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
            val recovered = reopened.getAttempt(job.id, started.attempt.runId)
            assertEquals(WorkflowRunState.COMPLETED, recovered.state)
            assertEquals(WorkflowTerminalReason.COMPLETED, recovered.terminalReason)
            val digest = sha256("initial".toByteArray())
            assertEquals(WorkflowCandidate(webSourceRevisionId(digest), digest), recovered.candidate,
                "startup must reconcile the committed generation to its original attempt before removing the journal")
        }
    }

    @Test
    fun `repair publication startup reconciles committed tree before deleting its journal`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("pending-repair-publication.elf", elfFixture())
        val failAttemptCommit = AtomicBoolean(false)
        val attemptPublicationWrites = java.util.concurrent.atomic.AtomicInteger()
        val engines = FakeEngines().apply {
            repairBody = { project ->
                acceptRepairGraph(project)
                failAttemptCommit.set(true)
            }
        }
        val faultingStoreFactory: (Path) -> WorkflowAttemptStore = { storage ->
            WorkflowAttemptStore.open(storage, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (failAttemptCommit.get() && point == WorkflowStoreFaultPoint.BEFORE_RENAME &&
                    attemptPublicationWrites.incrementAndGet() == 2 && failAttemptCommit.compareAndSet(true, false)) {
                    throw java.io.IOException("workflow outcome acknowledgement interrupted before terminal state replacement")
                }
            })
        }
        val first = service(store, adapters(engines, acceptTestOnly = true), storeFaultInjector = faultingStoreFactory)
        lateinit var repair: WorkflowAttempt
        try {
            first.initializeExistingStorage()
            val reconstructed = first.requestDurableStart(job.id, version(first, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "repair_reconcile_reconstruct").attempt
            assertEquals(WorkflowRunState.COMPLETED, reconstructed.state)
            repair = first.requestDurableStart(job.id, version(first, job.id),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR,
                    reconstructed.candidate!!.revisionId, "agent-acp"), "repair_reconcile_start_01").attempt
            // The first state write is the pre-decision receipt; fail the second, terminal
            // acknowledgement after the filesystem decision while preserving that receipt.
            val reports = store.runReportsDirectory(job.id, repair.runId, create = false)
            assertTrue(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(),
                "failed workflow acknowledgement must retain the decided repair journal")
            assertNotEquals(WorkflowRunState.COMPLETED, repair.state,
                "the injected failed persistence must not be mistaken for an acknowledged outcome")
        } finally {
            first.close()
        }

        val preparedReceipt = WorkflowAttemptStore.open(store.storageRoot).use { attempts ->
            val snapshot = (attempts.inspect(job.id) as WorkflowJobInspection.Available).snapshot
            assertEquals(WorkflowRunState.RUNNING, snapshot.attempts.single { it.runId == repair.runId }.state)
            assertNotNull(snapshot.attempts.single { it.runId == repair.runId }.repairPublicationReceipt,
                "the staged repair outcome must be durable before the filesystem decision")
            snapshot.attempts.single { it.runId == repair.runId }.repairPublicationReceipt!!
        }

        service(store, adapters(engines, acceptTestOnly = true)).use { reopened ->
            reopened.initializeExistingStorage()
            val recovered = reopened.getAttempt(job.id, repair.runId)
            assertEquals(WorkflowRunState.COMPLETED, recovered.state)
            assertEquals(WorkflowTerminalReason.COMPLETED, recovered.terminalReason)
            assertNotNull(recovered.candidate, "the accepted repair candidate must be reconciled durably")
            assertNotNull(recovered.usage, "the single atomic repair outcome write must include measured usage")
            assertEquals(preparedReceipt.usage, recovered.usage,
                "restart must preserve the exact usage captured before the durable publication decision")
            assertEquals(preparedReceipt.preparedAt, recovered.endedAt,
                "restart must preserve the original publication completion time")
            val reports = store.runReportsDirectory(job.id, repair.runId, create = false)
            assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists(),
                "the journal can be removed only after its workflow outcome is durable")
            assertEquals("repaired", reports.resolve("source-tree/code.c").readText())
        }
    }

    @Test
    fun `service startup recovers a pending legacy job reports publication`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("legacy-pending-publication.elf", elfFixture())
        val reports = store.reportsDirectory(job.id)
        val engines = FakeEngines().apply {
            reconstructBody = { output, _, _ ->
                writeSourceTree(output.resolve("source-tree"), "legacy-initial")
                output.resolve("source-tree.zip").writeText("legacy initial archive")
            }
        }
        var rootSyncs = 0
        val faultingAdapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList(), workspaceOpener = { reportRoot, input ->
                ReconstructionOutputWorkspace.openWithParentSyncForTest(reportRoot, input) { directory ->
                    java.nio.channels.FileChannel.open(directory, java.nio.file.StandardOpenOption.READ).use { it.force(true) }
                    if (directory == reports && ++rootSyncs == 6) throw java.io.IOException("decision sync interruption")
                }
            })
        val first = service(store, listOf(faultingAdapter))
        try {
            first.initializeExistingStorage()
            val attempt = WorkflowAttempt("legacy_reconstruction_fixture", job.id, WorkflowKind.RECONSTRUCT,
                WorkflowRunState.RUNNING, "legacy_version_fixture", java.time.Instant.now(),
                java.time.Instant.now(), null, null, null, EVIDENCE_ONLY_CAPABILITY,
                WebWorkflowDefaults.RECONSTRUCT_EVIDENCE, null, null, null, null)
            val workflowContext = DurableWebWorkflowContext(job, attempt, reports)
            assertFailsWith<decompengine.project.ReconstructionPublicationPendingException> {
                faultingAdapter.execute(workflowContext)
            }
            assertTrue(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
        } finally {
            first.close()
        }

        service(store, listOf(ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY,
            EVIDENCE_ONLY_CAPABILITY, emptyList()))).use { reopened ->
            reopened.initializeExistingStorage()
            assertFalse(reports.resolve(ReconstructionOutputWorkspace.PUBLICATION).exists())
            assertEquals("legacy initial archive", reports.resolve("source-tree.zip").readText())
        }
    }

    @Test
    fun `tool calls are distinct per agent invocation and reconciled with returned usage`() = withRoot { root ->
        val engines = FakeEngines()
        engines.reconstructBody = { reports, _, progress ->
            // Two module invocations reuse the same tool-call identity; each is a separate call.
            repeat(2) { module ->
                val task = progress.beginTask("module-$module", request(root))
                task.event(AgentToolEvent(0, "tool-1", "inert tool", AgentToolStatus.IN_PROGRESS))
                task.event(AgentToolEvent(1, "tool-1", "inert tool", AgentToolStatus.SUCCEEDED))
                // The second invocation reports more calls than it streamed.
                if (module == 1) task.complete(decompengine.agent.AgentExecutionReceipt(
                    decompengine.agent.AgentExecutionRequestBinding(decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64)),
                    decompengine.agent.AgentExecutionOutcome.Returned(decompengine.agent.AgentExecutionResult(
                        decompengine.agent.AgentStopReason.COMPLETED, usage = decompengine.agent.AgentUsage(inputTokens = 7, toolCalls = 4)))))
            }
            writeSourceTree(reports.resolve("source-tree"), "base")
        }
        val agent = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true)
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(agent.execute(context(root, root.resolve("counted"), WebWorkflowDefaults.RECONSTRUCT_AGENT)))
        assertEquals(5uL, completed.usage?.toolCalls); assertEquals(7uL, completed.usage?.inputTokens)
        assertLimitExhausted(agent.execute(context(root, root.resolve("bounded"), WebWorkflowDefaults.RECONSTRUCT_AGENT.copy(maxToolCalls = 4uL))))
    }

    @Test
    fun `production exploration gate never dispatches an immediate-exit pipe-holding helper`() = withRoot { root ->
        val pids = root.resolve("helper-pids")
        val engines = FakeEngines().apply {
            exploreBody = {
                // Regression fixture: no delay between forking the pipe writer and leader exit.
                // If dispatch regresses, do not collect its pipes here (that is the known #71 hang).
                val process = ProcessBuilder("/bin/sh", "-c", "sleep 300 & echo \"\$\$ \$!\" > '$pids'; exit 0").start()
                try { assertTrue(process.waitFor(2, TimeUnit.SECONDS)) }
                finally { process.destroyForcibly() }
            }
        }
        try {
            val registrations = productionDurableWebWorkflows(emptyMap(), emptyList(), engines, FAST)
            val adapter = registrations.single { it.workflow == WorkflowKind.EXPLORE }
            assertTrue(WebWorkflowRequirement.EXPLORATION_HELPER_OWNERSHIP in adapter.requirements)
            val ready = WebWorkflowPrerequisites.UNCHECKED
            val facts = WebHarnessReadiness("supported", null, "ready", prerequisites = ready)
            val reported = webWorkflowCapabilities(registrations, facts).associateBy { it.getValue("id").jsonPrimitive.content }
            assertEquals("unavailable", reported.getValue("workflow-explore-tools").getValue("state").jsonPrimitive.content)
            assertEquals("EXPLORATION_HELPERS_UNQUALIFIED", reported.getValue("workflow-explore-tools").getValue("reasonCode").jsonPrimitive.content)
            assertEquals("supported", reported.getValue("workflow-reconstruct-evidence-only").getValue("state").jsonPrimitive.content)
            val outcome = assertIs<DurableWebWorkflowOutcome.Failed>(adapter.execute(context(root, root.resolve("direct"), adapter.limits)))
            assertEquals(WorkflowTerminalReason.REFUSED, outcome.reason)
            val request = NewWorkflowAttempt(WorkflowKind.EXPLORE, adapter.limits)
            val unchecked = ready.copy(sandbox = WebPrerequisite(false, "SANDBOX_HELPER_UNCHECKED", "unchecked", unknown = true))
            assertEquals(unchecked, webAdmissionPrerequisites(registrations, request, unchecked) { error("unqualified option probed helpers") })
            val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("gate.elf", elfFixture())
            service(store, registrations).use { service ->
                service.initializeExistingStorage()
                val before = version(service, job.id)
                for ((index, prerequisites) in listOf(ready, unchecked, null).withIndex()) {
                    assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                        service.requestDurableStart(job.id, before, request, "exploration_gate_$index", prerequisites)
                    }
                    assertEquals(before, version(service, job.id), "refusal recorded an attempt")
                }
            }
            assertEquals(0, engines.calls.get())
            assertFalse(Files.exists(pids), "production gate launched the fast-exit helper")
        } finally {
            // Only needed if the regression fails: terminate exactly the inert fixture's recorded child.
            if (Files.exists(pids)) pids.readText().trim().split(' ').last().toLong().let { pid ->
                ProcessHandle.of(pid).ifPresent { it.destroyForcibly() }
            }
        }
    }

    @Test
    fun `production exploration retry rechecks the ownership gate after an inert predecessor`() = withRoot { root ->
        val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("retry-gate.elf", elfFixture())
        val engines = FakeEngines().apply { exploreBody = { error("inert predecessor") } }
        val predecessor = service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.EXPLORE,
                WebWorkflowDefaults.EXPLORE), "inert_exploration_first").attempt
        }
        assertEquals(WorkflowRunState.FAILED, predecessor.state)
        val calls = engines.calls.get()
        service(store, productionDurableWebWorkflows(emptyMap(), emptyList(), engines, FAST)).use { service ->
            service.initializeExistingStorage()
            val before = version(service, job.id)
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableRecovery(job.id, predecessor.runId, predecessor.version, WorkflowRecoveryMode.RETRY,
                    null, "production_exploration_retry", WebWorkflowPrerequisites.UNCHECKED)
            }
            assertEquals(before, version(service, job.id))
        }
        assertEquals(calls, engines.calls.get(), "retry dispatched the unqualified engine")
    }

    @Test
    fun `repair stays unavailable until the production repair validator is qualified`() = withRoot { root ->
        assertFalse(decompengine.project.LinuxGeneratedCRepairValidationBoundary.productionQualified())
        assertNull(RepairWorkflowAdapter(FakeEngines(), FAST, "agent-acp").publication,
            "production registered an unqualified acceptance publisher")
        val ready = WebPrerequisite.AVAILABLE
        val prerequisites = WebWorkflowPrerequisites(ready, ready, ready, WebHarnessReadinessProjector.probeEnvironment(emptyMap(),
            root.resolve("bwrap"), root.resolve("timeout"), { true }, { true }).prerequisites!!.repairValidator)
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", prerequisites.repairValidator.reasonCode)
        val reported = webWorkflowCapabilities(adapters(FakeEngines()), WebHarnessReadiness("supported", null, "ready", prerequisites = prerequisites))
            .associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals("unavailable", reported.getValue("workflow-repair-agent").getValue("state").jsonPrimitive.content)
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", reported.getValue("workflow-repair-agent").getValue("reasonCode").jsonPrimitive.content)
        assertEquals("supported", reported.getValue("workflow-reconstruct-agent").getValue("state").jsonPrimitive.content)
        val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("validator.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR,
                    "source_any", "agent-acp"), "repair_validator_closed", prerequisites)
            }
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `passive bootstrap facts leave helper-dependent options unknown until an explicit inspection`() = withRoot { root ->
        val bwrap = root.resolve("bwrap").also { Files.createFile(it).toFile().setExecutable(true) }
        val timeout = root.resolve("timeout").also { Files.createFile(it).toFile().setExecutable(true) }
        // No agent configured: page load reads file metadata only and launches no helper.
        val passive = WebHarnessReadinessProjector.passiveReadiness(emptyMap(), bwrap, timeout, { true })
        val facts = assertNotNull(passive.prerequisites)
        assertTrue(facts.sandbox.unknown); assertEquals("SANDBOX_HELPER_UNCHECKED", facts.sandbox.reasonCode)
        assertTrue(facts.ghidra.available)
        val reported = webWorkflowCapabilities(adapters(FakeEngines()), passive).associateBy { it.getValue("id").jsonPrimitive.content }
        fun state(id: String) = reported.getValue(id).getValue("state").jsonPrimitive.content to
            reported.getValue(id)["reasonCode"]?.takeUnless { it == JsonNull }?.jsonPrimitive?.content
        assertEquals("unknown" to "SANDBOX_HELPER_UNCHECKED", state("workflow-explore-tools"))
        assertEquals("supported" to null, state("workflow-reconstruct-evidence-only"))
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-reconstruct-agent"))
        val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("passive.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val explore = NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE)
            val refused = assertFailsWith<WebJobServiceException> {
                service.requestDurableStart(job.id, version(service, job.id), explore, "explore_unchecked_helpers", facts)
            }
            assertEquals("WORKFLOW_PREREQUISITE_UNAVAILABLE", refused.code)
            assertTrue(refused.message.orEmpty().contains("checked when this workflow starts"))
            assertEquals(0, engines.calls.get())
            // The HTTP start runs the bounded helper check itself; no agent or prior preflight is needed.
            val inspections = AtomicInteger()
            val admitted = webAdmissionPrerequisites(adapters(engines), explore, facts) { inspections.incrementAndGet(); WebPrerequisite.AVAILABLE }
            assertEquals(1, inspections.get())
            assertEquals(WorkflowRunState.COMPLETED, service.requestDurableStart(job.id, version(service, job.id), explore,
                "explore_inspected_helpers", admitted).attempt.state)
            // A failed check refuses with its own reason and starts nothing.
            val missing = WebPrerequisite(false, "SANDBOX_HELPER_MISSING", "The sandbox helpers required to run analyzed binaries are not available.")
            val failed = assertFailsWith<WebJobServiceException> {
                service.requestDurableStart(job.id, version(service, job.id), explore, "explore_helper_check_fail",
                    webAdmissionPrerequisites(adapters(engines), explore, facts) { missing })
            }
            assertEquals("WORKFLOW_PREREQUISITE_UNAVAILABLE", failed.code); assertTrue(failed.message.orEmpty().contains("not available"))
            assertEquals(1, engines.calls.get())
            // Options that do not need the sandbox, or that already miss another prerequisite, never run the check.
            val evidence = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY)
            val repair = NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, "source_any", "agent-acp")
            for (request in listOf(evidence, repair)) assertEquals(facts, webAdmissionPrerequisites(adapters(engines), request, facts) { error("checked") })
            assertNull(webAdmissionPrerequisites(adapters(engines), explore, null) { error("checked") })
        }
        // The projector's admission check is bounded and independent of any agent configuration.
        val projector = WebHarnessReadinessProjector(probe = { passive }, sandboxProbe = { WebPrerequisite.AVAILABLE })
        val hung = WebHarnessReadinessProjector(probe = { passive }, timeoutMillis = 100,
            sandboxProbe = { Thread.sleep(10_000); WebPrerequisite.AVAILABLE })
        try {
            assertTrue(projector.inspectSandbox().available)
            assertEquals("PROBE_TIMEOUT", hung.inspectSandbox().reasonCode)
        } finally { projector.close(); hung.close() }
        // The execution-capable check is the explicit path; its result makes helpers available.
        val checked = WebHarnessReadinessProjector.probeEnvironment(mapOf("ACP_HARNESS" to "legacy-openai",
            "BASE_URL" to "https://example.invalid/v1", "API_KEY" to "legacy-key", "MODEL" to "legacy-model"), bwrap, timeout, { true }, { true })
        assertTrue(assertNotNull(checked.prerequisites).sandbox.available)
    }

    @Test
    fun `caller interruption stops the child first and propagates for cancellation mapping`() = withRoot { root ->
        val engines = FakeEngines()
        val started = CountDownLatch(1); val childStopped = AtomicBoolean(); val observed = AtomicReference<Throwable>()
        engines.exploreBody = { started.countDown(); try { Thread.sleep(60_000) } finally {
            val until = System.nanoTime() + 50_000_000; while (System.nanoTime() < until) Thread.onSpinWait(); childStopped.set(true)
        } }
        val caller = Thread {
            try { ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true).execute(context(root, root.resolve("reports"), WebWorkflowDefaults.EXPLORE)) }
            catch (failure: Throwable) { observed.set(failure); assertTrue(childStopped.get(), "returned before its child stopped") }
        }
        caller.start(); assertTrue(started.await(5, TimeUnit.SECONDS))
        caller.interrupt(); caller.join(10_000)
        assertFalse(caller.isAlive); assertIs<InterruptedException>(observed.get()); assertTrue(childStopped.get())
    }

    @Test
    fun `agent reconstruction meters distinct tool calls and records only a canonical candidate`() = withRoot { root ->
        val engines = FakeEngines()
        val modes = mutableListOf<WebReconstructionMode>()
        engines.reconstructBody = { reports, mode, progress ->
            modes += mode
            val task = progress.beginTask("module", request(root))
            listOf("call-a", "call-b", "call-a", "call-c").forEachIndexed { index, id ->
                task.event(AgentToolEvent(index.toLong(), id, "inert tool", AgentToolStatus.SUCCEEDED))
            }
            writeSourceTree(reports.resolve("source-tree"), "base")
        }
        val agent = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true)
        val exhausted = agent.execute(context(root, root.resolve("tools"), WebWorkflowDefaults.RECONSTRUCT_AGENT.copy(maxToolCalls = 2uL)))
        assertLimitExhausted(exhausted)
        assertNull((exhausted as DurableWebWorkflowOutcome.Failed).candidate, "an uncommitted private stage is not a candidate")
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(agent.execute(context(root, root.resolve("agent"), WebWorkflowDefaults.RECONSTRUCT_AGENT)))
        assertEquals(baseCandidate(), completed.candidate); assertEquals(3uL, completed.usage?.toolCalls)
        val evidence = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        assertFalse(checkNotNull(evidence.launch).contactsAgent); assertTrue(checkNotNull(agent.launch).contactsAgent)
        engines.reconstructBody = { reports, mode, _ -> modes += mode; Files.createDirectories(reports) }
        val missing = assertIs<DurableWebWorkflowOutcome.Completed>(evidence.execute(context(root, root.resolve("evidence"), WebWorkflowDefaults.RECONSTRUCT_EVIDENCE)))
        assertNull(missing.candidate, "no build contract, no candidate identity")
        assertEquals(listOf(WebReconstructionMode.AGENT, WebReconstructionMode.AGENT, WebReconstructionMode.EVIDENCE_ONLY), modes)
    }

    @Test
    fun `production agent reconstruction is unavailable until module compiler containment is qualified`() = withRoot { root ->
        val engines = FakeEngines()
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList())
        val readiness = WebHarnessReadiness("supported", null, "ready", prerequisites = WebWorkflowPrerequisites.UNCHECKED)

        assertTrue(WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT in adapter.requirements)
        val capability = webWorkflowCapabilities(listOf(adapter), readiness).single {
            it.getValue("id").jsonPrimitive.content == "workflow-reconstruct-agent"
        }
        assertEquals("unavailable", capability.getValue("state").jsonPrimitive.content)
        assertEquals("MODULE_COMPILATION_UNQUALIFIED", capability.getValue("reasonCode").jsonPrimitive.content)
        val outcome = assertIs<DurableWebWorkflowOutcome.Failed>(
            adapter.execute(context(root, root.resolve("direct"), adapter.limits)),
        )
        assertEquals(WorkflowTerminalReason.REFUSED, outcome.reason)
        assertEquals(0, engines.calls.get(), "the uncontained compiler route must not execute")
    }

    @Test
    fun `admission requires an explicit ready option, server-approved bounds and the declared input`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("admission.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val agentMissing = WebWorkflowPrerequisites(WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured."),
                WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE)
            fun start(request: NewWorkflowAttempt, key: String, prerequisites: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED) =
                service.requestDurableStart(job.id, version(service, job.id), request, key, prerequisites)
            val reconstruct = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp")
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") { start(reconstruct, "agent_without_harness_01", agentMissing) }
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") { start(reconstruct, "agent_unknown_readiness", null) }
            assertCode("HARNESS_UNAVAILABLE") { start(reconstruct.copy(harnessCapabilityId = null), "agent_unnamed_harness_01") }
            assertCode("WORKFLOW_LIMITS_UNAVAILABLE") {
                start(reconstruct.copy(limits = reconstruct.limits.copy(maxToolCalls = reconstruct.limits.maxToolCalls + 1uL)), "agent_raised_tool_limit")
            }
            val explore = NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE)
            assertCode("INPUT_REVISION_UNAVAILABLE") { start(explore.copy(inputRevisionId = "source_unrelated"), "explore_with_revision_1") }
            val repair = NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, harnessCapabilityId = "agent-acp")
            assertCode("INPUT_REVISION_REQUIRED") { start(repair, "repair_without_revision") }
            assertCode("WORKFLOW_LIMITS_UNAVAILABLE") {
                start(repair.copy(limits = repair.limits.copy(wallClockMs = 600_000uL, idleMs = 60_000uL)), "repair_fixed_limits_01")
            }
            assertEquals(0, engines.calls.get(), "refused admissions executed an engine")
            // The agent option alone is missing; evidence-only reconstruction stays an explicit, ready choice.
            val lowered = WebWorkflowDefaults.RECONSTRUCT_EVIDENCE.copy(wallClockMs = 600_000uL, idleMs = 300_000uL)
            val evidence = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, lowered, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY),
                "evidence_only_reconstruction", agentMissing)
            assertEquals(WorkflowRunState.COMPLETED, evidence.attempt.state); assertEquals(lowered, evidence.attempt.limits)
            assertEquals(EVIDENCE_ONLY_CAPABILITY, evidence.attempt.harnessCapabilityId)
            assertEquals(listOf(WebReconstructionMode.EVIDENCE_ONLY), engines.modes)
            assertEquals(baseCandidate(), evidence.attempt.candidate); assertNull(evidence.attempt.acceptedRevision)
        }
    }

    @Test
    fun `capabilities report each option, its prerequisites and unimplemented workflows without paths`() {
        val adapters = adapters(FakeEngines())
        val readiness = WebHarnessReadiness("unavailable", "HARNESS_NOT_CONFIGURED", "No agent harness is configured.",
            prerequisites = WebWorkflowPrerequisites(WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured."),
                WebPrerequisite.AVAILABLE, WebPrerequisite(false, "GHIDRA_MISSING", "The bundled Ghidra distribution is not present.")))
        val reported = webWorkflowCapabilities(adapters, readiness).associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals(setOf("workflow-explore-tools", "workflow-reconstruct-agent", "workflow-reconstruct-evidence-only",
            "workflow-repair-agent", "workflow-build", "workflow-validate"), reported.keys)
        fun state(id: String) = reported.getValue(id).getValue("state").jsonPrimitive.content to
            (reported.getValue(id)["reasonCode"]?.takeUnless { it == JsonNull }?.jsonPrimitive?.content)
        assertEquals("supported" to null, state("workflow-explore-tools"))
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-reconstruct-agent"))
        assertEquals("unavailable" to "GHIDRA_MISSING", state("workflow-reconstruct-evidence-only"))
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-repair-agent"))
        assertEquals("unsupported" to "WORKFLOW_NOT_IMPLEMENTED", state("workflow-build"))
        val repair = reported.getValue("workflow-repair-agent").getValue("launch").jsonObject
        assertEquals("recorded-required", repair.getValue("input").jsonPrimitive.content)
        assertEquals("false", repair.getValue("limitsAdjustable").jsonPrimitive.content)
        assertEquals("1", reported.getValue("workflow-repair-agent").getValue("agentContractVersion").jsonPrimitive.content)
        assertEquals(JsonNull, reported.getValue("workflow-reconstruct-evidence-only").getValue("agentContractVersion"))
        assertEquals("true", reported.getValue("workflow-explore-tools").getValue("launch").jsonObject.getValue("executesBinary").jsonPrimitive.content)
        assertEquals(JsonNull, reported.getValue("workflow-build").getValue("launch"))
        val unknown = webWorkflowCapabilities(adapters, WebHarnessReadiness("unavailable", "PROBE_TIMEOUT", "timed out"))
        assertTrue(unknown.filter { it["launch"] != JsonNull }.all { it.getValue("state").jsonPrimitive.content == "unknown" })
        val text = reported.values.joinToString()
        assertFalse(text.contains("/tmp") || text.contains(Path.of("").toAbsolutePath().toString()), "a capability exposed a host path")
        // Inert test registrations keep the general preview refusal rather than claiming production launch facts.
        val inert = webWorkflowCapabilities(listOf(object : DurableWebWorkflowAdapter {
            override val workflow = WorkflowKind.EXPLORE
            override val limits = WebWorkflowDefaults.EXPLORE
            override fun execute(context: DurableWebWorkflowContext) = DurableWebWorkflowOutcome.Completed()
        }), readiness)
        assertEquals(listOf("PREVIEW_UNAVAILABLE"), inert.map { it.getValue("reasonCode").jsonPrimitive.content })
    }

    @Test
    fun `explore, reconstruction and repair publish one validated acceptance and restart never repeats it`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("pipeline.elf", elfFixture())
        val engines = FakeEngines()
        lateinit var accepted: WorkflowAcceptanceReference
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            fun start(request: NewWorkflowAttempt, key: String) = service.requestDurableStart(job.id, version(service, job.id), request, key)
            val explored = start(NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE), "pipeline_explore_start").attempt
            assertEquals(WorkflowRunState.COMPLETED, explored.state); assertNull(explored.candidate)
            val reconstructed = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "pipeline_reconstruct_start").attempt
            assertEquals(baseCandidate(), reconstructed.candidate); assertNull(reconstructed.acceptedRevision)
            assertEquals(WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED, reconstructed.recoveryDisposition)
            val repaired = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                "agent-acp"), "pipeline_repair_start_01").attempt
            assertEquals(WorkflowRunState.COMPLETED, repaired.state)
            accepted = assertNotNull(repaired.acceptedRevision)
            assertEquals(repaired.candidate, WorkflowCandidate(accepted.revisionId, accepted.sourceSha256))
            assertNotEquals(baseCandidate(), repaired.candidate, "the repaired revision is a new source identity")
            assertEquals(accepted, service.presentation(job.id).snapshot!!.acceptedRevision)
            assertEquals("repair-graph", accepted.artifactId)
            // The selected input revision's retained evidence was copied, never modified in place.
            val input = store.runReportsDirectory(job.id, reconstructed.runId).resolve("source-tree")
            assertEquals("base", input.resolve("code.c").readText())
            assertFalse(Files.exists(input.resolve("reports/repair-revisions")))
            assertEquals(3, engines.calls.get())
        }
        val before = root.resolve(job.id).resolve("workflow-state.json").readBytes()
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            val reconciliation = assertNotNull(service.startupReconciliation())
            assertEquals(0, reconciliation.publishedAcceptances)
            assertEquals(1, reconciliation.dispositions[WorkflowRecoveryDisposition.ACCEPTED])
            assertEquals(accepted, service.presentation(job.id).snapshot!!.acceptedRevision)
        }
        assertContentEquals(before, root.resolve(job.id).resolve("workflow-state.json").readBytes())
        assertEquals(3, engines.calls.get(), "restart executed an engine")
    }

    @Test
    fun `production policy never accepts a release-ineligible test-only repair graph`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("test-only.elf", elfFixture())
        service(store, adapters(FakeEngines())).use { service ->
            service.initializeExistingStorage()
            fun start(request: NewWorkflowAttempt, key: String) = service.requestDurableStart(job.id, version(service, job.id), request, key)
            val reconstructed = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "test_only_reconstruct_01").attempt
            val repaired = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                "agent-acp"), "test_only_repair_start_1").attempt
            assertEquals(WorkflowRunState.COMPLETED, repaired.state); assertNotNull(repaired.candidate)
            assertNotNull(repaired.usage, "committed repair publication must retain the final measured usage")
            assertTrue(repaired.endedAt!!.isAfter(repaired.startedAt!!), "repair completion must not record zero elapsed time")
            assertNull(repaired.acceptedRevision); assertTrue(repaired.publicationPending)
            assertNull(service.presentation(job.id).snapshot!!.acceptedRevision)
        }
    }

    @Test
    fun `production options declare no resume and retry a failed repair from its recorded revision`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("recover.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            fun start(request: NewWorkflowAttempt, key: String) = service.requestDurableStart(job.id, version(service, job.id), request, key)
            val reconstructed = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "recover_reconstruct_01").attempt
            engines.repairBody = { error("inert repair failure") }
            val failed = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                "agent-acp"), "recover_repair_first_1").attempt
            assertEquals(WorkflowRunState.FAILED, failed.state)
            val controls = service.attemptControls(job.id, failed.runId)
            assertNull(controls.retryReason, "retry of a recorded candidate input was refused")
            assertEquals("RESUME_UNSUPPORTED", controls.resumeReason)
            assertEquals("RESUME_UNSUPPORTED", assertFailsWith<WebJobServiceException> {
                service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RESUME, failed.inputRevisionId, "recover_resume_refused")
            }.code)
            engines.repairBody = { project -> acceptRepairGraph(project) }
            val retried = service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                failed.inputRevisionId, "recover_retry_repair_1").attempt
            assertEquals(failed.runId, retried.previousRunId); assertEquals("agent-acp", retried.harnessCapabilityId)
            assertEquals(WorkflowRunState.COMPLETED, retried.state); assertNotNull(retried.acceptedRevision)
            // The retry copied the selected revision afresh; the failed attempt's evidence and the input stay untouched.
            assertEquals("base", store.runReportsDirectory(job.id, reconstructed.runId).resolve("source-tree/code.c").readText())
        }
    }

    @Test
    fun `retry never substitutes a different agent for a recorded missing agent harness`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("retry.elf", elfFixture())
        var executions = 0
        // An agent-contacting option: its harness choice decides which agent receives the job's evidence.
        val original = object : DurableWebWorkflowAdapter {
            override val workflow = WorkflowKind.RECONSTRUCT
            override val harnessCapabilityId = "recorded-harness"
            override val limits = WebWorkflowDefaults.RECONSTRUCT_AGENT
            override val launch = DurableWebWorkflowLaunch(DurableWebWorkflowMode.AGENT, executesBinary = false,
                contactsAgent = true, requiredTools = listOf("agent-harness"))
            override fun execute(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome {
                executions++; return DurableWebWorkflowOutcome.Failed()
            }
        }
        lateinit var failed: WorkflowAttempt
        service(store, listOf(original)).use { service ->
            service.initializeExistingStorage()
            failed = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(original.workflow,
                original.limits, harnessCapabilityId = original.harnessCapabilityId), "recorded_harness_start").attempt
        }
        val replacement = object : DurableWebWorkflowAdapter by original { override val harnessCapabilityId = "different-harness" }
        service(store, listOf(replacement)).use { service ->
            service.initializeExistingStorage()
            assertEquals("WORKFLOW_UNAVAILABLE", service.attemptControls(job.id, failed.runId).retryReason)
            assertCode("WORKFLOW_UNAVAILABLE") {
                service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, "no_harness_fallback")
            }
        }
        assertEquals(1, executions)
    }

    @Test
    fun `a failed agent inspection blocks agent options even when sandbox helpers are missing`() = withRoot { root ->
        val environment = mapOf("ACP_HARNESS" to "legacy-openai", "BASE_URL" to "https://example.invalid/v1",
            "API_KEY" to "legacy-key", "MODEL" to "legacy-model")
        // No helper files exist: the aggregate harness state is already SANDBOX_HELPER_MISSING.
        val passive = WebHarnessReadinessProjector.passiveReadiness(environment, root.resolve("bwrap"), root.resolve("timeout"), { true })
        assertEquals("SANDBOX_HELPER_MISSING", passive.reasonCode); assertTrue(passive.prerequisites!!.agent.available)
        val failed = passive.withAgentInspection(WebAgentPreflightSnapshot("failed", "inspection_1", WebAgentPreflight.REASON_FAILED,
            passive.configurationIdentity))
        assertEquals(WebAgentPreflight.REASON_FAILED, failed.prerequisites!!.agent.reasonCode)
        val reported = webWorkflowCapabilities(adapters(FakeEngines()), failed).associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals("unavailable", reported.getValue("workflow-reconstruct-agent").getValue("state").jsonPrimitive.content)
        assertEquals(WebAgentPreflight.REASON_FAILED, reported.getValue("workflow-reconstruct-agent").getValue("reasonCode").jsonPrimitive.content)
        // An inspection of a different configuration says nothing about the current agent.
        val foreign = passive.withAgentInspection(WebAgentPreflightSnapshot("failed", "inspection_2", WebAgentPreflight.REASON_FAILED, "other_configuration"))
        assertTrue(foreign.prerequisites!!.agent.available)
    }

    @Test
    fun `retry keeps recorded limits and rechecks prerequisites while replay stays read-only`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("retry-limits.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val lowered = WebWorkflowDefaults.RECONSTRUCT_AGENT.copy(maxToolCalls = 10uL, wallClockMs = 600_000uL, idleMs = 60_000uL)
            engines.reconstructBody = { _, _, _ -> error("inert agent failure") }
            val failed = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, lowered, harnessCapabilityId = "agent-acp"), "retry_limits_first_01").attempt
            assertEquals(WorkflowRunState.FAILED, failed.state); assertEquals(lowered, failed.limits)
            val calls = engines.calls.get()
            val agentMissing = WebWorkflowPrerequisites(WebPrerequisite(false, "AGENT_PREFLIGHT_FAILED", "The last operator inspection could not start the configured agent."),
                WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE)
            val refused = assertFailsWith<WebJobServiceException> {
                service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, "retry_without_agent_1", agentMissing)
            }
            assertEquals("WORKFLOW_PREREQUISITE_UNAVAILABLE", refused.code); assertEquals(calls, engines.calls.get())
            engines.reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "base") }
            val retried = service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, "retry_with_agent_01").attempt
            assertEquals(lowered, retried.limits, "retry raised the predecessor's recorded limits")
            assertEquals(WorkflowRunState.COMPLETED, retried.state)
            // Replaying the admitted command never rechecks readiness or executes again.
            val replay = service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY, null, "retry_with_agent_01", agentMissing)
            assertTrue(replay.replayed); assertEquals(retried.runId, replay.attempt.runId); assertEquals(calls + 1, engines.calls.get())
        }
    }

    @Test
    fun `an input that already validates publishes its accepted root baseline`() = withRoot { root ->
        for (acceptTestOnly in listOf(true, false)) {
            val store = JobStore(root.resolve("jobs-$acceptTestOnly")); val job = store.createFromUpload("baseline.elf", elfFixture())
            val engines = FakeEngines().apply { repairBody = { project -> acceptRepairBaseline(project) } }
            service(store, adapters(engines, acceptTestOnly)).use { service ->
                service.initializeExistingStorage()
                fun start(request: NewWorkflowAttempt, key: String) = service.requestDurableStart(job.id, version(service, job.id), request, key)
                val reconstructed = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "baseline_reconstruct_01").attempt
                val startedRepair = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                    "agent-acp"), "baseline_repair_start_01").attempt
                val repaired = service.getAttempt(job.id, startedRepair.runId)
                assertEquals(WorkflowRunState.COMPLETED, repaired.state)
                assertNotNull(repaired.usage, "committed baseline repair must retain measured usage")
                assertTrue(repaired.endedAt!!.isAfter(repaired.startedAt!!))
                val history = readProjectRecordedRepairHistory(store.runReportsDirectory(job.id, repaired.runId).resolve("source-tree"))
                val baseline = assertNotNull(history.snapshot?.acceptedBaseline, "the accepted root was not projected")
                assertEquals(WorkflowCandidate(webSourceRevisionId(baseline.sourceRevisionSha256), baseline.sourceRevisionSha256), repaired.candidate)
                if (acceptTestOnly) {
                    val accepted = assertNotNull(repaired.acceptedRevision)
                    assertEquals(baseline.identity.value, accepted.graphNodeId)
                } else assertNull(repaired.acceptedRevision, "a test-only baseline proof became release acceptance")
            }
        }
    }

    @Test
    fun `restart distinguishes queued, interrupted, unpublished and accepted attempts without executing work`() = withRoot { root ->
        val store = JobStore(root)
        val queued = store.createFromUpload("queued.elf", elfFixture())
        val running = store.createFromUpload("running.elf", elfFixture())
        val pending = store.createFromUpload("pending.elf", elfFixture())
        val accepted = store.createFromUpload("accepted.elf", elfFixture())
        val repair = NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")
        lateinit var acceptedReference: WorkflowAcceptanceReference
        WorkflowAttemptStore.open(root).use { owner ->
            fun snapshot(jobId: String) = (owner.inspect(jobId) as WorkflowJobInspection.Available).snapshot
            owner.create(queued.id, snapshot(queued.id).version, NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE))
            val active = owner.create(running.id, snapshot(running.id).version, NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE)).attempt
            owner.transition(running.id, active.runId, active.version, WorkflowTransition.Start)
            // A completed repair whose canonical graph accepted its head, but whose acceptance was never recorded.
            fun completedRepair(jobId: String): WorkflowAttempt {
                val queuedRepair = owner.create(jobId, snapshot(jobId).version, repair).attempt
                val startedRepair = owner.transition(jobId, queuedRepair.runId, queuedRepair.version, WorkflowTransition.Start).attempt
                val project = store.runReportsDirectory(jobId, startedRepair.runId, create = true).resolve("source-tree")
                writeSourceTree(project, "base"); acceptRepairGraph(project)
                return owner.transition(jobId, startedRepair.runId, startedRepair.version, WorkflowTransition.Finish(
                    WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, acceptedHeadCandidate(project))).attempt
            }
            completedRepair(pending.id)
            val done = completedRepair(accepted.id)
            acceptedReference = assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(store.get(accepted.id), done,
                store.runReportsDirectory(accepted.id, done.runId)), allowTestOnly = true))
            assertNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(store.get(accepted.id), done,
                store.runReportsDirectory(accepted.id, done.runId))), "production policy accepted a test-only graph")
            owner.recordAcceptedRevision(accepted.id, done.runId, snapshot(accepted.id).version, done.version, acceptedReference)
        }
        val acceptedBefore = root.resolve(accepted.id).resolve("workflow-state.json").readBytes()
        val engines = FakeEngines()
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            fun latest(jobId: String) = service.presentation(jobId).snapshot!!.latestRun!!
            assertEquals(WorkflowRunState.INTERRUPTED, latest(queued.id).state)
            assertEquals(WorkflowRecoveryDisposition.QUEUED_NOT_STARTED, latest(queued.id).recoveryDisposition)
            assertEquals(WorkflowRecoveryDisposition.INTERRUPTED_ACTIVE, latest(running.id).recoveryDisposition)
            assertEquals(WorkflowTerminalReason.PROCESS_INTERRUPTED, latest(running.id).terminalReason)
            val published = assertNotNull(latest(pending.id).acceptedRevision, "verified completed work was not reconciled")
            assertEquals(WorkflowCandidate(published.revisionId, published.sourceSha256), latest(pending.id).candidate)
            assertEquals(acceptedReference, latest(accepted.id).acceptedRevision)
            val reconciliation = assertNotNull(service.startupReconciliation())
            assertEquals(1, reconciliation.publishedAcceptances)
            assertEquals(mapOf(WorkflowRecoveryDisposition.QUEUED_NOT_STARTED to 1, WorkflowRecoveryDisposition.INTERRUPTED_ACTIVE to 1,
                WorkflowRecoveryDisposition.ACCEPTED to 2, WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED to 0),
                reconciliation.dispositions.filterKeys { it != WorkflowRecoveryDisposition.TERMINAL && it != WorkflowRecoveryDisposition.UNFINISHED })
        }
        assertContentEquals(acceptedBefore, root.resolve(accepted.id).resolve("workflow-state.json").readBytes(), "an accepted job changed on restart")
        val states = listOf(queued, running, pending, accepted).associate { it.id to root.resolve(it.id).resolve("workflow-state.json").readBytes() }
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            service.initializeExistingStorage()
            assertEquals(0, assertNotNull(service.startupReconciliation()).publishedAcceptances)
        }
        states.forEach { (jobId, bytes) -> assertContentEquals(bytes, root.resolve(jobId).resolve("workflow-state.json").readBytes(), jobId) }
        assertEquals(0, engines.calls.get(), "restart executed an adapter engine")
    }

    @Test
    fun `production restart never promotes metadata after source or blob evidence is lost`() = withRoot { root ->
        for (damage in listOf("changed-source", "missing-source", "corrupt-blob", "missing-blob")) {
            val storage = root.resolve(damage)
            val store = JobStore(storage)
            val job = store.createFromUpload("pending.elf", elfFixture())
            lateinit var completed: WorkflowAttempt
            WorkflowAttemptStore.open(storage).use { owner ->
                val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
                val queued = owner.create(job.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
                    WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")).attempt
                val started = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
                val project = store.runReportsDirectory(job.id, started.runId, create = true).resolve("source-tree")
                writeSourceTree(project, "base"); acceptRepairGraph(project)
                completed = owner.transition(job.id, started.runId, started.version, WorkflowTransition.Finish(
                    WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, acceptedHeadCandidate(project))).attempt
                val source = project.resolve("code.c")
                val blob = project.resolve("reports/repair-revisions/blobs/${sha256("repaired".toByteArray())}")
                assertTrue(Files.isRegularFile(blob), "the accepted-head blob fixture is missing")
                when (damage) {
                    "changed-source" -> source.writeText("unvalidated edit")
                    "missing-source" -> Files.delete(source)
                    "corrupt-blob" -> blob.writeText("corrupt")
                    "missing-blob" -> Files.delete(blob)
                }
                // This diagnostic view deliberately survives damaged authoritative evidence.
                assertEquals(RepairHistoryReadStatus.RECORDED, readProjectRecordedRepairHistory(project).status)
                assertNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(job, completed, project.parent)))
            }
            val before = storage.resolve(job.id).resolve("workflow-state.json").readBytes()
            val engines = FakeEngines()
            service(store, adapters(engines)).use { service ->
                service.initializeExistingStorage()
                assertNull(service.getAttempt(job.id, completed.runId).acceptedRevision)
            }
            assertContentEquals(before, storage.resolve(job.id).resolve("workflow-state.json").readBytes())
            assertEquals(0, engines.calls.get())
        }
    }

    @Test
    fun `startup graph captures share the recovery budget and preserve partial publication uncertainty`() = withRoot { root ->
        val store = JobStore(root)
        val jobs = List(2) { store.createFromUpload("pending.elf", elfFixture()) }.sortedBy { it.id }
        val attempts = jobs.associate { it.id to completedRepairFixture(store, it) }
        fun metadataBytes(job: Job) = Files.size(root.resolve("${job.id}/job.json")) + Files.size(root.resolve("${job.id}/workflow-state.json"))
        var firstCaptureBytes = 0L
        val first = jobs.first()
        assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(first, attempts.getValue(first.id),
            store.runReportsDirectory(first.id, attempts.getValue(first.id).runId), reserveCapture = { firstCaptureBytes += it }), allowTestOnly = true))
        val second = jobs.last()
        val secondGraph = store.runReportsDirectory(second.id, attempts.getValue(second.id).runId).resolve("source-tree/reports/repair-revisions/graph.json")
        // Admit both metadata passes, the first attestation and its two publication rechecks, but
        // refuse the next graph BEFORE reading its body. The first publication is already durable.
        val allowance = jobs.sumOf(::metadataBytes) + 3 * metadataBytes(first) + metadataBytes(second) + firstCaptureBytes + Files.size(secondGraph) - 1
        val engines = FakeEngines()
        service(store, adapters(engines, acceptTestOnly = true)).use { service ->
            val failure = assertFailsWith<WorkflowStoreException> {
                service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            }
            assertEquals("STORE_LIMIT", failure.code); assertTrue(failure.outcomeUnknown)
        }
        WorkflowAttemptStore.open(root).use { owner ->
            fun latest(job: Job) = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.latestRun!!
            assertNotNull(latest(first).acceptedRevision)
            assertNull(latest(second).acceptedRevision)
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `startup cancellation reaches graph capture units even when the reader withholds its failure`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("pending.elf", elfFixture())
        val completed = completedRepairFixture(store, job)
        var cancelled = false
        var captures = 0
        val engines = FakeEngines()
        val repair = RepairWorkflowAdapter(engines, FAST, "agent-acp", true)
        val observed = object : DurableWebWorkflowAdapter by repair {
            override val publication = DurableWebWorkflowPublication { context ->
                assertNotNull(repair.publication).verify(context.copy(reserveCapture = { bytes ->
                    context.reserveCapture(bytes)
                    captures++
                    cancelled = true
                }))
            }
        }
        val before = root.resolve("${job.id}/workflow-state.json").readBytes()
        service(store, listOf(observed)).use { service ->
            val failure = assertFailsWith<WorkflowStoreException> {
                service.initializeExistingStorage(WorkflowStartupRecoveryLimits()) { cancelled }
            }
            assertEquals("RECOVERY_CANCELLED", failure.code); assertTrue(failure.outcomeUnknown)
        }
        assertEquals(1, captures, "a read unit followed the cancellation latch")
        assertContentEquals(before, root.resolve("${job.id}/workflow-state.json").readBytes())
        WorkflowAttemptStore.open(root).use { owner ->
            assertNull((owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.attempts.single { it.runId == completed.runId }.acceptedRevision)
        }
        assertEquals(0, engines.calls.get())
    }

    private fun completedRepairFixture(store: JobStore, job: Job): WorkflowAttempt = WorkflowAttemptStore.open(store.storageRoot).use { owner ->
        val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
        val queued = owner.create(job.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
            WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")).attempt
        val started = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
        val project = store.runReportsDirectory(job.id, started.runId, create = true).resolve("source-tree")
        writeSourceTree(project, "base"); acceptRepairGraph(project)
        owner.transition(job.id, started.runId, started.version, WorkflowTransition.Finish(
            WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, acceptedHeadCandidate(project))).attempt
    }

    @Test
    fun `source tree copies refuse links and never follow them`() = withRoot { root ->
        val source = root.resolve("source").createDirectories(); source.resolve("code.c").writeText("base")
        val outside = root.resolve("outside.txt").also { it.writeText("private") }
        Files.createSymbolicLink(source.resolve("link"), outside)
        assertFails { copyWebSourceTree(source, root.resolve("copy")) }
        assertFalse(Files.exists(root.resolve("copy/link")))
    }

    private class FakeEngines : WebWorkflowEngines {
        val calls = AtomicInteger()
        val modes = mutableListOf<WebReconstructionMode>()
        var exploreBody: (Path) -> Unit = { reports -> Files.createDirectories(reports); reports.resolve("exploration.json").writeText("{}") }
        var reconstructBody: (Path, WebReconstructionMode, AgentWorkflowProgress) -> Unit = { reports, mode, _ ->
            modes += mode; writeSourceTree(reports.resolve("source-tree"), "base")
        }
        var ownedRepair: ((Path, RepairPublicationOwner) -> RepairPublicationCommitment)? = null
        var lastPublication: RepairPublicationCommitment? = null
        var repairBody: (Path) -> Unit = { project -> acceptRepairGraph(project) }
        var afterReconstructPublication: () -> Unit = {}
        var activity: () -> Unit = {}
        override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) {
            calls.incrementAndGet(); this.activity = activity; exploreBody(reportsDirectory)
        }
        override fun reconstruct(
            binary: Path,
            reportsDirectory: Path,
            mode: WebReconstructionMode,
            progress: AgentWorkflowProgress,
            workspace: ReconstructionOutputWorkspace,
            publicationAdmission: () -> Unit,
            onCommittedPublication: () -> Unit,
        ) {
            calls.incrementAndGet()
            val publication = workspace.publish(setOf("source-tree", "source-tree.zip", "reconstruction.json", ".decomp-agent-sessions"),
                { stage -> reconstructBody(stage, mode, progress) }, publicationAdmission, onCommittedPublication)
            if (publication == decompengine.project.PublicationResult.PENDING)
                throw decompengine.project.ReconstructionPublicationPendingException()
            afterReconstructPublication()
        }
        var repairRecoveryComplete = true
        var repairStatus = RepairRunStatus.FULLY_ACCEPTED
        override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String, owner: RepairPublicationOwner?): WebRepairResult {
            calls.incrementAndGet(); check(harness == "acp")
            val publication = ownedRepair?.invoke(project, requireNotNull(owner))
            if (publication == null) repairBody(project)
            lastPublication = publication
            // As the production runtime does from its run state: the run this dispatch created is the graph's newest.
            val graphRunId = publication?.invocation?.runId
                ?: readProjectRecordedRepairHistory(project).snapshot?.runs?.maxOfOrNull { it.identity.value }
            return WebRepairResult(repairStatus, publication, repairRecoveryComplete, graphRunId)
        }
    }

    private fun adapters(engines: WebWorkflowEngines, acceptTestOnly: Boolean = false): List<DurableWebWorkflowAdapter> = listOf(
        ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList()),
        RepairWorkflowAdapter(engines, FAST, "agent-acp", acceptTestOnly),
    )
    private fun service(store: JobStore, adapters: List<DurableWebWorkflowAdapter>, executor: Executor? = Executor(Runnable::run),
        storeFaultInjector: (Path) -> WorkflowAttemptStore = { WorkflowAttemptStore.open(it, Clock.systemUTC()) }) = WebJobService(store,
        JobAnalyzer { _, _ -> throw AssertionError("legacy analyzer fallback") },
        JobReconstructor { _, _ -> throw AssertionError("legacy reconstructor fallback") }, executor,
        durableAdapters = adapters, attemptStoreFactory = storeFaultInjector)
    private fun context(root: Path, reports: Path, limits: WorkflowExecutionLimits): DurableWebWorkflowContext {
        Files.createDirectories(reports)
        Files.write(root.resolve("input.elf"), elfFixture())
        val job = Job("a".repeat(32), "fixture.elf", "uploaded", "2026-01-01T00:00:00Z", sizeBytes = 1,
            binaryPath = root.resolve("input.elf"), metadata = decompengine.binary.ElfMetadataReader.read(elfFixture()))
        val attempt = WorkflowAttempt("run_fixture", job.id, WorkflowKind.EXPLORE, WorkflowRunState.RUNNING, "version_fixture",
            java.time.Instant.now(), java.time.Instant.now(), null, null, null, null, limits, null, null, null, null)
        return DurableWebWorkflowContext(job, attempt, reports)
    }
    private fun request(root: Path) = AgentExecutionRequest("inert", listOf(AgentWorkspaceRoot("project", root)), accessPolicy = AgentAccessPolicy(emptyList()))
    private fun version(service: WebJobService, jobId: String) = webJob(service.presentation(jobId)).getValue("version").jsonPrimitive.content
    private fun assertCode(code: String, operation: () -> Unit) = assertEquals(code, assertFailsWith<WebJobServiceException> { operation() }.code)
    private fun assertLimitExhausted(outcome: DurableWebWorkflowOutcome) =
        assertEquals(WorkflowTerminalReason.LIMIT_EXHAUSTED, assertIs<DurableWebWorkflowOutcome.Failed>(outcome).reason)
    private fun withRoot(operation: (Path) -> Unit) {
        val root = createTempDirectory("production-workflows-")
        try { operation(root) } finally { root.toFile().deleteRecursively() }
    }

    private companion object {
        val FAST = BoundedWorkflowExecutor(pollMillis = 10, outputPollMillis = 10)
        val PROFILE = DeclarativeRepairIndexProfile("web-workflow-fixture", RepairIndexLayout(listOf("code.c"), listOf("code.c"),
            modules = listOf(RepairModuleEvidence("fixture-module", listOf("code.c")))))
        val INPUTS = listOf(ProcessInput("fixture-case"))

        fun baseSha(): String = sha256("base".toByteArray())
        fun baseCandidate() = WorkflowCandidate(webSourceRevisionId(baseSha()), baseSha())

        /** A minimal source tree and schema-3 build contract; the digest is an inert fixture value. */
        fun writeSourceTree(tree: Path, content: String) {
            tree.resolve("reports").createDirectories()
            tree.resolve("code.c").writeText(content)
            tree.resolve("reports/build_contract.json").writeText("""{"schemaVersion":3,"sourceRevisionSha256":"${sha256(content.toByteArray())}"}""")
        }

        /** Records a real fully accepted graph head through the test-only publication mode. */
        fun acceptRepairGraph(project: Path) {
            ModuleRevisionGraph.open(project, PROFILE).use { graph ->
                graph.enableRunContract(); graph.retainRegressionInputs(INPUTS); graph.beginRun(2, 60_000)
                graph.bindOriginalBinary(sha256("reference".toByteArray())); graph.bindExpectedObservations(sha256("expected".toByteArray()))
                val corpus = graph.retainedRegressionCorpus()
                val attempt = graph.beginAttempt(listOf("code.c"), RevisionRepairMetadata(1, "compile", "inert prompt", "inert summary",
                    corpus.inputs.map { it.id }, RepairEvidence("compile", "inert diagnostic"), corpus.sha256,
                    publicationMode = RepairPublicationMode.TEST_ONLY_NON_RELEASE))
                graph.installCandidate(attempt, mapOf("code.c" to "repaired".toByteArray()))
                val state = graph.snapshot
                graph.accept(attempt, RepairEvidence("valid", "inert summary"), RepairValidationProof(
                    repairCandidateSourceSha256(graph.candidateSources(attempt)), state.profileSha256, state.indexSha256, corpus.sha256,
                    sha256("reference".toByteArray()), sha256("rebuilt".toByteArray()), sha256("runtime".toByteArray()),
                    sha256("evidence".toByteArray()), true, RepairValidationAssurance.TEST_ONLY_HOST_PROCESS))
            }
        }

        /** Records a FULLY_ACCEPTED run whose accepted head is the unchanged root, as a validated baseline does. */
        fun acceptRepairBaseline(project: Path) {
            ModuleRevisionGraph.open(project, PROFILE).use { graph ->
                graph.enableRunContract(); graph.retainRegressionInputs(INPUTS); graph.beginRun(2, 60_000)
                graph.bindOriginalBinary(sha256("reference".toByteArray())); graph.bindExpectedObservations(sha256("expected".toByteArray()))
                val state = graph.snapshot
                graph.acceptAssessedBaseline(RepairValidationProof(repairCandidateSourceSha256(graph.candidateSources()), state.profileSha256,
                    state.indexSha256, graph.retainedRegressionCorpus().sha256, sha256("reference".toByteArray()), sha256("rebuilt".toByteArray()),
                    sha256("runtime".toByteArray()), sha256("evidence".toByteArray()), true, RepairValidationAssurance.TEST_ONLY_HOST_PROCESS),
                    RepairEvidence("valid", "inert baseline"))
            }
        }

        fun acceptedHeadCandidate(project: Path): WorkflowCandidate {
            val history = readProjectRecordedRepairHistory(project)
            check(history.status == RepairHistoryReadStatus.RECORDED)
            val snapshot = checkNotNull(history.snapshot)
            val sha = checkNotNull(snapshot.attempts.single { it.identity == snapshot.fullyAcceptedHead }.sourceRevisionSha256)
            return WorkflowCandidate(webSourceRevisionId(sha), sha)
        }
    }
}
