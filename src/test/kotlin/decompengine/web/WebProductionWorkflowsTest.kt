package decompengine.web

import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentToolEvent
import decompengine.agent.AgentToolStatus
import decompengine.agent.AgentWorkflowProgress
import decompengine.agent.AgentWorkspaceRoot
import decompengine.jobs.*
import decompengine.project.sha256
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
import java.nio.file.Path
import java.time.Clock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.*

/** Inert engines only: no binary, Ghidra, sandbox or model agent runs in these controls. */
@ExtendWith(RecoveryMatrixEvidence::class)
class WebProductionWorkflowsTest {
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
        assertFailsWith<IllegalArgumentException> { run(contextFor("run_third", "publication_third")) }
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
            // The production publisher refuses this ROOT baseline (#2017); nothing is published.
            assertEquals(0, assertNotNull(service.startupReconciliation()).publishedAcceptances)
        }
        assertContentEquals(before, metadata.readBytes())
        assertEquals(2, engines.calls.get())
    }

    @Test
    fun `a withheld acceptance is published exactly once across two restarts without dispatching again`() = withRoot { root ->
        for (withhold in listOf("budget", "interrupt")) {
            val store = JobStore(root.resolve(withhold))
            val job = store.createFromUpload("restart.elf", elfFixture())
            val engines = FakeEngines().also { it.ownedRepair = ::commitReleaseObservation }
            val live = when (withhold) {
                // The live attestation runs out of its single read allowance before the graph body.
                "budget" -> adapters(engines, RepairAcceptanceReadLimits(maximumBytes = 1))
                // The live attestation is interrupted at its first checkpoint.
                else -> adapters(engines).map { adapter ->
                    if (adapter !is RepairWorkflowAdapter) adapter else object : DurableWebWorkflowAdapter by adapter {
                        override val publication = DurableWebWorkflowPublication { context ->
                            adapter.publication.verify(context.copy(checkpoint = { throw InterruptedException("withheld") }))
                        }
                    }
                }
            }
            val repair = service(store, live).use { service ->
                service.initializeExistingStorage()
                val input = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                        harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "restart_reconstruct_01").attempt
                val repair = service.requestDurableStart(job.id, version(service, job.id),
                    NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, input.candidate!!.revisionId, "agent-acp"),
                    "restart_repair_start_01").attempt
                // The direct executor ran the task on this thread; publication restored the interrupt it observed.
                assertEquals(withhold == "interrupt", Thread.interrupted(), withhold)
                assertEquals(WorkflowRunState.COMPLETED, repair.state, withhold)
                assertNotNull(repair.repairBinding, withhold)
                assertNull(repair.acceptedRevision, withhold)
                assertEquals(WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED, repair.recoveryDisposition, withhold)
                repair
            }
            assertEquals(2, engines.calls.get(), withhold)
            val metadata = store.storageRoot.resolve(job.id).resolve("workflow-state.json")
            val published = service(store, adapters(engines)).use { service ->
                service.initializeExistingStorage()
                assertEquals(1, assertNotNull(service.startupReconciliation()).publishedAcceptances, withhold)
                val latest = service.presentation(job.id).snapshot!!.latestRun!!
                assertEquals(repair.runId, latest.runId)
                assertEquals(WorkflowRecoveryDisposition.ACCEPTED, latest.recoveryDisposition)
                val accepted = assertNotNull(latest.acceptedRevision)
                assertEquals(repair.candidate, WorkflowCandidate(accepted.revisionId, accepted.sourceSha256))
                assertEquals(repair.repairBinding!!.graphNodeId, accepted.graphNodeId)
                assertEquals(repair.repairBinding!!.graphSha256, accepted.artifactSha256)
                accepted
            }
            val after = metadata.readBytes()
            service(store, adapters(engines)).use { service ->
                service.initializeExistingStorage()
                val reconciliation = assertNotNull(service.startupReconciliation())
                assertEquals(0, reconciliation.publishedAcceptances, withhold)
                assertEquals(1, reconciliation.dispositions[WorkflowRecoveryDisposition.ACCEPTED], withhold)
                // Only the reconstruction input remains an unpublished candidate; it has no publisher.
                assertEquals(1, reconciliation.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED], withhold)
                assertEquals(published, service.presentation(job.id).snapshot!!.acceptedRevision)
            }
            assertContentEquals(after, metadata.readBytes(), "the second restart changed the published attempt")
            assertEquals(2, engines.calls.get(), "a restart dispatched work again")
        }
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
        // The read-only acceptance verifier is registered; execution stays gated on the validator below.
        assertNotNull(RepairWorkflowAdapter(FakeEngines(), FAST, "agent-acp").publication)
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
    fun `agent reconstruction retains an explicit zero from a receipt without tool events`() = withRoot { root ->
        val engines = FakeEngines()
        engines.reconstructBody = { reports, _, progress ->
            Files.createDirectories(reports)
            progress.beginTask("module", request(root)).complete(decompengine.agent.AgentExecutionReceipt(
                decompengine.agent.AgentExecutionRequestBinding(decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION, "a".repeat(64), "b".repeat(64)),
                decompengine.agent.AgentExecutionOutcome.Returned(decompengine.agent.AgentExecutionResult(
                    decompengine.agent.AgentStopReason.COMPLETED, usage = decompengine.agent.AgentUsage(toolCalls = 0)))))
        }
        val agent = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true)
        val outcome = assertIs<DurableWebWorkflowOutcome.Completed>(agent.execute(
            context(root, root.resolve("receipt-zero"), WebWorkflowDefaults.RECONSTRUCT_AGENT)))
        assertEquals(0uL, outcome.usage?.toolCalls)
        assertEquals(listOf("wallClockMs", "toolCalls"), outcome.usage?.localMeasurement?.fields)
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
        assertEquals(baseCandidate(), (exhausted as DurableWebWorkflowOutcome.Failed).candidate, "candidate output is retained, not accepted")
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(agent.execute(context(root, root.resolve("agent"), WebWorkflowDefaults.RECONSTRUCT_AGENT)))
        assertEquals(baseCandidate(), completed.candidate); assertEquals(3uL, completed.usage?.toolCalls)
        val evidence = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        assertFalse(checkNotNull(evidence.launch).contactsAgent); assertTrue(checkNotNull(agent.launch).contactsAgent)
        engines.reconstructBody = { reports, mode, _ -> modes += mode; Files.createDirectories(reports) }
        val missing = assertIs<DurableWebWorkflowOutcome.Completed>(evidence.execute(context(root, root.resolve("evidence"), WebWorkflowDefaults.RECONSTRUCT_EVIDENCE)))
        assertNull(missing.usage!!.toolCalls)
        assertEquals(listOf("wallClockMs"), missing.usage!!.localMeasurement!!.fields)
        assertNull(missing.candidate, "no build contract, no candidate identity")
        assertEquals(listOf(WebReconstructionMode.AGENT, WebReconstructionMode.AGENT, WebReconstructionMode.EVIDENCE_ONLY), modes)
    }

    @Test
    fun `evidence-only reconstruction exhausts its zero tool call limit on an observed call`() = withRoot { root ->
        val engines = FakeEngines().apply {
            reconstructBody = { _, mode, progress ->
                assertEquals(WebReconstructionMode.EVIDENCE_ONLY, mode)
                progress.beginTask("module", request(root))
                    .event(AgentToolEvent(0, "call-1", "inert tool", AgentToolStatus.SUCCEEDED))
            }
        }
        val evidence = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        val outcome = evidence.execute(context(root, root.resolve("tools"), WebWorkflowDefaults.RECONSTRUCT_EVIDENCE))
        assertLimitExhausted(outcome)
        assertEquals(1uL, (outcome as DurableWebWorkflowOutcome.Failed).usage?.toolCalls)
        assertEquals(listOf("wallClockMs", "toolCalls"), outcome.usage?.localMeasurement?.fields)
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
        val described = unknown.filter { it["launch"] != JsonNull }.associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", described.getValue("workflow-repair-agent").getValue("reasonCode").jsonPrimitive.content)
        assertTrue(described.filterKeys { it != "workflow-repair-agent" }.values.all {
            it.getValue("state").jsonPrimitive.content == "unknown" && it.getValue("reasonCode").jsonPrimitive.content == "PREREQUISITES_UNKNOWN"
        })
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
        val engines = FakeEngines().also { it.ownedRepair = ::commitReleaseObservation }
        lateinit var accepted: WorkflowAcceptanceReference
        service(store, adapters(engines)).use { service ->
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
        service(store, adapters(engines)).use { service ->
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
    fun `repair admission is fenced through publication and a later repair checks its private copy`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("follow-on.elf", elfFixture())
        val engines = FakeEngines().also { it.ownedRepair = ::commitReleaseObservation }
        val registrations = adapters(engines)
        val repair = registrations.single { it.workflow == WorkflowKind.REPAIR }
        lateinit var service: WebJobService
        fun start(id: String, key: String) = service.requestDurableStart(job.id, version(service, job.id),
            NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, id, "agent-acp"), key).attempt
        var competingStarts = 0
        val observed = object : DurableWebWorkflowAdapter by repair {
            override val publication = DurableWebWorkflowPublication { context ->
                val accepted = repair.publication!!.verify(context)
                if (accepted != null) {
                    // The adapter has finished reading. Its completed candidate is selectable, but this
                    // worker still owns the job until the service commits the verified reference.
                    assertCode("ACTIVE_RUN") { start(accepted.revisionId, "concurrent_repair_start") }
                    competingStarts++
                }
                accepted
            }
        }
        service = service(store, registrations - repair + observed)
        service.use {
            service.initializeExistingStorage()
            val input = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "initial_reconstruct_start").attempt
            val first = start(input.candidate!!.revisionId, "initial_repair_start")
            val accepted = assertNotNull(first.acceptedRevision)
            assertEquals(1, competingStarts)
            val source = store.runReportsDirectory(job.id, first.runId).resolve("source-tree/code.c")
            engines.ownedRepair = null
            engines.repairBody = { copy ->
                assertTrue(copy.resolve("code.c") != source)
                assertContentEquals(ReleaseAcceptanceFixture.REPAIRED, copy.resolve("code.c").readBytes())
            }
            assertEquals(WorkflowRunState.COMPLETED, start(accepted.revisionId, "unchanged_repair_start").state)
            val before = engines.calls.get()
            source.writeText("X" + source.readText().drop(1))
            val refused = start(accepted.revisionId, "changed_repair_start")
            assertEquals(WorkflowTerminalReason.REFUSED, refused.terminalReason)
            assertNull(refused.candidate)
            assertEquals(before, engines.calls.get(), "changed bytes reached the repair engine")
        }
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
            assertNull(repaired.acceptedRevision); assertTrue(repaired.publicationPending)
            assertNull(service.presentation(job.id).snapshot!!.acceptedRevision)
        }
    }

    @Test
    fun `production options declare no resume and retry a failed repair from its recorded revision`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("recover.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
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
            engines.ownedRepair = ::commitReleaseObservation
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
    fun `an input that already validates keeps its root baseline unpublished`() = withRoot { root ->
        run {
            val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("baseline.elf", elfFixture())
            val engines = FakeEngines().apply { repairBody = { project -> acceptRepairBaseline(project) } }
            service(store, adapters(engines)).use { service ->
                service.initializeExistingStorage()
                fun start(request: NewWorkflowAttempt, key: String) = service.requestDurableStart(job.id, version(service, job.id), request, key)
                val reconstructed = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "baseline_reconstruct_01").attempt
                val repaired = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                    "agent-acp"), "baseline_repair_start_01").attempt
                assertEquals(WorkflowRunState.COMPLETED, repaired.state)
                val history = readProjectRecordedRepairHistory(store.runReportsDirectory(job.id, repaired.runId).resolve("source-tree"))
                val baseline = assertNotNull(history.snapshot?.acceptedBaseline, "the accepted root was not projected")
                assertEquals(WorkflowCandidate(webSourceRevisionId(baseline.sourceRevisionSha256), baseline.sourceRevisionSha256), repaired.candidate)
                assertNull(repaired.acceptedRevision, "a root baseline became release acceptance")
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
                return finishReleaseRepair(owner, jobId, startedRepair, project)
            }
            completedRepair(pending.id)
            val done = completedRepair(accepted.id)
            acceptedReference = assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(store.get(accepted.id), done,
                store.runReportsDirectory(accepted.id, done.runId))))
            owner.recordAcceptedRevision(accepted.id, done.runId, snapshot(accepted.id).version, done.version, acceptedReference)
        }
        val acceptedBefore = root.resolve(accepted.id).resolve("workflow-state.json").readBytes()
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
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
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            assertEquals(0, assertNotNull(service.startupReconciliation()).publishedAcceptances)
        }
        states.forEach { (jobId, bytes) -> assertContentEquals(bytes, root.resolve(jobId).resolve("workflow-state.json").readBytes(), jobId) }
        assertEquals(0, engines.calls.get(), "restart executed an adapter engine")
    }

    @Test
    fun `production restart never promotes metadata after source, blob, graph or receipt evidence is lost`() = withRoot { root ->
        for (damage in listOf("changed-source", "missing-source", "corrupt-blob", "missing-blob", "changed-graph",
            "missing-receipt", "corrupt-receipt")) {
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
                completed = finishReleaseRepair(owner, job.id, started, project)
                assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(job, completed, project.parent)))
                val binding = assertNotNull(completed.repairBinding)
                val source = project.resolve("code.c")
                val graph = project.resolve("reports/repair-revisions/graph.json")
                val receipt = project.resolve("reports/repair-revisions/validation-receipts/${binding.invocationId}_${binding.receiptSha256}.json")
                val blob = project.resolve("reports/repair-revisions/blobs/${sha256(ReleaseAcceptanceFixture.REPAIRED)}")
                assertTrue(Files.isRegularFile(receipt), "the retained receipt fixture is missing")
                assertTrue(Files.isRegularFile(blob), "the accepted-head blob fixture is missing")
                when (damage) {
                    "changed-source" -> source.writeText("unvalidated edit")
                    "missing-source" -> Files.delete(source)
                    "corrupt-blob" -> blob.writeText("corrupt")
                    "missing-blob" -> Files.delete(blob)
                    "changed-graph" -> graph.writeText(graph.readText() + " ")
                    "missing-receipt" -> Files.delete(receipt)
                    "corrupt-receipt" -> receipt.writeText("corrupt")
                }
                // This diagnostic view deliberately survives damaged authoritative evidence.
                if (damage != "changed-graph")
                    assertEquals(RepairHistoryReadStatus.RECORDED, readProjectRecordedRepairHistory(project).status, damage)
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
    fun `startup charges unrelated records once and rereads only a pending publisher's job`() = withRoot { root ->
        val store = JobStore(root)
        val other = store.createFromUpload("reconstruction.elf", elfFixture())
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val run = service.requestDurableStart(other.id, version(service, other.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "unpublished_reconstruction").attempt
            assertTrue(run.publicationPending) // Reconstruction records a candidate but has no publisher.
        }
        fun metadata(job: Job) = Files.size(root.resolve("${job.id}/job.json")) +
            Files.size(root.resolve("${job.id}/workflow-state.json"))
        val otherBytes = metadata(other)
        val calls = engines.calls.get()
        service(store, adapters(engines)).use { service ->
            // The first pass consumes the entire read budget. No repair awaits publication.
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = otherBytes)) { false }
            val result = assertNotNull(service.startupReconciliation())
            assertEquals(0, result.publishedAcceptances)
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
        }

        val pending = store.createFromUpload("repair.elf", elfFixture())
        val attempt = completedRepairFixture(store, pending)
        var evidenceBytes = 0L
        val reference = assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(pending, attempt,
            store.runReportsDirectory(pending.id, attempt.runId), reserveCapture = { evidenceBytes += it })))
        // Initial scan of both jobs, then verification and both commit checks for the pending job alone.
        val allowance = otherBytes + 4 * metadata(pending) + evidenceBytes
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            val result = assertNotNull(service.startupReconciliation())
            assertEquals(1, result.publishedAcceptances)
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.ACCEPTED])
            assertEquals(reference, service.getAttempt(pending.id, attempt.runId).acceptedRevision)
        }
        assertEquals(calls, engines.calls.get())
    }

    @Test
    fun `the initial scan excludes unbound production repairs without excluding other repair publishers`() = withRoot { root ->
        val store = JobStore(root)
        val (unboundJob, boundJob) = List(2) { store.createFromUpload("repair.elf", elfFixture()) }.sortedBy { it.id }
        val candidate = WorkflowCandidate("revision_unbound", "a".repeat(64))
        val unbound = WorkflowAttemptStore.open(root).use { owner ->
            val snapshot = (owner.inspect(unboundJob.id) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(unboundJob.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
                WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")).attempt
            val started = owner.transition(unboundJob.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            owner.transition(unboundJob.id, started.runId, started.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, candidate)).attempt
        }
        assertTrue(unbound.publicationPending)
        assertNull(unbound.repairBinding)
        val bound = completedRepairFixture(store, boundJob)
        var evidence = 0L
        val expected = assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(boundJob, bound,
            store.runReportsDirectory(boundJob.id, bound.runId), reserveCapture = { evidence += it })))
        fun metadata(job: Job) = Files.size(root.resolve("${job.id}/job.json")) + Files.size(root.resolve("${job.id}/workflow-state.json"))
        // Even one reread of the earlier unbound repair would displace the later acceptance.
        val allowance = metadata(unboundJob) + 4 * metadata(boundJob) + evidence
        val engines = FakeEngines()
        val repair = RepairWorkflowAdapter(engines, FAST, "agent-acp")
        service(store, listOf(repair)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            assertEquals(expected, service.getAttempt(boundJob.id, bound.runId).acceptedRevision)
            assertTrue(service.getAttempt(unboundJob.id, unbound.runId).publicationPending)
            assertEquals(1, service.startupReconciliation()!!.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
        }
        val alternate = object : DurableWebWorkflowAdapter by repair {
            override val publication = DurableWebWorkflowPublication { context ->
                assertEquals(unbound, context.attempt)
                WorkflowAcceptanceReference(unboundJob.id, unbound.runId, candidate.revisionId, candidate.sourceSha256,
                    "graph_node", "artifact_id", "b".repeat(64))
            }
        }
        service(store, listOf(alternate)).use { service ->
            service.initializeExistingStorage()
            assertEquals(1, service.startupReconciliation()!!.publishedAcceptances)
            assertNotNull(service.getAttempt(unboundJob.id, unbound.runId).acceptedRevision)
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `mandatory exhaustion fails while optional metadata evidence and commit preparation limits defer`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("budget.elf", elfFixture())
        val attempt = completedRepairFixture(store, job)
        val state = root.resolve("${job.id}/workflow-state.json")
        val before = state.readBytes()
        val metadata = Files.size(root.resolve("${job.id}/job.json")) + before.size
        var evidence = 0L
        assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(job, attempt,
            store.runReportsDirectory(job.id, attempt.runId), reserveCapture = { evidence += it })))
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            val failure = assertFailsWith<WorkflowStoreException> {
                service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = metadata - 1)) { false }
            }
            assertEquals("STORE_LIMIT", failure.code)
            assertFalse(failure.outcomeUnknown)
        }
        for (limits in listOf(
            WorkflowStartupRecoveryLimits(maximumReadBytes = 2 * metadata - 1),
            WorkflowStartupRecoveryLimits(maximumReadBytes = 2 * metadata + evidence - 1),
            WorkflowStartupRecoveryLimits(maximumReadBytes = 4 * metadata + evidence - 1),
            WorkflowStartupRecoveryLimits(maximumPlanBytes = evidence),
        )) {
            service(store, adapters(engines)).use { service ->
                service.dashboardFreshnessClock = { Long.MAX_VALUE }
                service.initializeExistingStorage(limits) { false }
                val result = assertNotNull(service.startupReconciliation())
                assertEquals(0, result.publishedAcceptances)
                assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
                assertTrue(service.getAttempt(job.id, attempt.runId).publicationPending)
                val seed = assertNotNull(service.takeDashboardCollectionSeed())
                assertEquals(webJob(service.presentation(job.id)), seed.rows.single().item)
            }
            assertContentEquals(before, state.readBytes())
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `startup graph captures share the recovery budget and preserve earlier publications across restart`() = withRoot { root ->
        val store = JobStore(root)
        val jobs = List(2) { store.createFromUpload("pending.elf", elfFixture()) }.sortedBy { it.id }
        val attempts = jobs.associate { it.id to completedRepairFixture(store, it) }
        fun metadataBytes(job: Job) = Files.size(root.resolve("${job.id}/job.json")) + Files.size(root.resolve("${job.id}/workflow-state.json"))
        var firstCaptureBytes = 0L
        val first = jobs.first()
        assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(first, attempts.getValue(first.id),
            store.runReportsDirectory(first.id, attempts.getValue(first.id).runId), reserveCapture = { firstCaptureBytes += it })))
        val second = jobs.last()
        val secondGraph = store.runReportsDirectory(second.id, attempts.getValue(second.id).runId).resolve("source-tree/reports/repair-revisions/graph.json")
        // Admit both metadata passes, the first attestation and its two publication rechecks, but
        // refuse the next graph BEFORE reading its body. The first publication is already durable.
        val allowance = jobs.sumOf(::metadataBytes) + 3 * metadataBytes(first) + metadataBytes(second) + firstCaptureBytes + Files.size(secondGraph) - 1
        val engines = FakeEngines()
        service(store, adapters(engines)).use { service ->
            service.dashboardFreshnessClock = { Long.MAX_VALUE }
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            val result = assertNotNull(service.startupReconciliation())
            assertEquals(1, result.publishedAcceptances)
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.ACCEPTED])
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
            assertNotNull(service.getAttempt(first.id, attempts.getValue(first.id).runId).acceptedRevision)
            assertTrue(service.getAttempt(second.id, attempts.getValue(second.id).runId).publicationPending)
            assertNull(service.takeDashboardCollectionSeed(), "the seed predates the first acceptance")
        }
        val firstState = root.resolve("${first.id}/workflow-state.json").readBytes()
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumReadBytes = allowance)) { false }
            val result = assertNotNull(service.startupReconciliation())
            assertEquals(1, result.publishedAcceptances)
            assertEquals(2, result.dispositions[WorkflowRecoveryDisposition.ACCEPTED])
            assertNotNull(service.getAttempt(second.id, attempts.getValue(second.id).runId).acceptedRevision)
        }
        assertContentEquals(firstState, root.resolve("${first.id}/workflow-state.json").readBytes())
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `startup defers once the aggregate evidence-entry allowance is exhausted across attempts`() = withRoot { root ->
        val store = JobStore(root)
        val jobs = List(3) { store.createFromUpload("entries.elf", elfFixture()) }.sortedBy { it.id }
        val attempts = jobs.associate { it.id to completedRepairFixture(store, it) }
        var perAttempt = 0
        val first = jobs.first()
        assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(first, attempts.getValue(first.id),
            store.runReportsDirectory(first.id, attempts.getValue(first.id).runId), reserveEntry = { perAttempt++ })))
        assertTrue(perAttempt > 2)
        val engines = FakeEngines()
        // Two complete attestations fit; the third runs out part-way although it alone would fit.
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(
                maximumEvidenceEntries = 2 * perAttempt + perAttempt / 2)) { false }
            val result = assertNotNull(service.startupReconciliation())
            assertEquals(2, result.publishedAcceptances)
            assertEquals(1, result.dispositions[WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED])
        }
        WorkflowAttemptStore.open(root).use { owner ->
            fun latest(job: Job) = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot.latestRun!!
            assertNotNull(latest(jobs[0]).acceptedRevision)
            assertNotNull(latest(jobs[1]).acceptedRevision)
            assertNull(latest(jobs[2]).acceptedRevision)
            assertTrue(latest(jobs[2]).publicationPending)
        }
        // A later startup with room for the remaining attestation publishes only that one.
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage(WorkflowStartupRecoveryLimits(maximumEvidenceEntries = perAttempt)) { false }
            assertEquals(1, assertNotNull(service.startupReconciliation()).publishedAcceptances)
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `cancellation after a refused optional reservation still cancels startup`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("pending.elf", elfFixture())
        completedRepairFixture(store, job)
        val repair = RepairWorkflowAdapter(FakeEngines(), FAST, "agent-acp")
        var cancelled = false
        val observed = object : DurableWebWorkflowAdapter by repair {
            override val publication = DurableWebWorkflowPublication { context ->
                val limit = assertFailsWith<WorkflowStoreException> { context.reserveCapture(Long.MAX_VALUE) }
                assertEquals("STORE_LIMIT", limit.code)
                cancelled = true
                throw limit
            }
        }
        service(store, listOf(observed)).use { service ->
            val failure = assertFailsWith<WorkflowStoreException> {
                service.initializeExistingStorage(WorkflowStartupRecoveryLimits()) { cancelled }
            }
            assertEquals("RECOVERY_CANCELLED", failure.code)
            assertTrue(failure.outcomeUnknown)
        }
    }

    @Test
    fun `failed cleanup of an unpublished acceptance stops startup until recovery`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("pending.elf", elfFixture())
        val attempt = completedRepairFixture(store, job)
        val directory = root.resolve(job.id)
        val state = directory.resolve("workflow-state.json")
        val pending = directory.resolve("workflow-state.pending.json")
        val before = state.readBytes()
        val engines = FakeEngines()
        var pendingLength = 0L
        val writeFailure = java.io.IOException("acceptance write failed")
        service(store, adapters(engines)) { path ->
            WorkflowAttemptStore.open(path, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (point == WorkflowStoreFaultPoint.AFTER_TEMP_FSYNC) {
                    // A sparse extension makes cleanup refuse the file under the 8 MiB state limit.
                    java.io.RandomAccessFile(pending.toFile(), "rw").use { file ->
                        pendingLength = file.length()
                        file.setLength(8L * 1024 * 1024 + 1)
                    }
                    throw writeFailure
                }
            })
        }.use { service ->
            val failure = assertFailsWith<WorkflowStoreException> { service.initializeExistingStorage() }
            assertEquals("PERSISTENCE_FAILED", failure.code)
            assertTrue(failure.outcomeUnknown)
            assertSame(writeFailure, failure.cause)
            assertEquals("CORRUPT_WORKFLOW_STATE", assertIs<WorkflowStoreException>(writeFailure.suppressed.single()).code)
            assertNull(service.startupReconciliation())
        }
        assertContentEquals(before, state.readBytes())
        assertTrue(pendingLength > 0 && Files.size(pending) > pendingLength)
        // Restore the valid unpublished file. Ordinary startup must remove it and attest again.
        java.io.RandomAccessFile(pending.toFile(), "rw").use { it.setLength(pendingLength) }
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            assertFalse(Files.exists(pending))
            assertEquals(1, service.startupReconciliation()!!.publishedAcceptances)
            assertNotNull(service.getAttempt(job.id, attempt.runId).acceptedRevision)
        }
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            assertEquals(0, service.startupReconciliation()!!.publishedAcceptances)
        }
        assertEquals(0, engines.calls.get())
    }

    @Test
    fun `an uncertain startup acceptance write fails initialization and is reconciled on restart`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("pending.elf", elfFixture())
        val attempt = completedRepairFixture(store, job)
        val engines = FakeEngines()
        service(store, adapters(engines)) { path ->
            WorkflowAttemptStore.open(path, Clock.systemUTC(), WorkflowStoreFaultInjector { point ->
                if (point == WorkflowStoreFaultPoint.AFTER_RENAME) throw java.io.IOException("uncertain acceptance")
            })
        }.use { service ->
            val failure = assertFailsWith<WorkflowStoreException> { service.initializeExistingStorage() }
            assertEquals("PERSISTENCE_FAILED", failure.code)
            assertTrue(failure.outcomeUnknown)
        }
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            assertNotNull(service.getAttempt(job.id, attempt.runId).acceptedRevision)
            assertEquals(0, service.startupReconciliation()!!.publishedAcceptances)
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
        val repair = RepairWorkflowAdapter(engines, FAST, "agent-acp")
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
        finishReleaseRepair(owner, job.id, started, project)
    }

    /** Commits release evidence through the started attempt's own dispatch and persists its binding with completion. */
    private fun finishReleaseRepair(owner: WorkflowAttemptStore, jobId: String, started: WorkflowAttempt, project: Path): WorkflowAttempt {
        writeSourceTree(project, "base")
        val dispatch = RepairPublicationOwner(jobId, started.runId, assertNotNull(started.repairPublicationNonce))
        val binding = assertNotNull(WorkflowRepairBinding.from(started, commitReleaseObservation(project, dispatch)))
        return owner.transition(jobId, started.runId, started.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED,
            WorkflowTerminalReason.COMPLETED, WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256),
            repairBinding = binding)).attempt
    }

    /** An accepted ACP-release head validated under strict containment; see [ReleaseAcceptanceFixture]. */
    private fun commitReleaseObservation(project: Path, owner: RepairPublicationOwner): RepairPublicationCommitment =
        assertNotNull(ReleaseAcceptanceFixture.commit(project, owner).publication)

    @Test
    fun `source tree copies refuse links and never follow them`() = withRoot { root ->
        val source = root.resolve("source").createDirectories(); source.resolve("code.c").writeText("base")
        val outside = root.resolve("outside.txt").also { it.writeText("private") }
        Files.createSymbolicLink(source.resolve("link"), outside)
        assertFails { copyWebSourceTree(source, root.resolve("copy")) }
        assertFalse(Files.exists(root.resolve("copy/link")))
    }

    private class FakeEngines : WebWorkflowEngines {
        override val repairIndexProfile = ReleaseAcceptanceFixture.PROFILE
        val calls = AtomicInteger()
        val modes = mutableListOf<WebReconstructionMode>()
        var exploreBody: (Path) -> Unit = { reports -> Files.createDirectories(reports); reports.resolve("exploration.json").writeText("{}") }
        var reconstructBody: (Path, WebReconstructionMode, AgentWorkflowProgress) -> Unit = { reports, mode, _ ->
            modes += mode; writeSourceTree(reports.resolve("source-tree"), "base")
        }
        var ownedRepair: ((Path, RepairPublicationOwner) -> RepairPublicationCommitment)? = null
        var lastPublication: RepairPublicationCommitment? = null
        var repairBody: (Path) -> Unit = { project -> acceptRepairGraph(project) }
        var activity: () -> Unit = {}
        override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) {
            calls.incrementAndGet(); this.activity = activity; exploreBody(reportsDirectory)
        }
        override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress) {
            calls.incrementAndGet(); reconstructBody(reportsDirectory, mode, progress)
        }
        override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
        owner: decompengine.repair.RepairPublicationOwner?): WebRepairResult {
            calls.incrementAndGet()
            check(harness == "acp")
            val publication = ownedRepair?.invoke(project, requireNotNull(owner))
            if (publication == null) repairBody(project)
            lastPublication = publication
            return WebRepairResult(RepairRunStatus.FULLY_ACCEPTED, publication)
        }
    }

    private fun adapters(engines: WebWorkflowEngines,
        acceptanceLimits: RepairAcceptanceReadLimits = RepairAcceptanceReadLimits()): List<DurableWebWorkflowAdapter> = listOf(
        ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList()),
        RepairWorkflowAdapter(engines, FAST, "agent-acp", acceptanceLimits),
    )
    private fun service(store: JobStore, adapters: List<DurableWebWorkflowAdapter>,
        attemptStoreFactory: (Path) -> WorkflowAttemptStore = { WorkflowAttemptStore.open(it, Clock.systemUTC()) }) = WebJobService(store,
        JobAnalyzer { _, _ -> throw AssertionError("legacy analyzer fallback") },
        JobReconstructor { _, _ -> throw AssertionError("legacy reconstructor fallback") }, Executor(Runnable::run),
        durableAdapters = adapters, attemptStoreFactory = attemptStoreFactory)
    private fun context(root: Path, reports: Path, limits: WorkflowExecutionLimits): DurableWebWorkflowContext {
        Files.createDirectories(reports)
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
        val FAST = BoundedWorkflowExecutor(pollMillis = 10, outputPollMillis = 10, reinterruptMillis = 10)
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
