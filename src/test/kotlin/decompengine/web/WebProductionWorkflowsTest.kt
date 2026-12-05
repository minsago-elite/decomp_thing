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
        val adapter = RepairWorkflowAdapter(engines, FAST, WebAgentHarness.ACP)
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
            assertNull(service.startupReconciliation(), "production has no registered acceptance publisher")
        }
        assertContentEquals(before, metadata.readBytes())
        assertEquals(2, engines.calls.get())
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
        val agent = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.ACP, emptyList(), allowTestOnlyExecution = true)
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
        assertNull(RepairWorkflowAdapter(FakeEngines(), FAST, WebAgentHarness.ACP).publication,
            "production registered an unqualified acceptance publisher")
        val ready = WebPrerequisite.AVAILABLE
        val prerequisites = WebWorkflowPrerequisites(ready, ready, ready, WebHarnessReadinessProjector.probeEnvironment(emptyMap(),
            root.resolve("bwrap"), root.resolve("timeout"), { true }, { true }).prerequisites!!.repairValidator)
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", prerequisites.repairValidator.reasonCode)
        val reported = webWorkflowCapabilities(adapters(FakeEngines()), WebHarnessReadiness("supported", null, "ready", prerequisites = prerequisites))
            .associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals("unavailable", reported.getValue("workflow-repair-agent-acp").getValue("state").jsonPrimitive.content)
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", reported.getValue("workflow-repair-agent-acp").getValue("reasonCode").jsonPrimitive.content)
        assertEquals("supported", reported.getValue("workflow-reconstruct-agent-acp").getValue("state").jsonPrimitive.content)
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
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-reconstruct-agent-acp"))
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
        val agent = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.ACP, emptyList(), allowTestOnlyExecution = true)
        val exhausted = agent.execute(context(root, root.resolve("tools"), WebWorkflowDefaults.RECONSTRUCT_AGENT.copy(maxToolCalls = 2uL)))
        assertLimitExhausted(exhausted)
        assertEquals(baseCandidate(), (exhausted as DurableWebWorkflowOutcome.Failed).candidate, "candidate output is retained, not accepted")
        val completed = assertIs<DurableWebWorkflowOutcome.Completed>(agent.execute(context(root, root.resolve("agent"), WebWorkflowDefaults.RECONSTRUCT_AGENT)))
        assertEquals(baseCandidate(), completed.candidate); assertEquals(3uL, completed.usage?.toolCalls)
        val evidence = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, null, emptyList())
        assertFalse(checkNotNull(evidence.launch).contactsAgent); assertTrue(checkNotNull(agent.launch).contactsAgent)
        engines.reconstructBody = { reports, mode, _ -> modes += mode; Files.createDirectories(reports) }
        val missing = assertIs<DurableWebWorkflowOutcome.Completed>(evidence.execute(context(root, root.resolve("evidence"), WebWorkflowDefaults.RECONSTRUCT_EVIDENCE)))
        assertNull(missing.candidate, "no build contract, no candidate identity")
        assertEquals(listOf(WebReconstructionMode.AGENT, WebReconstructionMode.AGENT, WebReconstructionMode.EVIDENCE_ONLY), modes)
    }

    @Test
    fun `production agent reconstruction is unavailable until module compiler containment is qualified`() = withRoot { root ->
        val engines = FakeEngines()
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.ACP, emptyList())
        val readiness = WebHarnessReadiness("supported", null, "ready", prerequisites = WebWorkflowPrerequisites.UNCHECKED)

        assertTrue(WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT in adapter.requirements)
        val capability = webWorkflowCapabilities(listOf(adapter), readiness).single {
            it.getValue("id").jsonPrimitive.content == "workflow-reconstruct-agent-acp"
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
        assertEquals(setOf("workflow-explore-tools", "workflow-reconstruct-agent-acp", "workflow-reconstruct-agent-builtin",
            "workflow-reconstruct-evidence-only", "workflow-repair-agent-acp", "workflow-repair-agent-builtin", "workflow-build",
            "workflow-validate"), reported.keys)
        fun state(id: String) = reported.getValue(id).getValue("state").jsonPrimitive.content to
            (reported.getValue(id)["reasonCode"]?.takeUnless { it == JsonNull }?.jsonPrimitive?.content)
        assertEquals("supported" to null, state("workflow-explore-tools"))
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-reconstruct-agent-acp"))
        assertEquals("unavailable" to "GHIDRA_MISSING", state("workflow-reconstruct-evidence-only"))
        assertEquals("unavailable" to "HARNESS_NOT_CONFIGURED", state("workflow-repair-agent-acp"))
        assertEquals("unsupported" to "BUILTIN_HARNESS_NOT_INTEGRATED", state("workflow-repair-agent-builtin"))
        assertEquals("unsupported" to "WORKFLOW_NOT_IMPLEMENTED", state("workflow-build"))
        val repair = reported.getValue("workflow-repair-agent-acp").getValue("launch").jsonObject
        assertEquals("recorded-required", repair.getValue("input").jsonPrimitive.content)
        assertEquals("false", repair.getValue("limitsAdjustable").jsonPrimitive.content)
        assertEquals("1", reported.getValue("workflow-repair-agent-acp").getValue("agentContractVersion").jsonPrimitive.content)
        assertEquals(JsonNull, reported.getValue("workflow-explore-tools").getValue("launch").jsonObject.getValue("harness"))
        assertEquals(JsonNull, reported.getValue("workflow-reconstruct-evidence-only").getValue("agentContractVersion"))
        assertEquals("true", reported.getValue("workflow-explore-tools").getValue("launch").jsonObject.getValue("executesBinary").jsonPrimitive.content)
        assertEquals(JsonNull, reported.getValue("workflow-build").getValue("launch"))
        val unknown = webWorkflowCapabilities(adapters, WebHarnessReadiness("unavailable", "PROBE_TIMEOUT", "timed out"))
        // Unknown readiness never hides that the built-in harness is unsupported regardless of any probe.
        assertEquals(mapOf("unknown" to 4, "unsupported" to 2), unknown.filter { it["launch"] != JsonNull }
            .groupingBy { it.getValue("state").jsonPrimitive.content }.eachCount())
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
            override val harnessCapabilityId = "agent-legacy-openai"
            override val limits = WebWorkflowDefaults.RECONSTRUCT_AGENT
            override val launch = DurableWebWorkflowLaunch(DurableWebWorkflowMode.AGENT, executesBinary = false,
                contactsAgent = true, requiredTools = listOf("agent-harness"), harness = WebAgentHarness.LEGACY_OPENAI)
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
        val replacement = object : DurableWebWorkflowAdapter by original {
            override val harnessCapabilityId = "agent-acp"
            override val launch = original.launch.copy(harness = WebAgentHarness.ACP)
        }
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
        val failedFacts = assertNotNull(failed.prerequisites)
        assertEquals(WebAgentPreflight.REASON_FAILED, failedFacts.agent.reasonCode)
        assertEquals(WebAgentPreflight.REASON_FAILED, failedFacts.harness(WebAgentHarness.LEGACY_OPENAI).reasonCode)
        assertEquals(passive.prerequisites!!.harnesses.getValue(WebAgentHarness.ACP), failedFacts.harnesses.getValue(WebAgentHarness.ACP))
        assertEquals(passive.prerequisites!!.sandbox, failedFacts.sandbox)
        assertEquals(passive.prerequisites!!.ghidra, failedFacts.ghidra)
        val engines = FakeEngines()
        val options = adapters(engines) + ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT,
            WebAgentHarness.LEGACY_OPENAI, emptyList(), allowTestOnlyExecution = true)
        val reported = webWorkflowCapabilities(options, failed).associateBy { it.getValue("id").jsonPrimitive.content }
        assertEquals("unavailable", reported.getValue("workflow-reconstruct-agent-legacy-openai").getValue("state").jsonPrimitive.content)
        assertEquals(WebAgentPreflight.REASON_FAILED, reported.getValue("workflow-reconstruct-agent-legacy-openai").getValue("reasonCode").jsonPrimitive.content)
        assertEquals("HARNESS_NOT_CONFIGURED", reported.getValue("workflow-reconstruct-agent-acp").getValue("reasonCode").jsonPrimitive.content)
        assertEquals(passive.reasonCode, failed.reasonCode, "the independent sandbox failure must be retained")
        // An inspection of a different configuration says nothing about the current agent.
        val foreign = passive.withAgentInspection(WebAgentPreflightSnapshot("failed", "inspection_2", WebAgentPreflight.REASON_FAILED, "other_configuration"))
        assertEquals(passive.prerequisites, foreign.prerequisites)

        val store = JobStore(root.resolve("jobs")); val job = store.createFromUpload("inspection.elf", elfFixture())
        service(store, options).use { service ->
            service.initializeExistingStorage()
            val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_AGENT,
                harnessCapabilityId = "agent-legacy-openai")
            engines.reconstructBody = { _, _, _ -> error("inert agent failure") }
            // Reconstruction has no sandbox requirement: this start is admitted before inspection fails.
            val attempt = service.requestDurableStart(job.id, version(service, job.id), request,
                "before_failed_inspection", passive.prerequisites).attempt
            assertEquals(WorkflowRunState.FAILED, attempt.state); assertEquals(1, engines.calls.get())
            val before = root.resolve("jobs").resolve(job.id).resolve("workflow-state.json").readBytes()
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), request, "after_failed_inspection", failedFacts)
            }
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableRecovery(job.id, attempt.runId, attempt.version, WorkflowRecoveryMode.RETRY, null,
                    "retry_failed_inspection", failedFacts)
            }
            assertEquals(1, engines.calls.get(), "refused start/retry executed an agent")
            assertContentEquals(before, root.resolve("jobs").resolve(job.id).resolve("workflow-state.json").readBytes())
        }
    }

    @Test
    fun `failed inspection preserves independently available nonselected harness facts`() {
        for ((state, reason) in listOf("supported" to null, "unavailable" to "SANDBOX_HELPER_MISSING",
            "unknown" to "SANDBOX_HELPER_UNCHECKED")) {
            val facts = harnessPrerequisites(acp = ACP_PROVENANCE, legacy = LEGACY_PROVENANCE)
            val readiness = WebHarnessReadiness(state, reason, "fixture", "selected_config", prerequisites = facts)
            val failed = readiness.withAgentInspection(WebAgentPreflightSnapshot("failed", "inspection_1",
                WebAgentPreflight.REASON_FAILED, "selected_config"))
            val inspected = assertNotNull(failed.prerequisites)
            assertEquals(WebAgentPreflight.REASON_FAILED, inspected.harness(WebAgentHarness.LEGACY_OPENAI).reasonCode)
            assertEquals(facts.harnesses.getValue(WebAgentHarness.ACP), inspected.harnesses.getValue(WebAgentHarness.ACP))
            assertTrue(inspected.harness(WebAgentHarness.ACP).available)
            assertEquals(facts.harnesses.getValue(WebAgentHarness.LEGACY_OPENAI).provenance,
                inspected.harnesses.getValue(WebAgentHarness.LEGACY_OPENAI).provenance)
            assertEquals(inspected, failed.withAgentInspection(WebAgentPreflightSnapshot("failed", "inspection_1",
                WebAgentPreflight.REASON_FAILED, "selected_config")).prerequisites, "failure folding must be idempotent")
        }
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
                val repaired = start(NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, reconstructed.candidate!!.revisionId,
                    "agent-acp"), "baseline_repair_start_01").attempt
                assertEquals(WorkflowRunState.COMPLETED, repaired.state)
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
    fun `each selectable harness is probed separately and the legacy adapter appears only when selected`() {
        val defaults = WebHarnessReadinessProjector.harnessFacts(emptyMap())
        assertEquals(setOf(WebAgentHarness.ACP), defaults.keys)
        assertEquals("HARNESS_NOT_CONFIGURED", defaults.getValue(WebAgentHarness.ACP).prerequisite.reasonCode)
        assertTrue(defaults.getValue(WebAgentHarness.ACP).selected); assertNull(defaults.getValue(WebAgentHarness.ACP).provenance)
        val legacyEnvironment = mapOf("ACP_HARNESS" to "legacy-openai", "BASE_URL" to "https://example.invalid/v1",
            "API_KEY" to "legacy-private-key", "MODEL" to "legacy-model")
        val legacy = WebHarnessReadinessProjector.harnessFacts(legacyEnvironment)
        assertEquals(setOf(WebAgentHarness.ACP, WebAgentHarness.LEGACY_OPENAI), legacy.keys)
        // Selecting the legacy adapter never makes ACP ready, and ACP is never substituted for it.
        assertEquals("HARNESS_NOT_CONFIGURED", legacy.getValue(WebAgentHarness.ACP).prerequisite.reasonCode)
        assertFalse(legacy.getValue(WebAgentHarness.ACP).selected)
        val legacyFacts = legacy.getValue(WebAgentHarness.LEGACY_OPENAI)
        assertTrue(legacyFacts.prerequisite.available); assertTrue(legacyFacts.selected)
        val provenance = assertNotNull(legacyFacts.provenance)
        assertEquals("legacy-openai-compatible", provenance.implementationId); assertTrue(provenance.deprecated)
        assertTrue(assertNotNull(provenance.configurationSha256).matches(Regex("[0-9a-f]{64}")))
        assertFalse(legacy.toString().contains("legacy-private-key") || legacy.toString().contains("example.invalid"))
        val unsupported = WebHarnessReadinessProjector.harnessFacts(mapOf("ACP_HARNESS" to "direct"))
        assertEquals("HARNESS_UNSUPPORTED", unsupported.getValue(WebAgentHarness.ACP).prerequisite.reasonCode)

        assertEquals(listOf("workflow-explore-tools", "workflow-reconstruct-agent-acp", "workflow-reconstruct-evidence-only",
            "workflow-repair-agent-acp"), productionDurableWebWorkflows(emptyMap(), engines = FakeEngines()).map(::webWorkflowCapabilityId))
        val retained = productionDurableWebWorkflows(legacyEnvironment, engines = FakeEngines())
        assertEquals(listOf("workflow-explore-tools", "workflow-reconstruct-agent-acp", "workflow-reconstruct-agent-legacy-openai",
            "workflow-reconstruct-evidence-only", "workflow-repair-agent-acp", "workflow-repair-agent-legacy-openai"),
            retained.map(::webWorkflowCapabilityId))
        assertEquals(listOf("agent-acp", "agent-legacy-openai", "evidence-only", "agent-acp", "agent-legacy-openai"),
            retained.drop(1).map { it.harnessCapabilityId })
        assertTrue(retained.none { it.launch?.harness == WebAgentHarness.BUILTIN }, "the built-in harness was registered")
    }

    @Test
    fun `harness options report identity, operations and deprecation and never select the built-in harness`() = withRoot { root ->
        val engines = FakeEngines()
        val adapters = adapters(engines) + listOf(
            ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.LEGACY_OPENAI, emptyList(), allowTestOnlyExecution = true),
            RepairWorkflowAdapter(engines, FAST, WebAgentHarness.LEGACY_OPENAI))
        val prerequisites = harnessPrerequisites(acp = ACP_PROVENANCE, legacy = LEGACY_PROVENANCE)
        val reported = webWorkflowCapabilities(adapters, WebHarnessReadiness("supported", null, "ready", prerequisites = prerequisites))
            .associateBy { it.getValue("id").jsonPrimitive.content }
        fun harness(id: String) = reported.getValue(id).getValue("launch").jsonObject.getValue("harness").jsonObject
        assertEquals("acp", harness("workflow-reconstruct-agent-acp").getValue("kind").jsonPrimitive.content)
        assertEquals("fixture-agent", harness("workflow-reconstruct-agent-acp").getValue("implementationId").jsonPrimitive.content)
        assertEquals("1", harness("workflow-reconstruct-agent-acp").getValue("protocolVersion").jsonPrimitive.content)
        assertEquals("false", harness("workflow-repair-agent-acp").getValue("deprecated").jsonPrimitive.content)
        assertEquals(listOf("reconstruct", "repair"), harness("workflow-repair-agent-acp").getValue("operations").jsonArray.map { it.jsonPrimitive.content })
        assertEquals("true", harness("workflow-repair-agent-legacy-openai").getValue("deprecated").jsonPrimitive.content)
        assertEquals("supported", reported.getValue("workflow-repair-agent-legacy-openai").getValue("state").jsonPrimitive.content)
        val builtin = reported.getValue("workflow-reconstruct-agent-builtin")
        assertEquals("unsupported", builtin.getValue("state").jsonPrimitive.content)
        assertEquals("agent-builtin", builtin.getValue("launch").jsonObject.getValue("harnessCapabilityId").jsonPrimitive.content)
        assertEquals(0, harness("workflow-reconstruct-agent-builtin").getValue("operations").jsonArray.size)
        assertEquals(JsonNull, harness("workflow-reconstruct-agent-builtin").getValue("implementationId"))
        assertFalse(reported.values.joinToString().contains(ACP_PROVENANCE.configurationSha256!!), "a configuration digest left the attempt record")

        val store = JobStore(root); val job = store.createFromUpload("builtin.elf", elfFixture())
        service(store, adapters).use { service ->
            service.initializeExistingStorage()
            // The built-in option has no registration: naming it is refused, never served by another harness.
            assertCode("HARNESS_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                    WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = WebAgentHarness.BUILTIN.capabilityId), "builtin_reconstruct_01", prerequisites)
            }
            // An unavailable ACP option never borrows the configured legacy adapter.
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                    WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"), "acp_without_configuration",
                    harnessPrerequisites(acp = null, legacy = LEGACY_PROVENANCE))
            }
            assertEquals(0, engines.calls.get())
        }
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
    fun `each attempt records its own validated configuration and a later change never rewrites it`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("configuration.elf", elfFixture())
        val engines = FakeEngines()
        lateinit var evidenceRunId: String
        val selectedEvidenceProfile = selectWebReconstructionStrategy(mapOf("WEB_RECONSTRUCTION_MODE" to "evidence-only")).profile.id
        val first = service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val attempt = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"), "configured_reconstruct_1",
                harnessPrerequisites(acp = ACP_PROVENANCE)).attempt
            val configuration = assertNotNull(attempt.configuration)
            assertEquals("workflow-reconstruct-agent-acp", configuration.optionId); assertEquals("agent", configuration.mode)
            assertEquals(WorkflowAttemptHarness("acp", "fixture-agent", 1, 1, ACP_PROVENANCE.sdkVersion,
                ACP_PROVENANCE.configurationSha256, false), configuration.harness)
            assertEquals(ACP_PROVENANCE.stableDescriptor, engines.harnesses.single()?.expectedDescriptor,
                "execution did not receive the admitted harness")
            // The run DTO projects the record, including the digest, without configuration content.
            val dto = webRun(attempt).getValue("configuration").jsonObject
            assertEquals(ACP_PROVENANCE.configurationSha256, dto.getValue("harness").jsonObject.getValue("configurationSha256").jsonPrimitive.content)
            val evidence = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_EVIDENCE, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "configured_evidence_01",
                harnessPrerequisites(acp = ACP_PROVENANCE)).attempt
            assertNull(assertNotNull(evidence.configuration).harness); assertEquals("evidence-only", evidence.configuration.mode)
            assertEquals(selectedEvidenceProfile, evidence.configuration.profileId)
            assertEquals(selectedEvidenceProfile, webRun(evidence).getValue("configuration").jsonObject.getValue("profileId").jsonPrimitive.content)
            assertEquals(WorkflowRunState.COMPLETED, evidence.state)
            evidenceRunId = evidence.runId
            attempt
        }
        val changed = ACP_PROVENANCE.copy(configurationSha256 = "b".repeat(64),
            stableDescriptor = ACP_PROVENANCE.stableDescriptor.replace("a".repeat(64), "b".repeat(64)))
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val expected = version(service, job.id)
            val second = service.requestDurableStart(job.id, expected, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"), "configured_reconstruct_2",
                harnessPrerequisites(acp = changed)).attempt
            assertEquals("b".repeat(64), second.configuration?.harness?.configurationSha256)
            val retained = service.presentation(job.id).snapshot!!.attempts.single { it.runId == first.runId }
            assertEquals(first.configuration, retained.configuration, "a later admission rewrote earlier provenance")
            val reopenedEvidence = service.presentation(job.id).snapshot!!.attempts.single { it.runId == evidenceRunId }
            assertEquals(selectedEvidenceProfile, reopenedEvidence.configuration?.profileId)
            // A keyed replay returns the original record, not one derived from the current configuration.
            val replay = service.requestDurableStart(job.id, expected, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"), "configured_reconstruct_2",
                harnessPrerequisites(acp = ACP_PROVENANCE))
            assertTrue(replay.replayed); assertEquals(second.configuration, replay.attempt.configuration)
        }
    }

    @Test
    fun `retry checks its own harness and records a fresh immutable configuration with recovery`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("retry-config.elf", elfFixture())
        val engines = FakeEngines().apply { reconstructBody = { _, _, _ -> error("inert initial failure") } }
        val failed = service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp",
                scope = WorkflowReconstructionScope(60_000uL)), "retry_config_initial",
                harnessPrerequisites(acp = ACP_PROVENANCE)).attempt
        }
        assertEquals(WorkflowRunState.FAILED, failed.state)
        assertEquals(60_000uL, failed.configuration?.reconstruction?.maxContextCharacters)
        // A changed option must refuse the recorded scope, not silently reset it to a new default.
        val agent = adapters(engines)[1]
        val tighter = object : DurableWebWorkflowAdapter by agent {
            override val reconstruction = assertNotNull(agent.reconstruction).copy(defaultContextCharacters = 50_000)
        }
        service(store, listOf(tighter)).use { service ->
            service.initializeExistingStorage()
            assertCode("RECONSTRUCTION_SCOPE_UNAVAILABLE") {
                service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                    null, "retry_scope_refused", harnessPrerequisites(acp = ACP_PROVENANCE))
            }
            assertEquals(1, engines.calls.get(), "a refused scope executed an engine")
            assertEquals(1, service.presentation(job.id).snapshot!!.attempts.size)
        }
        val changed = ACP_PROVENANCE.copy(configurationSha256 = "b".repeat(64),
            stableDescriptor = ACP_PROVENANCE.stableDescriptor.replace("a".repeat(64), "b".repeat(64)))
        val retried = service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            // A ready selected legacy agent cannot satisfy the retry's recorded ACP choice.
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                    null, "retry_config_refused", harnessPrerequisites(acp = null, legacy = LEGACY_PROVENANCE))
            }
            assertEquals(1, engines.calls.get(), "refused retry ran an engine")
            engines.resolvedDescriptor = changed.stableDescriptor
            engines.reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "base") }
            service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                null, "retry_config_success", harnessPrerequisites(acp = changed)).attempt
        }
        assertEquals(WorkflowRunState.COMPLETED, retried.state)
        assertEquals(failed.runId, retried.previousRunId)
        assertEquals(WorkflowRecoveryMode.RETRY, retried.recovery?.mode)
        assertEquals(failed.scope, retried.scope)
        assertEquals(60_000uL, retried.configuration?.reconstruction?.maxContextCharacters)
        assertEquals(listOf<Int?>(60_000, 60_000), engines.contexts, "retry raised the explicitly bounded context budget")
        assertEquals("b".repeat(64), retried.configuration?.harness?.configurationSha256)
        assertEquals("b".repeat(64), webRun(retried).getValue("configuration").jsonObject
            .getValue("harness").jsonObject.getValue("configurationSha256").jsonPrimitive.content)
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val retained = service.presentation(job.id).snapshot!!.attempts.associateBy { it.runId }
            assertEquals(failed.configuration, retained.getValue(failed.runId).configuration)
            assertEquals(retried.configuration, retained.getValue(retried.runId).configuration)
            assertEquals(retried.recovery, retained.getValue(retried.runId).recovery)
            assertEquals(retried.scope, retained.getValue(retried.runId).scope)
            val replay = service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                null, "retry_config_success", harnessPrerequisites(acp = ACP_PROVENANCE))
            assertTrue(replay.replayed); assertEquals(retried.configuration, replay.attempt.configuration)
        }
        assertEquals(2, engines.calls.get(), "restart or replay ran extra work")
    }

    @Test
    fun `report and retry agree for the same explicitly lowered reconstruction predecessor`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("scope-compatible.elf", elfFixture())
        val plan = decompengine.project.ModulePlan(modules = listOf(decompengine.project.PlannedModule(
            "fixture", "src/modules/fixture.c", "include/modules/fixture.h", listOf("fn_fixture"), emptyList(), boundaryEvidence = emptyList())))
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ ->
                reports.resolve("source-tree/reports").createDirectories().resolve("module_plan.json").writeText(plan.toJson())
                reports.resolve("reconstruction_progress.json").writeText("""{"phase":"modules","completed":0,"total":1}""")
                error("inert initial failure")
            }
        }
        val prerequisites = harnessPrerequisites(acp = ACP_PROVENANCE)
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val failed = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp",
                scope = WorkflowReconstructionScope(60_000uL)), "scope_compatible_start", prerequisites).attempt
            assertEquals(WorkflowRunState.FAILED, failed.state)
            val capture = service.readModuleProgress(job.id, failed.runId)
            assertEquals(failed, capture.attempt)
            val report = webModuleProgress(job.id, capture, service.durableRegistrations(), prerequisites).getValue("recovery").jsonObject
            assertEquals("60000", report.getValue("recordedContextCharacters").jsonPrimitive.content)
            val option = report.getValue("options").jsonArray.map { it.jsonObject }
                .single { it.getValue("optionId").jsonPrimitive.content == "workflow-reconstruct-agent-acp" }
            assertEquals("compatible", option.getValue("compatibility").jsonPrimitive.content)
            assertEquals(JsonNull, option.getValue("reasonCode"))
            engines.reconstructBody = { reports, _, _ -> writeSourceTree(reports.resolve("source-tree"), "base") }
            val successor = service.requestDurableRecovery(job.id, failed.runId, failed.version, WorkflowRecoveryMode.RETRY,
                null, "scope_compatible_retry", prerequisites).attempt
            assertEquals(failed.runId, successor.previousRunId)
            assertEquals(failed.configuration?.reconstruction, successor.configuration?.reconstruction)
            assertEquals(60_000uL, successor.configuration?.reconstruction?.maxContextCharacters)
            assertEquals(listOf<Int?>(60_000, 60_000), engines.contexts)
        }
    }

    @Test
    fun `legacy adapter profile identity is recorded without inventing a digest or context budget`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("legacy-profile.elf", elfFixture())
        val engines = FakeEngines()
        val evidence = adapters(engines)[2]
        val legacy = object : DurableWebWorkflowAdapter by evidence {
            override val reconstruction: DurableWebReconstructionScope? = null
            override val reconstructionProfileId = "legacy-profile-v1"
        }
        val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
            harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY)
        lateinit var expected: String
        val attempt = service(store, listOf(legacy)).use { service ->
            service.initializeExistingStorage()
            expected = version(service, job.id)
            service.requestDurableStart(job.id, expected, request, "legacy_profile_identity", harnessPrerequisites(ACP_PROVENANCE)).attempt
        }
        assertEquals("legacy-profile-v1", attempt.configuration?.profileId)
        assertNull(attempt.configuration?.reconstruction)
        val dto = webRun(attempt).getValue("configuration").jsonObject
        assertEquals("legacy-profile-v1", dto.getValue("profileId").jsonPrimitive.content)
        assertEquals(JsonNull, dto.getValue("reconstruction"))
        service(store, listOf(legacy)).use { service ->
            service.initializeExistingStorage()
            val replay = service.requestDurableStart(job.id, expected, request, "legacy_profile_identity", harnessPrerequisites(ACP_PROVENANCE))
            assertTrue(replay.replayed)
            assertEquals(attempt.configuration, replay.attempt.configuration)
        }
    }

    @Test
    fun `real legacy settings survive restart and changed settings bind only new admissions`() = withRoot { root ->
        val environment = mapOf("ACP_HARNESS" to "legacy-openai", "BASE_URL" to "https://first.invalid/v1",
            "API_KEY" to "legacy-secret-canary", "MODEL" to "first-model", "REASONING_EFFORT" to "medium")
        val job = JobStore(root).createFromUpload("legacy-configuration.elf", elfFixture())
        val engines = FakeEngines()
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.LEGACY_OPENAI, emptyList(), allowTestOnlyExecution = true)
        val request = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_AGENT,
            harnessCapabilityId = "agent-legacy-openai")
        val retained = mutableListOf<WorkflowAttempt>()
        var firstExpected = ""
        val settings = listOf(environment, environment + ("BASE_URL" to "https://second.invalid/v1"),
            environment + ("MODEL" to "second-model"), environment + ("REASONING_EFFORT" to "high"))
        settings.forEachIndexed { index, current ->
            val facts = WebHarnessReadinessProjector.harnessFacts(current).getValue(WebAgentHarness.LEGACY_OPENAI)
            assertTrue(facts.prerequisite.available)
            val provenance = assertNotNull(facts.provenance)
            engines.resolvedDescriptor = provenance.stableDescriptor
            // Reopen both durable stores as on a server restart, using only inert execution engines.
            service(JobStore(root), listOf(adapter)).use { service ->
                service.initializeExistingStorage()
                val expected = version(service, job.id)
                if (index == 0) firstExpected = expected
                val attempt = service.requestDurableStart(job.id, expected, request, "legacy_config_start_$index",
                    harnessPrerequisites(acp = null, legacy = provenance)).attempt
                assertEquals(WorkflowRunState.COMPLETED, attempt.state)
                val recorded = assertNotNull(attempt.configuration?.harness)
                assertEquals(provenance.configurationSha256, recorded.configurationSha256)
                assertEquals(provenance.stableDescriptor, engines.harnesses.last()?.expectedDescriptor)
                val dto = webRun(attempt).getValue("configuration").jsonObject.getValue("harness").jsonObject
                assertEquals(recorded.configurationSha256, dto.getValue("configurationSha256").jsonPrimitive.content)
                retained.forEach { earlier ->
                    assertNotEquals(earlier.configuration, attempt.configuration)
                    assertEquals(earlier.configuration,
                        service.presentation(job.id).snapshot!!.attempts.single { it.runId == earlier.runId }.configuration)
                }
                retained += attempt
                val replay = service.requestDurableStart(job.id, firstExpected, request, "legacy_config_start_0",
                    harnessPrerequisites(acp = null, legacy = provenance))
                assertTrue(replay.replayed); assertEquals(retained.first().configuration, replay.attempt.configuration)
                assertFalse(dto.toString().contains("legacy-secret-canary") || dto.toString().contains(".invalid"))
            }
        }
        assertEquals(settings.size, engines.harnesses.size, "a replay or restart executed extra work")
    }

    @Test
    fun `changed real legacy settings refuse execution before agent work`() = withRoot { root ->
        val environment = mapOf("ACP_HARNESS" to "legacy-openai", "BASE_URL" to "https://first.invalid/v1",
            "API_KEY" to "legacy-secret-canary", "MODEL" to "first-model")
        val admitted = WebHarnessReadinessProjector.harnessFacts(environment).getValue(WebAgentHarness.LEGACY_OPENAI).provenance!!
        val changed = decompengine.acp.AcpHarnessFactory.fromEnvironment(environment + ("MODEL" to "second-model")).provenance
        val engines = FakeEngines().apply {
            resolvedDescriptor = changed.stableDescriptor
            reconstructBody = { _, _, _ -> throw AssertionError("agent work ran after a legacy configuration change") }
        }
        val store = JobStore(root); val job = store.createFromUpload("legacy-changed.elf", elfFixture())
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.LEGACY_OPENAI, emptyList(), allowTestOnlyExecution = true)
        service(store, listOf(adapter)).use { service ->
            service.initializeExistingStorage()
            val attempt = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-legacy-openai"), "legacy_changed_start1",
                harnessPrerequisites(acp = null, legacy = admitted)).attempt
            assertEquals(WorkflowRunState.FAILED, attempt.state)
            assertEquals(WorkflowTerminalReason.REFUSED, attempt.terminalReason)
        }
    }

    @Test
    fun `a harness that resolves differently at execution refuses the attempt before any work`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("changed.elf", elfFixture())
        val engines = FakeEngines().apply { resolvedDescriptor = "agent-harness-v1:acp:changed" }
        var reconstructed = false
        engines.reconstructBody = { _, _, _ -> reconstructed = true }
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val attempt = service.requestDurableStart(job.id, version(service, job.id), NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"), "changed_harness_start1",
                harnessPrerequisites(acp = ACP_PROVENANCE)).attempt
            assertEquals(WorkflowRunState.FAILED, attempt.state); assertEquals(WorkflowTerminalReason.REFUSED, attempt.terminalReason)
            assertFalse(reconstructed, "work ran under a harness other than the admitted one")
        }
        // A record the current factory cannot reproduce never matches any resolution.
        val unreproducible = WebAdmittedHarness.of(WebAgentHarness.ACP, WorkflowAttemptHarness("acp", "fixture-agent", 1, 1, null, null, false))
        assertFailsWith<WebHarnessConfigurationChanged> { unreproducible.requireResolved(ACP_PROVENANCE.stableDescriptor) }
        assertNull(WebAdmittedHarness.of(WebAgentHarness.ACP, null).expectedDescriptor, "an unchecked admission invented provenance")
    }

    @Test
    fun `reconstruction scope is server-bounded, never selects modules and is recorded exactly with the attempt`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("scope.elf", elfFixture())
        val engines = FakeEngines()
        val agent = adapters(engines)[1]
        val scope = assertNotNull(agent.reconstruction)
        assertEquals(120_000 to 4_096, scope.defaultContextCharacters to scope.minimumContextCharacters)
        val evidenceScope = assertNotNull(adapters(engines)[2].reconstruction)
        assertNull(evidenceScope.defaultContextCharacters); assertNotEquals(scope.profileSha256, evidenceScope.profileSha256)
        val facts = webWorkflowCapabilities(adapters(engines), WebHarnessReadiness("supported", null, "ready", prerequisites = harnessPrerequisites(ACP_PROVENANCE)))
            .associateBy { it.getValue("id").jsonPrimitive.content }
        val reported = facts.getValue("workflow-reconstruct-agent-acp").getValue("launch").jsonObject.getValue("reconstruction").jsonObject
        assertEquals("all-planned", reported.getValue("moduleSelection").jsonPrimitive.content)
        assertEquals("deterministic", reported.getValue("planner").jsonPrimitive.content)
        assertEquals("4096", reported.getValue("contextCharacters").jsonObject.getValue("minimum").jsonPrimitive.content)
        assertEquals(JsonNull, facts.getValue("workflow-explore-tools").getValue("launch").jsonObject.getValue("reconstruction"))
        assertEquals(JsonNull, facts.getValue("workflow-reconstruct-evidence-only").getValue("launch").jsonObject.getValue("reconstruction")
            .jsonObject.getValue("contextCharacters"))
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            fun start(request: NewWorkflowAttempt, key: String, expected: String = version(service, job.id)) =
                service.requestDurableStart(job.id, expected, request, key, harnessPrerequisites(ACP_PROVENANCE))
            val reconstruct = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp")
            listOf(4_095uL, 120_001uL).forEachIndexed { index, value ->
                assertCode("RECONSTRUCTION_SCOPE_UNAVAILABLE") { start(reconstruct.copy(scope = WorkflowReconstructionScope(value)), "scope_out_of_range_$index") }
            }
            assertCode("RECONSTRUCTION_SCOPE_UNAVAILABLE") {
                start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY,
                    scope = WorkflowReconstructionScope(60_000uL)), "scope_for_evidence_only")
            }
            assertCode("RECONSTRUCTION_SCOPE_UNAVAILABLE") {
                start(NewWorkflowAttempt(WorkflowKind.EXPLORE, WebWorkflowDefaults.EXPLORE, scope = WorkflowReconstructionScope(60_000uL)), "scope_for_exploration")
            }
            assertEquals(0, engines.calls.get(), "a refused scope executed an engine")
            val expected = version(service, job.id)
            val narrowed = start(reconstruct.copy(scope = WorkflowReconstructionScope(60_000uL)), "scope_narrowed_start", expected).attempt
            assertEquals(WorkflowAttemptReconstruction(scope.profileId, scope.profileSha256, 60_000uL), narrowed.configuration?.reconstruction)
            assertEquals(WorkflowReconstructionScope(60_000uL), narrowed.scope)
            assertEquals("60000", webRun(narrowed).getValue("configuration").jsonObject.getValue("reconstruction").jsonObject
                .getValue("maxContextCharacters").jsonPrimitive.content)
            // The same key with a different scope is a different intent.
            assertCode("IDEMPOTENCY_CONFLICT") { start(reconstruct.copy(scope = WorkflowReconstructionScope(50_000uL)), "scope_narrowed_start", expected) }
            val defaulted = start(reconstruct, "scope_default_start1").attempt
            assertEquals(120_000uL, defaulted.configuration?.reconstruction?.maxContextCharacters); assertNull(defaulted.scope)
            val evidence = start(NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "scope_evidence_start").attempt
            assertEquals(WorkflowAttemptReconstruction(evidenceScope.profileId, evidenceScope.profileSha256, null), evidence.configuration?.reconstruction)
            assertEquals(listOf(60_000, 120_000, null), engines.contexts, "execution did not run with the recorded budget")
        }
        // The scoped receipt validates on reopen and still replays the original attempt.
        service(store, adapters(engines)).use { service ->
            service.initializeExistingStorage()
            val retained = service.presentation(job.id).snapshot!!.attempts.first()
            assertEquals(WorkflowReconstructionScope(60_000uL), retained.scope)
        }
    }

    @Test
    fun `removing admitted ACP configuration refuses reconstruction and repair through the shared resolution boundary`() = withRoot { root ->
        val config = root.resolve("acp.json")
        val environment = mapOf("ACP_CONFIG_FILE" to config.toString())
        val store = JobStore(root.resolve("jobs"))
        val job = store.createFromUpload("removed-config.elf", elfFixture())
        val engines = FakeEngines()
        val pending = java.util.concurrent.ConcurrentLinkedQueue<Runnable>()
        val adapters = adapters(engines)
        fun provision(): WebWorkflowPrerequisites {
            Files.copy(Path.of("config/acp-v1.example.json"), config)
            Files.setPosixFilePermissions(config, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
            val provenance = WebHarnessReadinessProjector.harnessFacts(environment).getValue(WebAgentHarness.ACP).provenance
            return harnessPrerequisites(acp = assertNotNull(provenance))
        }
        WebJobService(store, JobAnalyzer { _, _ -> error("legacy fallback") },
            JobReconstructor { _, _ -> error("legacy fallback") }, Executor { pending.add(it) },
            durableAdapters = adapters, attemptStoreFactory = { WorkflowAttemptStore.open(it, Clock.systemUTC()) }).use { service ->
            service.initializeExistingStorage()
            // Produce inert retained input for repair using the separate evidence-only option.
            val evidence = service.requestDurableStart(job.id, version(service, job.id),
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_EVIDENCE,
                    harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY), "removed_config_evidence").attempt
            pending.remove().run()
            val revision = assertNotNull(service.getAttempt(job.id, evidence.runId).candidate).revisionId
            // Inert engines invoke exactly the same resolution used by production, but never run a
            // binary, create a repair session, or launch an agent. The production gates stay intact.
            engines.reconstructBody = { _, _, progress ->
                val admitted = assertNotNull(engines.harnesses.last())
                selectWebReconstructionStrategy(environment, progress, expectedHarnessDescriptor = admitted.expectedDescriptor)
                error("removed configuration resolved")
            }
            engines.repairBody = {
                val admitted = assertNotNull(engines.harnesses.last())
                decompengine.acp.AcpHarnessFactory.fromEnvironment(environment, admitted.expectedDescriptor)
                error("removed configuration resolved")
            }
            for ((index, request) in listOf(
                NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, WebWorkflowDefaults.RECONSTRUCT_AGENT, harnessCapabilityId = "agent-acp"),
                NewWorkflowAttempt(WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, revision, "agent-acp")
            ).withIndex()) {
                val ready = provision()
                val queued = service.requestDurableStart(job.id, version(service, job.id), request, "removed_config_start_$index", ready).attempt
                assertEquals(WorkflowRunState.QUEUED, queued.state)
                assertNotNull(queued.configuration?.harness?.configurationSha256)
                Files.delete(config)
                pending.remove().run()
                val refused = service.getAttempt(job.id, queued.runId)
                assertEquals(WorkflowRunState.FAILED, refused.state)
                assertEquals(WorkflowTerminalReason.REFUSED, refused.terminalReason)
                assertEquals(queued.configuration, refused.configuration)
            }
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
        val repair = RepairWorkflowAdapter(engines, FAST, WebAgentHarness.ACP, true)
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
        var activity: () -> Unit = {}
        override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) {
            calls.incrementAndGet(); this.activity = activity; exploreBody(reportsDirectory)
        }
        val harnesses = mutableListOf<WebAdmittedHarness?>()
        val contexts = mutableListOf<Int?>()
        /** The descriptor the inert "factory" resolves at execution; null leaves the admitted one unchecked. */
        var resolvedDescriptor: String? = null
        override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress,
            harness: WebAdmittedHarness?, maxContextCharacters: Int?) {
            calls.incrementAndGet(); harnesses += harness; contexts += maxContextCharacters
            resolvedDescriptor?.let { harness?.requireResolved(it) }
            reconstructBody(reportsDirectory, mode, progress)
        }
        override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: WebAdmittedHarness,
        owner: decompengine.repair.RepairPublicationOwner?): WebRepairResult {
            calls.incrementAndGet(); harnesses += harness
            check(harness.selector == "acp")
            resolvedDescriptor?.let { harness.requireResolved(it) }
            val publication = ownedRepair?.invoke(project, requireNotNull(owner))
            if (publication == null) repairBody(project)
            lastPublication = publication
            return WebRepairResult(RepairRunStatus.FULLY_ACCEPTED, publication)
        }
    }

    private fun adapters(engines: WebWorkflowEngines, acceptTestOnly: Boolean = false): List<DurableWebWorkflowAdapter> = listOf(
        ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, WebAgentHarness.ACP, emptyList(), allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, null, emptyList()),
        RepairWorkflowAdapter(engines, FAST, WebAgentHarness.ACP, acceptTestOnly),
    )
    private fun service(store: JobStore, adapters: List<DurableWebWorkflowAdapter>) = WebJobService(store,
        JobAnalyzer { _, _ -> throw AssertionError("legacy analyzer fallback") },
        JobReconstructor { _, _ -> throw AssertionError("legacy reconstructor fallback") }, Executor(Runnable::run),
        durableAdapters = adapters, attemptStoreFactory = { WorkflowAttemptStore.open(it, Clock.systemUTC()) })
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
        val ACP_PROVENANCE = WebHarnessProvenance.of(decompengine.acp.AcpHarnessProvenance("acp", "fixture-agent",
            decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION, decompengine.acp.ACP_STABLE_PROTOCOL_VERSION,
            decompengine.acp.ACP_KOTLIN_SDK_VERSION, "a".repeat(64), false))
        val LEGACY_PROVENANCE = WebHarnessProvenance.of(decompengine.acp.AcpHarnessProvenance("legacy-openai", "legacy-openai-compatible",
            decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION, null, null, null, true))

        /** A complete probe snapshot with per-harness facts; a null provenance is an unconfigured harness. */
        fun harnessPrerequisites(acp: WebHarnessProvenance?, legacy: WebHarnessProvenance? = null): WebWorkflowPrerequisites {
            fun facts(provenance: WebHarnessProvenance?, selected: Boolean) = WebHarnessFacts(if (provenance != null) WebPrerequisite.AVAILABLE
                else WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured."), provenance, selected)
            val harnesses = buildMap {
                put(WebAgentHarness.ACP, facts(acp, legacy == null))
                if (legacy != null) put(WebAgentHarness.LEGACY_OPENAI, facts(legacy, true))
            }
            return WebWorkflowPrerequisites(harnesses.values.single { it.selected }.prerequisite, WebPrerequisite.AVAILABLE,
                WebPrerequisite.AVAILABLE, harnesses = harnesses)
        }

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
