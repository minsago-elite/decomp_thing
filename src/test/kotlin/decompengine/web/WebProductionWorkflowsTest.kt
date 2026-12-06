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
    fun `production reconstruction registers mode-specific checkpoint policies and only evidence can resume`() {
        val options = productionDurableWebWorkflows(environment = emptyMap(), engines = FakeEngines())
        assertEquals(4, options.size)
        for (adapter in options) {
            val supported = adapter.workflow == WorkflowKind.RECONSTRUCT && adapter.launch?.mode == DurableWebWorkflowMode.EVIDENCE_ONLY
            when {
                supported -> assertIs<WebEvidenceModelCheckpoint>(adapter.checkpoints)
                adapter.workflow == WorkflowKind.RECONSTRUCT && adapter.launch?.mode == DurableWebWorkflowMode.AGENT ->
                    assertIs<AgentSessionCheckpointPolicy>(adapter.checkpoints)
                else -> assertNull(adapter.checkpoints)
            }
            assertEquals(supported, adapter.continuation != null)
        }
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
        engines.modelBytes = "{}".toByteArray()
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
        assertNull(completed.evidenceModel)
        assertEquals(baseCandidate(), completed.candidate); assertEquals(3uL, completed.usage?.toolCalls)
        val evidence = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        assertFalse(checkNotNull(evidence.launch).contactsAgent); assertTrue(checkNotNull(agent.launch).contactsAgent)
        engines.reconstructBody = { reports, mode, _ -> modes += mode; Files.createDirectories(reports) }
        engines.modelBytes = ByteArray(VerifiedWebCheckpoint.MAX_BYTES + 1)
        val missing = assertIs<DurableWebWorkflowOutcome.Completed>(evidence.execute(context(root, root.resolve("evidence"), WebWorkflowDefaults.RECONSTRUCT_EVIDENCE)))
        assertNull(missing.evidenceModel)
        assertNull(missing.candidate, "no build contract, no candidate identity")
        assertEquals(listOf(WebReconstructionMode.AGENT, WebReconstructionMode.AGENT, WebReconstructionMode.EVIDENCE_ONLY), modes)
    }

    @Test
    fun `model commitment checks the selected upload independently and survives a later output limit`() = withRoot { root ->
        val bytes = elfFixture()
        val job = JobStore(root).createFromUpload("model-input.elf", bytes)
        val model = "{}".toByteArray()
        val engines = FakeEngines().apply {
            reconstructBody = { reports, _, _ -> Files.write(reports.resolve("output"), ByteArray(65_536)) }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        fun execute(name: String, limits: WorkflowExecutionLimits): DurableWebWorkflowOutcome {
            val fixture = context(root, root.resolve(name), limits)
            return adapter.execute(fixture.copy(job = job, attempt = fixture.attempt.copy(
                jobId = job.id, workflow = WorkflowKind.RECONSTRUCT, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY)))
        }
        val limited = adapter.limits.copy(maxOutputBytes = 32_768uL)
        val before = assertIs<DurableWebWorkflowOutcome.Failed>(execute("no-model", limited))
        assertLimitExhausted(before)
        assertNull(before.evidenceModel)

        engines.modelBytes = model
        val after = assertIs<DurableWebWorkflowOutcome.Failed>(execute("published-model", limited))
        assertLimitExhausted(after)
        val retained = assertNotNull(after.evidenceModel)
        assertEquals(sha256(bytes), retained.inputSha256)
        assertEquals(sha256(model), retained.modelSha256)

        engines.modelInputDigest = sha256("another input".toByteArray())
        val foreign = assertIs<DurableWebWorkflowOutcome.Completed>(execute("different-input", adapter.limits))
        assertNull(foreign.evidenceModel)
    }

    @Test
    fun `model commitment requires the imported Program digest to match the verified upload`() = withRoot { root ->
        val bytes = elfFixture()
        val job = JobStore(root).createFromUpload("imported-input.elf", bytes)
        val engines = FakeEngines().apply { modelBytes = "{}".toByteArray() }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        fun execute(name: String): DurableWebWorkflowOutcome.Completed {
            val fixture = context(root, root.resolve(name), adapter.limits)
            return assertIs(adapter.execute(fixture.copy(job = job, attempt = fixture.attempt.copy(
                jobId = job.id, workflow = WorkflowKind.RECONSTRUCT, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY))))
        }

        val matched = assertNotNull(execute("imported-match").evidenceModel)
        assertEquals(sha256(bytes), matched.inputSha256)
        assertEquals(sha256("{}".toByteArray()), matched.modelSha256)

        // Both path reads agree with the upload, but Ghidra reports different imported bytes.
        engines.importedProgramDigest = sha256("different imported bytes".toByteArray())
        assertNull(execute("imported-mismatch").evidenceModel)

        engines.importedProgramDigest = null
        assertNull(execute("imported-missing").evidenceModel)
    }

    @Test
    fun `evidence-only import consumes an owner snapshot that later upload replacement cannot reach`() = withRoot { root ->
        val original = elfFixture()
        val replacement = elfFixture().also { it[it.size - 1] = 0x55 }
        val tampered = elfFixture().also { it[it.size - 1] = 0x66 }
        val job = JobStore(root).createFromUpload("snapshot-input.elf", original)
        val consumed = mutableListOf<Pair<Path, ByteArray>>()
        var forgeAfterTamper = false
        val engines = FakeEngines().apply {
            importer = { binary, _, published ->
                val directory = Files.readAttributes(binary.parent, java.nio.file.attribute.PosixFileAttributes::class.java,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)
                assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(directory.permissions()))
                assertEquals("r--------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(binary)))
                // An untrusted writer replaces the original upload path after the snapshot, before the import reads.
                replaceUpload(job.binaryPath, replacement)
                if (forgeAfterTamper) {
                    val owned = Files.readAllBytes(binary)
                    Files.setPosixFilePermissions(binary, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
                    Files.write(binary, tampered)
                    Files.setPosixFilePermissions(binary, java.nio.file.attribute.PosixFilePermissions.fromString("r--------"))
                    // The importer claims the snapshot's digest although the snapshot no longer holds those bytes.
                    published(PublishedEvidenceModel(sha256(owned), sha256(owned), "{}".toByteArray(), "f".repeat(64)))
                } else {
                    val bytes = Files.readAllBytes(binary)
                    consumed += binary to bytes
                    published(PublishedEvidenceModel(sha256(bytes), sha256(bytes), "{}".toByteArray(), "f".repeat(64)))
                }
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        fun execute(name: String): DurableWebWorkflowOutcome.Completed {
            val fixture = context(root, root.resolve(name), adapter.limits)
            return assertIs(adapter.execute(fixture.copy(job = job, attempt = fixture.attempt.copy(
                jobId = job.id, workflow = WorkflowKind.RECONSTRUCT, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY))))
        }

        val committed = assertNotNull(execute("snapshot").evidenceModel)
        val (path, bytes) = consumed.single()
        assertNotEquals(job.binaryPath, path)
        assertEquals(job.binaryPath.parent, path.parent.parent)
        assertTrue(path.parent.fileName.toString().startsWith("input-snapshot-"))
        assertContentEquals(original, bytes, "the importer consumed the owner's snapshot, not the replaced upload")
        assertEquals(sha256(bytes), committed.inputSha256)
        assertNotEquals(sha256(Files.readAllBytes(job.binaryPath)), committed.inputSha256)
        assertFalse(Files.exists(path.parent, java.nio.file.LinkOption.NOFOLLOW_LINKS), "the snapshot is removed after import")

        // The upload was replaced before this attempt's snapshot: the commitment binds what was imported.
        val later = assertNotNull(execute("replaced-before-snapshot").evidenceModel)
        assertContentEquals(replacement, consumed.last().second)
        assertEquals(sha256(replacement), later.inputSha256)

        forgeAfterTamper = true
        assertNull(execute("snapshot-changed").evidenceModel, "a changed snapshot is refused even when the importer agrees")
    }

    @Test
    fun `active input snapshot is excluded from report accounting and removed on engine failure`() = withRoot { root ->
        val bytes = elfFixture().copyOf(256 * 1024)
        val store = JobStore(root)
        val job = store.createFromUpload("accounting.elf", bytes)
        val reports = store.runReportsDirectory(job.id, "run_fixture", create = true)
        var snapshot: Path? = null
        val engines = FakeEngines().apply {
            importer = { path, _, _ ->
                snapshot = path
                assertFalse(path.startsWith(reports))
                assertEquals(bytes.size.toLong(), Files.size(path))
                Files.write(reports.resolve("report"), byteArrayOf(42))
                assertTrue(assertNotNull(WorkflowExecutionMeter(reports, false).outputBytes()) in 1L..32768L)
                throw java.io.IOException("fixture import failed")
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        val outcome = adapter.execute(context(root, reports, adapter.limits.copy(maxOutputBytes = 32768uL)).copy(job = job))
        val failed = assertIs<DurableWebWorkflowOutcome.Failed>(outcome)
        assertNotEquals(WorkflowTerminalReason.LIMIT_EXHAUSTED, failed.reason)
        assertNull(failed.evidenceModel)
        assertFalse(Files.exists(assertNotNull(snapshot).parent))
    }

    @Test
    fun `snapshot recheck rejects replacement and growth and cancels between chunks`() = withRoot { root ->
        val bytes = elfFixture().copyOf(256 * 1024)
        val job = JobStore(root).createFromUpload("bounded.elf", bytes)
        val directory = assertNotNull(WebInputSnapshot.create(job, root.resolve("reports"))).use { snapshot ->
            var checks = 0
            assertFailsWith<InterruptedException> {
                snapshot.unchanged { if (++checks == 3) throw InterruptedException("cancel recheck") }
            }
            assertTrue(snapshot.unchanged())
            val readOnly = Files.getPosixFilePermissions(snapshot.path)
            Files.setPosixFilePermissions(snapshot.path, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
            Files.write(snapshot.path, byteArrayOf(0), java.nio.file.StandardOpenOption.APPEND)
            Files.setPosixFilePermissions(snapshot.path, readOnly)
            checks = 0
            assertFalse(snapshot.unchanged { check(++checks == 1) { "oversized snapshot reached the read loop" } })
            assertEquals(1, checks)
            Files.setPosixFilePermissions(snapshot.path, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
            Files.write(snapshot.path, bytes)
            Files.setPosixFilePermissions(snapshot.path, readOnly)
            assertTrue(snapshot.unchanged())
            // Rebind the name to an identical file while the original descriptor is being hashed.
            checks = 0
            assertFalse(snapshot.unchanged {
                if (++checks == 3) {
                    replaceUpload(snapshot.path, bytes)
                    Files.setPosixFilePermissions(snapshot.path, readOnly)
                }
            })
            assertTrue(checks >= 3)
            assertFalse(snapshot.unchanged())
            snapshot.path.parent
        }
        assertFalse(Files.exists(directory))
    }

    @Test
    fun `opt in real bundled Ghidra imports the owner snapshot while the upload path is replaced`() = withRoot { root ->
        // The hosted bundled-ghidra job sets this, so a run that cannot import fails instead of passing or skipping.
        val required = System.getenv("DECOMP_REQUIRE_REAL_GHIDRA_WEB_SNAPSHOT") == "true"
        if (System.getenv("RUN_REAL_GHIDRA") != "true") {
            assertFalse(required, "the required real snapshot import needs RUN_REAL_GHIDRA=true")
            return@withRoot
        }
        // Ghidra refuses a project path with a dot-prefixed element, as in a local `.t3` worktree. Skip there,
        // except where the import is required.
        val hidden = root.toRealPath().firstOrNull { it.toString().startsWith(".") }
        val incompatible = "Ghidra refuses project paths with a dot-prefixed element ($hidden in $root); run from a checkout without one"
        if (hidden != null && required) fail(incompatible)
        org.junit.jupiter.api.Assumptions.assumeTrue(hidden == null, incompatible)
        // GCC writes intermediates under TMPDIR; keep them inside the fixture root.
        val compilerTemporary = root.resolve("compiler-tmp").createDirectories()
        fun compile(name: String, result: Int): ByteArray {
            val source = root.resolve("$name.c").also { it.writeText("int main(void) { return $result; }\n") }
            val binary = root.resolve(name)
            val compiler = ProcessBuilder("gcc", "-O0", source.toString(), "-o", binary.toString()).redirectErrorStream(true)
                .apply { environment()["TMPDIR"] = compilerTemporary.toString() }.start()
            val output = compiler.inputStream.bufferedReader().readText()
            check(compiler.waitFor() == 0) { output }
            return Files.readAllBytes(binary)
        }
        val original = compile("original", 7)
        val replacement = compile("replacement", 9)
        check(!original.contentEquals(replacement))
        val job = JobStore(root).createFromUpload("real-snapshot.elf", original)
        val analyzer = decompengine.project.GhidraHeadlessProgramModelAnalyzer()
        val reported = AtomicReference<PublishedEvidenceModel>()
        val engines = FakeEngines().apply {
            importer = { binary, reports, published ->
                replaceUpload(job.binaryPath, replacement)
                val stop = AtomicBoolean()
                // Keep replacing the original upload path for the whole import.
                val mutator = Thread {
                    var flip = false
                    while (!stop.get()) {
                        replaceUpload(job.binaryPath, if (flip) original else replacement)
                        flip = !flip
                        Thread.sleep(5)
                    }
                }.apply { isDaemon = true; start() }
                try {
                    analyzer.analyzeWithPublishedModel(binary, reports.resolve("analysis")) { input, imported, model ->
                        PublishedEvidenceModel(input, imported, model, "f".repeat(64)).also(reported::set).also(published)
                    }
                } finally {
                    stop.set(true)
                    mutator.join(5_000)
                    replaceUpload(job.binaryPath, replacement)
                }
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        val fixture = context(root, root.resolve("reports"), adapter.limits)
        val outcome = assertIs<DurableWebWorkflowOutcome.Completed>(adapter.execute(fixture.copy(job = job, attempt = fixture.attempt.copy(
            jobId = job.id, workflow = WorkflowKind.RECONSTRUCT, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY))))
        val published = assertNotNull(reported.get())
        assertEquals(sha256(original), published.importedProgramSha256, "Ghidra's own Program digest names the snapshot bytes")
        assertEquals(sha256(original), published.inputSha256)
        val committed = assertNotNull(outcome.evidenceModel)
        assertEquals(sha256(original), committed.inputSha256)
        assertEquals(published.sha256, committed.modelSha256)
        assertEquals(sha256(replacement), sha256(Files.readAllBytes(job.binaryPath)))
    }

    @Test
    fun `a model candidate replaced after the worker attested it is never committed`() = withRoot { root ->
        val job = JobStore(root).createFromUpload("replaced-candidate.elf", elfFixture())
        fun model(name: String) = root.resolve("$name.json").also {
            it.writeText(decompengine.project.RecoveredProgramModel(inputSha256 = sha256(elfFixture()), functions = listOf(
                decompengine.project.RecoveredFunction(id = "fn_0000000000001000", name = name, address = 0x1000UL,
                    prototype = "int $name(void)"))).toJson())
        }
        val written = model("written")
        val replacement = model("replacement")
        val replace = root.resolve("replace-after-attestation")
        // The worker attests the digest of the bytes it wrote; another writer then replaces the published candidate.
        val worker = root.resolve("fake-worker").also {
            it.writeText("""
                #!/bin/sh
                for last do :; done
                cp '$written' "${'$'}last"
                ln "${'$'}last" "${'$'}PWD/worker-link"
                imported=${'$'}(sha256sum "${'$'}4" | cut -d' ' -f1)
                printf '\n${decompengine.project.IMPORTED_PROGRAM_FRAME} %s %s %s\n' "${'$'}{last##*/}" "${'$'}imported" '${sha256(Files.readAllBytes(written))}'
                if [ -e '$replace' ]; then cp '$replacement' "${'$'}last.next" && mv -f "${'$'}last.next" "${'$'}last"; fi
            """.trimIndent() + "\n")
            it.toFile().setExecutable(true)
        }
        val engines = FakeEngines().apply {
            importer = { binary, reports, published ->
                decompengine.project.GhidraHeadlessProgramModelAnalyzer(decompengine.analysis.fakeGhidraCommand(worker))
                    .analyzeWithPublishedModel(binary, reports.resolve("analysis")) { input, imported, bytes ->
                        published(PublishedEvidenceModel(input, imported, bytes, "f".repeat(64)))
                    }
            }
        }
        val adapter = ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList())
        fun execute(name: String): DurableWebWorkflowOutcome.Completed {
            val fixture = context(root, root.resolve(name), adapter.limits)
            return assertIs(adapter.execute(fixture.copy(job = job, attempt = fixture.attempt.copy(
                jobId = job.id, workflow = WorkflowKind.RECONSTRUCT, harnessCapabilityId = EVIDENCE_ONLY_CAPABILITY))))
        }

        val committed = assertNotNull(execute("attested").evidenceModel, "the unreplaced candidate is committed")
        assertEquals(sha256(elfFixture()), committed.inputSha256)
        assertEquals(sha256(Files.readAllBytes(written)), committed.modelSha256)

        val analysis = root.resolve("attested/analysis")
        Files.writeString(analysis.resolve("worker-link"), "changed after publication")
        assertEquals(committed.modelSha256, sha256(Files.readAllBytes(analysis.resolve("reports/program_model.json"))))
        Files.createFile(replace)
        assertNull(execute("replaced").evidenceModel, "a candidate replaced after attestation is refused")
        assertContentEquals(Files.readAllBytes(replacement), Files.readAllBytes(root.resolve("replaced/analysis/reports/program_model.json")),
            "the replacement was what the owner read")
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
        val engines = FakeEngines().apply { modelBytes = "{}".toByteArray() }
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
            assertEquals(decompengine.jobs.WorkflowEvidenceModel(evidence.attempt.jobId, evidence.attempt.runId,
                sha256(elfFixture()), sha256("{}".toByteArray()), 2, "f".repeat(64)), evidence.attempt.evidenceModel)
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
        var modelBytes: ByteArray? = null
        var modelInputDigest = sha256(elfFixture())
        var importedProgramDigest: String? = sha256(elfFixture())
        /** Stands in for the bundled importer: receives the path it must import and the attempt's reports directory. */
        var importer: ((Path, Path, (PublishedEvidenceModel) -> Unit) -> Unit)? = null
        var activity: () -> Unit = {}
        override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) {
            calls.incrementAndGet(); this.activity = activity; exploreBody(reportsDirectory)
        }
        override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress,
            published: (PublishedEvidenceModel) -> Unit) {
            importer?.invoke(binary, reportsDirectory, published)
                ?: modelBytes?.let { published(PublishedEvidenceModel(modelInputDigest, importedProgramDigest, it, "f".repeat(64))) }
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

    private fun adapters(engines: WebWorkflowEngines, acceptTestOnly: Boolean = false): List<DurableWebWorkflowAdapter> = listOf(
        ExploreWorkflowAdapter(engines, FAST, allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.AGENT, "agent-acp", emptyList(), allowTestOnlyExecution = true),
        ReconstructWorkflowAdapter(engines, FAST, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, emptyList()),
        RepairWorkflowAdapter(engines, FAST, "agent-acp", acceptTestOnly),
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
    /** Atomically replaces an upload path, as another writer to the job directory could. */
    private fun replaceUpload(upload: Path, bytes: ByteArray) {
        val staged = Files.write(upload.resolveSibling(".replace-${java.util.UUID.randomUUID()}"), bytes)
        Files.move(staged, upload, java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
    }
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
