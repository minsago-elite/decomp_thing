package decompengine.web

import decompengine.jobs.*
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import kotlin.test.*

/**
 * `workflowStartControls` and `requestDurableStart` share their admission predicates. Each case reads the
 * controls and then sends the start the form would send: an empty reason list must be admitted, and
 * otherwise the first listed reason must be the start's refusal code (#503).
 */
@org.junit.jupiter.api.extension.ExtendWith(decompengine.testing.RecoveryMatrixEvidence::class)
class WebWorkflowStartControlsTest {
    @Test
    fun `a busy job and a full queue are reported exactly as admission refuses them`() = withRoot { root ->
        val store = JobStore(root); val jobs = (1..3).map { store.createFromUpload("busy-$it.elf", elfFixture()) }
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        val blocking = adapter(action = {
            entered.countDown(); check(release.await(5, TimeUnit.SECONDS)); DurableWebWorkflowOutcome.Completed()
        })
        service(store, listOf(blocking), executor = null, workers = 1, queueCapacity = 1).use { service ->
            service.initializeExistingStorage()
            try {
                assertAgrees(service, jobs[0].id, REQUEST, "busy_start_first_000", expected = emptyList())
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                // The running job: active work blocks only this job.
                assertAgrees(service, jobs[0].id, REQUEST, "busy_start_again_000", expected = listOf("ACTIVE_RUN"))
                // A second job queues behind it; the one worker and one queue slot are now owned.
                assertAgrees(service, jobs[1].id, REQUEST, "busy_start_second_00", expected = emptyList())
                assertAgrees(service, jobs[2].id, REQUEST, "busy_start_third_000", expected = listOf("CAPACITY_UNAVAILABLE"))
                // Both guards are listed when both hold; admission returns the first.
                assertAgrees(service, jobs[1].id, REQUEST, "busy_start_queued_00", expected = listOf("ACTIVE_RUN", "CAPACITY_UNAVAILABLE"))
                assertTrue((service.inspectDurableJob(jobs[2].id) as WorkflowJobInspection.Available).snapshot.attempts.isEmpty())
            } finally { release.countDown() }
        }
    }

    @Test
    fun `a recorded input is missing until a revision with retained source exists`() = withRoot { root ->
        val store = JobStore(root)
        val fresh = store.createFromUpload("fresh.elf", elfFixture())
        val recorded = store.createFromUpload("recorded.elf", elfFixture())
        lateinit var candidateRun: String
        WorkflowAttemptStore.open(root).use { owner ->
            val initial = (owner.inspect(recorded.id) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(recorded.id, initial.version, REQUEST)
            val running = owner.transition(recorded.id, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Start)
            candidateRun = owner.transition(recorded.id, running.attempt.runId, running.attempt.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, WorkflowCandidate("candidate_one", "a".repeat(64)))).attempt.runId
        }
        val repair = adapter(WorkflowKind.REPAIR, input = DurableWebWorkflowInput.RECORDED_REQUIRED)
        val optional = adapter(harness = "optional_harness")
        service(store, listOf(optional, repair)).use { service ->
            service.initializeExistingStorage()
            val repairRequest = NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS, harnessCapabilityId = CAPABILITY)
            // No accepted revision and no completed candidate: nothing can be selected.
            assertAgrees(service, fresh.id, repairRequest, "missing_revision_0000", expected = listOf("INPUT_REVISION_REQUIRED"))
            assertEquals(emptyList(), option(service, fresh.id, repairRequest).inputRevisionIds)
            // An option whose input is optional starts from the uploaded binary alone.
            val optionalRequest = REQUEST.copy(harnessCapabilityId = "optional_harness")
            assertEquals(emptyList(), option(service, fresh.id, optionalRequest).reasons)
            // A recorded candidate whose retained source is missing is refused, not offered.
            val selected = repairRequest.copy(inputRevisionId = "candidate_one")
            assertEquals(listOf("INPUT_REVISION_UNAVAILABLE"), option(service, recorded.id, repairRequest).reasons)
            assertCode("INPUT_REVISION_UNAVAILABLE") { service.requestDurableStart(recorded.id, version(service, recorded.id), selected, "missing_source_00000") }
            Files.createDirectories(store.runReportsDirectory(recorded.id, candidateRun).resolve("source-tree"))
            val ready = option(service, recorded.id, repairRequest)
            assertEquals(emptyList(), ready.reasons); assertEquals(listOf("candidate_one"), ready.inputRevisionIds)
            assertAgrees(service, recorded.id, selected, "retained_source_0000", expected = emptyList())
        }
    }

    @Test
    fun `an unavailable or unknown prerequisite is reported with its reason and refused at start`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("denied.elf", elfFixture())
        val agent = adapter(requirements = setOf(WebWorkflowRequirement.AGENT_HARNESS))
        val explore = adapter(WorkflowKind.EXPLORE, harness = null, requirements = setOf(WebWorkflowRequirement.EXPLORATION_HELPER_OWNERSHIP))
        service(store, listOf(agent, explore)).use { service ->
            service.initializeExistingStorage()
            val denied = WebWorkflowPrerequisites(WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured."),
                WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE)
            val refused = assertAgrees(service, job.id, REQUEST, "denied_capability_00",
                expected = listOf("WORKFLOW_PREREQUISITE_UNAVAILABLE"), passive = denied)
            assertEquals("HARNESS_NOT_CONFIGURED", refused.prerequisite?.reasonCode); assertFalse(refused.checkedAtStart)
            val unknown = assertAgrees(service, job.id, REQUEST, "unknown_capability_0",
                expected = listOf("WORKFLOW_PREREQUISITE_UNAVAILABLE"), passive = null)
            assertEquals("PREREQUISITES_UNKNOWN", unknown.prerequisite?.reasonCode)
            // A static qualification gate holds for every job, whatever the runtime reports.
            val gated = assertAgrees(service, job.id, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS), "unqualified_helpers0",
                expected = listOf("WORKFLOW_PREREQUISITE_UNAVAILABLE"))
            assertEquals("EXPLORATION_HELPERS_UNQUALIFIED", gated.prerequisite?.reasonCode)
            // The same option is admissible once the harness is reported available.
            assertNull(option(service, job.id, REQUEST, WebWorkflowPrerequisites.UNCHECKED).prerequisite)
            assertTrue((service.inspectDurableJob(job.id) as WorkflowJobInspection.Available).snapshot.attempts.isEmpty())
        }
    }

    @Test
    fun `an unchecked sandbox is checked at start, never probed by the read`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("sandbox.elf", elfFixture())
        val sandboxed = adapter(requirements = setOf(WebWorkflowRequirement.SANDBOX))
        service(store, listOf(sandboxed)).use { service ->
            service.initializeExistingStorage()
            val unchecked = WebWorkflowPrerequisites(WebPrerequisite.AVAILABLE,
                WebPrerequisite(false, "SANDBOX_HELPER_UNCHECKED", "Sandbox helpers are unchecked.", unknown = true), WebPrerequisite.AVAILABLE)
            val read = option(service, job.id, REQUEST, unchecked)
            assertEquals(emptyList(), read.reasons); assertTrue(read.checkedAtStart); assertNull(read.prerequisite)
            // Admission runs the check it deferred; a failed helper check refuses, a passing one admits.
            var probes = 0
            fun admitted(result: WebPrerequisite) = webAdmissionPrerequisites(service.durableRegistrations(), REQUEST, unchecked) { probes++; result }
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), REQUEST, "sandbox_failed_00000",
                    admitted(WebPrerequisite(false, "SANDBOX_UNAVAILABLE", "Sandbox helpers are unavailable.")))
            }
            assertEquals(1, probes)
            service.requestDurableStart(job.id, version(service, job.id), REQUEST, "sandbox_passed_00000", admitted(WebPrerequisite.AVAILABLE))
            assertEquals(2, probes)
        }
    }

    @Test
    fun `controls name the job version, describe only launchable options and serialize the contract shape`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("shape.elf", elfFixture())
        val inert = object : DurableWebWorkflowAdapter {
            override val workflow = WorkflowKind.BUILD
            override val limits = LIMITS
            override fun execute(context: DurableWebWorkflowContext) = DurableWebWorkflowOutcome.Completed()
        }
        service(store, listOf(adapter(), inert)).use { service ->
            service.initializeExistingStorage()
            val controls = service.workflowStartControls(job.id, WebWorkflowPrerequisites.UNCHECKED)
            assertEquals(version(service, job.id), controls.jobVersion)
            assertEquals(listOf("workflow-reconstruct-agent"), controls.options.map { it.capabilityId })
            val json = controls.toJson().toString()
            assertEquals("""{"jobId":"${job.id}","jobVersion":"${controls.jobVersion}","options":[{"capabilityId":"workflow-reconstruct-agent",""" +
                """"workflow":"reconstruct","harnessCapabilityId":"$CAPABILITY","available":true,"reasons":[],"prerequisite":null,""" +
                """"checkedAtStart":false,"inputRevisionIds":[]}]}""", json)
            assertCode("JOB_NOT_FOUND") { service.workflowStartControls("not-a-job", WebWorkflowPrerequisites.UNCHECKED) }
        }
    }

    /** Reads the option, then sends the start; returns the option for further assertions. */
    private fun assertAgrees(service: WebJobService, jobId: String, request: NewWorkflowAttempt, key: String, expected: List<String>,
        passive: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): WebWorkflowStartOption {
        val read = option(service, jobId, request, passive)
        assertEquals(expected, read.reasons)
        if (expected.isEmpty()) service.requestDurableStart(jobId, version(service, jobId), request, key, passive)
        else assertCode(expected.first()) { service.requestDurableStart(jobId, version(service, jobId), request, key, passive) }
        return read
    }

    private fun option(service: WebJobService, jobId: String, request: NewWorkflowAttempt,
        passive: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): WebWorkflowStartOption =
        service.workflowStartControls(jobId, passive).options.single {
            it.workflow == request.workflow && it.harnessCapabilityId == request.harnessCapabilityId
        }

    private fun adapter(kind: WorkflowKind = WorkflowKind.RECONSTRUCT, harness: String? = CAPABILITY,
        input: DurableWebWorkflowInput = DurableWebWorkflowInput.ACCEPTED_OPTIONAL,
        requirements: Set<WebWorkflowRequirement> = emptySet(),
        action: (DurableWebWorkflowContext) -> DurableWebWorkflowOutcome = { DurableWebWorkflowOutcome.Completed() },
    ) = object : DurableWebWorkflowAdapter {
        override val workflow = kind
        override val limits = LIMITS
        override val harnessCapabilityId = harness
        override val input = input
        override val requirements = requirements
        override val launch = if (harness == CAPABILITY) DurableWebWorkflowLaunch(DurableWebWorkflowMode.AGENT, false, true, listOf("agent-harness"))
            else DurableWebWorkflowLaunch(DurableWebWorkflowMode.TOOLS, true, false, listOf("ghidra"))
        override fun execute(context: DurableWebWorkflowContext) = action(context)
    }

    private fun service(store: JobStore, adapters: List<DurableWebWorkflowAdapter>, executor: Executor? = Executor(Runnable::run),
        workers: Int = 2, queueCapacity: Int = 32) = WebJobService(store,
        JobAnalyzer { _, _ -> throw AssertionError("legacy analyzer fallback") },
        JobReconstructor { _, _ -> throw AssertionError("legacy reconstructor fallback") }, executor,
        workers = workers, queueCapacity = queueCapacity, durableAdapters = adapters)
    private fun version(service: WebJobService, jobId: String) = webJob(service.presentation(jobId)).getValue("version").jsonPrimitive.content
    private fun assertCode(code: String, operation: () -> Unit) = assertEquals(code, assertFailsWith<WebJobServiceException> { operation() }.code)
    private fun withRoot(operation: (Path) -> Unit) {
        val root = createTempDirectory("workflow-start-controls-")
        try { operation(root) } finally { root.toFile().deleteRecursively() }
    }
    private companion object {
        const val CAPABILITY = "authored_harness"
        val LIMITS = WorkflowExecutionLimits(60_000uL, 15_000uL, 1_048_576uL, 16uL)
        val REQUEST = NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, LIMITS, harnessCapabilityId = CAPABILITY)
    }
}
