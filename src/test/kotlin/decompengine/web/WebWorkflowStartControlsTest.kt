package decompengine.web

import decompengine.jobs.*
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import kotlinx.serialization.json.*
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
            entered.countDown(); check(release.await(60, TimeUnit.SECONDS)); DurableWebWorkflowOutcome.Completed()
        })
        service(store, listOf(blocking), executor = null, workers = 1, queueCapacity = 1).use { service ->
            service.initializeExistingStorage()
            try {
                assertAgrees(service, jobs[0].id, REQUEST, "busy_start_first_000", expected = emptyList())
                assertTrue(entered.await(60, TimeUnit.SECONDS))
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
    fun `controls order recorded inputs and start and retry use the historical accepted owner`() = withRoot { root ->
        val store = JobStore(root)
        val job = store.createFromUpload("historical.elf", elfFixture())
        val historical = WorkflowCandidate("candidate_historical", "a".repeat(64))
        val current = WorkflowCandidate("candidate_current", "b".repeat(64))
        val olderCandidate = WorkflowCandidate("candidate_older", "c".repeat(64))
        val newestCandidate = WorkflowCandidate("candidate_newest", "d".repeat(64))
        val acceptedTree = WorkflowAttemptStore.open(root).use { owner ->
            fun complete(candidate: WorkflowCandidate, accept: Boolean): WorkflowAttempt {
                val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
                val queued = owner.create(job.id, snapshot.version, REQUEST).attempt
                val running = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
                val finished = owner.transition(job.id, running.runId, running.version, WorkflowTransition.Finish(
                    WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, candidate))
                if (accept) owner.recordAcceptedRevision(job.id, running.runId, finished.snapshot.version,
                    finished.attempt.version, WorkflowAcceptanceReference(job.id, running.runId, candidate.revisionId,
                        candidate.sourceSha256, "graph_node", "repair-graph", candidate.sourceSha256))
                return finished.attempt
            }
            fun retainSource(attempt: WorkflowAttempt): Path =
                Files.createDirectories(store.runReportsDirectory(job.id, attempt.runId).resolve("source-tree"))

            val historicalTree = retainSource(complete(historical, accept = true))
            retainSource(complete(current, accept = true))
            retainSource(complete(olderCandidate, accept = false))
            // Both runs retain source so dispatch must choose the accepted owner's tree.
            retainSource(complete(historical, accept = false))
            retainSource(complete(newestCandidate, accept = false))
            historicalTree
        }
        val deliveries = mutableListOf<DurableWebWorkflowContext>()
        val repair = adapter(WorkflowKind.REPAIR, input = DurableWebWorkflowInput.RECORDED_REQUIRED) { context ->
            deliveries += context
            if (context.attempt.previousRunId == null) DurableWebWorkflowOutcome.Failed()
            else DurableWebWorkflowOutcome.Completed()
        }
        service(store, listOf(repair)).use { service ->
            service.initializeExistingStorage()
            val request = NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS, inputRevisionId = historical.revisionId,
                harnessCapabilityId = CAPABILITY)
            val controls = service.workflowStartControls(job.id, WebWorkflowPrerequisites.UNCHECKED)
            val option = select(controls, request)
            assertTrue(option.reasons.isEmpty())
            assertEquals(
                listOf(current.revisionId, newestCandidate.revisionId, historical.revisionId, olderCandidate.revisionId),
                option.inputRevisionIds,
            )

            val started = service.requestDurableStart(job.id, controls.jobVersion, request, "historical_input_000")
            val snapshot = (service.inspectDurableJob(job.id) as WorkflowJobInspection.Available).snapshot
            val predecessor = snapshot.attempts.single { it.runId == started.attempt.runId }
            assertEquals(WorkflowRunState.FAILED, predecessor.state)
            val retry = service.requestDurableRecovery(job.id, predecessor.runId, predecessor.version,
                WorkflowRecoveryMode.RETRY, historical.revisionId, "historical_retry_000")

            assertEquals(predecessor.runId, retry.attempt.previousRunId)
            assertEquals(listOf(started.attempt.runId, retry.attempt.runId), deliveries.map { it.attempt.runId })
            for (delivery in deliveries) {
                assertEquals(acceptedTree, delivery.inputSourceTree)
                assertEquals(historical.sourceSha256, delivery.acceptedInputSha256)
            }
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
            // No current observation: the runtime prerequisite is neither refused nor claimed; the start checks it.
            val unobserved = service.workflowStartControls(job.id, null)
            assertFalse(unobserved.readinessObserved)
            val unknown = select(unobserved, REQUEST)
            assertEquals(emptyList(), unknown.reasons); assertNull(unknown.prerequisite); assertTrue(unknown.checkedAtStart)
            // A static qualification gate holds for every job, whatever the runtime reports, and with no observation.
            val gated = assertAgrees(service, job.id, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS), "unqualified_helpers0",
                expected = listOf("WORKFLOW_PREREQUISITE_UNAVAILABLE"))
            assertEquals("EXPLORATION_HELPERS_UNQUALIFIED", gated.prerequisite?.reasonCode)
            val unobservedGate = select(unobserved, NewWorkflowAttempt(WorkflowKind.EXPLORE, LIMITS))
            assertEquals("EXPLORATION_HELPERS_UNQUALIFIED", unobservedGate.prerequisite?.reasonCode); assertFalse(unobservedGate.checkedAtStart)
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
            // Only the named unchecked helper can be deferred, even when another unknown fact has the same flag.
            val failed = unchecked.copy(sandbox = WebPrerequisite(false, "private-unknown", "private-detail", unknown = true))
            val refused = option(service, job.id, REQUEST, failed)
            assertFalse(refused.checkedAtStart)
            assertEquals(WebPrerequisite.UNKNOWN, refused.prerequisite)
            assertEquals(failed, webAdmissionPrerequisites(service.durableRegistrations(), REQUEST, failed) { error("unexpected inspection") })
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
            assertEquals("""{"jobId":"${job.id}","jobVersion":"${controls.jobVersion}","readinessObserved":true,"options":[{"capabilityId":"workflow-reconstruct-agent",""" +
                """"workflow":"reconstruct","harnessCapabilityId":"$CAPABILITY","available":true,"reasons":[],"prerequisite":null,""" +
                """"checkedAtStart":false,"inputRevisionIds":[]}]}""", json)
            assertCode("JOB_NOT_FOUND") { service.workflowStartControls("not-a-job", WebWorkflowPrerequisites.UNCHECKED) }
        }
    }

    @Test
    fun `job-local recovery and the retained attempt limit are reported as the store refuses them`() = withRoot { root ->
        val store = JobStore(root); val pending = store.createFromUpload("pending.elf", elfFixture())
        val full = store.createFromUpload("full.elf", elfFixture())
        // The store's own limit predicate, lowered to two retained attempts so the case stays bounded.
        service(store, listOf(adapter()), attemptLimit = 2).use { service ->
            service.initializeExistingStorage()
            assertAgrees(service, full.id, REQUEST, "attempt_limit_first", expected = emptyList())
            assertAgrees(service, full.id, REQUEST, "attempt_limit_second", expected = emptyList())
            // An idle job at the retained attempt limit: every other guard holds, so the store refuses last.
            val limited = assertAgrees(service, full.id, REQUEST, "attempt_limit_third0", expected = listOf("STORE_LIMIT"))
            assertTrue(limited.inputRevisionIds.isEmpty())
            // An unpublished state write needs startup recovery; the start's replay lookup refuses first.
            val marker = root.resolve(pending.id).resolve("workflow-state.pending.json")
            Files.writeString(marker, "{}")
            assertAgrees(service, pending.id, REQUEST, "pending_recovery_000", expected = listOf("RECOVERY_REQUIRED"))
            Files.delete(marker)
            assertAgrees(service, pending.id, REQUEST, "recovered_start_0000", expected = emptyList())
        }
    }

    @Test
    fun `service-wide stop, upload and uncertain publication guards agree with the start`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("service.elf", elfFixture())
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        val pool = java.util.concurrent.Executors.newSingleThreadExecutor()
        service(store, listOf(adapter())).use { service ->
            service.initializeExistingStorage()
            try {
                val upload = pool.submit<Job> { service.uploadMultipart(blockedUpload(entered, release), UPLOAD_TYPE) }
                assertTrue(entered.await(60, TimeUnit.SECONDS))
                assertAgrees(service, job.id, REQUEST, "upload_in_progress_0", expected = listOf("UPLOAD_CAPACITY"))
                release.countDown(); upload.get(60, TimeUnit.SECONDS)
            } finally { release.countDown(); pool.shutdownNow() }
            service.beginShutdown()
            assertAgrees(service, job.id, REQUEST, "service_stopping_000", expected = listOf("SERVICE_STOPPED"))
        }
        val armed = java.util.concurrent.atomic.AtomicBoolean(true)
        service(store, listOf(adapter()), fault = WorkflowStoreFaultInjector {
            if (it == WorkflowStoreFaultPoint.AFTER_RENAME && armed.compareAndSet(true, false)) throw java.io.IOException("authored publication failure")
        }).use { service ->
            service.initializeExistingStorage()
            val current = version(service, job.id)
            assertCode("RECOVERY_REQUIRED") { service.requestDurableStart(job.id, current, REQUEST, "uncertain_publish_00") }
            // Storage must be reopened: the read is refused exactly like the next start.
            assertCode("RECOVERY_REQUIRED") { service.workflowStartControls(job.id, WebWorkflowPrerequisites.UNCHECKED) }
            assertCode("RECOVERY_REQUIRED") { service.requestDurableStart(job.id, current, REQUEST, "after_uncertain_000") }
        }
    }

    @Test
    fun `the HTTP read never probes and leaves an absent or expired observation to the start`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("probe.elf", elfFixture())
        val probes = AtomicInteger(); val now = java.util.concurrent.atomic.AtomicLong(0)
        val supported = WebHarnessReadiness("supported", null, "ready", prerequisites = WebWorkflowPrerequisites.UNCHECKED)
        val missing = WebHarnessReadiness("unavailable", "HARNESS_NOT_CONFIGURED", "No agent harness is configured.",
            prerequisites = WebWorkflowPrerequisites(WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured."),
                WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE))
        val environment = java.util.concurrent.atomic.AtomicReference(supported)
        val projector = WebHarnessReadinessProjector(probe = { probes.incrementAndGet(); environment.get() }, nanoTime = now::get,
            inspectionProbe = { error("inspection must not run") }, sandboxProbe = { error("sandbox check must not run") })
        val expire = { now.addAndGet(java.util.concurrent.TimeUnit.MINUTES.toNanos(5)) }
        service(store, listOf(adapter(requirements = setOf(WebWorkflowRequirement.AGENT_HARNESS)))).use { service ->
            service.initializeExistingStorage()
            HttpFixture(service, projector).use { http ->
                fun read() = http.startControls(job.id)
                fun option() = read().getValue("options").jsonArray.single().jsonObject
                fun reason() = option()["prerequisite"]?.takeUnless { it == JsonNull }?.jsonObject?.getValue("reasonCode")?.jsonPrimitive?.content
                fun checkedAtStart() = option().getValue("checkedAtStart").jsonPrimitive.boolean
                fun available() = option().getValue("available").jsonPrimitive.boolean
                fun version() = webJob(service.presentation(job.id)).getValue("version").jsonPrimitive.content
                assertNull(projector.cachedObservation())
                // Cold: nothing observed. Not refused and not claimed current: the start checks readiness.
                assertEquals("false", read().getValue("readinessObserved").toString())
                assertTrue(available()); assertTrue(checkedAtStart()); assertNull(reason())
                assertEquals(0, probes.get())
                // A current observation (the bootstrap's) yields definite facts.
                projector.current(); assertEquals(1, probes.get())
                assertEquals("true", read().getValue("readinessObserved").toString())
                assertTrue(available()); assertFalse(checkedAtStart()); assertEquals(1, probes.get())
                // The harness disappears and the observation expires: the read never shows the stale "available" as
                // current, still probes nothing, and leaves the check to the start.
                environment.set(missing); expire()
                assertTrue(checkedAtStart()); assertNull(reason()); assertEquals(1, probes.get())
                // Only the start refreshes readiness, and refuses with what it observed.
                val refused = http.start(job.id, version(), "probe_refresh_refused_1")
                assertEquals(503, refused.statusCode(), refused.body()); assertTrue(refused.body().contains("CAPABILITY_UNAVAILABLE"))
                assertEquals(2, probes.get())
                // That fresh observation now yields a definite reason.
                assertEquals("HARNESS_NOT_CONFIGURED", reason()); assertFalse(available()); assertEquals(2, probes.get())
                // A cached failed or timed-out probe has no prerequisite snapshot, but is still observed.
                // Both the read and the start must refuse while that observation is current, without another probe.
                for ((index, failureCode) in listOf("PROBE_FAILED", "PROBE_TIMEOUT").withIndex()) {
                    environment.set(WebHarnessReadiness("unavailable", failureCode, "Readiness could not be determined."))
                    expire(); projector.current()
                    assertEquals(3 + index, probes.get())
                    assertEquals("true", read().getValue("readinessObserved").toString())
                    assertEquals("PREREQUISITES_UNKNOWN", reason()); assertFalse(available()); assertFalse(checkedAtStart())
                    assertEquals("true", option().getValue("prerequisite").jsonObject.getValue("unknown").toString())
                    val failedStart = http.start(job.id, version(), "probe_unknown_refused_$index")
                    assertEquals(503, failedStart.statusCode(), failedStart.body())
                    assertTrue(failedStart.body().contains("CAPABILITY_UNAVAILABLE"))
                    assertEquals(3 + index, probes.get())
                }
                // Restored and expired: never a stale "missing"; the start refreshes and admits.
                environment.set(supported); expire()
                assertEquals("false", read().getValue("readinessObserved").toString())
                assertTrue(available()); assertTrue(checkedAtStart()); assertNull(reason()); assertEquals(4, probes.get())
                val admitted = http.start(job.id, version(), "probe_refresh_admitted")
                assertEquals(202, admitted.statusCode(), admitted.body())
                assertEquals(5, probes.get())
            }
        }
    }

    @Test
    fun `sandbox inspection refusals survive read-only requests until the passive generation expires`() = withRoot { root ->
        val ttl = TimeUnit.SECONDS.toNanos(10)
        for (code in listOf("SANDBOX_HELPER_MISSING", "PROBE_FAILED", "PROBE_TIMEOUT")) {
            val store = JobStore(root.resolve(code)); val job = store.createFromUpload("sandbox.elf", elfFixture())
            val now = AtomicLong(); val probes = AtomicInteger(); val inspections = AtomicInteger(); val dispatches = AtomicInteger()
            val interrupted = CountDownLatch(1)
            lateinit var serviceMonitor: WebJobService
            val passive = WebHarnessReadiness("unavailable", "HARNESS_NOT_CONFIGURED", "No agent harness is configured.",
                prerequisites = WebWorkflowPrerequisites(WebPrerequisite.HARNESS_MISSING, WebPrerequisite.SANDBOX_UNCHECKED,
                    WebPrerequisite.GHIDRA_MISSING, WebPrerequisite.REPAIR_VALIDATOR))
            val projector = WebHarnessReadinessProjector(probe = { probes.incrementAndGet(); passive }, nanoTime = now::get,
                timeoutMillis = 1000, sandboxProbe = {
                    // This callback runs on the projector thread. It must be able to enter the service during a POST.
                    synchronized(serviceMonitor) { inspections.incrementAndGet() }
                    when (inspections.get()) {
                        1 -> when (code) {
                            "SANDBOX_HELPER_MISSING" -> WebPrerequisite(false, code, "private-sandbox-diagnostic")
                            "PROBE_FAILED" -> error("private-sandbox-diagnostic")
                            else -> try { CountDownLatch(1).await(); error("unexpected release") } finally { interrupted.countDown() }
                        }
                        2 -> WebPrerequisite.AVAILABLE
                        else -> {
                            now.set(2 * ttl)
                            WebPrerequisite.SANDBOX_MISSING
                        }
                    }
                })
            val sandbox = adapter(harness = null, requirements = setOf(WebWorkflowRequirement.SANDBOX)) {
                dispatches.incrementAndGet(); DurableWebWorkflowOutcome.Completed()
            }
            service(store, listOf(sandbox)).use { service ->
                serviceMonitor = service
                service.initializeExistingStorage()
                val before = version(service, job.id)
                HttpFixture(service, projector).use { http ->
                    fun option() = http.startControls(job.id).getValue("options").jsonArray.single().jsonObject
                    fun counts() = listOf(probes.get(), inspections.get(), dispatches.get())
                    fun attempts() = (service.inspectDurableJob(job.id) as WorkflowJobInspection.Available).snapshot.attempts.size
                    assertTrue(option().getValue("checkedAtStart").jsonPrimitive.boolean)
                    assertEquals(listOf(0, 0, 0), counts())
                    assertEquals("SANDBOX_HELPER_UNCHECKED", http.capabilities().getValue("workflow-reconstruct-tools").text("reasonCode"))
                    now.set(ttl - 1)
                    assertRefusal(http.start(job.id, before, "sandbox_refused_start", harness = null), code)
                    if (code == "PROBE_TIMEOUT") assertTrue(interrupted.await(5, TimeUnit.SECONDS))
                    repeat(2) {
                        val read = option()
                        assertFalse(read.getValue("available").jsonPrimitive.boolean)
                        assertFalse(read.getValue("checkedAtStart").jsonPrimitive.boolean)
                        assertEquals(code, read.getValue("prerequisite").jsonObject.text("reasonCode"))
                        assertFalse(read.toString().contains("private-sandbox-diagnostic"))
                    }
                    assertEquals(code, http.capabilities().getValue("workflow-reconstruct-tools").text("reasonCode"))
                    assertEquals(passive.prerequisites!!.copy(sandbox = WebPrerequisite.refusal(code)), projector.cachedObservation()?.prerequisites)
                    assertEquals(listOf(1, 1, 0), counts())
                    assertEquals(before, version(service, job.id)); assertEquals(0, attempts())

                    now.set(ttl)
                    val expired = option()
                    assertEquals(JsonNull, expired["prerequisite"]); assertTrue(expired.getValue("checkedAtStart").jsonPrimitive.boolean)
                    assertEquals(listOf(1, 1, 0), counts())
                    val key = "sandbox_success_start"
                    val admitted = http.start(job.id, before, key, harness = null)
                    assertEquals(202, admitted.statusCode(), admitted.body())
                    assertTrue(option().getValue("checkedAtStart").jsonPrimitive.boolean)
                    assertEquals(listOf(2, 2, 1), counts())
                    val after = version(service, job.id)
                    now.set(2 * ttl - 1)
                    assertRefusal(http.start(job.id, after, "sandbox_next_new_start", harness = null), "SANDBOX_HELPER_MISSING")
                    val refusalAtExpiry = option()
                    assertEquals(JsonNull, refusalAtExpiry["prerequisite"])
                    assertTrue(refusalAtExpiry.getValue("checkedAtStart").jsonPrimitive.boolean)
                    assertEquals(1, attempts()); assertEquals(after, version(service, job.id))
                    now.addAndGet(ttl)
                    val replay = http.start(job.id, before, key, harness = null)
                    assertEquals(202, replay.statusCode(), replay.body())
                    assertEquals("true", replay.headers().firstValue("Idempotency-Replayed").orElseThrow())
                    assertEquals(listOf(2, 3, 1), counts())
                }
                assertNull(projector.cachedObservation())
            }
        }
    }

    @Test
    fun `bootstrap controls and start choose the same fixed gate before failed or unchecked runtime facts`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("precedence.elf", elfFixture())
        val now = AtomicLong(); val probes = AtomicInteger(); val inspections = AtomicInteger(); val dispatches = AtomicInteger()
        val runtime = setOf(WebWorkflowRequirement.SANDBOX, WebWorkflowRequirement.GHIDRA)
        val options = listOf(
            WorkflowKind.EXPLORE to (runtime + WebWorkflowRequirement.EXPLORATION_HELPER_OWNERSHIP),
            WorkflowKind.RECONSTRUCT to (runtime + WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT),
            WorkflowKind.REPAIR to (runtime + WebWorkflowRequirement.REPAIR_VALIDATOR),
            WorkflowKind.BUILD to runtime,
        ).map { (kind, requirements) -> adapter(kind, requirements = requirements) {
            dispatches.incrementAndGet(); DurableWebWorkflowOutcome.Completed()
        } }
        val projector = WebHarnessReadinessProjector(probe = {
            if (probes.incrementAndGet() == 1) error("private-passive-diagnostic")
            WebHarnessReadiness("unavailable", "GHIDRA_MISSING", "Ghidra is missing.",
                prerequisites = WebWorkflowPrerequisites(WebPrerequisite.AVAILABLE, WebPrerequisite.SANDBOX_UNCHECKED,
                    WebPrerequisite.GHIDRA_MISSING, WebPrerequisite.REPAIR_VALIDATOR))
        }, nanoTime = now::get, sandboxProbe = { inspections.incrementAndGet(); WebPrerequisite.AVAILABLE })
        service(store, options).use { service ->
            service.initializeExistingStorage()
            val before = version(service, job.id)
            HttpFixture(service, projector).use { http ->
                for ((generation, runtimeCode) in listOf("PREREQUISITES_UNKNOWN", "GHIDRA_MISSING").withIndex()) {
                    now.set(TimeUnit.SECONDS.toNanos(10L * generation))
                    val bootstrap = http.capabilities()
                    val controls = http.startControls(job.id).getValue("options").jsonArray.map { it.jsonObject }.associateBy { it.text("capabilityId") }
                    for ((option, code) in options.zip(listOf("EXPLORATION_HELPERS_UNQUALIFIED", "MODULE_COMPILATION_UNQUALIFIED",
                        "REPAIR_VALIDATOR_UNQUALIFIED", runtimeCode))) {
                        val id = webWorkflowCapabilityId(option)
                        assertEquals(code, bootstrap.getValue(id).text("reasonCode"))
                        assertEquals(if (code == "PREREQUISITES_UNKNOWN") "unknown" else "unavailable", bootstrap.getValue(id).text("state"))
                        val read = controls.getValue(id)
                        assertFalse(read.getValue("checkedAtStart").jsonPrimitive.boolean)
                        assertEquals(code, read.getValue("prerequisite").jsonObject.text("reasonCode"))
                        assertRefusal(http.start(job.id, before, "gate_${id}_${generation}", option.workflow), code)
                    }
                    assertEquals(generation + 1, probes.get())
                    assertEquals(0, inspections.get()); assertEquals(0, dispatches.get())
                    assertEquals(before, version(service, job.id))
                    assertTrue((service.inspectDurableJob(job.id) as WorkflowJobInspection.Available).snapshot.attempts.isEmpty())
                }
            }
        }
    }

    private fun JsonObject.text(name: String): String = getValue(name).jsonPrimitive.content

    private fun assertRefusal(response: java.net.http.HttpResponse<String>, code: String) {
        assertEquals(503, response.statusCode(), response.body())
        val error = Json.parseToJsonElement(response.body()).jsonObject.getValue("error").jsonObject
        assertEquals("CAPABILITY_UNAVAILABLE", error.text("code"))
        val detail = error.getValue("details").jsonArray.single().jsonObject
        assertEquals("/workflow", detail.text("pointer"))
        assertEquals(code, detail.text("code"))
        assertEquals(WebPrerequisite.refusal(code).message, detail.text("message"))
        assertFalse(response.body().contains("private-"))
    }

    @Test
    fun `an unqualified repair validator is named before an unchecked sandbox, in the read and the start`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("repair.elf", elfFixture())
        // An agent configured and no operator inspection: the sandbox helpers are unchecked, and this build's
        // repair validator is unqualified. The build gate is the blocker, so it is named first.
        val facts = WebWorkflowPrerequisites(WebPrerequisite.AVAILABLE,
            WebPrerequisite(false, "SANDBOX_HELPER_UNCHECKED", "Sandbox helpers are checked when this workflow starts.", unknown = true),
            WebPrerequisite.AVAILABLE, WebPrerequisite(false, "REPAIR_VALIDATOR_UNQUALIFIED", "The repair validator is unqualified."))
        val repair = adapter(WorkflowKind.REPAIR, requirements = setOf(WebWorkflowRequirement.SANDBOX, WebWorkflowRequirement.AGENT_HARNESS,
            WebWorkflowRequirement.REPAIR_VALIDATOR))
        assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", webPrerequisiteDecision(repair.requirements, facts).unmet?.reasonCode)
        service(store, listOf(repair)).use { service ->
            service.initializeExistingStorage()
            val request = NewWorkflowAttempt(WorkflowKind.REPAIR, LIMITS, harnessCapabilityId = CAPABILITY)
            val read = assertAgrees(service, job.id, request, "repair_validator_gate", passive = facts,
                expected = listOf("WORKFLOW_PREREQUISITE_UNAVAILABLE"))
            assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", read.prerequisite?.reasonCode)
            assertFalse(read.checkedAtStart)
            // The start's sandbox check never runs: the static gate already refuses.
            var probed = false
            val admitted = webAdmissionPrerequisites(service.durableRegistrations(), request, facts) { probed = true; WebPrerequisite.AVAILABLE }
            assertCode("WORKFLOW_PREREQUISITE_UNAVAILABLE") {
                service.requestDurableStart(job.id, version(service, job.id), request, "repair_validator_post", admitted)
            }
            assertFalse(probed)
            // With no readiness observation at all, the build gate is still definite.
            val unobserved = select(service.workflowStartControls(job.id, null,
                webBuildGatePrerequisites { false }), request)
            assertEquals("REPAIR_VALIDATOR_UNQUALIFIED", unobserved.prerequisite?.reasonCode); assertFalse(unobserved.checkedAtStart)
            // A qualified build leaves only runtime prerequisites, which the start checks.
            val qualified = select(service.workflowStartControls(job.id, null, webBuildGatePrerequisites { true }), request)
            assertNull(qualified.prerequisite); assertTrue(qualified.checkedAtStart)
        }
    }

    @Test
    fun `a corrupt workflow state keeps its store diagnostic, as the start reports it`() = withRoot { root ->
        val store = JobStore(root); val job = store.createFromUpload("corrupt.elf", elfFixture())
        service(store, listOf(adapter())).use { service ->
            service.initializeExistingStorage()
            val current = version(service, job.id)
            Files.writeString(root.resolve(job.id).resolve("workflow-state.json"), "{\"schemaVersion\":1}")
            assertCode("CORRUPT_WORKFLOW_STATE") { service.workflowStartControls(job.id, WebWorkflowPrerequisites.UNCHECKED) }
            assertCode("CORRUPT_WORKFLOW_STATE") { service.requestDurableStart(job.id, current, REQUEST, "corrupt_state_start0") }
        }
    }

    private fun blockedUpload(entered: CountDownLatch, release: CountDownLatch) = object : java.io.ByteArrayInputStream(
        "--upload_fixture\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"fixture.elf\"\r\n\r\n".toByteArray() +
            elfFixture() + "\r\n--upload_fixture--\r\n".toByteArray()) {
        var first = true
        override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
            if (first) { first = false; entered.countDown(); check(release.await(60, TimeUnit.SECONDS)) }
            return super.read(bytes, offset, length)
        }
    }

    /** One authenticated listener over the real API controller, with the given readiness projector. */
    private class HttpFixture(service: WebJobService, private val projector: WebHarnessReadinessProjector) : AutoCloseable {
        val server: com.sun.net.httpserver.HttpServer = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val access = LocalWebAccess(LocalWebAccessConfiguration(origin))
        val resources = WebStreamResources()
        val workers = java.util.concurrent.Executors.newFixedThreadPool(2)
        val client: java.net.http.HttpClient = java.net.http.HttpClient.newHttpClient()
        val api = WebApiController(access, EmbeddedWebAssets.load(basePath = "/workbench/"), service,
            WebJobMutationBoundary(access, service), resources, harnessReadiness = projector)
        val cookie: String
        val csrf: String
        init {
            server.executor = workers; server.createContext("/") { check(api.route(it)) }; server.start()
            val session = send("POST", "/workbench/api/v1/session", "{\"token\":\"${access.issueBootstrap().token}\"}",
                mapOf("Origin" to origin, "Content-Type" to "application/json"))
            check(session.statusCode() == 200)
            cookie = session.headers().firstValue("Set-Cookie").orElseThrow().substringBefore(';')
            csrf = Json.parseToJsonElement(session.body()).jsonObject.getValue("data").jsonObject.getValue("csrfToken").jsonPrimitive.content
        }
        fun start(jobId: String, version: String, key: String, workflow: WorkflowKind = WorkflowKind.RECONSTRUCT,
            harness: String? = CAPABILITY) = send("POST", "/workbench/api/v1/jobs/$jobId/runs", buildJsonObject {
            put("workflow", workflow.wireName); put("inputRevisionId", JsonNull); put("harnessCapabilityId", harness?.let(::JsonPrimitive) ?: JsonNull)
            put("limits", buildJsonObject {
                put("wallClockMs", LIMITS.wallClockMs.toString()); put("idleMs", LIMITS.idleMs.toString())
                put("maxOutputBytes", LIMITS.maxOutputBytes.toString()); put("maxToolCalls", LIMITS.maxToolCalls.toString())
            })
        }.toString(), mapOf("Cookie" to cookie, "Origin" to origin, "Content-Type" to "application/json", "X-CSRF-Token" to csrf,
            "If-Match" to "\"$version\"", "Idempotency-Key" to key))
        fun send(method: String, target: String, body: String?, headers: Map<String, String>): java.net.http.HttpResponse<String> {
            val request = java.net.http.HttpRequest.newBuilder(java.net.URI(origin + target)).timeout(java.time.Duration.ofSeconds(30))
                .method(method, body?.let { java.net.http.HttpRequest.BodyPublishers.ofString(it) } ?: java.net.http.HttpRequest.BodyPublishers.noBody())
                .header("Accept", "application/json")
            headers.forEach { (name, value) -> request.header(name, value) }
            return client.send(request.build(), java.net.http.HttpResponse.BodyHandlers.ofString())
        }
        fun capabilities(): Map<String, JsonObject> {
            val response = send("GET", "/workbench/api/v1/bootstrap", null, mapOf("Cookie" to cookie))
            assertEquals(200, response.statusCode(), response.body())
            return Json.parseToJsonElement(response.body()).jsonObject.getValue("data").jsonObject.getValue("capabilities").jsonArray
                .map { it.jsonObject }.associateBy { it.getValue("id").jsonPrimitive.content }
        }
        fun startControls(jobId: String): JsonObject {
            val response = send("GET", "/workbench/api/v1/jobs/$jobId/start-controls", null, mapOf("Cookie" to cookie))
            assertEquals(200, response.statusCode(), response.body())
            assertTrue(response.headers().firstValue("ETag").isEmpty, "start controls carry no job-version validator")
            return Json.parseToJsonElement(response.body()).jsonObject.getValue("data").jsonObject
        }
        override fun close() {
            server.stop(0); api.close(); resources.close(); workers.shutdownNow(); client.close(); projector.close(); access.close()
        }
    }

    /** Reads the option, then sends the start; returns the option for further assertions. */
    private fun assertAgrees(service: WebJobService, jobId: String, request: NewWorkflowAttempt, key: String, expected: List<String>,
        passive: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): WebWorkflowStartOption {
        val controls = service.workflowStartControls(jobId, passive)
        val read = select(controls, request)
        assertEquals(expected, read.reasons)
        // The form sends the version the controls were computed for, never a second observation.
        if (expected.isEmpty()) service.requestDurableStart(jobId, controls.jobVersion, request, key, passive)
        else assertCode(expected.first()) { service.requestDurableStart(jobId, controls.jobVersion, request, key, passive) }
        return read
    }

    private fun option(service: WebJobService, jobId: String, request: NewWorkflowAttempt,
        passive: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): WebWorkflowStartOption =
        select(service.workflowStartControls(jobId, passive), request)

    private fun select(controls: WebWorkflowStartControls, request: NewWorkflowAttempt): WebWorkflowStartOption =
        controls.options.single { it.workflow == request.workflow && it.harnessCapabilityId == request.harnessCapabilityId }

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
        workers: Int = 2, queueCapacity: Int = 32, fault: WorkflowStoreFaultInjector = WorkflowStoreFaultInjector {},
        attemptLimit: Int = 1024) = WebJobService(store,
        JobAnalyzer { _, _ -> throw AssertionError("legacy analyzer fallback") },
        JobReconstructor { _, _ -> throw AssertionError("legacy reconstructor fallback") }, executor,
        workers = workers, queueCapacity = queueCapacity, durableAdapters = adapters,
        attemptStoreFactory = { WorkflowAttemptStore.open(it, java.time.Clock.systemUTC(), fault, attemptLimit = attemptLimit) })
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
        const val UPLOAD_TYPE = "multipart/form-data; boundary=upload_fixture"
    }
}
