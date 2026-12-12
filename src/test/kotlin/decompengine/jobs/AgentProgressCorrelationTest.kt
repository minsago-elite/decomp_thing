package decompengine.jobs

import decompengine.agent.*
import decompengine.web.progressJournalProjection
import decompengine.web.webProgressObservation
import kotlinx.serialization.json.*
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.io.path.createTempDirectory
import kotlin.test.*

/** #513: task rows carry session and revision correlation as soon as it is known. */
class AgentProgressCorrelationTest {

    @Test
    fun `every row after session binding carries the bound session and the completion confirms it`() {
        val root = createTempDirectory("progress-session-")
        val request = request(root)
        AgentProgressJournal(root, "reconstruction", listOf("private-session"), maximumQueuedEvents = 1024).use { journal ->
            val task = journal.beginTask("module", request, "workflow-run")
            task.event(AgentMessageEvent(0, "before", AgentMessageRole.ASSISTANT, "before binding"))
            request.sessionBinding.bind(AgentSessionReference("acp", "private-session"))
            events(task, firstSequence = 1)
            task.complete(receipt(request, "private-session"))
        }
        val rows = rows(root)
        assertFalse(rows.toString().contains("private-session"))
        val task = rows.filter { "turnId" in it }
        assertEquals(listOf("task_started", "message", "message", "context_usage", "plan", "tool", "permission",
            "file_change", "agent_finished"), task.map { it.kind })
        // Rows recorded before the harness bound its session cannot claim it.
        task.take(2).forEach { assertFalse("sessionIdSha256" in it, it.toString()) }
        task.drop(2).forEach { assertEquals(sha256("private-session"), it.getValue("sessionIdSha256").jsonPrimitive.content, it.toString()) }
        task.dropLast(1).forEach { assertFalse("sessionCorrelationMismatch" in it) }
        assertFalse(task.last().getValue("sessionCorrelationMismatch").jsonPrimitive.boolean)
    }

    @Test
    fun `a session bound before the task begins is stamped on its first row`() {
        val root = createTempDirectory("progress-session-early-")
        val request = request(root)
        request.sessionBinding.bind(AgentSessionReference("acp", "early"))
        AgentProgressJournal(root, "reconstruction").use { journal ->
            journal.beginTask("module", request).complete(receipt(request, "early"))
        }
        val task = rows(root).filter { "turnId" in it }
        assertEquals(listOf("task_started", "agent_finished"), task.map { it.kind })
        assertTrue(task.all { it.getValue("sessionIdSha256").jsonPrimitive.content == sha256("early") })
    }

    @Test
    fun `a completion receipt naming another session surfaces the mismatch`() {
        val root = createTempDirectory("progress-session-mismatch-")
        val request = request(root)
        AgentProgressJournal(root, "reconstruction").use { journal ->
            val task = journal.beginTask("module", request)
            request.sessionBinding.bind(AgentSessionReference("acp", "bound"))
            task.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "text", true))
            task.complete(receipt(request, "other"))
        }
        val task = rows(root).filter { "turnId" in it }
        assertEquals(sha256("bound"), task[1].getValue("sessionIdSha256").jsonPrimitive.content)
        val finished = task.last()
        assertEquals(sha256("other"), finished.getValue("sessionIdSha256").jsonPrimitive.content)
        assertTrue(finished.getValue("sessionCorrelationMismatch").jsonPrimitive.boolean)
    }

    @Test
    fun `a receipt without the bound session and a conflicting rebinding are both mismatches`() {
        val root = createTempDirectory("progress-session-conflict-")
        val unreported = request(root)
        val conflicting = request(root)
        AgentProgressJournal(root, "reconstruction").use { journal ->
            val first = journal.beginTask("unreported", unreported)
            unreported.sessionBinding.bind(AgentSessionReference("acp", "bound"))
            first.complete(receipt(unreported, null))
            val second = journal.beginTask("conflicting", conflicting)
            conflicting.sessionBinding.bind(AgentSessionReference("acp", "bound"))
            conflicting.sessionBinding.bind(AgentSessionReference("acp", "bound"))
            assertFalse(conflicting.sessionBinding.conflict)
            second.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "agreeing"))
            conflicting.sessionBinding.bind(AgentSessionReference("acp", "replacement"))
            second.event(AgentMessageEvent(1, "message", AgentMessageRole.ASSISTANT, "conflicted", true))
            second.complete(receipt(conflicting, "bound"))
        }
        assertEquals(AgentSessionReference("acp", "bound"), conflicting.sessionBinding.session)
        val turns = rows(root).filter { "turnId" in it }.groupBy { it.getValue("turnId").jsonPrimitive.content }.values.toList()
        val unreportedFinish = turns[0].last()
        assertFalse("sessionIdSha256" in unreportedFinish)
        assertTrue(unreportedFinish.getValue("sessionCorrelationMismatch").jsonPrimitive.boolean)
        val (agreeing, conflicted) = turns[1].filter { it.kind == "message" }
        assertFalse("sessionCorrelationMismatch" in agreeing)
        // A second session never replaces the first; later rows keep it and flag the conflict.
        assertEquals(sha256("bound"), conflicted.getValue("sessionIdSha256").jsonPrimitive.content)
        assertTrue(conflicted.getValue("sessionCorrelationMismatch").jsonPrimitive.boolean)
        assertTrue(turns[1].last().getValue("sessionCorrelationMismatch").jsonPrimitive.boolean)
    }

    @Test
    fun `revision commitments are stamped on every task row and compared at completion`() {
        val root = createTempDirectory("progress-revision-")
        val agreeing = request(root)
        val moved = request(root)
        AgentProgressJournal(root, "repair", listOf("baseline-1"), maximumQueuedEvents = 1024).use { journal ->
            val first = journal.beginTask("attempt-1", agreeing, "run", AgentTaskRevisionCorrelation("baseline-1", "parent-1"))
            events(first, firstSequence = 0)
            first.complete(receipt(agreeing, null), AgentTaskCompletionRevisions.Observed(AgentTaskRevisionCorrelation("baseline-1", "parent-1")))
            val second = journal.beginTask("attempt-2", moved, "run", AgentTaskRevisionCorrelation("baseline-1"))
            second.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "text", true))
            second.complete(receipt(moved, null), AgentTaskCompletionRevisions.Observed(AgentTaskRevisionCorrelation("baseline-2")))
        }
        val text = rows(root).toString()
        assertFalse(text.contains("baseline-1"))
        val turns = rows(root).filter { "turnId" in it }.groupBy { it.getValue("turnId").jsonPrimitive.content }.values.toList()
        turns[0].forEach {
            assertEquals(sha256("baseline-1"), it.getValue("baselineRevisionIdSha256").jsonPrimitive.content, it.toString())
            assertEquals(sha256("parent-1"), it.getValue("provisionalParentRevisionIdSha256").jsonPrimitive.content)
        }
        assertFalse(turns[0].last().getValue("revisionCorrelationMismatch").jsonPrimitive.boolean)
        turns[1].dropLast(1).forEach {
            assertEquals(sha256("baseline-1"), it.getValue("baselineRevisionIdSha256").jsonPrimitive.content)
            assertFalse("provisionalParentRevisionIdSha256" in it)
        }
        val finished = turns[1].last()
        assertEquals(sha256("baseline-2"), finished.getValue("baselineRevisionIdSha256").jsonPrimitive.content)
        assertTrue(finished.getValue("revisionCorrelationMismatch").jsonPrimitive.boolean)
    }

    @Test
    fun `replayed rows without their completion row keep session and revision correlation`() {
        val root = createTempDirectory("progress-replay-")
        val request = request(root)
        AgentProgressJournal(root, "repair", maximumQueuedEvents = 1024).use { journal ->
            val task = journal.beginTask("attempt", request, "run", AgentTaskRevisionCorrelation("baseline", "parent"))
            request.sessionBinding.bind(AgentSessionReference("acp", "live-session"))
            events(task, firstSequence = 0)
            // The writer stops before completion, as a live follower or an interrupted run sees it.
        }
        val expected = mapOf(
            "sessionIdSha256" to sha256("live-session"),
            "baselineRevisionIdSha256" to sha256("baseline"),
            "provisionalParentRevisionIdSha256" to sha256("parent"),
        )
        // Owned writer restart republishes the retained rows through the historical classifier.
        AgentProgressJournal(root, "repair").use { it.phase(AgentWorkflowPhase.INTERRUPTED) }
        val projected = Json.parseToJsonElement(progressJournalProjection(Files.readAllBytes(root.resolve(AgentProgressJournal.FILE_NAME))).decodeToString())
            .jsonObject.getValue("events").jsonArray.map { it.jsonObject }
        val replayed = projected.filter { "turnId" in it }
        assertEquals(listOf("task_started", "message", "context_usage", "plan", "tool", "permission", "file_change"),
            replayed.map { it.kind })
        assertTrue(replayed.none { it.kind == "agent_finished" })
        replayed.drop(1).forEachIndexed { index, record ->
            val observation = webProgressObservation("job_fixture", "attempt_fixture", "cursor_$index", record)
            val fields = observation.getValue("payload").jsonObject.getValue("fields").jsonObject
            expected.forEach { (key, value) -> assertEquals(value, fields.getValue(key).jsonPrimitive.content, "$key in $fields") }
            assertEquals(record.getValue("turnId"), fields.getValue("turnId"))
            assertEquals(record.getValue("taskIdSha256"), fields.getValue("taskIdSha256"))
        }
    }

    @Test
    fun `session binding runs no caller code on the protocol thread`() {
        // Binding publishes one immutable snapshot; it accepts no callback that could be slow,
        // throw or interrupt the harness while a session is created or loaded.
        val callbackTypes = AgentSessionBinding::class.java.methods.flatMap { it.parameterTypes.toList() }.filter {
            kotlin.Function::class.java.isAssignableFrom(it) || it.isAnnotationPresent(FunctionalInterface::class.java)
        }
        assertEquals(emptyList(), callbackTypes)
        val binding = request(createTempDirectory("progress-binding-")).sessionBinding
        assertNull(binding.snapshot)
        binding.bind(AgentSessionReference("acp", "first"))
        binding.bind(AgentSessionReference("acp", "first"))
        assertEquals(AgentSessionBinding.Snapshot(AgentSessionReference("acp", "first"), false), binding.snapshot)
        binding.bind(AgentSessionReference("acp", "second"))
        binding.bind(AgentSessionReference("acp", "first"))
        assertEquals(AgentSessionBinding.Snapshot(AgentSessionReference("acp", "first"), true), binding.snapshot)
    }

    @Test
    fun `concurrent bindings keep the first session and never clear a conflict`() {
        val binding = request(createTempDirectory("progress-binding-race-")).sessionBinding
        val start = java.util.concurrent.CountDownLatch(1)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
        try {
            val binders = (0 until 8).map { index ->
                pool.submit<Unit> { start.await(); repeat(500) { binding.bind(AgentSessionReference("acp", "session-${(index + it) % 3}")) } }
            }
            val observed = mutableListOf<AgentSessionBinding.Snapshot>()
            start.countDown()
            while (binders.any { !it.isDone }) binding.snapshot?.let(observed::add)
            binders.forEach { it.get() }
            observed += binding.snapshot!!
            assertEquals(1, observed.map { it.session }.distinct().size)
            val firstConflict = observed.indexOfFirst { it.conflict }
            assertTrue(firstConflict >= 0)
            assertTrue(observed.drop(firstConflict).all { it.conflict }, "a conflict was cleared")
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `tasks begun after a conflict, and rows after it, all carry the conflict`() {
        val root = createTempDirectory("progress-conflict-order-")
        val request = request(root)
        AgentProgressJournal(root, "reconstruction", maximumQueuedEvents = 1024).use { journal ->
            val early = journal.beginTask("early", request)
            request.sessionBinding.bind(AgentSessionReference("acp", "first"))
            request.sessionBinding.bind(AgentSessionReference("acp", "second"))
            // A task observed only after the conflict, and a later rebinding to the first session,
            // can never present the conflict as resolved.
            val late = journal.beginTask("late", request)
            request.sessionBinding.bind(AgentSessionReference("acp", "first"))
            early.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "early", true))
            late.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "late", true))
            early.complete(receipt(request, "first"))
            late.complete(receipt(request, "first"))
        }
        // Only the early task's first row predates binding; every later row of both tasks is correlated.
        val rows = rows(root).filter { "turnId" in it && "sessionIdSha256" in it }
        assertEquals(listOf("task_started", "message", "message", "agent_finished", "agent_finished"), rows.map { it.kind })
        rows.forEach { assertTrue(it.getValue("sessionCorrelationMismatch").jsonPrimitive.boolean, it.toString()) }
        rows.forEach { assertEquals(sha256("first"), it.getValue("sessionIdSha256").jsonPrimitive.content) }
    }

    @Test
    fun `a repair completion without a completion-time read is unverified, never agreement`() {
        val root = createTempDirectory("progress-revision-unknown-")
        val implicit = request(root)
        val unknown = request(root)
        AgentProgressJournal(root, "repair").use { journal ->
            journal.beginTask("implicit", implicit, "run", AgentTaskRevisionCorrelation("baseline")).complete(receipt(implicit, null))
            journal.beginTask("unknown", unknown, "run", AgentTaskRevisionCorrelation("baseline"))
                .complete(receipt(unknown, null), AgentTaskCompletionRevisions.Unknown)
        }
        val finished = rows(root).filter { it.kind == "agent_finished" }
        assertEquals(2, finished.size)
        finished.forEach {
            assertTrue(it.getValue("revisionCorrelationUnverified").jsonPrimitive.boolean)
            assertFalse("revisionCorrelationMismatch" in it, it.toString())
            assertFalse("baselineRevisionIdSha256" in it, it.toString())
        }
    }

    @Test
    fun `a page beginning at the attempt's validation status row keeps its turn's session and revisions`() {
        val root = createTempDirectory("progress-status-")
        val request = request(root)
        AgentProgressJournal(root, "repair", maximumQueuedEvents = 1024).use { journal ->
            val task = journal.beginTask("attempt-1", request, "run", AgentTaskRevisionCorrelation("baseline", "parent"))
            request.sessionBinding.bind(AgentSessionReference("acp", "bound"))
            task.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "text", true))
            task.complete(receipt(request, "receipt"),
                AgentTaskCompletionRevisions.Observed(AgentTaskRevisionCorrelation("baseline", "parent")))
            journal.runState(AgentWorkflowRunObservation("run", AgentWorkflowPhase.POLICY_CHECKING, "attempt-1", "attempt-1"))
            journal.phase(AgentWorkflowPhase.BUILD_VALIDATING, "attempt-1")
            journal.runState(AgentWorkflowRunObservation("run", AgentWorkflowPhase.UNRESOLVED, "other", "other-attempt"))
        }
        val all = rows(root)
        val turn = all.first { it.kind == "task_started" }.getValue("turnId")
        val validation = all.dropWhile { it.kind != "workflow_run_state" }
        val (policy, building, other) = validation
        // A phase row names no workflow run, so it cannot be tied to one run's turn.
        listOf("turnId", "sessionIdSha256", "baselineRevisionIdSha256").forEach { assertFalse(it in building, building.toString()) }
        for (row in listOf(policy)) {
            val observation = webProgressObservation("job_fixture", "attempt_fixture", "cursor_fixture", row)
            val fields = observation.getValue("payload").jsonObject.getValue("fields").jsonObject
            assertEquals(turn, fields.getValue("turnId"))
            // The status follows the receipt, the session record of evidence for the completed turn.
            assertEquals(sha256("receipt"), fields.getValue("sessionIdSha256").jsonPrimitive.content)
            assertEquals(sha256("baseline"), fields.getValue("baselineRevisionIdSha256").jsonPrimitive.content)
            assertEquals(sha256("parent"), fields.getValue("provisionalParentRevisionIdSha256").jsonPrimitive.content)
        }
        listOf("turnId", "sessionIdSha256", "baselineRevisionIdSha256").forEach { assertFalse(it in other, other.toString()) }
    }

    @Test
    fun `a delayed status row for one run never inherits another run's turn for the same task ID`() {
        val root = createTempDirectory("progress-status-runs-")
        val first = request(root)
        val second = request(root)
        AgentProgressJournal(root, "repair", maximumQueuedEvents = 1024).use { journal ->
            journal.beginTask("attempt-1", first, "run-A", AgentTaskRevisionCorrelation("baseline-A"))
                .complete(receipt(first, "session-A"), AgentTaskCompletionRevisions.Observed(AgentTaskRevisionCorrelation("baseline-A")))
            journal.beginTask("attempt-1", second, "run-B", AgentTaskRevisionCorrelation("baseline-B"))
                .complete(receipt(second, "session-B"), AgentTaskCompletionRevisions.Observed(AgentTaskRevisionCorrelation("baseline-B")))
            journal.runState(AgentWorkflowRunObservation("run-A", AgentWorkflowPhase.POLICY_CHECKING, "attempt-1", "attempt-1"))
            journal.runState(AgentWorkflowRunObservation("run-C", AgentWorkflowPhase.POLICY_CHECKING, "attempt-1", "attempt-1"))
        }
        val all = rows(root)
        val turns = all.filter { it.kind == "task_started" }.map { it.getValue("turnId") }
        val (delayed, foreign) = all.filter { it.kind == "workflow_run_state" }
        assertEquals(turns[0], delayed.getValue("turnId"))
        assertEquals(sha256("session-A"), delayed.getValue("sessionIdSha256").jsonPrimitive.content)
        assertEquals(sha256("baseline-A"), delayed.getValue("baselineRevisionIdSha256").jsonPrimitive.content)
        listOf("turnId", "sessionIdSha256", "baselineRevisionIdSha256").forEach { assertFalse(it in foreign, foreign.toString()) }
    }

    private val JsonObject.kind get() = getValue("kind").jsonPrimitive.content

    private fun events(task: AgentTaskProgress, firstSequence: Long) {
        var sequence = firstSequence
        task.event(AgentMessageEvent(sequence++, "message", AgentMessageRole.ASSISTANT, "after binding", true))
        task.event(AgentContextUsageEvent(sequence++, 10, 100))
        task.event(AgentPlanEvent(sequence++, listOf(AgentPlanEntry("step", "inspect", AgentPlanStatus.IN_PROGRESS))))
        task.event(AgentToolEvent(sequence++, "tool", "read", AgentToolStatus.SUCCEEDED))
        task.event(AgentPermissionEvent(sequence++, "permission", AgentPermissionDecision.ALLOW_ONCE))
        task.event(AgentFileChangeEvent(sequence++, AgentFileChange(AgentWorkspacePath("project", "src/a.c"),
            AgentFileChangeKind.MODIFIED, "a".repeat(64), "b".repeat(64), 1)))
    }

    private fun rows(root: Path) = AgentProgressJournal.read(root)!!.getValue("events").jsonArray.map { it.jsonObject }

    private fun receipt(request: AgentExecutionRequest, session: String?) = AgentExecutionReceipt(
        AgentExecutionRequestBinding.capture(request), AgentExecutionOutcome.Returned(AgentExecutionResult(
            AgentStopReason.COMPLETED, session = session?.let { AgentSessionReference("acp", it) })))

    private fun request(root: Path) = AgentExecutionRequest(
        "fixture task", listOf(AgentWorkspaceRoot("project", root.toAbsolutePath().normalize())),
        accessPolicy = AgentAccessPolicy(emptyList()),
    )

    private fun sha256(text: String) = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
}
