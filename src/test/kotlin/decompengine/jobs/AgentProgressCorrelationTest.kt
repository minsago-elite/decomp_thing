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
            first.complete(receipt(agreeing, null), AgentTaskRevisionCorrelation("baseline-1", "parent-1"))
            val second = journal.beginTask("attempt-2", moved, "run", AgentTaskRevisionCorrelation("baseline-1"))
            second.event(AgentMessageEvent(0, "message", AgentMessageRole.ASSISTANT, "text", true))
            second.complete(receipt(moved, null), AgentTaskRevisionCorrelation("baseline-2"))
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
    fun `session binding contains observer failures and bounds observers`() {
        val request = request(createTempDirectory("progress-session-observer-"))
        var observed = 0
        request.sessionBinding.observe { _, _ -> throw IllegalStateException("display failure") }
        request.sessionBinding.observe { _, _ -> observed++ }
        request.sessionBinding.bind(AgentSessionReference("acp", "session"))
        assertEquals(1, observed)
        repeat(14) { request.sessionBinding.observe { _, _ -> } }
        assertFailsWith<IllegalArgumentException> { request.sessionBinding.observe { _, _ -> } }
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
