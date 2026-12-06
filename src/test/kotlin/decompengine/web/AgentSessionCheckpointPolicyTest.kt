package decompengine.web

import decompengine.agent.AgentSessionJournalFixtures
import decompengine.agent.AgentSessionJournalFixtures.completedState
import decompengine.agent.AgentSessionJournalFixtures.privateFile
import decompengine.agent.AgentSessionJournalFixtures.publish
import decompengine.agent.AgentSessionJournalFixtures.sha
import decompengine.agent.AgentSessionJournalFixtures.tree
import decompengine.agent.AgentSessionJournalFixtures.write
import decompengine.agent.AgentSessionInspectionDeadlineException
import decompengine.agent.AgentSessionInspectionProbe
import decompengine.jobs.Job
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowResumeRestoration
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowTerminalReason
import decompengine.jobs.elfFixture
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.io.TempDir
import java.lang.reflect.Proxy
import java.time.Duration
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

/** Fixture journals only: no agent, process, credential or network is involved (#2018). */
class AgentSessionCheckpointPolicyTest {
    @TempDir lateinit var temporary: Path

    private val reports get() = temporary.resolve("reports").toAbsolutePath().normalize()
    private val sourceTree get() = reports.resolve("source-tree")
    private val sessions get() = reports.resolve(".decomp-agent-sessions").resolve(sha(sourceTree.toString()))

    private fun module(taskId: String, overrides: Map<String, JsonElement> = emptyMap(), content: String = "/* $taskId */\n"): Path {
        val file = "$taskId.c"
        Files.createDirectories(sourceTree)
        Files.writeString(sourceTree.resolve(file), content)
        val state = completedState(taskId, mapOf(file to sha(content)), overrides = overrides)
        return write(sessions.resolve(sha(taskId)).resolve(AgentSessionJournalFixtures.WORKFLOW_SHA256), state)
    }

    private fun request(): DurableWebWorkflowCheckpointRequest {
        val job = Job("a".repeat(32), "fixture.elf", "uploaded", "2026-01-01T00:00:00Z", sizeBytes = 1,
            binaryPath = temporary.resolve("input.elf"), metadata = decompengine.binary.ElfMetadataReader.read(elfFixture()))
        val attempt = WorkflowAttempt("run_fixture", job.id, WorkflowKind.RECONSTRUCT, WorkflowRunState.INTERRUPTED, "version_fixture",
            Instant.EPOCH, Instant.EPOCH, null, null, null, null, WebWorkflowDefaults.RECONSTRUCT_AGENT, null, null, null, null)
        return DurableWebWorkflowCheckpointRequest(job, attempt, reports)
    }

    private fun inspect(policy: AgentSessionCheckpointPolicy = AgentSessionCheckpointPolicy()) = policy.inspect(request())
    private fun refused(reason: DurableWebWorkflowCheckpointRefusal) =
        assertEquals(DurableWebWorkflowCheckpoint.Refused(reason), inspect())

    @Test
    fun `verified journals map to a deterministic agent-session checkpoint`() {
        module("module-a"); module("module-b")
        val verified = assertIs<DurableWebWorkflowCheckpoint.Verified>(inspect())
        assertEquals(WorkflowResumeRestoration.AGENT_SESSION, verified.restores)
        assertEquals(verified, inspect(), "the same fixture journals must give the same checkpoint identity")
        // The identity covers each journal's commitment: a different but valid journal is a different checkpoint.
        module("module-b", content = "/* changed and re-journaled */\n")
        val changed = assertIs<DurableWebWorkflowCheckpoint.Verified>(inspect())
        assertNotEquals(verified.checkpointSha256, changed.checkpointSha256)
    }

    @Test
    fun `each journal state maps to its public refusal`() {
        val cases = listOf(
            mapOf("phase" to JsonPrimitive("QUARANTINED")) to DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED,
            mapOf("phase" to JsonPrimitive("LOAD_FAILED")) to DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED,
            mapOf("cleanupVerified" to JsonPrimitive(false)) to DurableWebWorkflowCheckpointRefusal.CLEANUP_UNVERIFIED,
            mapOf("phase" to JsonPrimitive("TURN_INTERRUPTED")) to DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING,
        )
        for ((overrides, reason) in cases) {
            temporary.resolve("reports").toFile().deleteRecursively()
            module("module-a"); module("module-b", overrides)
            assertEquals(DurableWebWorkflowCheckpoint.Refused(reason), inspect(), "$overrides")
        }
        temporary.resolve("reports").toFile().deleteRecursively()
        module("module-a")
        Files.writeString(sourceTree.resolve("module-a.c"), "unexplained edit\n")
        refused(DurableWebWorkflowCheckpointRefusal.WORKSPACE_UNVERIFIED)
    }

    @Test
    fun `missing journals map to checkpoint missing`() {
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
        Files.createDirectories(sessions)
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
        // Journals retained for another source tree are not this attempt's journals.
        val other = reports.resolve(".decomp-agent-sessions").resolve(sha("/elsewhere/source-tree"))
        write(other.resolve(sha("module-a")).resolve(AgentSessionJournalFixtures.WORKFLOW_SHA256),
            completedState("module-a", mapOf("module-a.c" to null)))
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
    }

    @Test
    fun `a tampered journal refuses as a checkpoint mismatch and outranks other states`() {
        module("module-a", mapOf("cleanupVerified" to JsonPrimitive(false)))
        val record = module("module-b").resolve("session.json")
        val honest = Files.readAllBytes(record)
        privateFile(record, String(honest).replace("TURN_FINISHED", "SESSION_READY").toByteArray())
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        privateFile(record, honest)
        refused(DurableWebWorkflowCheckpointRefusal.CLEANUP_UNVERIFIED)
    }

    @Test
    fun `a valid journal filed under another identity or an unexpected entry is a mismatch`() {
        val journal = module("module-a")
        Files.move(journal.parent, sessions.resolve(sha("module-z")))
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        temporary.resolve("reports").toFile().deleteRecursively()
        module("module-a")
        Files.writeString(sessions.resolve("stray"), "x")
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        Files.delete(sessions.resolve("stray"))
        Files.createSymbolicLink(sessions.resolve(sha("module-b")), sessions.resolve(sha("module-a")))
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
    }

    @Test
    fun `journal enumeration and inspection time are bounded`() {
        module("module-a"); module("module-b")
        assertEquals(DurableWebWorkflowCheckpoint.Refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH),
            inspect(AgentSessionCheckpointPolicy(maximumJournals = 1)))
        val ticks = AtomicInteger()
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            AgentSessionCheckpointPolicy(deadlineNanos = 1, clock = { ticks.getAndIncrement().toLong() }).inspect(request())
        }
    }

    @Test
    fun `journals are counted as they are discovered across modules`() {
        // Each listing fits the cap on its own; together they exceed it.
        for (task in listOf("module-a", "module-b")) {
            module(task)
            write(sessions.resolve(sha(task)).resolve(sha("second-workflow-$task")),
                completedState(task, mapOf("$task.c" to sha("/* $task */\n")), workflowSha256 = sha("second-workflow-$task")))
        }
        assertIs<DurableWebWorkflowCheckpoint.Verified>(inspect(AgentSessionCheckpointPolicy(maximumJournals = 4)))
        assertEquals(DurableWebWorkflowCheckpoint.Refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH),
            inspect(AgentSessionCheckpointPolicy(maximumJournals = 3)))
    }

    @Test
    fun `the deadline and cancellation propagate from traversal, record reads and workspace hashing`() {
        module("module-a"); module("module-b")
        // Expire at every poll position in turn: none may be mapped to a refusal.
        var position = 1
        while (true) {
            var polls = 0
            val limit = position
            val outcome = runCatching {
                AgentSessionCheckpointPolicy(deadlineNanos = 1_000, clock = { if (++polls > limit) 10_000L else 0L }).inspect(request())
            }
            val failure = outcome.exceptionOrNull()
            if (failure == null) {
                // Once the deadline falls after the last poll, the same journals verify.
                assertIs<DurableWebWorkflowCheckpoint.Verified>(outcome.getOrThrow())
                break
            }
            assertIs<AgentSessionInspectionDeadlineException>(failure, "poll $position")
            position++
        }
        assertTrue(position > 10, "traversal, record reads and hashing should each poll the deadline")
        Thread.currentThread().interrupt()
        try {
            assertFailsWith<InterruptedException> { inspect() }
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `a journal changed while its workspace is hashed refuses the checkpoint`() {
        val changing = module("module-b")
        module("module-a")
        var changed = false
        val outcome = AgentSessionCheckpointPolicy().inspect(request()) { event ->
            if (event == AgentSessionInspectionProbe.WORKSPACE_HASHED && !changed) {
                changed = true
                privateFile(changing.resolve("session.json.pending"), "partial".toByteArray())
            }
        }
        assertEquals(DurableWebWorkflowCheckpoint.Refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH), outcome)
    }

    @Test
    fun `a journal changed while another is inspected is refused by the final pass`() {
        // Modules are inspected in digest order; change the first while the second's member is being hashed.
        val (first, second) = listOf("module-a", "module-b").sortedBy { sha(it) }
        val changes = listOf<Pair<(Path) -> Unit, DurableWebWorkflowCheckpointRefusal>>(
            { journal: Path -> publish(journal, completedState(first, mapOf("$first.c" to sha("/* $first */\n")))) } to
                DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH,
            { journal: Path -> privateFile(journal.resolve("quarantine.json"), "{}".toByteArray()) } to
                DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED,
            { journal: Path -> privateFile(journal.resolve("session.json.pending"), "partial".toByteArray()) } to
                DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH,
            { journal: Path -> Files.createDirectories(journal.parent.resolve(sha("late-workflow"))); Unit } to
                DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH,
            { _: Path -> Files.createDirectories(sessions.resolve(sha("late-module"))); Unit } to
                DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH,
        )
        for ((change, expected) in changes) {
            temporary.resolve("reports").toFile().deleteRecursively()
            val journal = module(first); module(second)
            val outcome = AgentSessionCheckpointPolicy().inspect(request()) { event ->
                if (event == "${AgentSessionInspectionProbe.MEMBER_PINNED}$second.c") change(journal)
            }
            assertEquals(DurableWebWorkflowCheckpoint.Refused(expected), outcome)
        }
        temporary.resolve("reports").toFile().deleteRecursively()
        module(first); module(second)
        assertIs<DurableWebWorkflowCheckpoint.Verified>(AgentSessionCheckpointPolicy().inspect(request()) {})
    }

    @Test
    fun `two owner publications while another journal is hashed cannot recycle the verified record`() {
        val (first, second) = listOf("module-a", "module-b").sortedBy { sha(it) }
        val journal = module(first); module(second)
        val record = journal.resolve("session.json")
        val verifiedInode = Files.getAttribute(record, "unix:ino")
        val observed = mutableListOf<Any>()
        val outcome = AgentSessionCheckpointPolicy().inspect(request()) { event ->
            if (event == "${AgentSessionInspectionProbe.MEMBER_PINNED}$second.c") {
                // Two ordinary publications: the first frees nothing while the verified inode is retained; the
                // second records unverified cleanup. Without the retained descriptor the number could repeat.
                publish(journal, completedState(first, mapOf("$first.c" to sha("/* $first */\n"))))
                observed += Files.getAttribute(record, "unix:ino")
                publish(journal, completedState(first, mapOf("$first.c" to sha("/* $first */\n")),
                    overrides = mapOf("cleanupVerified" to JsonPrimitive(false))))
                observed += Files.getAttribute(record, "unix:ino")
            }
        }
        assertEquals(2, observed.size)
        assertTrue(observed.none { it == verifiedInode }, "the retained descriptor keeps the verified inode number allocated")
        assertEquals(DurableWebWorkflowCheckpoint.Refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH), outcome)
        // The same journals verify when nothing is published, and no descriptor outlives the call.
        temporary.resolve("reports").toFile().deleteRecursively()
        module(first); module(second)
        val before = openDescriptors()
        assertIs<DurableWebWorkflowCheckpoint.Verified>(AgentSessionCheckpointPolicy().inspect(request()))
        refusedWithEdit(second)
        assertEquals(before, openDescriptors(), "retained record descriptors must be closed on every exit path")
    }

    private fun refusedWithEdit(task: String) {
        Files.writeString(sourceTree.resolve("$task.c"), "unexplained edit\n")
        refused(DurableWebWorkflowCheckpointRefusal.WORKSPACE_UNVERIFIED)
    }

    private fun openDescriptors(): Int = Files.list(Path.of("/proc/self/fd")).use { it.count().toInt() }

    @Test
    fun `the deadline is checked before refusal and verified returns, after the last operation`() {
        var expired = false
        val policy = AgentSessionCheckpointPolicy(deadlineNanos = 1_000, clock = { if (expired) 10_000L else 0L })
        module("module-a")
        Files.writeString(sourceTree.resolve("module-a.c"), "unexplained edit\n")
        assertEquals(DurableWebWorkflowCheckpoint.Refused(DurableWebWorkflowCheckpointRefusal.WORKSPACE_UNVERIFIED),
            policy.inspect(request()) {})
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            policy.inspect(request()) { event -> if (event.startsWith(AgentSessionCheckpointPolicy.JOURNAL_INSPECTED)) expired = true }
        }
        expired = false
        temporary.resolve("reports").toFile().deleteRecursively()
        module("module-a")
        assertIs<DurableWebWorkflowCheckpoint.Verified>(policy.inspect(request()) {})
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            policy.inspect(request()) { event -> if (event == AgentSessionCheckpointPolicy.DIGESTED) expired = true }
        }
    }

    @Test
    fun `pending-only and misfiled quarantined journals are mismatches`() {
        val pending = sessions.resolve(sha("module-a")).resolve(AgentSessionJournalFixtures.WORKFLOW_SHA256)
        Files.createDirectories(pending)
        privateFile(pending.resolve("session.json.pending"), "partial".toByteArray())
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        temporary.resolve("reports").toFile().deleteRecursively()
        // A quarantined journal filed under another module is a mismatch, which outranks quarantine.
        val journal = module("module-a", mapOf("phase" to JsonPrimitive("QUARANTINED")))
        refused(DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED)
        Files.move(journal.parent, sessions.resolve(sha("module-z")))
        refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
    }

    @Test
    fun `special files in the session tree are refused without blocking`() {
        assertTimeoutPreemptively(Duration.ofSeconds(30)) {
            module("module-a")
            val fifo = sessions.resolve(sha("module-b"))
            val process = ProcessBuilder("mkfifo", "-m", "600", fifo.toString()).start()
            assertEquals(0, process.waitFor())
            refused(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        }
    }

    @Test
    fun `policy inspection writes nothing, including for quarantine-worthy journals`() {
        module("module-a", mapOf("cleanupVerified" to JsonPrimitive(false)))
        module("module-b")
        Files.writeString(sourceTree.resolve("module-b.c"), "unexplained edit\n")
        val before = tree(temporary)
        repeat(2) { refused(DurableWebWorkflowCheckpointRefusal.CLEANUP_UNVERIFIED) }
        assertEquals(before, tree(temporary))
        Files.walk(reports).use { paths -> assertTrue(paths.noneMatch { it.fileName.toString().startsWith("quarantine.json") }) }
    }

    @Test
    fun `the agent reconstruction adapter wires the policy and production admission stays fenced`() {
        // A dynamic proxy, so the double compiles against every WebWorkflowEngines shape (#1973 and #1974 change repair).
        val calls = AtomicInteger()
        val engines = Proxy.newProxyInstance(WebWorkflowEngines::class.java.classLoader, arrayOf(WebWorkflowEngines::class.java)) { proxy, method, arguments ->
            when (method.name) {
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === arguments?.single()
                "toString" -> "inert engines"
                else -> { calls.incrementAndGet(); throw AssertionError("engine ${method.name} must not run") }
            }
        } as WebWorkflowEngines
        val adapters = productionDurableWebWorkflows(environment = emptyMap(), sensitiveValues = emptyList(), engines = engines)
        val reconstruct = adapters.filter { it.workflow == WorkflowKind.RECONSTRUCT }
        val agent = reconstruct.single { it.launch?.contactsAgent == true }
        assertIs<AgentSessionCheckpointPolicy>(agent.checkpoints)
        // Without a continuation the service refuses resume as RESUME_UNSUPPORTED before inspecting (#2020).
        assertNull(agent.continuation)
        assertTrue(WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT in agent.requirements)
        val evidence = reconstruct.single { it.launch?.mode == DurableWebWorkflowMode.EVIDENCE_ONLY }
        assertIs<WebEvidenceModelCheckpoint>(evidence.checkpoints)
        assertNotNull(evidence.continuation)
        adapters.filter { it.workflow != WorkflowKind.RECONSTRUCT }.forEach { assertNull(it.checkpoints) }

        Files.createDirectories(reports)
        val checkpoint = request()
        val outcome = assertIs<DurableWebWorkflowOutcome.Failed>(agent.execute(
            DurableWebWorkflowContext(checkpoint.job, checkpoint.predecessor, temporary.resolve("direct"))))
        assertEquals(WorkflowTerminalReason.REFUSED, outcome.reason)
        assertEquals(0, calls.get(), "the uncontained agent route must not execute")
    }
}
