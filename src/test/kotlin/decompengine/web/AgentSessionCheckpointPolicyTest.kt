package decompengine.web

import decompengine.agent.AgentSessionJournalFixtures
import decompengine.agent.AgentSessionJournalFixtures.completedState
import decompengine.agent.AgentSessionJournalFixtures.privateFile
import decompengine.agent.AgentSessionJournalFixtures.sha
import decompengine.agent.AgentSessionJournalFixtures.tree
import decompengine.agent.AgentSessionJournalFixtures.write
import decompengine.agent.AgentWorkflowProgress
import decompengine.jobs.Job
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowResumeRestoration
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowTerminalReason
import decompengine.jobs.elfFixture
import decompengine.repair.RepairRunStatus
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.io.TempDir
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
        assertFailsWith<IllegalStateException> {
            AgentSessionCheckpointPolicy(deadlineNanos = 1, clock = { ticks.getAndIncrement().toLong() }).inspect(request())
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
        val engines = object : WebWorkflowEngines {
            val calls = AtomicInteger()
            override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) { calls.incrementAndGet() }
            override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress) {
                calls.incrementAndGet()
            }
            override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String): RepairRunStatus {
                calls.incrementAndGet(); return RepairRunStatus.NO_CHANGES
            }
        }
        val adapters = productionDurableWebWorkflows(environment = emptyMap(), sensitiveValues = emptyList(), engines = engines)
        val reconstruct = adapters.filter { it.workflow == WorkflowKind.RECONSTRUCT }
        val agent = reconstruct.single { it.launch?.contactsAgent == true }
        assertIs<AgentSessionCheckpointPolicy>(agent.checkpoints)
        // Without a continuation the service refuses resume as RESUME_UNSUPPORTED before inspecting (#2020).
        assertNull(agent.continuation)
        assertTrue(WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT in agent.requirements)
        reconstruct.filter { it !== agent }.forEach { assertNull(it.checkpoints); assertNull(it.continuation) }
        adapters.filter { it.workflow != WorkflowKind.RECONSTRUCT }.forEach { assertNull(it.checkpoints) }

        Files.createDirectories(reports)
        val checkpoint = request()
        val outcome = assertIs<DurableWebWorkflowOutcome.Failed>(agent.execute(
            DurableWebWorkflowContext(checkpoint.job, checkpoint.predecessor, temporary.resolve("direct"))))
        assertEquals(WorkflowTerminalReason.REFUSED, outcome.reason)
        assertEquals(0, engines.calls.get(), "the uncontained agent route must not execute")
    }
}
