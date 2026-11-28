package decompengine.web

import decompengine.agent.AgentSessionInspection
import decompengine.agent.AgentSessionInspectionRefusal
import decompengine.agent.AgentSessionJournal
import decompengine.agent.AgentWorkspaceRoot
import decompengine.jobs.WorkflowResumeRestoration
import decompengine.oracle.core.OracleJson
import decompengine.project.sha256
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/**
 * Read-only checkpoint policy for agent reconstruction attempts (#2018). It reconciles every module journal the
 * predecessor's source tree retained under `.decomp-agent-sessions` through [AgentSessionJournal.inspect], so it
 * never locks, quarantines or records a decision; the owner's later [AgentSessionJournal.reconcileWorkspace]
 * remains the only path that quarantines.
 *
 * Verified means every retained journal holds a completed, cleanup-verified conversation over an unchanged
 * workspace. It is an upper bound, not a live resume: the agent adapter registers no continuation, so the service
 * still refuses resume as `RESUME_UNSUPPORTED`, and agent execution stays fenced by module-compilation
 * containment. Live ACP session resume is tracked by #2020.
 */
internal class AgentSessionCheckpointPolicy(
    private val maximumJournals: Int = MAXIMUM_JOURNALS,
    private val deadlineNanos: Long = DEADLINE_NANOS,
    private val clock: () -> Long = System::nanoTime,
) : DurableWebWorkflowCheckpointPolicy {
    init { require(maximumJournals in 1..MAXIMUM_JOURNALS && deadlineNanos > 0) }

    override fun inspect(request: DurableWebWorkflowCheckpointRequest): DurableWebWorkflowCheckpoint {
        val started = clock()
        val checkActive = {
            if (Thread.currentThread().isInterrupted) throw InterruptedException("checkpoint inspection interrupted")
            check(clock() - started < deadlineNanos) { "checkpoint inspection exceeded its deadline" }
        }
        val reports = request.predecessorReportsDirectory.toAbsolutePath().normalize()
        val sourceTree = reports.resolve("source-tree")
        val roots = listOf(AgentWorkspaceRoot("project", sourceTree))
        // The layout SourceTree's session continuation writes: <root sha>/<module sha>/<workflow sha>.
        val sessions = reports.resolve(".decomp-agent-sessions").resolve(sha256(sourceTree.toString().toByteArray()))
        val journals = try {
            if (!Files.exists(sessions, NOFOLLOW_LINKS)) return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
            val modules = listDigestDirectories(sessions)
            modules.flatMap { listDigestDirectories(it) }.also {
                require(it.size <= maximumJournals) { "too many retained session journals" }
            }
        } catch (failure: InterruptedException) {
            throw failure
        } catch (_: Exception) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        }
        if (journals.isEmpty()) return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
        val verified = mutableListOf<Pair<Path, AgentSessionInspection.Resumable>>()
        var worst: DurableWebWorkflowCheckpointRefusal? = null
        for (journal in journals) {
            checkActive()
            val refusal = when (val inspection = AgentSessionJournal.inspect(journal, roots, checkActive)) {
                is AgentSessionInspection.Refused -> refusalFor(inspection.reason)
                is AgentSessionInspection.Resumable ->
                    // A journal filed under another module or workflow identity is not this journal.
                    if (journal.fileName.toString() != inspection.workflowSha256 ||
                        journal.parent.fileName.toString() != sha256(inspection.taskId.toByteArray())) {
                        DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH
                    } else { verified.add(journal to inspection); null }
            }
            if (refusal != null && (worst == null || PRECEDENCE.indexOf(refusal) < PRECEDENCE.indexOf(worst))) worst = refusal
        }
        worst?.let { return refuse(it) }
        val identity = OracleJson.canonicalBytes(buildJsonObject {
            put("schema", "agent-session-checkpoint-v1")
            put("journals", JsonArray(verified.map { (path, inspection) ->
                buildJsonObject {
                    put("path", sessions.relativize(path).toString())
                    put("journalSha256", inspection.journalSha256)
                }
            }))
        })
        return DurableWebWorkflowCheckpoint.Verified(sha256(identity), WorkflowResumeRestoration.AGENT_SESSION)
    }

    /** Sorted, bounded and link-free: every entry must be a directory named by a SHA-256 digest. */
    private fun listDigestDirectories(parent: Path): List<Path> {
        require(Files.isDirectory(parent, NOFOLLOW_LINKS))
        val children = mutableListOf<Path>()
        Files.newDirectoryStream(parent).use { stream ->
            for (child in stream) {
                require(children.size < maximumJournals) { "too many retained session entries" }
                require(child.fileName.toString().matches(DIGEST) && Files.isDirectory(child, NOFOLLOW_LINKS)) {
                    "unexpected session journal entry"
                }
                children.add(child)
            }
        }
        return children.sortedBy { it.fileName.toString() }
    }

    private fun refuse(reason: DurableWebWorkflowCheckpointRefusal) = DurableWebWorkflowCheckpoint.Refused(reason)

    companion object {
        const val MAXIMUM_JOURNALS = 256
        const val DEADLINE_NANOS = 30_000_000_000L
        private val DIGEST = Regex("[0-9a-f]{64}")

        /** When journals disagree, the refusal that most constrains recovery wins. */
        private val PRECEDENCE = listOf(
            DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH,
            DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED,
            DurableWebWorkflowCheckpointRefusal.CLEANUP_UNVERIFIED,
            DurableWebWorkflowCheckpointRefusal.WORKSPACE_UNVERIFIED,
            DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING,
        )

        fun refusalFor(reason: AgentSessionInspectionRefusal): DurableWebWorkflowCheckpointRefusal = when (reason) {
            AgentSessionInspectionRefusal.MISSING, AgentSessionInspectionRefusal.NOT_RESUMABLE ->
                DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING
            AgentSessionInspectionRefusal.TAMPERED -> DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH
            AgentSessionInspectionRefusal.QUARANTINED -> DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED
            AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED -> DurableWebWorkflowCheckpointRefusal.CLEANUP_UNVERIFIED
            AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED -> DurableWebWorkflowCheckpointRefusal.WORKSPACE_UNVERIFIED
        }
    }
}
