package decompengine.web

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.acp.LinuxSyscallException
import decompengine.agent.AgentSessionInspection
import decompengine.agent.AgentSessionInspectionDeadlineException
import decompengine.agent.AgentSessionInspectionRefusal
import decompengine.agent.AgentSessionInspector
import decompengine.agent.AgentSessionJournalBinding
import decompengine.agent.AgentWorkspaceRoot
import decompengine.jobs.WorkflowResumeRestoration
import decompengine.oracle.core.OracleJson
import decompengine.project.sha256
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.IOException

/**
 * Read-only checkpoint policy for agent reconstruction attempts (#2018). It reconciles every module journal the
 * predecessor's source tree retained under `.decomp-agent-sessions` through [AgentSessionJournal.inspect], so it
 * never locks, quarantines or records a decision; the owner's later [AgentSessionJournal.reconcileWorkspace]
 * remains the only path that quarantines.
 *
 * Traversal is descriptor-relative through [AgentSessionInspector], counts journals as it discovers them and polls
 * the deadline and cancellation throughout; both propagate rather than becoming a refusal. Verified means every
 * retained journal, filed under its own module and workflow identity, holds a cleanup-verified conversation with a
 * completed turn of its current session over an unchanged workspace, and was unchanged when rechecked. It is an upper bound, not a live resume: the agent adapter registers no continuation, so the service
 * still refuses resume as `RESUME_UNSUPPORTED`, and agent execution stays fenced by module-compilation
 * containment. Live ACP session resume is tracked by #2020.
 */
internal class AgentSessionCheckpointPolicy(
    private val maximumJournals: Int = MAXIMUM_JOURNALS,
    private val deadlineNanos: Long = DEADLINE_NANOS,
    private val clock: () -> Long = System::nanoTime,
) : DurableWebWorkflowCheckpointPolicy {
    init { require(maximumJournals in 1..MAXIMUM_JOURNALS && deadlineNanos > 0) }

    override fun inspect(request: DurableWebWorkflowCheckpointRequest): DurableWebWorkflowCheckpoint = inspect(request) {}

    /** [afterWorkspaceHashed] is the inspector's test seam, invoked once per journal. */
    internal fun inspect(request: DurableWebWorkflowCheckpointRequest, afterWorkspaceHashed: () -> Unit): DurableWebWorkflowCheckpoint {
        val started = clock()
        // Interruption and the deadline propagate from every poll; the service records them as unverified.
        val checkActive = {
            if (Thread.currentThread().isInterrupted) throw InterruptedException("checkpoint inspection interrupted")
            if (clock() - started >= deadlineNanos) throw AgentSessionInspectionDeadlineException("checkpoint inspection exceeded its deadline")
        }
        val reports = request.predecessorReportsDirectory.toAbsolutePath().normalize()
        LinuxFilesystemSyscalls.requireSupported(reports)
        val sourceTree = reports.resolve("source-tree")
        val roots = listOf(AgentWorkspaceRoot("project", sourceTree))
        // The layout SourceTree's session continuation writes: <root sha>/<module sha>/<workflow sha>.
        val sessionsPath = reports.resolve(".decomp-agent-sessions").resolve(sha256(sourceTree.toString().toByteArray()))
        val sessions = try {
            AgentSessionInspector.pinDirectory(sessionsPath, checkActive)
        } catch (failure: LinuxSyscallException) {
            return refuse(if (failure.errno == LinuxFilesystemSyscalls.ENOENT) DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING
                else DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        } catch (_: IOException) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        }
        val verified = mutableListOf<Pair<String, AgentSessionInspection.Resumable>>()
        var worst: DurableWebWorkflowCheckpointRefusal? = null
        var discovered = 0
        try {
            sessions.use {
                for (module in digestNames(sessions, maximumJournals, checkActive)) {
                    checkActive()
                    sessions.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, module) }.use { moduleDirectory ->
                        // Count journals as they are discovered: a listing never exceeds the remaining budget.
                        val workflows = digestNames(moduleDirectory, maximumJournals - discovered, checkActive)
                        discovered += workflows.size
                        for (workflow in workflows) {
                            checkActive()
                            val inspection = moduleDirectory.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, workflow) }.use { journal ->
                                AgentSessionInspector.inspect(journal, roots, checkActive,
                                    AgentSessionJournalBinding(workflow, module), afterWorkspaceHashed)
                            }
                            val refusal = when (inspection) {
                                is AgentSessionInspection.Refused -> refusalFor(inspection.reason)
                                is AgentSessionInspection.Resumable -> { verified.add("$module/$workflow" to inspection); null }
                            }
                            if (refusal != null && (worst == null || PRECEDENCE.indexOf(refusal) < PRECEDENCE.indexOf(worst))) worst = refusal
                        }
                    }
                }
            }
        } catch (failure: InterruptedException) {
            throw failure
        } catch (failure: AgentSessionInspectionDeadlineException) {
            throw failure
        } catch (_: IOException) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        } catch (_: IllegalArgumentException) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        }
        worst?.let { return refuse(it) }
        if (verified.isEmpty()) return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
        checkActive()
        val identity = OracleJson.canonicalBytes(buildJsonObject {
            put("schema", "agent-session-checkpoint-v1")
            put("journals", JsonArray(verified.map { (path, inspection) ->
                buildJsonObject {
                    put("path", path)
                    put("journalSha256", inspection.journalSha256)
                }
            }))
        })
        return DurableWebWorkflowCheckpoint.Verified(sha256(identity), WorkflowResumeRestoration.AGENT_SESSION)
    }

    /** Sorted names of a pinned directory, refused above [budget] entries or when any is not a digest. */
    private fun digestNames(directory: LinuxDescriptor, budget: Int, checkActive: () -> Unit): List<String> {
        val names = LinuxFilesystemSyscalls.directoryEntryNames(directory, budget + 1, checkActive)
        if (names.size > budget) throw IOException("too many retained session journals")
        if (names.any { !it.matches(DIGEST) }) throw IOException("unexpected session journal entry")
        return names.sorted()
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
