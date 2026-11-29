package decompengine.web

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.acp.LinuxSyscallException
import decompengine.agent.AgentSessionInspection
import decompengine.agent.AgentSessionInspectionDeadlineException
import decompengine.agent.AgentSessionInspectionProbe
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
 * the deadline and cancellation throughout, including before every return; both propagate rather than becoming a
 * refusal. Verified means every retained journal, filed under its own module and workflow identity, holds a
 * cleanup-verified conversation with a completed turn of its current session over an unchanged workspace, was
 * unchanged when rechecked, and was still the same record, with the same directory membership and no pending or
 * quarantine marker, in one bounded final pass over all journals.
 *
 * Verified is an advisory, point-in-time result under the inspector's threat model (owner-private journals, a
 * trusted owner publication protocol). It is an upper bound, not a live resume: the agent adapter registers no
 * continuation, so the service still refuses resume as `RESUME_UNSUPPORTED`, and agent execution stays fenced by
 * module-compilation containment. Live ACP session resume (#2020) must revalidate each journal under the owner's
 * own lock before acting on this result.
 */
internal class AgentSessionCheckpointPolicy(
    private val maximumJournals: Int = MAXIMUM_JOURNALS,
    private val deadlineNanos: Long = DEADLINE_NANOS,
    private val clock: () -> Long = System::nanoTime,
) : DurableWebWorkflowCheckpointPolicy {
    init { require(maximumJournals in 1..MAXIMUM_JOURNALS && deadlineNanos > 0) }

    override fun inspect(request: DurableWebWorkflowCheckpointRequest): DurableWebWorkflowCheckpoint =
        inspect(request, AgentSessionInspectionProbe.NONE)

    /** [probe] receives the inspector's test events plus [JOURNAL_INSPECTED], [FINAL_PASS] and [DIGESTED]. */
    internal fun inspect(request: DurableWebWorkflowCheckpointRequest, probe: AgentSessionInspectionProbe): DurableWebWorkflowCheckpoint {
        val started = clock()
        // Interruption and the deadline propagate from every poll; the service records them as unverified.
        val checkActive = {
            if (Thread.currentThread().isInterrupted) throw InterruptedException("checkpoint inspection interrupted")
            if (clock() - started >= deadlineNanos) throw AgentSessionInspectionDeadlineException("checkpoint inspection exceeded its deadline")
        }
        val result = evaluate(request, checkActive, probe)
        // Every normal return, refusal or verified, is inside the elapsed bound.
        checkActive()
        return result
    }

    private fun evaluate(request: DurableWebWorkflowCheckpointRequest, checkActive: () -> Unit,
        probe: AgentSessionInspectionProbe): DurableWebWorkflowCheckpoint {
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
        val membership = linkedMapOf<String, List<String>>()
        // Each verified record's O_PATH descriptor stays open until the final pass, so its inode cannot be recycled.
        // The journal cap bounds how many are held; every exit path closes them.
        val records = mutableMapOf<String, LinuxDescriptor>()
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
                        membership[module] = workflows
                        for (workflow in workflows) {
                            checkActive()
                            val (inspection, record) = moduleDirectory.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, workflow) }.use { journal ->
                                AgentSessionInspector.inspectRecord(journal, roots, checkActive,
                                    AgentSessionJournalBinding(workflow, module), probe)
                            }
                            // Own the retained descriptor before anything else can throw.
                            record?.let { records["$module/$workflow"] = it }
                            probe.event("$JOURNAL_INSPECTED$module/$workflow")
                            val refusal = when (inspection) {
                                is AgentSessionInspection.Refused -> refusalFor(inspection.reason)
                                is AgentSessionInspection.Resumable -> {
                                    checkNotNull(records["$module/$workflow"])
                                    verified.add("$module/$workflow" to inspection)
                                    null
                                }
                            }
                            if (refusal != null && (worst == null || PRECEDENCE.indexOf(refusal) < PRECEDENCE.indexOf(worst))) worst = refusal
                        }
                    }
                }
                worst?.let { return refuse(it) }
                if (verified.isEmpty()) return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISSING)
                probe.event(FINAL_PASS)
                finalPassRefusal(sessions, membership, records, checkActive)?.let { return refuse(it) }
            }
        } catch (failure: InterruptedException) {
            throw failure
        } catch (failure: AgentSessionInspectionDeadlineException) {
            throw failure
        } catch (_: IOException) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        } catch (_: IllegalArgumentException) {
            return refuse(DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH)
        } finally {
            records.values.forEach(LinuxDescriptor::close)
        }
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
        val checkpoint = DurableWebWorkflowCheckpoint.Verified(sha256(identity), WorkflowResumeRestoration.AGENT_SESSION)
        probe.event(DIGESTED)
        return checkpoint
    }

    /**
     * One bounded pass over every journal inspected: the same module and workflow membership, no pending or
     * quarantine marker, and each record name still denoting the inode that verified, compared against
     * that inode's retained descriptor so a recycled inode number cannot match. It cannot make the result
     * more than point-in-time; it only refuses a change made while another journal was being inspected.
     */
    private fun finalPassRefusal(sessions: LinuxDescriptor, membership: Map<String, List<String>>,
        records: Map<String, LinuxDescriptor>, checkActive: () -> Unit): DurableWebWorkflowCheckpointRefusal? {
        val mismatch = DurableWebWorkflowCheckpointRefusal.CHECKPOINT_MISMATCH
        if (digestNames(sessions, maximumJournals, checkActive) != membership.keys.sorted()) return mismatch
        for ((module, workflows) in membership) {
            checkActive()
            val refusal = sessions.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, module) }.use { moduleDirectory ->
                if (digestNames(moduleDirectory, maximumJournals, checkActive) != workflows) return@use mismatch
                for (workflow in workflows) {
                    checkActive()
                    val refusal = moduleDirectory.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, workflow) }.use { journal ->
                        when {
                            AgentSessionInspector.pendingPublication(journal) -> mismatch
                            AgentSessionInspector.namedKey(journal, "quarantine.json") != null ->
                                DurableWebWorkflowCheckpointRefusal.SESSION_QUARANTINED
                            !AgentSessionInspector.stillNamesRetainedRecord(journal, checkNotNull(records["$module/$workflow"])) -> mismatch
                            else -> null
                        }
                    }
                    if (refusal != null) return@use refusal
                }
                null
            }
            if (refusal != null) return refusal
        }
        return null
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
        /** Probe events: suffixed with `<module>/<workflow>`, then one each after the final pass begins and the digest. */
        const val JOURNAL_INSPECTED = "journal-inspected:"
        const val FINAL_PASS = "final-pass"
        const val DIGESTED = "digested"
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
