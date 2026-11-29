package decompengine.repair

import decompengine.agent.*
import decompengine.jobs.AgentProgressJournal
import decompengine.jobs.ProgressWarnings
import java.nio.file.Path

/** Optional operator projection. Neither persistence nor observer failure changes repair authority. */
internal class RepairProgressProjection(
    reportsDirectory: Path,
    private val onUnavailable: () -> Unit = {
        ProgressWarnings.repairUnavailable()
    },
    openJournal: (Path) -> AgentProgressJournal = { AgentProgressJournal(it, "repair", System.getenv().values) },
) : AutoCloseable {
    private var warned = false
    private var journal: AgentProgressJournal? = null

    init {
        observe { journal = openJournal(reportsDirectory) }
    }

    fun task(id: String, request: AgentExecutionRequest, graph: ModuleRevisionGraph): AgentTaskProgress {
        var workflowRun: String? = null
        var start: RevisionHeads? = null
        observe {
            if (journal == null) return@observe
            workflowRun = graph.snapshot.runs.last().id
            start = graph.headIdentities
        }
        return task(id, request, workflowRun, start) { graph.headIdentities }
    }

    /**
     * Correlate one repair task with the same canonical baseline and provisional parent named by
     * its request's attempt authority. At completion only the two head identities are read again;
     * a failed read leaves revision agreement unverified rather than assuming it.
     */
    internal fun task(
        id: String,
        request: AgentExecutionRequest,
        workflowRunId: String?,
        start: RevisionHeads?,
        completionHeads: () -> RevisionHeads,
    ): AgentTaskProgress {
        var task: AgentTaskProgress = AgentTaskProgress.NONE
        observe {
            val owner = journal ?: return@observe
            task = if (workflowRunId != null && start != null) owner.beginTask(id, request, workflowRunId, start.correlation())
                else AgentTaskProgress.NONE
        }
        return object : AgentTaskProgress {
            override fun event(event: AgentExecutionEvent) = observe { task.event(event) }
            override fun complete(receipt: AgentExecutionReceipt) = observe {
                // An unavailable projection performs no graph read at all, including one whose
                // writer failed asynchronously after the task began.
                if (task === AgentTaskProgress.NONE) return@observe
                journal?.persistenceFailure?.let { throw IllegalStateException("repair progress persistence failed") }
                val completion = try {
                    AgentTaskCompletionRevisions.Observed(completionHeads().correlation())
                } catch (failure: Exception) {
                    if (failure is InterruptedException) Thread.currentThread().interrupt()
                    AgentTaskCompletionRevisions.Unknown
                }
                task.complete(receipt, completion)
            }
        }
    }

    private fun RevisionHeads.correlation() = AgentTaskRevisionCorrelation(canonicalHeadId, provisionalHeadId)

    fun state(graph: ModuleRevisionGraph, phase: AgentWorkflowPhase? = null, revisionId: String? = null) = observe {
        val snapshot = graph.snapshot
        val run = snapshot.runs.lastOrNull() ?: return@observe
        val actualPhase = if (run.status == RepairRunStatus.ROLLBACK_FAILED) AgentWorkflowPhase.FAILED else phase ?: when (run.status) {
            RepairRunStatus.FULLY_ACCEPTED -> AgentWorkflowPhase.ACCEPTED
            RepairRunStatus.COMPILE_VALID -> AgentWorkflowPhase.COMPILE_VALID
            RepairRunStatus.ITERATION_EXHAUSTED -> AgentWorkflowPhase.EXHAUSTED
            RepairRunStatus.RESOURCE_EXHAUSTED -> AgentWorkflowPhase.RESOURCE_EXHAUSTED
            RepairRunStatus.CANCELLED -> AgentWorkflowPhase.CANCELLED
            RepairRunStatus.INTERRUPTED -> AgentWorkflowPhase.INTERRUPTED
            RepairRunStatus.NO_CHANGES, RepairRunStatus.REJECTED -> AgentWorkflowPhase.REJECTED
            RepairRunStatus.VALIDATION_FAILED, RepairRunStatus.ROLLBACK_FAILED -> AgentWorkflowPhase.FAILED
            RepairRunStatus.RUNNING -> AgentWorkflowPhase.UNRESOLVED
        }
        val accepted = if (actualPhase == AgentWorkflowPhase.ACCEPTED) {
            require(run.status == RepairRunStatus.FULLY_ACCEPTED)
            snapshot.nodes.single { it.id == run.acceptedHeadId }.sourceRevisionSha256
        } else null
        journal?.runState(AgentWorkflowRunObservation(run.id, actualPhase,
            revisionId ?: run.provisionalHeadId ?: run.acceptedHeadId ?: run.baselineId,
            taskId = revisionId, acceptedRevisionSha256 = accepted))
    }

    private inline fun observe(evenIfFailed: Boolean = false, action: () -> Unit) {
        if (warned && !evenIfFailed) return
        try {
            action()
        } catch (failure: Exception) {
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            if (!warned) {
                warned = true
                try {
                    onUnavailable()
                } catch (warningFailure: Exception) {
                    if (warningFailure is InterruptedException) Thread.currentThread().interrupt()
                }
            }
        }
    }

    override fun close() {
        val interrupted = Thread.interrupted()
        try {
            observe(evenIfFailed = true) { journal?.close() }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }
}
