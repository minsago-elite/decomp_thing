package decompengine.agent

/** Display-only workflow observations. A progress event never authorizes a revision. */
interface AgentWorkflowProgress {
    fun beginTask(taskId: String, request: AgentExecutionRequest): AgentTaskProgress
    fun beginTask(taskId: String, request: AgentExecutionRequest, workflowRunId: String): AgentTaskProgress =
        beginTask(taskId, request)

    /** Correlate a task's rows with the revisions its request was issued against. */
    fun beginTask(
        taskId: String,
        request: AgentExecutionRequest,
        workflowRunId: String,
        revisions: AgentTaskRevisionCorrelation,
    ): AgentTaskProgress = beginTask(taskId, request, workflowRunId)
    fun phase(phase: AgentWorkflowPhase, taskId: String? = null, acceptedRevisionSha256: String? = null)
    fun runState(observation: AgentWorkflowRunObservation) =
        phase(observation.phase, observation.taskId, observation.acceptedRevisionSha256)

    /** Bind observation history to the immutable analysis inputs; never grants acceptance authority. */
    fun runContext(inputSha256: String, profileSha256: String) = Unit

    /** Record an exact checkpoint cache hit for diagnostic run-history accounting only. */
    fun checkpointReused(moduleId: String, sourceSha256: String) = Unit

    companion object {
        val NONE = object : AgentWorkflowProgress {
            override fun beginTask(taskId: String, request: AgentExecutionRequest) = AgentTaskProgress.NONE
            override fun phase(phase: AgentWorkflowPhase, taskId: String?, acceptedRevisionSha256: String?) = Unit
        }
    }
}

interface AgentTaskProgress {
    fun event(event: AgentExecutionEvent)
    fun complete(receipt: AgentExecutionReceipt)

    /**
     * Complete with the revision correlation observed at completion. A display observer compares
     * an observed value with the correlation recorded when the task began and surfaces any
     * disagreement; an unknown value is reported as unverified, never as agreement.
     */
    fun complete(receipt: AgentExecutionReceipt, revisions: AgentTaskCompletionRevisions) = complete(receipt)

    companion object {
        val NONE = object : AgentTaskProgress {
            override fun event(event: AgentExecutionEvent) = Unit
            override fun complete(receipt: AgentExecutionReceipt) = Unit
        }
    }
}

enum class AgentWorkflowPhase {
    ANALYZING, PLANNING, AGENT_RUNNING, POLICY_CHECKING, BUILD_VALIDATING,
    BEHAVIOR_VALIDATING, ROLLED_BACK, ACCEPTED, UNRESOLVED, FAILED, COMPLETED,
    PROVISIONAL, COMPILE_VALID, REJECTED, EXHAUSTED, RESOURCE_EXHAUSTED, CANCELLED, INTERRUPTED,
}

/**
 * Revision identities a task request was issued against: the canonical baseline and, when the
 * workflow edits on top of an unaccepted candidate, its provisional parent. Display correlation only.
 */
data class AgentTaskRevisionCorrelation(
    val canonicalBaselineRevisionId: String,
    val provisionalParentRevisionId: String? = null,
) {
    init {
        require(listOfNotNull(canonicalBaselineRevisionId, provisionalParentRevisionId).all {
            it.isNotBlank() && it.length <= 4096
        })
    }
}

/** What a workflow could establish about a task's revisions when the task completed. */
sealed interface AgentTaskCompletionRevisions {
    data class Observed(val revisions: AgentTaskRevisionCorrelation) : AgentTaskCompletionRevisions

    /** The completion-time revisions could not be read; agreement is not established. */
    data object Unknown : AgentTaskCompletionRevisions
}

/** Correlation with durable workflow state, distinct from the display writer's own run UUID. */
data class AgentWorkflowRunObservation(
    val workflowRunId: String,
    val phase: AgentWorkflowPhase,
    val revisionId: String? = null,
    val taskId: String? = null,
    val acceptedRevisionSha256: String? = null,
) {
    init {
        require(workflowRunId.isNotBlank() && workflowRunId.length <= 4096)
        require(listOfNotNull(revisionId, taskId).all { it.isNotBlank() && it.length <= 4096 })
        require(acceptedRevisionSha256 == null || acceptedRevisionSha256.matches(Regex("[a-f0-9]{64}")))
        require((phase == AgentWorkflowPhase.ACCEPTED) == (acceptedRevisionSha256 != null)) {
            "accepted workflow observations require an accepted source commitment; other phases cannot claim one"
        }
    }
}
