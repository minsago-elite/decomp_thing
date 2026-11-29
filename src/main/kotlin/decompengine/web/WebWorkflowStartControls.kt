package decompengine.web

import decompengine.jobs.WorkflowKind
import kotlinx.serialization.json.*

/**
 * Current start eligibility of one described workflow option for one job. [reasons] is a closed public
 * vocabulary in admission order; an empty list means a start with valid request fields would pass every
 * guard this read evaluates. It is not a reservation: the start command re-checks every guard.
 */
internal data class WebWorkflowStartOption(
    val capabilityId: String,
    val workflow: WorkflowKind,
    val harnessCapabilityId: String?,
    val reasons: List<String>,
    /** The first unmet declared prerequisite when [reasons] contains WORKFLOW_PREREQUISITE_UNAVAILABLE. */
    val prerequisite: WebPrerequisite?,
    /** Admission runs the bounded sandbox helper check when the start is sent; this read never probes. */
    val checkedAtStart: Boolean,
    /** Input revisions admission would accept for this option now; empty when it takes none. */
    val inputRevisionIds: List<String>,
) {
    init {
        require(reasons.all { it in REASONS } && reasons.distinct() == reasons) { "unknown or repeated start reason" }
        require((prerequisite != null) == ("WORKFLOW_PREREQUISITE_UNAVAILABLE" in reasons)) { "prerequisite reason requires its fact" }
        require(prerequisite?.available != true && !(checkedAtStart && prerequisite != null))
        require(inputRevisionIds.distinct() == inputRevisionIds)
        require(!("INPUT_REVISION_REQUIRED" in reasons && "INPUT_REVISION_UNAVAILABLE" in reasons))
        require(prerequisite == null || prerequisite.message.length in 1..MAX_MESSAGE) { "unbounded prerequisite message" }
    }

    fun toJson(): JsonObject = buildJsonObject {
        put("capabilityId", capabilityId)
        put("workflow", workflow.wireName)
        put("harnessCapabilityId", harnessCapabilityId?.let(::JsonPrimitive) ?: JsonNull)
        put("available", reasons.isEmpty())
        put("reasons", JsonArray(reasons.map(::JsonPrimitive)))
        put("prerequisite", prerequisite?.let { fact -> buildJsonObject {
            put("reasonCode", checkNotNull(fact.reasonCode)); put("unknown", fact.unknown); put("message", fact.message)
        } } ?: JsonNull)
        put("checkedAtStart", checkedAtStart)
        put("inputRevisionIds", JsonArray(inputRevisionIds.map(::JsonPrimitive)))
    }

    companion object {
        /** Same codes the start command refuses with; ordered as admission checks them. */
        val REASONS = listOf("RECOVERY_REQUIRED", "SERVICE_STOPPED", "UPLOAD_CAPACITY", "WORKFLOW_PREREQUISITE_UNAVAILABLE",
            "ACTIVE_RUN", "CAPACITY_UNAVAILABLE", "INPUT_REVISION_REQUIRED", "INPUT_REVISION_UNAVAILABLE", "STORE_LIMIT")
        /** Prerequisite messages are fixed server vocabulary, never probe or exception text. */
        const val MAX_MESSAGE = 512
    }
}

/** Build qualification gates: judged without a readiness observation. */
internal val BUILD_GATES = setOf("EXPLORATION_HELPERS_UNQUALIFIED", "MODULE_COMPILATION_UNQUALIFIED", "REPAIR_VALIDATOR_UNQUALIFIED")

/**
 * Read-only `GET jobs/{id}/start-controls` projection, naming the public job version it was computed for. Its reasons
 * also depend on service-wide state (capacity, uploads, readiness), so that version is not a validator for it.
 */
internal data class WebWorkflowStartControls(val jobId: String, val jobVersion: String,
    /** False when no current readiness observation existed: runtime prerequisites are then checked at start. */
    val readinessObserved: Boolean, val options: List<WebWorkflowStartOption>) {
    init {
        require(readinessObserved || options.all { it.prerequisite == null || it.prerequisite.reasonCode in BUILD_GATES }) {
            "an unobserved read judges only build gates"
        }
    }
    fun toJson(): JsonObject = buildJsonObject {
        put("jobId", jobId); put("jobVersion", jobVersion); put("readinessObserved", readinessObserved)
        put("options", JsonArray(options.map { it.toJson() }))
    }
}
