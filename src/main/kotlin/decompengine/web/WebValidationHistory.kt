package decompengine.web

import decompengine.jobs.WorkflowJobInspection
import decompengine.jobs.WorkflowJobSnapshot
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowRepairBinding
import decompengine.jobs.WorkflowRunState
import decompengine.project.sha256
import decompengine.repair.*
import kotlinx.serialization.json.*

/** Metadata discovery never reads a receipt, invocation, output or source body. */
internal data class WebValidationHistoryCapture(val recorded: RepairHistoryReadResult, val page: RepairRecordedHistoryPage?,
    val ownGraphRunId: String? = null, val inputSnapshot: RepairHistorySnapshot? = null)

internal data class WebValidationOriginInputs(
    val repairBinding: WorkflowRepairBinding? = null,
    val inputHistory: (() -> RepairHistoryReadResult)? = null,
)

internal fun parseWebValidationHistoryQuery(raw: String?): RepairRecordedHistorySelection = try {
    if (raw == null) RepairRecordedHistorySelection() else {
        require(raw.isNotEmpty() && raw.length <= 256)
        val names = raw.split('&').map { it.substringBefore('=') }
        require(names.all { it in setOf("historyGraph", "historyPage") })
        parseRecordedRepairHistoryQuery(raw).selection
    }
} catch (_: IllegalArgumentException) {
    throw WebAccessDenied(400, "VALIDATION_FAILED", "Select a canonical recorded history page and snapshot.")
}

/** Recover the same admission choice from the ordered prefix, never a later accepted revision.
 * Acceptance can only be recorded for the latest completed attempt, so prior acceptance facts
 * cannot have been added after the selected attempt was created. */
internal fun validationInputRunId(snapshot: WorkflowJobSnapshot, runId: String): String? {
    val selected = snapshot.attempts.singleOrNull { it.runId == runId } ?: return null
    if (selected.workflow != WorkflowKind.REPAIR) return null
    val revision = selected.inputRevisionId ?: return null
    val prior = snapshot.attempts.takeWhile { it.runId != runId }
    return prior.mapNotNull { it.acceptedRevision }.lastOrNull()?.takeIf { it.revisionId == revision }?.runId
        ?: prior.lastOrNull { it.state == WorkflowRunState.COMPLETED && it.candidate?.revisionId == revision }?.runId
}

/** Only the selected attempt and the input resolved from its immutable admission prefix
 * participate in this read. An unrelated attempt or job update cannot retarget that input. */
internal data class WebValidationHistoryVersions(val selectedVersion: String, val inputRunId: String?, val inputVersion: String?)

internal fun validationHistoryVersions(snapshot: WorkflowJobSnapshot, runId: String): WebValidationHistoryVersions {
    val selected = snapshot.attempts.singleOrNull { it.runId == runId }
        ?: throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
    val input = validationInputRunId(snapshot, runId)?.let { source -> snapshot.attempts.single { it.runId == source } }
    return WebValidationHistoryVersions(selected.version, input?.runId, input?.version)
}

internal fun WebJobService.readValidationHistory(jobId: String, runId: String,
    selection: RepairRecordedHistorySelection): WebValidationHistoryCapture {
    fun snapshot(): WorkflowJobSnapshot = when (val inspected = inspectDurableJob(jobId)) {
        is WorkflowJobInspection.Available -> inspected.snapshot
        is WorkflowJobInspection.Unavailable -> throw WebJobServiceException(inspected.diagnostic.code, inspected.diagnostic.message)
    }
    return captureValidationHistory(selection, version = { validationHistoryVersions(snapshot(), runId) },
        history = { readRecordedRepairHistory(jobId, runId) }, originInputs = {
            val job = snapshot()
            val attempt = job.attempts.singleOrNull { it.runId == runId }
                ?: throw WebJobServiceException("RUN_NOT_FOUND", "The requested attempt does not belong to this job.")
            val inputRun = validationInputRunId(job, runId)
            WebValidationOriginInputs(attempt.repairBinding,
                inputRun?.let { source -> { readRecordedRepairHistory(jobId, source) } })
        })
}

internal fun <V> captureValidationHistory(selection: RepairRecordedHistorySelection, version: () -> V,
    history: () -> RepairHistoryReadResult, originInputs: () -> WebValidationOriginInputs = { WebValidationOriginInputs() }): WebValidationHistoryCapture {
    val before = version()
    val origins = originInputs()
    val recorded = history()
    val page = try { recordedRepairHistoryPage(recorded, selection, 20) }
    catch (failure: RepairRecordedSelectionFailure) {
        throw WebAccessDenied(if (failure.problem == RepairRecordedSelectionProblem.OUT_OF_RANGE) 400 else 409,
            "REPORT_CHANGED", "Recorded history is unavailable or changed. Read its latest metadata.")
    }
    val input = if (page != null) origins.inputHistory?.invoke() else null
    fun unchanged(first: RepairHistoryReadResult?, second: RepairHistoryReadResult?) =
        first?.status == second?.status && first?.snapshot?.graphSha256 == second?.snapshot?.graphSha256
    val inputUnchanged = input == null || unchanged(input, origins.inputHistory?.invoke())
    val selectedUnchanged = unchanged(recorded, history()) // Bracket the input reads within the selected graph capture.
    if (version() != before || !selectedUnchanged || !inputUnchanged)
        throw WebAccessDenied(409, "REPORT_CHANGED", "Recorded history or the selected attempt changed during this read.")
    val ownRunId = origins.repairBinding?.takeIf { it.graphSha256 == recorded.snapshot?.graphSha256 }?.graphRunId
    return WebValidationHistoryCapture(recorded, page, ownRunId, input?.snapshot)
}

internal fun webValidationHistory(jobId: String, runId: String, value: WebValidationHistoryCapture): JsonObject {
    val snapshot = value.recorded.snapshot
    val page = value.page
    require(value.recorded.status != RepairHistoryReadStatus.RECORDED || snapshot != null)
    require((page == null) == (value.recorded.status != RepairHistoryReadStatus.RECORDED || snapshot == null))
    if (page != null) require(page.snapshot === snapshot)
    // Artifact reference tokens are salted by the captured graph corpus, which can change when
    // the input is copied. Compare recorded invocation/proof and payload commitments, not tokens.
    fun sameObservation(current: RepairRecordedValidationObservation?, prior: RepairRecordedValidationObservation?): Boolean {
        if (current == null || prior == null) return current == null && prior == null
        return current.invocationSha256 == prior.invocationSha256 && current.candidate == prior.candidate &&
            current.proof == prior.proof && current.outcome == prior.outcome &&
            current.primary.sha256 == prior.primary.sha256 && current.primary.bytes == prior.primary.bytes &&
            current.diff?.sha256 == prior.diff?.sha256 && current.diff?.bytes == prior.diff?.bytes
    }
    fun sameFailure(current: RepairRecordedValidationDiagnostic?, prior: RepairRecordedValidationDiagnostic?): Boolean =
        current != null && prior != null && current.copy(receipt = prior.receipt, diagnostic = prior.diagnostic,
            context = prior.context) == prior

    fun origin(kind: String, identity: RepairRecordedIdentity, binding: RepairRecordedValidationObservation?,
        failure: RepairRecordedValidationDiagnostic?, run: RepairRecordedRun?): String {
        if (run == null || run.identity.rawIdentityWithheld || identity.rawIdentityWithheld) return "unknown"
        val input = value.inputSnapshot
        val priorRun = input?.runs?.singleOrNull { it.identity == run.identity }
        if (priorRun != null) {
            // A reused ID alone is not proof that a particular validator result was copied.
            if (priorRun.baseline != run.baseline || run.identity.value == value.ownGraphRunId) return "unknown"
            val inherited = when (kind) {
                "attempt" -> (input.attempts.asSequence() + listOfNotNull(input.pending).asSequence())
                    .singleOrNull { it.identity == identity && it.run == priorRun.identity }
                    ?.let { sameObservation(binding, it.validationObservation) } == true
                "run-baseline" -> sameObservation(binding, priorRun.baselineValidationObservation)
                "run-failure" -> sameFailure(failure, priorRun.validationDiagnostic)
                else -> false
            }
            return if (inherited) "inherited" else "unknown"
        }
        return if (run.identity.value == value.ownGraphRunId) "this-attempt" else "unknown"
    }
    fun owner(kind: String, identity: RepairRecordedIdentity, binding: RepairRecordedValidationObservation?,
        failure: RepairRecordedValidationDiagnostic? = null, run: RepairRecordedRun? = null): JsonObject = buildJsonObject {
        require(binding == null || failure == null)
        val candidate = binding?.candidate ?: failure?.candidate
        val present = binding != null || failure != null
        val withheld = identity.rawIdentityWithheld || candidate?.rawIdentityWithheld == true
        put("ownerKind", kind)
        put("ownerId", if (identity.rawIdentityWithheld) "withheld_" + sha256(identity.value.toByteArray(Charsets.UTF_8)).take(32) else identity.value)
        put("identityWithheld", withheld); put("hasReceipt", present); put("canInspect", present && !withheld)
        put("candidateId", candidate?.takeUnless { withheld }?.let { JsonPrimitive(it.value) } ?: JsonNull)
        put("sourceSha256", (binding?.proof?.sourceRevisionSha256 ?: failure?.sourceRevisionSha256)?.takeUnless { withheld }?.let(::JsonPrimitive) ?: JsonNull)
        put("corpusSha256", (binding?.proof?.regressionCorpusSha256 ?: failure?.regressionCorpusSha256)?.takeUnless { withheld }?.let(::JsonPrimitive) ?: JsonNull)
        put("normalOutcome", binding?.outcome?.name?.lowercase()?.replace('_', '-')?.let(::JsonPrimitive) ?: JsonNull)
        put("failureKind", failure?.failureKind?.name?.lowercase()?.replace('_', '-')?.let(::JsonPrimitive) ?: JsonNull)
        put("origin", origin(kind, identity, binding, failure, run))
    }
    val items = buildList {
        // Attempt and run windows are independent: resolve the owning run over the full captured graph.
        page?.attempts?.forEach { attempt -> add(owner("attempt", attempt.identity, attempt.validationObservation,
            run = snapshot?.runs?.singleOrNull { it.identity == attempt.run })) }
        page?.runs?.forEach { add(owner("run-baseline", it.identity, it.baselineValidationObservation, run = it)) }
        page?.runs?.forEach { run -> run.validationDiagnostic?.let { add(owner("run-failure", run.identity, null, it, run)) } }
    }
    require(items.size <= 61 && items.map { it.getValue("ownerKind") to it.getValue("ownerId") }.distinct().size == items.size)
    return buildJsonObject {
        put("binding", buildJsonObject { put("jobId", jobId); put("runId", runId); put("revisionId", JsonNull) })
        put("authority", "recorded-metadata")
        put("state", when (value.recorded.status) {
            RepairHistoryReadStatus.RECORDED -> "recorded"
            RepairHistoryReadStatus.NOT_RECORDED -> "not-recorded"
            RepairHistoryReadStatus.UNAVAILABLE -> "unavailable"
        })
        put("graphSha256", snapshot?.graphSha256?.let(::JsonPrimitive) ?: JsonNull)
        put("corpusSha256", snapshot?.corpusSha256?.let(::JsonPrimitive) ?: JsonNull)
        put("page", page?.selection?.pageNumber?.let(::JsonPrimitive) ?: JsonNull); put("pageSize", 20)
        put("totalPages", page?.totalPages?.let(::JsonPrimitive) ?: JsonNull)
        put("previousPage", page?.selection?.pageNumber?.takeIf { it > 1 }?.let { JsonPrimitive(it - 1) } ?: JsonNull)
        put("nextPage", page?.takeIf { it.selection.pageNumber < it.totalPages }?.let { JsonPrimitive(it.selection.pageNumber + 1) } ?: JsonNull)
        put("items", JsonArray(items))
        put("limitations", JsonArray(listOf(
            JsonPrimitive("Recorded operation metadata only. Inspecting a selected receipt checks available case evidence; it does not run validation or accept a repair."),
            JsonPrimitive("Origin can be established for a fully accepted repair with a recorded link, or for results copied unchanged from the input revision. Not established may appear for compile-only, failed, cancelled, running, exhausted or no-change attempts. It does not mean the result came from elsewhere. Origin does not affect the recorded result or repair acceptance."))))
    }
}
