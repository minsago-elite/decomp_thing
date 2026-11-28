package decompengine.web

import decompengine.jobs.WorkflowAcceptanceReference
import decompengine.jobs.WorkflowCandidate
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowRepairBinding
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowTerminalReason
import decompengine.project.sha256
import decompengine.repair.IndexedSource
import decompengine.repair.ModuleRevisionStatus
import decompengine.repair.RepairPublicationMode
import decompengine.repair.RepairRecordedAcceptanceFacts
import decompengine.repair.RepairRunStatus
import decompengine.repair.RepairValidationAssurance
import decompengine.repair.RepairValidationObservedOutcome
import decompengine.repair.installedRepairSourceRevisionSha256
import decompengine.repair.readBudgetedStableRegularFile
import decompengine.repair.recordedRepairAcceptanceFacts
import decompengine.repair.repairValidationReceiptPath
import java.nio.file.Path
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull

/**
 * One allowance for every capture an acceptance attestation makes: the graph and its recovery
 * binding, each installed source and its retained blob, and the validation receipt body. Defaults
 * cover the largest source tree a repair attempt may copy, twice, plus its canonical evidence.
 */
internal data class RepairAcceptanceReadLimits(
    val maximumBytes: Long = 2 * MAXIMUM_ATTESTED_SOURCE_BYTES + 3 * MAXIMUM_ATTESTED_EVIDENCE_BYTES,
    val maximumEntries: Int = 2 * MAXIMUM_ATTESTED_SOURCE_ENTRIES + 3,
) {
    init { require(maximumBytes >= 0 && maximumEntries >= 0) }
}

/** Charges each capture before its body is read, and forwards it to the caller's own reservation. */
internal class RepairAcceptanceReadBudget(
    private val limits: RepairAcceptanceReadLimits,
    private val checkpoint: () -> Unit,
    private val reserve: (Long) -> Unit,
) {
    var admittedBytes = 0L; private set
    var entries = 0; private set

    /** Pinned, nofollow descriptor read of exactly one regular file; no directory is listed or created. */
    fun read(root: Path, relative: String, maximumFileBytes: Long): ByteArray {
        checkpoint()
        require(entries < limits.maximumEntries) { "repair acceptance entry budget exhausted" }
        entries++
        return readBudgetedStableRegularFile(root, relative, maximumFileBytes, checkpoint, { size ->
            require(size <= limits.maximumBytes - admittedBytes) { "repair acceptance byte budget exhausted" }
            admittedBytes += size
            reserve(size)
        }, { _ -> }).bytes
    }
}

/**
 * Trusted, bounded and read-only attestation of one completed repair attempt (#478, #2017).
 *
 * It never opens [decompengine.repair.ModuleRevisionGraph], takes its lock or calls a recovery path:
 * the graph is decoded purely from captured bytes. Every capture shares one [RepairAcceptanceReadLimits]
 * allowance and the caller's reservation. The graph, installed sources and receipt body must each
 * hash to the [WorkflowRepairBinding] the owning dispatch persisted with completion, and each
 * source's retained blob must hold the same bytes. Only an accepted, release-mode head validated
 * under strict containment is published. Any refusal, exhausted allowance or interruption leaves
 * the attempt completed but unpublished.
 */
internal fun verifyRepairAcceptance(
    context: DurableWebWorkflowPublicationContext,
    limits: RepairAcceptanceReadLimits = RepairAcceptanceReadLimits(),
): WorkflowAcceptanceReference? {
    context.checkpoint()
    val reference = try {
        attestRepairAcceptance(context, limits)
    } catch (failure: Exception) {
        if (failure is InterruptedException) throw failure
        null
    }
    // A refused capture never hides the caller's cancellation or its exhausted startup allowance.
    context.checkpoint()
    return reference
}

private fun attestRepairAcceptance(
    context: DurableWebWorkflowPublicationContext,
    limits: RepairAcceptanceReadLimits,
): WorkflowAcceptanceReference? {
    val attempt = context.attempt
    val binding = attempt.repairBinding ?: return null
    if (attempt.workflow != WorkflowKind.REPAIR || attempt.state != WorkflowRunState.COMPLETED ||
        attempt.terminalReason != WorkflowTerminalReason.COMPLETED || !attempt.publicationPending) return null
    // The binding names this job, this run and the nonce allocated before this attempt dispatched.
    if (binding.jobId != context.job.id || binding.jobId != attempt.jobId || binding.runId != attempt.runId ||
        attempt.repairPublicationNonce == null || binding.nonce != attempt.repairPublicationNonce) return null
    val candidate = WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256)
    if (attempt.candidate != candidate) return null

    val project = context.reportsDirectory.resolve("source-tree")
    val budget = RepairAcceptanceReadBudget(limits, context.checkpoint, context.reserveCapture)
    val graphBytes = budget.read(project, ATTESTED_GRAPH, MAXIMUM_ATTESTED_EVIDENCE_BYTES)
    if (sha256(graphBytes) != binding.graphSha256) return null
    val recoveryBinding = budget.read(project, ATTESTED_RECOVERY_BINDING, MAXIMUM_ATTESTED_EVIDENCE_BYTES)
    context.checkpoint()
    val facts = recordedRepairAcceptanceFacts(graphBytes, recoveryBinding)
    if (facts.graphSha256 != binding.graphSha256 || !acceptedRelease(facts, binding)) return null

    // Installed bytes, not graph metadata: each indexed path is read and hashed at its exact size.
    val installed = facts.sources.map { source ->
        val bytes = budget.read(project, source.path, source.bytes)
        IndexedSource(source.path, bytes.size.toLong(), sha256(bytes))
    }
    if (installed != facts.sources || installedRepairSourceRevisionSha256(installed) != binding.sourceSha256) return null
    // The graph's retained copy of each accepted source, which rollback and history rely on.
    val sources = facts.sources.associateBy { it.path }
    for (blob in facts.sourceBlobs.distinctBy { it.blobSha256 }) {
        val bytes = budget.read(project, blob.relativePath, blob.bytes)
        val source = sources.getValue(blob.path)
        if (bytes.size.toLong() != source.bytes || sha256(bytes) != blob.blobSha256 || blob.blobSha256 != source.sha256) return null
    }

    val primary = requireNotNull(facts.observation).primary
    val receipt = budget.read(project, primary.path, primary.bytes)
    if (receipt.size.toLong() != primary.bytes || sha256(receipt) != binding.receiptSha256) return null
    if (!releaseReceiptMatches(receipt, binding, facts)) return null
    context.checkpoint()
    return WorkflowAcceptanceReference(attempt.jobId, attempt.runId, candidate.revisionId, binding.sourceSha256,
        binding.graphNodeId, "repair-graph", binding.graphSha256)
}

/** Only an accepted release-mode node of this run, validated under strict containment, is eligible. */
private fun acceptedRelease(facts: RepairRecordedAcceptanceFacts, binding: WorkflowRepairBinding): Boolean {
    val run = facts.run
    val head = facts.head
    val proof = facts.acceptedProof
    val observation = facts.observation ?: return false
    val invocation = observation.invocation
    // A ROOT baseline is a snapshot, not a repair (contracts/web/v1/fixtures/invalid-root-accepted.json).
    if (head.status != ModuleRevisionStatus.ACCEPTED) return false
    // Test-only nodes are never release acceptance (contracts/web/v1/fixtures/invalid-test-only-accepted.json).
    val metadata = head.repairMetadata ?: return false
    if (metadata.publicationMode != RepairPublicationMode.ACP_RELEASE || metadata.runId != run.id) return false
    if (proof.assurance != RepairValidationAssurance.STRICT_CONTAINED || !proof.cleanupVerified ||
        observation.proof != proof || observation.proof.assurance != RepairValidationAssurance.STRICT_CONTAINED ||
        observation.outcome != RepairValidationObservedOutcome.BEHAVIOR_CHECKED || observation.diff != null) return false
    return run.status == RepairRunStatus.FULLY_ACCEPTED && run.id == binding.graphRunId && head.id == binding.graphNodeId &&
        head.sourceRevisionSha256 == binding.sourceSha256 && facts.sourceRevisionSha256 == binding.sourceSha256 &&
        facts.profileSha256 == binding.profileSha256 && facts.indexSha256 == binding.indexSha256 &&
        run.regressionCorpusSha256 == binding.corpusSha256 &&
        invocation.id == binding.invocationId && invocation.runId == binding.graphRunId &&
        invocation.candidateRevisionId == binding.graphNodeId && invocation.sourceRevisionSha256 == binding.sourceSha256 &&
        invocation.profileSha256 == binding.profileSha256 && invocation.indexSha256 == binding.indexSha256 &&
        invocation.regressionCorpusSha256 == binding.corpusSha256 &&
        proof.sourceRevisionSha256 == binding.sourceSha256 && proof.profileSha256 == binding.profileSha256 &&
        proof.indexSha256 == binding.indexSha256 && proof.regressionCorpusSha256 == binding.corpusSha256 &&
        proof.evidenceSha256 == binding.receiptSha256 && observation.primary.sha256 == binding.receiptSha256 &&
        observation.primary.path == repairValidationReceiptPath(binding.invocationId, binding.receiptSha256)
}

/**
 * The provider receipt body itself: a strict-contained, cleanup-verified behavior check whose every
 * case matched. Its retained name carries the invocation; its body names the graph's profile and
 * the candidate source, profile, index and corpus, and its inputs must recompute that corpus.
 */
private fun releaseReceiptMatches(bytes: ByteArray, binding: WorkflowRepairBinding, facts: RepairRecordedAcceptanceFacts): Boolean {
    val root = parseNormalValidationJson(bytes)
    if (root.keys != ATTESTED_RECEIPT_FIELDS) return false
    fun text(name: String) = (root.getValue(name) as? JsonPrimitive)?.takeIf { it.isString }?.content
    fun scalar(name: String) = (root.getValue(name) as? JsonPrimitive)?.takeUnless { it.isString }
    fun executable(name: String) = ((root.getValue(name) as? JsonObject)?.get("sha256") as? JsonPrimitive)
        ?.takeIf { it.isString }?.content
    val proof = facts.acceptedProof
    val inputs = root.getValue("inputs") as? JsonArray ?: return false
    return scalar("schemaVersion")?.intOrNull == 2 && text("provider") == ATTESTED_PROVIDER &&
        text("profileId") == facts.profileId &&
        text("assurance") == "strict-contained" && scalar("cleanupVerified")?.booleanOrNull == true &&
        text("outcome") == "behavior-checked" && scalar("matches")?.booleanOrNull == true &&
        text("sourceRevisionSha256") == binding.sourceSha256 && text("profileSha256") == binding.profileSha256 &&
        text("indexSha256") == binding.indexSha256 && text("regressionCorpusSha256") == binding.corpusSha256 &&
        text("runtimeSha256") == proof.runtimeSha256 &&
        root.getValue("originalExecutable") !is JsonNull && executable("originalExecutable") == proof.originalBinarySha256 &&
        root.getValue("rebuiltExecutable") !is JsonNull && executable("rebuiltExecutable") == proof.rebuiltBinarySha256 &&
        inputs.isNotEmpty() && scalar("caseCount")?.intOrNull == inputs.size &&
        recordedNormalValidationCorpusSha256(inputs) == binding.corpusSha256
}

private const val ATTESTED_GRAPH = "reports/repair-revisions/graph.json"
private const val ATTESTED_RECOVERY_BINDING = "reports/repair-revisions/recovery-binding.json"
private const val ATTESTED_PROVIDER = "generated-c-linux-bubblewrap-cgroup-v1"
/** Matches the graph reader's canonical capture ceiling and the retained receipt bound. */
private const val MAXIMUM_ATTESTED_EVIDENCE_BYTES = 64L * 1024 * 1024
/** The bounds [copyWebSourceTree] applies to the tree a repair attempt starts from. */
private const val MAXIMUM_ATTESTED_SOURCE_BYTES = 4L * 1024 * 1024 * 1024
private const val MAXIMUM_ATTESTED_SOURCE_ENTRIES = 200_000
private val ATTESTED_RECEIPT_FIELDS = setOf("schemaVersion", "provider", "profileId", "profileSha256", "indexSha256",
    "sourceRevisionSha256", "regressionCorpusSha256", "runtimeSha256", "runtimeConfiguration", "behaviorBudgetEvidence",
    "sourceSnapshot", "buildOutputLink", "originalExecutable", "rebuiltExecutable", "inputs", "scopes", "outcome",
    "caseCount", "matches", "cleanupVerified", "assurance")
