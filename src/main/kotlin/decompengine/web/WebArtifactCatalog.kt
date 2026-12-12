package decompengine.web

import decompengine.repair.StableFileChangedException
import decompengine.jobs.WorkflowAcceptanceReference
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowCandidate
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowRepairBinding
import decompengine.repair.StableFileDigest
import decompengine.repair.repairValidationReceiptPath
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.*

/**
 * Attempt artifact families. No request supplies a path; each family names exactly one retained file per attempt.
 * [path] is that file for fixed families; it is null for the validation receipt, whose file is derived on the
 * server from the attempt's own durable repair binding (see [webArtifactPath]).
 */
internal enum class WebArtifactFamily(
    val code: String, val wire: String, val path: String?, val displayName: String,
    val mediaType: String, val role: String, val revisionBound: Boolean,
    /** Server-produced reports are served only through [WebReportProjection]; other families are verbatim job content. */
    val redactedContent: Boolean = false,
) {
    EXPLORATION("exploration", "exploration-report", "exploration.json", "exploration.json", "application/json", "raw-evidence", false, true),
    PROGRESS("progress", "progress-journal", decompengine.jobs.AgentProgressJournal.FILE_NAME,
        decompengine.jobs.AgentProgressJournal.FILE_NAME, "application/json", "raw-evidence", false, true),
    MANIFEST("manifest", "source-manifest", "source-tree/source_tree_manifest.json", "source_tree_manifest.json", "application/json", "source", true),
    CONTRACT("contract", "build-contract", "source-tree/reports/build_contract.json", "build_contract.json", "application/json", "source", true),
    ARCHIVE("archive", "source-archive", "source-tree.zip", "source-tree.zip", "application/zip", "archive", true),
    /** The primary validation receipt named by a repair attempt's binding. Its body records host paths, so it is redacted. */
    RECEIPT("receipt", "validation-receipt", null, "validation_receipt.json", "application/json", "raw-evidence", true, true);

    companion object {
        fun forCode(code: String): WebArtifactFamily? = entries.singleOrNull { it.code == code }
    }
}

/** Store access used by the catalog and content reader; implementations authorize the job/attempt first. */
internal interface WebArtifactStore {
    fun attempts(jobId: String): List<WorkflowAttempt>
    fun present(jobId: String, runId: String, path: String): Boolean
    fun stream(jobId: String, runId: String, path: String, declaredSize: (Long) -> Unit,
        consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit): StableFileDigest
    /** Manifest and build-contract digests that were cross-checked against the persisted candidate, or null. */
    fun revisionCommitments(jobId: String, runId: String, revisionId: String, budget: WebArtifactReadBudget): Pair<String, String?>?
}

/** Shared conservative byte reservations include failed reads and optional inventory captures. */
internal class WebArtifactReadBudget(private val maximumBytes: Long, val cancellationCheck: () -> Unit) {
    var reservedBytes = 0L
        private set

    fun reserve(size: Long) {
        cancellationCheck()
        require(size >= 0)
        if (size > maximumBytes - reservedBytes) throw WebArtifactBudgetExceeded()
        reservedBytes += size
    }
}

internal class WebArtifactBudgetExceeded : RuntimeException("artifact request byte budget exhausted")
internal class WebArtifactTooLarge : RuntimeException("artifact exceeds the catalog byte ceiling")

/** One resolved artifact identity: the attempt, its family, the server-derived file and the digest bound into the opaque ID. */
internal data class WebArtifactSelection(val jobId: String, val attempt: WorkflowAttempt, val family: WebArtifactFamily, val sha256: String) {
    val artifactId: String get() = webArtifactId(jobId, attempt.runId, family, sha256)
    val revisionId: String? get() = if (family.revisionBound) attempt.candidate?.revisionId else null
    /** Never from the request: a fixed family path, or the receipt named by this attempt's repair binding. */
    val path: String get() = checkNotNull(webArtifactPath(jobId, attempt, family)) { "artifact family is unavailable for this attempt" }
}

/**
 * The receipt binding of a completed repair attempt, or null. It must name this job and attempt, and the attempt's
 * candidate must be the binding's source revision, so the descriptor's revision is the one the receipt validated.
 */
internal fun webReceiptBinding(jobId: String, attempt: WorkflowAttempt): WorkflowRepairBinding? {
    val binding = attempt.repairBinding ?: return null
    if (attempt.workflow != WorkflowKind.REPAIR || binding.jobId != jobId || attempt.jobId != jobId || binding.runId != attempt.runId) return null
    if (attempt.candidate != WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256)) return null
    return binding
}

/** Attempt-relative file of [family], derived only from durable server state; null when the attempt has none. */
internal fun webArtifactPath(jobId: String, attempt: WorkflowAttempt, family: WebArtifactFamily): String? = when (family) {
    WebArtifactFamily.RECEIPT -> webReceiptBinding(jobId, attempt)?.let {
        // The repair project is the attempt's private `source-tree` copy; the receipt name is content-addressed.
        "source-tree/" + repairValidationReceiptPath(it.invocationId, it.receiptSha256)
    }
    else -> checkNotNull(family.path)
}

/** The digest the file must have, when durable state commits to one before any read; null for observed-only families. */
private fun webCommittedSha256(jobId: String, attempt: WorkflowAttempt, family: WebArtifactFamily): String? =
    if (family == WebArtifactFamily.RECEIPT) webReceiptBinding(jobId, attempt)?.receiptSha256 else null

/** Public catalog identity of the validation receipt a repair binding commits to. */
internal fun webValidationReceiptArtifactId(binding: WorkflowRepairBinding): String =
    webArtifactId(binding.jobId, binding.runId, WebArtifactFamily.RECEIPT, binding.receiptSha256)

/**
 * Acceptance reference whose artifact is the binding's validation receipt, resolvable through
 * `GET J/artifacts/{artifactId}` for the same job, attempt and revision. It records identity only:
 * the caller must already have verified the attempt's sources and receipt (#478).
 */
internal fun webRepairAcceptanceReference(binding: WorkflowRepairBinding): WorkflowAcceptanceReference =
    WorkflowAcceptanceReference(binding.jobId, binding.runId, webSourceRevisionId(binding.sourceSha256), binding.sourceSha256,
        binding.graphNodeId, webValidationReceiptArtifactId(binding), binding.receiptSha256)

internal fun webArtifactBinding(jobId: String, runId: String): String =
    WebExplorationArtifact.sha256("$jobId\u0000$runId".toByteArray()).take(32)

internal fun webArtifactId(jobId: String, runId: String, family: WebArtifactFamily, sha256: String): String =
    "${family.code}_${webArtifactBinding(jobId, runId)}_$sha256"

private val ARTIFACT_ID = Regex("([a-z]{1,16})_([a-f0-9]{32})_([a-f0-9]{64})")

internal fun webArtifactUnavailable(): Nothing = throw WebAccessDenied(404, "NOT_FOUND", "The requested artifact is unavailable for this job.")

internal fun webArtifactChanged(): Nothing = throw WebAccessDenied(409, "ARTIFACT_CHANGED",
    "These artifact bytes differ from the listed artifact. Refresh the artifact catalog before downloading.")

/** Resolve an opaque ID against the job's current attempts; it never names a path or another job. */
internal fun resolveWebArtifact(store: WebArtifactStore, jobId: String, artifactId: String): WebArtifactSelection {
    val match = ARTIFACT_ID.matchEntire(artifactId) ?: webArtifactUnavailable()
    val family = WebArtifactFamily.forCode(match.groupValues[1]) ?: webArtifactUnavailable()
    val attempt = store.attempts(jobId).singleOrNull { webArtifactBinding(jobId, it.runId) == match.groupValues[2] } ?: webArtifactUnavailable()
    if (webArtifactPath(jobId, attempt, family) == null) webArtifactUnavailable()
    // A committed family has exactly one identity per attempt; any other digest was never issued for it.
    webCommittedSha256(jobId, attempt, family)?.let { if (it != match.groupValues[3]) webArtifactUnavailable() }
    return WebArtifactSelection(jobId, attempt, family, match.groupValues[3])
}

/** Bounded, paged catalog of the fixed families retained for a job, optionally filtered by attempt and revision. */
internal class WebArtifactCatalog(
    private val store: WebArtifactStore,
    private val maximumArtifactBytes: Long = MAXIMUM_ARTIFACT_BYTES,
    private val maximumPageHashBytes: Long = MAXIMUM_PAGE_HASH_BYTES,
) {
    private val secret = ByteArray(32).also(SecureRandom()::nextBytes)

    private data class Filter(val runId: String?, val revisionId: String?, val limit: Int, val cursor: String?, val includeReceipts: Boolean)

    private fun parse(rawQuery: String?): Filter {
        fun invalid(): Nothing = throw WebAccessDenied(422, "VALIDATION_FAILED",
            "Artifact catalogs accept an optional runId, a revisionId only together with runId, limit from 1 to 200, a cursor and include=validation-receipt.")
        val receiptQueryKey = RECEIPT_QUERY.substringBefore('=')
        val fields = linkedMapOf<String, String>()
        if (!rawQuery.isNullOrEmpty()) {
            if (rawQuery.length > 1024) invalid()
            for (part in rawQuery.split('&')) {
                val split = part.indexOf('=')
                if (split < 1) invalid()
                val key = part.substring(0, split)
                if (key !in setOf("runId", "revisionId", "limit", "cursor", receiptQueryKey) || key in fields) invalid()
                val value = part.substring(split + 1)
                if (!value.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) invalid()
                fields[key] = value
            }
        }
        if (fields.containsKey("revisionId") && !fields.containsKey("runId")) invalid()
        val limit = fields["limit"]?.let { if (!it.matches(Regex("[1-9][0-9]{0,2}"))) invalid(); it.toInt() } ?: 50
        if (limit !in 1..200) invalid()
        val include = fields[receiptQueryKey]
        if (include != null && include != RECEIPT_QUERY.substringAfter('=')) invalid()
        return Filter(fields["runId"], fields["revisionId"], limit, fields["cursor"], include != null)
    }

    fun page(owner: String, jobId: String, rawQuery: String?, basePath: String, cancellationCheck: () -> Unit = {}): JsonObject {
        val filter = parse(rawQuery)
        val attempts = store.attempts(jobId).sortedWith(compareBy<WorkflowAttempt> { it.createdAt }.thenBy { it.runId })
        val selected = if (filter.runId == null) attempts else listOf(attempts.singleOrNull { it.runId == filter.runId }
            ?: throw WebAccessDenied(404, "RUN_NOT_FOUND", "The requested attempt is unavailable."))
        if (filter.revisionId != null && selected.single().candidate?.revisionId != filter.revisionId) {
            throw WebAccessDenied(404, "REVISION_NOT_FOUND", "The requested revision is not registered for this attempt.")
        }
        val receiptEligible = filter.includeReceipts && selected.any { webReceiptBinding(jobId, it) != null }
        val families = WebArtifactFamily.entries.filter {
            (filter.revisionId == null || it.revisionBound) && (it != WebArtifactFamily.RECEIPT || receiptEligible)
        }
        val candidates = selected.flatMap { attempt -> families.map { attempt to it } }
        // Changes to the attempt set or a candidate revision expire continuations explicitly.
        val catalogVersion = if (receiptEligible) "artifact-catalog-v1+validation-receipt" else "artifact-catalog-v1"
        val version = WebExplorationArtifact.sha256((catalogVersion + "\u0000" + selected.joinToString("\u0000") {
            "${it.runId}\u0001${it.candidate?.revisionId.orEmpty()}" }).toByteArray())
        val offset = filter.cursor?.let { cursor ->
            val parts = cursor.split('_')
            if (parts.size != 3 || !parts[0].matches(Regex("[a-f0-9]{64}")) || !parts[1].matches(Regex("[1-9][0-9]{0,5}")) ||
                !parts[2].matches(Regex("[a-f0-9]{32}")) ||
                !MessageDigest.isEqual(signature(owner, jobId, filter.includeReceipts, filter.runId.orEmpty(), filter.revisionId.orEmpty(), filter.limit, parts[0], parts[1]).toByteArray(),
                    parts[2].toByteArray())) invalidCursor()
            if (parts[0] != version) throw WebAccessDenied(410, "CURSOR_EXPIRED", "The attempt set changed. Refresh the artifact catalog.")
            parts[1].toInt().also { if (it >= candidates.size) invalidCursor() }
        } ?: 0
        val items = ArrayList<JsonObject>(filter.limit)
        val commitments = HashMap<String, Pair<String, String?>?>()
        val budget = WebArtifactReadBudget(maximumPageHashBytes, cancellationCheck)
        var position = offset; var unavailable = 0
        // Each page inspects at most 200 candidates, so unavailable counts and work stay bounded too.
        while (position < candidates.size && items.size < filter.limit && position - offset < MAXIMUM_PAGE_CANDIDATES) {
            cancellationCheck()
            val (attempt, family) = candidates[position]
            val path = webArtifactPath(jobId, attempt, family)
            if (path == null || (family != WebArtifactFamily.RECEIPT && !store.present(jobId, attempt.runId, path))) {
                position++
                continue
            }
            var size = -1L
            val commitment = webCommittedSha256(jobId, attempt, family)
            val read = try {
                store.readForProjection(jobId, attempt.runId, path, commitment, { declared ->
                    // An entry larger than a whole page is explicitly unavailable, not an endless continuation.
                    if (declared > minOf(maximumArtifactBytes, maximumPageHashBytes)) throw WebArtifactTooLarge()
                    budget.reserve(declared)
                    size = declared
                }, { _, _ -> }, cancellationCheck)
            } catch (_: WebArtifactBudgetExceeded) { break }
            catch (failure: Exception) {
                if (failure is WebAccessDenied || failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
                // The complete declared size remains reserved even when the read fails late.
                if (family != WebArtifactFamily.RECEIPT || failure !is decompengine.repair.StableHashTargetAbsentException) unavailable++
                position++
                continue
            }
            val digest = read.digest
            check(digest.size == size)
            position++
            // Bytes that differ from the attempt's own commitment are never listed under another identity.
            if (commitment != null && commitment != digest.sha256) { unavailable++; continue }
            val selection = WebArtifactSelection(jobId, attempt, family, digest.sha256)
            val verified = selection.revisionId?.takeIf { family == WebArtifactFamily.MANIFEST || family == WebArtifactFamily.CONTRACT }?.let { revision ->
                // containsKey deliberately caches null: an unavailable capture must not be retried for the next family.
                if (!commitments.containsKey(attempt.runId)) {
                    commitments[attempt.runId] = store.revisionCommitments(jobId, attempt.runId, revision, budget)
                }
                val recorded = commitments[attempt.runId]
                when (family) {
                    WebArtifactFamily.MANIFEST -> recorded?.first == digest.sha256
                    WebArtifactFamily.CONTRACT -> recorded?.second == digest.sha256
                    else -> false
                }
            } ?: false
            items += webArtifactDescriptor(selection, digest.size, verified, basePath, read.receiptSummary)
        }
        val next = if (position < candidates.size) "${version}_${position}_" +
            signature(owner, jobId, filter.includeReceipts, filter.runId.orEmpty(), filter.revisionId.orEmpty(), filter.limit, version, position) else null
        return buildJsonObject {
            put("binding", buildJsonObject {
                put("jobId", jobId); put("runId", filter.runId?.let(::JsonPrimitive) ?: JsonNull)
                put("revisionId", filter.revisionId?.let(::JsonPrimitive) ?: JsonNull)
            })
            put("catalogedFamilies", JsonArray(families.map { JsonPrimitive(it.wire) }))
            put("unavailableFiles", unavailable)
            put("items", JsonArray(items))
            put("page", buildJsonObject {
                put("limit", filter.limit); put("snapshotVersion", version)
                put("nextCursor", next?.let(::JsonPrimitive) ?: JsonNull)
            })
        }
    }

    /** Detail re-hashes current bytes; the ID's digest must still describe them. */
    fun detail(jobId: String, artifactId: String, basePath: String, cancellationCheck: () -> Unit = {}): JsonObject {
        val selection = resolveWebArtifact(store, jobId, artifactId)
        // A bound receipt has a known digest. Let the pinned open distinguish loss from replacement.
        if (selection.family != WebArtifactFamily.RECEIPT &&
            !store.present(jobId, selection.attempt.runId, selection.path)) webArtifactUnavailable()
        val budget = WebArtifactReadBudget(maximumArtifactBytes, cancellationCheck)
        val read = try {
            store.readForProjection(jobId, selection.attempt.runId, selection.path,
                webCommittedSha256(jobId, selection.attempt, selection.family),
                { if (it > maximumArtifactBytes) throw WebArtifactTooLarge(); budget.reserve(it) }, { _, _ -> }, cancellationCheck)
        } catch (failure: Exception) {
            if (failure is WebAccessDenied || failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
            if (selection.family == WebArtifactFamily.RECEIPT) {
                if (failure is decompengine.repair.StableHashTargetAbsentException) webArtifactUnavailable()
                if (failure is StableFileChangedException) webArtifactChanged()
            }
            throw WebAccessDenied(503, "ARTIFACT_UNAVAILABLE", "The artifact could not be read within its limits.")
        }
        val digest = read.digest
        if (digest.sha256 != selection.sha256) webArtifactChanged()
        val verified = selection.revisionId?.takeIf {
            selection.family == WebArtifactFamily.MANIFEST || selection.family == WebArtifactFamily.CONTRACT
        }?.let { revision ->
            val recorded = store.revisionCommitments(jobId, selection.attempt.runId, revision, budget)
            (selection.family == WebArtifactFamily.MANIFEST && recorded?.first == digest.sha256) ||
                (selection.family == WebArtifactFamily.CONTRACT && recorded?.second == digest.sha256)
        } ?: false
        return webArtifactDescriptor(selection, digest.size, verified, basePath, read.receiptSummary)
    }

    private fun signature(vararg fields: Any): String {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }
        val bytes = mac.doFinal(fields.joinToString("\u0000").toByteArray(Charsets.UTF_8))
        return buildString(32) {
            val hex = "0123456789abcdef"
            for (index in 0 until 16) { val n = bytes[index].toInt() and 255; append(hex[n ushr 4]); append(hex[n and 15]) }
        }
    }

    private fun invalidCursor(): Nothing = throw WebAccessDenied(400, "INVALID_CURSOR",
        "Use an artifact catalog cursor from this session, job, filter and page size, or refresh its first page.")

    companion object {
        private const val RECEIPT_QUERY = "include=validation-receipt"
        const val MAXIMUM_ARTIFACT_BYTES = 4L * 1024 * 1024 * 1024
        const val MAXIMUM_PAGE_HASH_BYTES = 512L * 1024 * 1024
        const val MAXIMUM_PAGE_CANDIDATES = 200
    }
}

internal fun webArtifactDescriptor(selection: WebArtifactSelection, size: Long, revisionVerified: Boolean, basePath: String,
    receiptSummary: ByteArray?): JsonObject = buildJsonObject {
    val family = selection.family
    put("artifactId", selection.artifactId)
    put("binding", buildJsonObject {
        put("jobId", selection.jobId); put("runId", selection.attempt.runId)
        put("revisionId", selection.revisionId?.let(::JsonPrimitive) ?: JsonNull)
    })
    put("displayName", family.displayName); put("mediaType", family.mediaType)
    put("sizeBytes", size.toString()); put("sha256", selection.sha256)
    put("contentHref", "${basePath}api/v1/jobs/${selection.jobId}/artifacts/${selection.artifactId}/content")
    put("role", family.role); put("derivedFromArtifactId", JsonNull)
    put("family", family.wire)
    // Only the validation receipt has an independently persisted digest: resolution and listing require the current
    // bytes to equal the attempt's recorded repair-binding commitment. That says nothing about the receipt's contents.
    // Other digests are observed. The inventory check only says the recorded source inputs reproduce the candidate's
    // source commitment; it never covers other bytes.
    put("verification", when {
        family == WebArtifactFamily.RECEIPT -> "attempt-commitment-checked"
        revisionVerified -> "source-inventory-checked"
        else -> "not-verified"
    })
    // sha256/sizeBytes describe the stored artifact; this names the representation the content route serves.
    put("content", if (family == WebArtifactFamily.RECEIPT) buildJsonObject {
        put("projection", if (receiptSummary == null) WebReportProjection.UNAVAILABLE else WebReportProjection.REDACTED)
    } else webArtifactContentState(family, size))
}

internal fun webArtifactContentState(family: WebArtifactFamily, size: Long): JsonObject =
    buildJsonObject { put("projection", WebReportProjection.state(family, size)) }
