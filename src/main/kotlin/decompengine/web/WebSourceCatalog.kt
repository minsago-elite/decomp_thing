package decompengine.web

import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.project.GeneratedFileEvidence
import decompengine.project.ProjectContentKind
import decompengine.project.ProjectFileRole
import decompengine.project.ReconstructionProfile
import decompengine.project.SourceTreeManifestReader
import decompengine.project.SourceTreeManifestByteReader
import decompengine.project.SourceTreeManifestProbe
import decompengine.repair.RepairBudgetExceededException
import decompengine.repair.StableRegularFile
import decompengine.repair.StableComparison
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.*

/** Manifest metadata only: neither captured source bytes nor a registered project revision. */
internal class WebSourceCatalogSnapshot(val manifestSha256: String, files: List<GeneratedFileEvidence>) {
    val files: List<GeneratedFileEvidence>

    init {
        require(manifestSha256.matches(Regex("[a-f0-9]{64}")))
        require(files.size <= MAXIMUM_FILES)
        require(files.map { it.path }.distinct().size == files.size)
        this.files = Collections.unmodifiableList(files.sortedBy { it.path })
    }

    companion object { const val MAXIMUM_FILES = 25_000 }
}

/** Shared bounded capture; file bodies are read only for an explicitly selected committed input. */
internal class WebSourceCatalogEvidence(
    profiles: List<ReconstructionProfile>,
    private val readInput: (String) -> StableRegularFile,
    private val readArtifact: (String, String, Long) -> StableRegularFile,
    private val verifyInput: ((String, StableRegularFile) -> Unit)?,
    private val verifyArtifact: ((String, String, Long, StableRegularFile) -> Unit)?,
    private val compareArtifact: ((String, String, Long, StableRegularFile) -> StableComparison)? = null,
    /** Bounded streaming SHA-256 receipt of one report artifact; absent adapters capture the file instead. */
    private val digestArtifact: ((String, String, Long) -> decompengine.repair.StableFileDigest)? = null,
) {
    constructor(profiles: List<ReconstructionProfile>, readInput: (String) -> StableRegularFile,
        readArtifact: (String, String, Long) -> StableRegularFile) :
        this(profiles, readInput, readArtifact, null, null)

    private val profiles = profiles.associateBy { it.id to it.sha256 }
    private val revisionCache = WebRevisionSourceCache()
    private val capturing = AtomicBoolean(false)
    private val searching = AtomicBoolean(false)

    init { require(profiles.size in 1..16 && this.profiles.size == profiles.size) }

    fun read(jobId: String, runId: String): WebSourceCatalogSnapshot = capture(jobId, runId) { manifest, captured ->
        WebSourceCatalogSnapshot(captured.sha256, manifest.files)
    }

    fun readRevision(reference: WebRevisionSourceReference): WebRevisionSourceSnapshot = admittedCapture {
        val (key, snapshot) = captured(reference.jobId, reference.runId) { input, manifest ->
            withDescriptor(reference) { descriptor ->
                // Bind the parse to the bytes even for adapters supplying their own receipts.
                if (WebExplorationArtifact.sha256(manifest.bytes) != manifest.sha256 ||
                    WebExplorationArtifact.sha256(descriptor.bytes) != descriptor.sha256) revisionSourceChanged()
                val key = WebRevisionSourceCache.Key(reference, input.sourceBinding(), manifest.sourceBinding(), descriptor.sourceBinding())
                key to (revisionCache[key] ?: parseRevision(reference, parseManifest(input, manifest), manifest, descriptor))
            }
        }
        revisionCache.retain(key, snapshot)
        snapshot
    }

    /** Selected metadata only; the source body, private checkpoints and execution receipts are never read. */
    fun readFileMetadata(reference: WebRevisionSourceReference, fileId: String): WebRevisionFileMetadataSnapshot {
        revisionSourceFileIndex(fileId)
        return capture(reference.jobId, reference.runId) { manifest, captured ->
            revision(reference, manifest, captured) { snapshot ->
                val selected = resolveRevisionSourceFile(snapshot, fileId)
                val profile = profiles.getValue(manifest.profileId to manifest.profileSha256)
                val files = WebRecordedModuleProvenance.evidenceFiles(profile, manifest, selected)
                val recorded = try { files?.let { declarations ->
                    fun read(entry: GeneratedFileEvidence): StableRegularFile {
                        val path = "reports/runs/${reference.runId}/source-tree/${entry.path}"
                        val record = readArtifact(reference.jobId, path, WebRecordedModuleProvenance.MAXIMUM_BYTES.toLong())
                        if (record.bytes.size > WebRecordedModuleProvenance.MAXIMUM_BYTES) {
                            throw RepairBudgetExceededException("Optional generation record exceeds its metadata byte limit.")
                        }
                        val detached = record.copy(bytes = record.bytes.copyOf())
                        if (detached.sha256 != entry.sha256 || WebExplorationArtifact.sha256(detached.bytes) != entry.sha256) revisionSourceChanged()
                        return detached
                    }
                    val plan = read(declarations.plan)
                    val generation = read(declarations.generation)
                    val result = WebRecordedModuleProvenance.project(profile, manifest, selected, plan.bytes, generation.bytes)
                    requireSame(plan, read(declarations.plan))
                    requireSame(generation, read(declarations.generation))
                    result
                } } catch (_: RepairBudgetExceededException) { null }
                WebRevisionFileMetadataSnapshot(snapshot, recorded)
            }
        }
    }

    fun readFile(reference: WebRevisionSourceReference, fileId: String, purpose: WebSourceReadPurpose,
        expectedMetadataVersion: String?, readSource: (String, String, String, Long) -> StableRegularFile): WebRevisionSourceContent =
        capture(reference.jobId, reference.runId) { manifest, captured ->
            revision(reference, manifest, captured) { snapshot ->
                if (expectedMetadataVersion != null && expectedMetadataVersion != snapshot.metadataVersion) expiredSourceMetadata()
                val file = selectRevisionSourceFile(snapshot, fileId, purpose)
                fun capture() = try {
                    readSource(reference.jobId, reference.runId, file.evidence.path, WebRevisionSourceContent.MAXIMUM_FILE_BYTES)
                } catch (_: RepairBudgetExceededException) { sourceFileTooLarge() } // Only manifest-only sizes are unrecorded.
                val content = WebRevisionSourceContent(snapshot, fileId, file, capture())
                content.requireSame(capture())
                content
            }
        }

    /**
     * One bounded search admission. Metadata is captured before and after the scan; each body is selected only from
     * that snapshot's canonical inputs and must match its committed size and SHA-256. Missing bodies are reported as
     * unavailable to the scan; changed bodies or metadata refuse the whole page.
     */
    fun search(reference: WebRevisionSourceReference, readSource: (String, String, String, Long) -> StableRegularFile,
        scan: (WebRevisionSourceSnapshot, (WebRevisionSourceFile) -> ByteArray?) -> JsonObject): JsonObject {
        if (!searching.compareAndSet(false, true)) {
            throw WebAccessDenied(429, "SOURCE_SEARCH_BUSY", "Another source search is in progress. Try this search again later.")
        }
        try {
            val before = readRevision(reference)
            val members = Collections.newSetFromMap(java.util.IdentityHashMap<WebRevisionSourceFile, Boolean>()).apply { addAll(before.files) }
            val result = scan(before) { file ->
                check(file in members)
                val captured = try {
                    // The scan reserves this limit plus the pinned reader's one-byte overflow probe, even on failure.
                    readSource(reference.jobId, reference.runId, file.evidence.path, sourceSearchReadReservation(file) - 1)
                } catch (failure: Exception) {
                    if (failure is WebAccessDenied || failure is java.util.concurrent.CancellationException || failure is InterruptedException) throw failure
                    null
                }
                captured?.bytes?.copyOf()?.also { bytes ->
                    if (bytes.size.toLong() != file.sizeBytes || captured.sha256 != file.evidence.sha256 ||
                        WebExplorationArtifact.sha256(bytes) != file.evidence.sha256) revisionSourceChanged()
                }
            }
            if (readRevision(reference).metadataVersion != before.metadataVersion) revisionSourceChanged()
            return result
        } finally { searching.set(false) }
    }

    /**
     * Program-structure projection of the selected candidate. A retained projection is reused only for the
     * same input digest and stable manifest/descriptor captures; every read rechecks all three commitments.
     */
    fun <T> readStructure(reference: WebRevisionSourceReference, cache: WebProgramStructureCache,
        project: (WebProgramStructureIndex, () -> ByteArray) -> T): T =
        readStructureMeasured(reference, cache, null, project)

    /** Optional in-process diagnostics for bounded qualification; timings never enter the wire response. */
    internal fun <T> readStructureMeasured(reference: WebRevisionSourceReference, cache: WebProgramStructureCache,
        timing: ((String, Long) -> Unit)?, project: (WebProgramStructureIndex, () -> ByteArray) -> T): T =
        readStructureDiagnosed(reference, cache, timing, null, project)

    internal fun <T> readStructureDiagnosed(reference: WebRevisionSourceReference, cache: WebProgramStructureCache,
        timing: ((String, Long) -> Unit)?, retention: ((WebStructureRetention) -> Unit)?,
        project: (WebProgramStructureIndex, () -> ByteArray) -> T): T =
        readStructureDiagnosed(reference, cache, timing, retention, null, project)

    internal fun <T> readStructureDiagnosed(reference: WebRevisionSourceReference, cache: WebProgramStructureCache,
        timing: ((String, Long) -> Unit)?, retention: ((WebStructureRetention) -> Unit)?,
        manifestProbe: SourceTreeManifestProbe?,
        project: (WebProgramStructureIndex, () -> ByteArray) -> T): T {
        fun <V> measured(phase: String, action: () -> V): V {
            if (timing == null) return action()
            val started = System.nanoTime()
            return try { action() } finally { timing(phase, System.nanoTime() - started) }
        }
        if (!capturing.compareAndSet(false, true)) {
            throw WebAccessDenied(429, "SOURCE_CATALOG_BUSY", "Another source metadata capture is in progress. Try this read again later.")
        }
        try {
            val root = "reports/runs/${reference.runId}/source-tree"
            val manifestPath = "$root/source_tree_manifest.json"
            val descriptorPath = "$root/reports/build_contract.json"
            canonicalReportSegments(manifestPath)
            val input = measured("read-input") { readInput(reference.jobId) }
            val prefix = WebProgramStructureCache.Prefix(reference.jobId, reference.runId, reference.revisionId,
                reference.sourceSha256, input.sha256)
            // Census is MRU-first but does not touch candidates until projection and every after-fence succeed.
            // A stable identity/content difference is a miss; an unavailable or changing capture must propagate.
            val entry = cache.candidates(prefix).firstOrNull { candidate ->
                measured("compare-manifest") { compareCapturedArtifact(reference.jobId, manifestPath, candidate.manifest) } == StableComparison.SAME &&
                    measured("compare-descriptor") { compareCapturedArtifact(reference.jobId, descriptorPath, candidate.descriptor) } == StableComparison.SAME
            }
            val captured = entry?.manifest ?: measured("read-manifest") { readArtifact(reference.jobId, manifestPath, MAXIMUM_MANIFEST_BYTES) }
            val descriptor = entry?.descriptor ?: measured("read-descriptor") { readArtifact(reference.jobId, descriptorPath, MAXIMUM_MANIFEST_BYTES) }
            require(captured.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES && descriptor.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES)
            fun evidence(entry: GeneratedFileEvidence, maximum: Int): ByteArray? {
                val record = try { readArtifact(reference.jobId, "$root/${entry.path}", maximum.toLong()) }
                    catch (_: RepairBudgetExceededException) { return null }
                if (record.bytes.size > maximum) return null
                if (record.sha256 != entry.sha256) revisionSourceChanged()
                return record.bytes
            }
            val key = WebProgramStructureCache.Key(reference.jobId, reference.runId, reference.revisionId,
                reference.sourceSha256, captured.sha256, descriptor.sha256, input.sha256)
            // Rebuild every miss, including byte-identical replacement with a new inode and the same digest key.
            // A committed projection sidecar stands in for the canonical build only after every binding and
            // evidence receipt matches; any refusal falls back to the canonical records.
            val index = entry?.index ?: measured("build-projection") {
                reference.structureProjection?.let { committed ->
                    projected(reference, committed, root, input, captured, descriptor, timing, retention)
                } ?: canonical(reference, root, input, captured, descriptor, manifestProbe, timing, retention, ::evidence).index
            }
            // Retention pins change the attempt version without changing the candidate; the projection depends
            // only on the keyed commitments, so it stays valid for the current reference.
            check(index.reference.copy(attemptVersion = reference.attemptVersion, structureProjection = reference.structureProjection) == reference &&
                index.manifestSha256 == captured.sha256 && index.descriptorSha256 == descriptor.sha256 && index.inputSha256 == input.sha256)
            val result = measured("project-page") { project(index) {
                val model = checkNotNull(index.model)
                val record = readArtifact(reference.jobId, "$root/${model.path}", WebProgramStructureBuilder.MAXIMUM_MODEL_BYTES.toLong())
                if (record.sha256 != model.sha256) revisionSourceChanged()
                record.bytes
            } }
            measured("verify-descriptor") { verifyCapturedArtifact(reference.jobId, descriptorPath, descriptor) }
            measured("verify-manifest") { verifyCapturedArtifact(reference.jobId, manifestPath, captured) }
            measured("verify-input") { verifyCapturedInput(reference.jobId, input) }
            if (entry == null) cache.put(WebProgramStructureCache.Entry(key, index, captured, descriptor))
            else cache.touch(entry)
            return result
        } finally { capturing.set(false) }
    }

    private class CanonicalBuild(val index: WebProgramStructureIndex, val profile: decompengine.project.ReconstructionProfile,
        val retention: WebStructureRetention, val facts: WebStructureManifestFacts)

    /** The strict canonical build: manifest, descriptor, model and plan records parsed and validated in order. */
    private fun canonical(reference: WebRevisionSourceReference, root: String, input: StableRegularFile, captured: StableRegularFile,
        descriptor: StableRegularFile, manifestProbe: SourceTreeManifestProbe?, timing: ((String, Long) -> Unit)?,
        retention: ((WebStructureRetention) -> Unit)?, evidence: (GeneratedFileEvidence, Int) -> ByteArray?): CanonicalBuild {
        fun <V> measured(phase: String, action: () -> V): V {
            if (timing == null) return action()
            val started = System.nanoTime()
            return try { action() } finally { timing(phase, System.nanoTime() - started) }
        }
        val document = measured("parse-manifest-json") {
            SourceTreeManifestByteReader.parse(captured.bytes, JSON_LIMITS)
        }
        require(document.isObject) { "Source catalog manifest is invalid." }
        val profile = profiles[document.profileId to document.profileSha256]
            ?: throw IllegalArgumentException("Source catalog profile is unavailable.")
        require((document.fileCount ?: Int.MAX_VALUE) <= WebSourceCatalogSnapshot.MAXIMUM_FILES)
        val manifest = measured("validate-manifest") { document.validate(profile, manifestProbe) }
        require(manifest.inputSha256 == input.sha256)
        val descriptorDocument = measured("parse-descriptor-json") { OracleJson.parse(descriptor.bytes, JSON_LIMITS) } as? JsonObject
            ?: throw IllegalArgumentException("Source input descriptor is invalid.")
        val snapshot = measured("parse-source-inputs") { parseWebRevisionSourceInputs(reference, manifest, captured.sha256, descriptorDocument, descriptor.sha256) }
        var charges: WebStructureRetention? = null
        val index = WebProgramStructureBuilder.buildDiagnosed(snapshot, profile, manifest, evidence, timing) { built ->
            charges = built
            retention?.invoke(built)
        }
        val facts = WebStructureManifestFacts(WebProgramStructureBuilder.evidenceFile(profile, manifest, "confidence-evidence"),
            WebProgramStructureBuilder.declaredPath(profile, "confidence-evidence") != null,
            manifest.unresolvedEntityIds.size, manifest.unresolvedImplementationIds.size)
        return CanonicalBuild(index, profile, checkNotNull(charges), facts)
    }

    /**
     * The committed projection sidecar, or null when it cannot be admitted. The sidecar must have the committed
     * SHA-256 and format; its binding must name this attempt and source revision, the captured input, manifest and
     * descriptor, and a registered profile; and bounded streaming receipts of the model and plan records must match
     * their bound path, size and SHA-256. Those records were bound from the validated manifest when the projection
     * was published, and the manifest bytes are unchanged here.
     *
     * Sidecar admission (reading, commitment, binding) and decoding fall back to the canonical records on any
     * refusal. Receipts fail closed: see [ReceiptRead].
     */
    private fun projected(reference: WebRevisionSourceReference, committed: decompengine.jobs.WorkflowStructureProjection, root: String,
        input: StableRegularFile, captured: StableRegularFile, descriptor: StableRegularFile, timing: ((String, Long) -> Unit)?,
        retention: ((WebStructureRetention) -> Unit)?): WebProgramStructureIndex? {
        fun <V> measured(phase: String, action: () -> V): V {
            if (timing == null) return action()
            val started = System.nanoTime()
            return try { action() } finally { timing(phase, System.nanoTime() - started) }
        }
        /** Admission and decoding only: any refusal here falls back to the canonical records. */
        fun <V : Any> admitted(action: () -> V): V? = try { action() } catch (failure: Exception) {
            if (failure is java.util.concurrent.CancellationException || failure is InterruptedException ||
                failure is java.io.InterruptedIOException || Thread.currentThread().isInterrupted) throw failure
            timing?.invoke("projection-refused", 0)
            null
        }
        if (committed.formatVersion != WebStructureProjectionCodec.FORMAT_VERSION) return null
        val (record, binding) = admitted {
            val record = measured("read-projection") {
                readArtifact(reference.jobId, projectionPath(reference.runId), WebStructureProjectionCodec.MAXIMUM_BYTES.toLong())
            }
            if (record.bytes.size > WebStructureProjectionCodec.MAXIMUM_BYTES || record.sha256 != committed.sha256) {
                throw WebStructureProjectionRefused("commitment")
            }
            val binding = WebStructureProjectionCodec.binding(record.bytes)
            if (binding.jobId != reference.jobId || binding.runId != reference.runId || binding.revisionId != reference.revisionId ||
                binding.sourceSha256 != reference.sourceSha256 || binding.inputSha256 != input.sha256 ||
                binding.manifestSha256 != captured.sha256 || binding.descriptorSha256 != descriptor.sha256 ||
                profiles[binding.profileId to binding.profileSha256] == null) throw WebStructureProjectionRefused("binding")
            record to binding
        } ?: return null
        val evidenceAdmitted = measured("verify-projection-evidence") {
            receipt(reference.jobId, "$root/${binding.model.path}", binding.model, WebProgramStructureBuilder.MAXIMUM_MODEL_BYTES) &&
                binding.plan?.let { receipt(reference.jobId, "$root/${it.path}", it, WebProgramStructureBuilder.MAXIMUM_PLAN_BYTES) } != false
        }
        if (!evidenceAdmitted) {
            timing?.invoke("projection-refused", 0)
            return null
        }
        val decoded = admitted {
            measured("decode-projection") {
                WebStructureProjectionCodec.decode(record.bytes, reference,
                    revisionSourceMetadataVersion(captured.sha256, descriptor.sha256, reference.sourceSha256))
            }
        } ?: return null
        retention?.invoke(decoded.retention)
        return decoded.index
    }

    /**
     * Every outcome of one receipt read, classified in one place. Only a matching [Observed] digest continues and
     * only [CanonicalDecides] falls back; everything else fails closed, so a new failure type never reaches a
     * canonical reread by default.
     */
    private sealed interface ReceiptRead {
        class Observed(val sha256: String, val size: Long) : ReceiptRead
        /** Confirmed absent before any byte was pinned, or over its limit on its initial size: the canonical reader reports it. */
        data object CanonicalDecides : ReceiptRead
        /** The reader observed a change, replacement, disappearance, growth or identity mismatch: 409. */
        data object Changed : ReceiptRead
        /** Any other failure, including generic I/O: propagated as the existing unavailable error, never a reread. */
        class Failed(val failure: Exception) : ReceiptRead
    }

    /**
     * Subtypes are tested before their parents: readers report a receipt's meaning as a subtype of the type existing
     * callers always saw (a post-admission growth is still a budget refusal to them, a revalidation fault without
     * evidence is still a change to them), so only this classifier distinguishes them.
     */
    private fun classifyReceiptFailure(failure: Exception): ReceiptRead = when (failure) {
        is decompengine.repair.PostAdmissionGrowthException -> ReceiptRead.Changed
        is decompengine.repair.StableRevalidationUnavailableException,
        is decompengine.jobs.ArtifactRevalidationUnavailableException -> ReceiptRead.Failed(failure)
        is decompengine.repair.AbsenceRevalidationChangedException, is decompengine.acp.LinuxPinnedBindingChangedException,
        is decompengine.jobs.ArtifactObservedChangeException -> ReceiptRead.Changed
        is RepairBudgetExceededException -> ReceiptRead.CanonicalDecides
        is decompengine.repair.StableRegularFileAbsentException -> ReceiptRead.CanonicalDecides
        is decompengine.jobs.ArtifactChangedException, is decompengine.repair.StableFileChangedException,
        is decompengine.acp.LinuxRegularFileChangedException -> ReceiptRead.Changed
        else -> ReceiptRead.Failed(failure)
    }

    /**
     * One bounded receipt of a bound evidence record: true when it matches, false when the canonical reader must
     * decide (confirmed absence or initial oversize). An observed mismatch or change is 409; any other failure
     * propagates.
     */
    private fun receipt(jobId: String, path: String, expected: WebStructureRecord, maximum: Int): Boolean {
        if (expected.sizeBytes > maximum) return false
        val read = try {
            (digestArtifact?.invoke(jobId, path, maximum.toLong())?.let { ReceiptRead.Observed(it.sha256, it.size) }
                ?: readArtifact(jobId, path, maximum.toLong()).let { ReceiptRead.Observed(it.sha256, it.bytes.size.toLong()) })
        } catch (failure: Exception) {
            if (failure is java.util.concurrent.CancellationException || failure is InterruptedException ||
                failure is java.io.InterruptedIOException || Thread.currentThread().isInterrupted) throw failure
            classifyReceiptFailure(failure)
        }
        return when (read) {
            is ReceiptRead.Observed -> if (read.sha256 == expected.sha256 && read.size == expected.sizeBytes) true else revisionSourceChanged()
            ReceiptRead.CanonicalDecides -> false
            ReceiptRead.Changed -> revisionSourceChanged()
            is ReceiptRead.Failed -> throw read.failure
        }
    }

    /**
     * The canonical projection of [reference], encoded for publication, or null when it is not publishable.
     * It is built by the same strict readers as an uncached read and checked against the same after-fences.
     */
    internal fun encodeProjection(reference: WebRevisionSourceReference): ByteArray? {
        if (!capturing.compareAndSet(false, true)) {
            throw WebAccessDenied(429, "SOURCE_CATALOG_BUSY", "Another source metadata capture is in progress. Try this read again later.")
        }
        try {
            val root = "reports/runs/${reference.runId}/source-tree"
            val manifestPath = "$root/source_tree_manifest.json"
            val descriptorPath = "$root/reports/build_contract.json"
            canonicalReportSegments(manifestPath)
            val input = readInput(reference.jobId)
            val captured = readArtifact(reference.jobId, manifestPath, MAXIMUM_MANIFEST_BYTES)
            val descriptor = readArtifact(reference.jobId, descriptorPath, MAXIMUM_MANIFEST_BYTES)
            require(captured.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES && descriptor.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES)
            fun evidence(entry: GeneratedFileEvidence, maximum: Int): ByteArray? {
                val record = try { readArtifact(reference.jobId, "$root/${entry.path}", maximum.toLong()) }
                    catch (_: RepairBudgetExceededException) { return null }
                if (record.bytes.size > maximum) return null
                if (record.sha256 != entry.sha256) revisionSourceChanged()
                return record.bytes
            }
            val built = canonical(reference, root, input, captured, descriptor, null, null, null, ::evidence)
            verifyCapturedArtifact(reference.jobId, descriptorPath, descriptor)
            verifyCapturedArtifact(reference.jobId, manifestPath, captured)
            verifyCapturedInput(reference.jobId, input)
            val index = built.index
            if (!WebStructureProjectionCodec.publishable(index)) return null
            return try { WebStructureProjectionCodec.encode(index, WebStructureProjectionBinding(reference.jobId, reference.runId,
                reference.revisionId, reference.sourceSha256, input.sha256, built.profile.id, built.profile.sha256, captured.sha256,
                descriptor.sha256, checkNotNull(index.model), index.plan), built.retention, built.facts)
            } catch (_: WebStructureProjectionUnencodable) { null }
        } finally { capturing.set(false) }
    }

    private fun <T> revision(reference: WebRevisionSourceReference, manifest: decompengine.project.SourceTreeManifest,
        captured: StableRegularFile, project: (WebRevisionSourceSnapshot) -> T): T {
        return withDescriptor(reference) { project(parseRevision(reference, manifest, captured, it)) }
    }

    private fun <T> withDescriptor(reference: WebRevisionSourceReference, project: (StableRegularFile) -> T): T {
        val path = "reports/runs/${reference.runId}/source-tree/reports/build_contract.json"
        val descriptor = readArtifact(reference.jobId, path, MAXIMUM_MANIFEST_BYTES)
        require(descriptor.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES)
        val result = project(descriptor)
        verifyCapturedArtifact(reference.jobId, path, descriptor)
        return result
    }

    private fun parseRevision(reference: WebRevisionSourceReference, manifest: decompengine.project.SourceTreeManifest,
        captured: StableRegularFile, descriptor: StableRegularFile): WebRevisionSourceSnapshot {
        val document = OracleJson.parse(descriptor.bytes, JSON_LIMITS) as? JsonObject
            ?: throw IllegalArgumentException("Source input descriptor is invalid.")
        return parseWebRevisionSourceInputs(reference, manifest, captured.sha256, document, descriptor.sha256)
    }

    private fun <T> capture(jobId: String, runId: String,
        project: (decompengine.project.SourceTreeManifest, StableRegularFile) -> T): T = admittedCapture {
        captured(jobId, runId) { input, manifest -> project(parseManifest(input, manifest), manifest) }
    }

    private inline fun <T> admittedCapture(action: () -> T): T {
        if (!capturing.compareAndSet(false, true)) {
            throw WebAccessDenied(429, "SOURCE_CATALOG_BUSY", "Another source metadata capture is in progress. Try this read again later.")
        }
        return try { action() } finally { capturing.set(false) }
    }

    private fun <T> captured(jobId: String, runId: String,
        project: (StableRegularFile, StableRegularFile) -> T): T {
        val path = "reports/runs/$runId/source-tree/source_tree_manifest.json"
        canonicalReportSegments(path)
        val input = readInput(jobId)
        val captured = readArtifact(jobId, path, MAXIMUM_MANIFEST_BYTES)
        // Check the callback contract too; test adapters cannot silently bypass the production ceiling.
        require(captured.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES)
        val result = project(input, captured)
        verifyCapturedArtifact(jobId, path, captured)
        verifyCapturedInput(jobId, input)
        return result
    }

    private fun parseManifest(input: StableRegularFile, captured: StableRegularFile): decompengine.project.SourceTreeManifest {
        val document = OracleJson.parse(captured.bytes, JSON_LIMITS) as? JsonObject
            ?: throw IllegalArgumentException("Source catalog manifest is invalid.")
        val profileId = (document["profileId"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val profileSha256 = (document["profileSha256"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val profile = profiles[profileId to profileSha256]
            ?: throw IllegalArgumentException("Source catalog profile is unavailable.")
        val declaredFiles = document["files"] as? JsonArray
            ?: throw IllegalArgumentException("Source catalog files are invalid.")
        require(declaredFiles.size <= WebSourceCatalogSnapshot.MAXIMUM_FILES)
        val manifest = SourceTreeManifestReader.parse(document.toString(), profile)
        require(manifest.inputSha256 == input.sha256)
        return manifest
    }

    private fun compareCapturedArtifact(jobId: String, path: String, expected: StableRegularFile): StableComparison {
        compareArtifact?.let { return it(jobId, path, MAXIMUM_MANIFEST_BYTES, expected) }
        // Legacy adapters must capture the current file too; absence of a streaming callback is never a hit.
        val current = readArtifact(jobId, path, MAXIMUM_MANIFEST_BYTES)
        require(current.bytes.size.toLong() <= MAXIMUM_MANIFEST_BYTES)
        return if (expected.bytes.size == current.bytes.size && expected.identity == current.identity &&
            expected.sha256 == current.sha256 && expected.bytes.contentEquals(current.bytes)) StableComparison.SAME
        else StableComparison.DIFFERENT
    }

    private fun verifyCapturedInput(jobId: String, expected: StableRegularFile) {
        if (verifyInput == null) requireSame(expected, readInput(jobId))
        else verifyInput.invoke(jobId, expected)
    }

    private fun verifyCapturedArtifact(jobId: String, path: String, expected: StableRegularFile) {
        if (verifyArtifact == null) requireSame(expected, readArtifact(jobId, path, MAXIMUM_MANIFEST_BYTES))
        else verifyArtifact.invoke(jobId, path, MAXIMUM_MANIFEST_BYTES, expected)
    }

    private fun requireSame(expected: StableRegularFile, current: StableRegularFile) {
        if (expected.identity != current.identity || expected.sha256 != current.sha256 ||
            !expected.bytes.contentEquals(current.bytes)) {
            throw WebAccessDenied(409, "SOURCE_CATALOG_CHANGED", "Source catalog changed during capture. Refresh its first page.")
        }
    }

    companion object {
        // Separate metadata budget; legacy whole-tree capture retains its existing 1 MiB/4096-file limits.
        const val MAXIMUM_MANIFEST_BYTES = 16L * 1024 * 1024
        /** Run-level location, beside (not inside) the exported source tree. */
        fun projectionPath(runId: String) = "reports/runs/$runId/${WebStructureProjectionCodec.FILE_NAME}"
        private val JSON_LIMITS = StrictJsonLimits(
            maximumInputBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
            maximumCanonicalBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
            maximumDepth = 32,
            maximumNodes = 1_000_000,
            maximumStringBytes = 16 * 1024,
            maximumTotalStringBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
        )
    }
}

/** Stateless flat metadata pages. No source body, full-tree JSON response or retained page cache. */
internal class WebSourceCatalogPages(private val source: (String, String) -> WebSourceCatalogSnapshot) {
    private val secret = ByteArray(32).also(SecureRandom()::nextBytes)
    private val capturing = AtomicBoolean(false)

    fun page(owner: String, jobId: String, runId: String, rawQuery: String?): JsonObject {
        if (!capturing.compareAndSet(false, true)) {
            throw WebAccessDenied(429, "SOURCE_CATALOG_BUSY", "Another source catalog read is in progress. Try this read again later.")
        }
        return try { capturedPage(owner, jobId, runId, rawQuery) } finally { capturing.set(false) }
    }

    private fun capturedPage(owner: String, jobId: String, runId: String, rawQuery: String?): JsonObject {
        if (rawQuery != null && rawQuery.split('&').any { it.substringBefore('=') !in setOf("limit", "cursor") }) {
            throw WebAccessDenied(422, "VALIDATION_FAILED", "Source catalog pages accept only limit and cursor.")
        }
        val (query, cursor) = WebJobQuery.parse(rawQuery)
        val continuation = cursor?.split('_')?.also { parts ->
            if (parts.size != 3 || !parts[0].matches(Regex("[a-f0-9]{64}")) ||
                !parts[1].matches(Regex("[1-9][0-9]{0,4}")) || !parts[2].matches(Regex("[a-f0-9]{32}")) ||
                !MessageDigest.isEqual(signature(owner, jobId, runId, query.limit, parts[0], parts[1]).toByteArray(),
                    parts[2].toByteArray())) invalidCursor()
        }
        val snapshot = source(jobId, runId)
        val offset = continuation?.let { parts ->
            if (parts[0] != snapshot.manifestSha256) {
                throw WebAccessDenied(410, "CURSOR_EXPIRED", "Source catalog changed. Refresh its first page.")
            }
            parts[1].toInt().also { if (it >= snapshot.files.size) invalidCursor() }
        } ?: 0
        val items = ArrayList<JsonObject>(query.limit)
        var bytes = 0
        for (file in snapshot.files.subList(offset, minOf(snapshot.files.size, offset + query.limit))) {
            val item = buildJsonObject {
                put("fileId", signature(owner, jobId, runId, "file", snapshot.manifestSha256, file.path))
                // Display text only. No request accepts this label as a path or resource identity.
                put("displayName", file.path)
                put("sha256", file.sha256)
                put("declaredUtf8Text", file.contentKind == ProjectContentKind.UTF8_TEXT)
                put("declaredViewable", ProjectFileRole.VIEWABLE in file.roles)
            }
            val itemBytes = item.toString().toByteArray(Charsets.UTF_8).size + 1
            if (bytes + itemBytes > MAXIMUM_ITEM_BYTES) break
            items += item
            bytes += itemBytes
        }
        check(items.isNotEmpty() || snapshot.files.isEmpty())
        val next = offset + items.size
        return buildJsonObject {
            put("binding", buildJsonObject { put("jobId", jobId); put("runId", runId); put("revisionId", JsonNull) })
            put("authority", "manifest-metadata")
            put("manifestSha256", snapshot.manifestSha256)
            put("totalFiles", snapshot.files.size)
            put("items", JsonArray(items))
            put("page", buildJsonObject {
                put("limit", query.limit)
                put("snapshotVersion", snapshot.manifestSha256)
                put("nextCursor", if (next < snapshot.files.size) JsonPrimitive(
                    "${snapshot.manifestSha256}_${next}_${signature(owner, jobId, runId, query.limit, snapshot.manifestSha256, next)}"
                ) else JsonNull)
            })
        }
    }

    private fun signature(vararg fields: Any): String {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }
        val bytes = mac.doFinal(fields.joinToString("\u0000").toByteArray(Charsets.UTF_8))
        return buildString(32) {
            for (index in 0 until 16) {
                val value = bytes[index].toInt() and 255
                append(HEX[value ushr 4]); append(HEX[value and 15])
            }
        }
    }

    private fun invalidCursor(): Nothing = throw WebAccessDenied(400, "INVALID_CURSOR",
        "Use a source catalog cursor from this session, job, run and page size, or refresh its first page.")

    companion object {
        private const val MAXIMUM_ITEM_BYTES = 1_000_000
        private const val HEX = "0123456789abcdef"
    }
}
