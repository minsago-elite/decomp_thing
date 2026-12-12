package decompengine.web

import decompengine.jobs.ArtifactChangedException
import decompengine.jobs.JobStoreException
import decompengine.jobs.JobStore
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.project.GeneratedFileEvidence
import decompengine.project.ProjectContentKind
import decompengine.project.ProjectFileRole
import decompengine.project.ReconstructionProfile
import decompengine.project.ReconstructionAdapters
import decompengine.project.ReconstructionProfiles
import decompengine.project.SourceTreeManifest
import decompengine.project.SourceTreeManifestReader
import decompengine.project.moduleIdForPath
import decompengine.repair.StableRegularFile
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive

data class SourceTreeView(
    val files: List<GeneratedFileEvidence>,
    val confidence: JsonObject?,
    val archiveSha256: String? = null,
)

internal class WebSourceEvidence(
    private val store: JobStore,
    profiles: List<ReconstructionProfile>,
    private val readArtifact: (String, String, Long) -> StableRegularFile = store::readArtifact,
) {
    private val profiles = profiles.associateBy { it.id to it.sha256 }

    init {
        require(profiles.size in 1..16 && this.profiles.size == profiles.size) {
            "web source profiles must be a bounded unique host allowlist"
        }
    }

    fun read(jobId: String, reportPrefix: String = "reports"): WebSourceSnapshot {
        val manifestPath = "$reportPrefix/source-tree/source_tree_manifest.json"
        canonicalReportSegments(manifestPath)
        val input = store.readInput(jobId)
        val manifestSnapshot = readArtifact(jobId, manifestPath, MAXIMUM_MANIFEST_BYTES)
        val manifestDocument = OracleJson.parse(manifestSnapshot.bytes, JSON_LIMITS) as? JsonObject
            ?: throw IllegalArgumentException("source manifest must be an object")
        val profileId = manifestDocument["profileId"]?.jsonPrimitive?.takeIf { it.isString }?.content
        val profileSha256 = manifestDocument["profileSha256"]?.jsonPrimitive?.takeIf { it.isString }?.content
        val profile = profiles[profileId to profileSha256]
            ?: throw IllegalArgumentException("source profile identity is not admitted by this host")
        val manifest = SourceTreeManifestReader.parse(manifestDocument.toString(), profile)
        require(manifest.inputSha256 == input.sha256) { "source manifest belongs to a different uploaded input" }
        require(manifest.files.size <= 4096) { "source manifest exceeds the file-count bound" }
        var total = manifestSnapshot.bytes.size.toLong()
        val files = manifest.files.associate { entry ->
            val remaining = MAXIMUM_TOTAL_BYTES - total
            require(remaining > 0L) { "source tree exceeds its aggregate read bound" }
            val snapshot = readArtifact(jobId, "$reportPrefix/source-tree/${entry.path}", minOf(MAXIMUM_SOURCE_BYTES, remaining))
            require(snapshot.sha256 == entry.sha256) { "source file differs from its manifest: ${entry.path}" }
            total += snapshot.bytes.size
            entry.path to snapshot
        }
        fun revalidate(expected: StableRegularFile, read: () -> StableRegularFile) {
            val current = try { read() }
                catch (_: JobStoreException) { throw ArtifactChangedException("source evidence changed during observation") }
                catch (_: decompengine.repair.RepairBudgetExceededException) {
                    throw ArtifactChangedException("source evidence changed during observation")
                }
            if (expected.sha256 != current.sha256 || expected.identity != current.identity) {
                throw ArtifactChangedException("source evidence changed during observation")
            }
        }
        manifest.files.forEach { entry ->
            revalidate(files.getValue(entry.path)) { readArtifact(jobId, "$reportPrefix/source-tree/${entry.path}", MAXIMUM_SOURCE_BYTES) }
        }
        revalidate(manifestSnapshot) { readArtifact(jobId, manifestPath, MAXIMUM_MANIFEST_BYTES) }
        revalidate(input) { store.readInput(jobId) }
        return WebSourceSnapshot(manifest, manifestDocument, files, profile, manifestSnapshot.sha256)
    }

    companion object {
        private const val MAXIMUM_MANIFEST_BYTES = 1024L * 1024
        private const val MAXIMUM_SOURCE_BYTES = 4L * 1024 * 1024
        private const val MAXIMUM_TOTAL_BYTES = 64L * 1024 * 1024
        internal val JSON_LIMITS = StrictJsonLimits(
            maximumInputBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
            maximumCanonicalBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
            maximumDepth = 32,
            maximumNodes = 100_000,
            maximumStringBytes = 64 * 1024,
            maximumTotalStringBytes = MAXIMUM_MANIFEST_BYTES.toInt(),
        )
    }
}

/** Explicit application-owned variants; manifests cannot register profiles or supply policy descriptors. */
internal fun defaultWebSourceProfiles(): List<ReconstructionProfile> = ReconstructionProfiles.builtIn.flatMap { base ->
    listOf(base, ReconstructionAdapters.resolve(base).evidenceOnlyProfile(base))
}

internal class WebSourceSnapshot(
    private val manifest: SourceTreeManifest,
    val manifestDocument: JsonObject,
    private val files: Map<String, StableRegularFile>,
    val profile: ReconstructionProfile,
    /** Digest of the exact raw manifest bytes checked by this observation, not its reserialized JSON. */
    val manifestSha256: String,
) {
    private val viewable = manifest.files.filter {
        ProjectFileRole.VIEWABLE in it.roles && it.contentKind == ProjectContentKind.UTF8_TEXT
    }

    val confidence: JsonObject? = profile.layout.declarations.singleOrNull { it.id == "confidence-evidence" }
        ?.materialize()?.let { path -> viewable.singleOrNull { it.path == path } }?.let {
        runCatching { OracleJson.parse(files.getValue(it.path).bytes, WebSourceEvidence.JSON_LIMITS) as? JsonObject }.getOrNull()
    }

    fun view(): SourceTreeView = SourceTreeView(viewable, confidence)

    fun revision(): WebSourceRevision = WebSourceRevision(profile, manifestDocument, view())

    fun moduleId(relative: String): String? = profile.layout.declarationForPath(relative).let { declaration ->
        if (ProjectFileRole.MODULE_IMPLEMENTATION in declaration.roles) declaration.moduleIdForPath(relative) else null
    }

    fun text(relative: String): String {
        require(viewable.any { it.path == relative }) { "source file is not declared as viewable UTF-8 text" }
        return try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(files.getValue(relative).bytes)).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw IllegalArgumentException("source file is not valid UTF-8 text")
        }
    }
}

internal data class WebSourceRevision(
    val profile: ReconstructionProfile,
    val manifestDocument: JsonObject,
    val view: SourceTreeView,
)
