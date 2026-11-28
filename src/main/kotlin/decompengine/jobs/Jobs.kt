package decompengine.jobs

import decompengine.binary.ElfMetadata
import decompengine.binary.ElfMetadataReader
import decompengine.binary.InvalidElfException
import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.oracle.core.StrictJsonException
import decompengine.project.ArchiveTransportLayout
import decompengine.repair.StableRegularFile
import decompengine.repair.readStableJobMetadataFile
import decompengine.repair.readStableRegularFile
import decompengine.repair.RepairHistoryReadResult
import decompengine.repair.readSelectedJobRecordedRepairHistory
import java.io.IOException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.nio.file.Path
import java.nio.file.Files
import java.util.UUID
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.name
import kotlin.io.path.isRegularFile

open class JobStoreException(message: String) : RuntimeException(message)

/** A contained read saw its file or a path binding change (concurrent publication or deletion). */
open class ArtifactChangedException(message: String) : JobStoreException(message)

/**
 * What existing capture callers always saw for an unavailable artifact, carrying evidence that it changed
 * (replaced, vanished or a different object during authentication, or a pinned directory gone). Only a
 * fail-closed projection receipt treats it as a change.
 */
internal class ArtifactObservedChangeException(message: String) : JobStoreException(message)

/** What existing capture callers always saw for a failed path revalidation, without evidence of a change. */
internal class ArtifactRevalidationUnavailableException(message: String) : ArtifactChangedException(message)

/**
 * A passive, verification-scoped metadata receipt for one contained regular file. [sha256] is the
 * digest of the bytes observed through the pinned descriptor during this receipt (`observed-digest`);
 * it is not a committed or accepted digest, and the receipt is valid only for [identity].
 */
internal data class ContainedFileReceipt(
    val relativePath: String,
    val sizeBytes: Long,
    val sha256: String,
    val identity: LinuxFileIdentity,
) {
    val verification: String get() = "observed-digest"
}

/** Matching observed content receipts over one complete revalidated source-tree inventory. */
internal data class SourceArchiveReceipts(
    val inventory: Map<String, LinuxFileIdentity>,
    val files: Map<String, ContainedFileReceipt>,
    val totalBytes: Long,
)
internal class JobListingUnavailableException : IllegalStateException(
    "Job listing is incomplete. Check retained records and store limits.",
)
internal class JobRecoveryCancelledException(val statusUpdatesStarted: Boolean) : IllegalStateException(
    if (statusUpdatesStarted) "Job recovery cancelled after status publication began; some statuses may have changed"
    else "Job recovery cancelled before status publication; no recovery statuses were changed",
)
class InvalidUploadException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

data class Job(
    val id: String,
    val filename: String,
    val status: String,
    val createdAt: String,
    val updatedAt: String = createdAt,
    val statusMessage: String? = null,
    val sizeBytes: Int,
    val binaryPath: Path,
    val metadata: ElfMetadata,
) {
    fun toJson(): JsonObject = buildJsonObject {
        put("id", id)
        put("filename", filename)
        put("status", status)
        put("created_at", createdAt)
        put("updated_at", updatedAt)
        statusMessage?.let { put("status_message", it) }
        put("size_bytes", sizeBytes)
        put("binary_path", binaryPath.toString())
        put("metadata", metadata.toJson())
    }
}

class JobStore internal constructor(
    root: Path,
    private val uploadPublisher: UploadPublisher,
    private val metadataPublisher: JobMetadataPublisher = AtomicJobMetadataPublisher,
    private val storeDirectories: JobStoreDirectories = ForcedJobStoreDirectories,
    private val clock: java.time.Clock = java.time.Clock.systemUTC(),
    private val newJobId: () -> String = { UUID.randomUUID().toString().replace("-", "") },
) {
    constructor(root: Path) : this(root, AtomicUploadPublisher)
    private val root = root.toAbsolutePath().normalize()
    internal val storageRoot: Path get() = root

    /** Caller holds store ownership; confirm newly created directories before recovery or upload. */
    internal fun prepareStorageDirectories() {
        storeDirectories.prepare(root)
    }

    /** Bounded identities only; malformed records are inspected separately instead of disappearing. */
    internal fun jobIds(): List<String> {
        if (!Files.exists(root, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return emptyList()
        if (!Files.isDirectory(root, java.nio.file.LinkOption.NOFOLLOW_LINKS)) throw JobStoreException("job storage is not a directory")
        val ids = mutableListOf<String>()
        Files.newDirectoryStream(root).use { entries ->
            for (entry in entries) if (entry.fileName.toString().matches(Regex("[a-f0-9]{32}"))) {
                if (ids.size >= 10_000) throw JobStoreException("job storage exceeds its listing limit")
                ids += entry.fileName.toString()
            }
        }
        return ids.sorted()
    }

    @Synchronized
    fun createFromUpload(filename: String, content: ByteArray): Job {
        require(content.size <= MAX_INPUT_BYTES) { "upload exceeds the 32 MiB input limit" }
        val input = content.copyOf()
        val metadata = try {
            ElfMetadataReader.read(input)
        } catch (exception: InvalidElfException) {
            throw InvalidUploadException(exception.message ?: "uploaded file is not an ELF binary", exception)
        }

        prepareStorageDirectories()
        val jobId = newJobId().also { require(it.matches(Regex("[a-f0-9]{32}"))) }
        val jobDir = root.resolve(jobId)
        val binaryPath = jobDir.resolve("input.elf")
        val job = Job(
            id = jobId,
            filename = Path.of(filename).name.ifBlank { "input.elf" },
            status = "uploaded",
            createdAt = clock.instant().toString(),
            sizeBytes = input.size,
            binaryPath = binaryPath,
            metadata = metadata,
        )
        requireStatusUpdateHeadroom(job)
        val staging = Files.createTempDirectory(root, ".upload-")
        var publicationAttempted = false
        try {
            val stagedInput = staging.resolve("input.elf")
            uploadPublisher.writeAndForceInput(stagedInput, input)
            persist(job, staging)
            publicationAttempted = true
            uploadPublisher.publish(staging, jobDir)
            uploadPublisher.confirmDirectory(root)
            return job
        } catch (failure: Exception) {
            try {
                Files.deleteIfExists(staging.resolve("input.elf"))
                Files.deleteIfExists(staging.resolve("job.json"))
                Files.deleteIfExists(staging)
            } catch (cleanup: Exception) {
                failure.addSuppressed(cleanup)
            }
            if (publicationAttempted) throw UploadPublicationUncertainException(job.id, failure)
            throw failure
        }
    }

    @Synchronized
    fun get(jobId: String): Job = getInternal(jobId, null)

    @Synchronized
    internal fun getWithMetadataAuthorization(jobId: String, afterAuthorization: () -> Unit): Job =
        getInternal(jobId, afterAuthorization)

    private fun getInternal(jobId: String, afterAuthorization: (() -> Unit)?): Job {
        jobDirectory(jobId)
        val payload = try {
            OracleJson.parse(
                readStableJobMetadataFile(root, jobId, MAX_METADATA_BYTES.toLong(), afterAuthorization).bytes,
            ).jsonObject
        } catch (_: IOException) {
            throw JobStoreException("job metadata is unavailable or its path changed")
        }
        return decodeJobRecord(jobId, payload)
    }

    /**
     * Display-only collection read; the caller supplies one namespace-bound accounting reader.
     * It takes no store monitor: the descriptor-stable reader refuses a replaced record, and a
     * stalled listing read must not block other jobs' status reads or updates (#162).
     */
    internal fun getForListing(jobId: String, read: (String, Int) -> ByteArray): Job {
        jobDirectory(jobId)
        return decodeJobRecord(jobId, OracleJson.parse(read("$jobId/job.json", MAX_METADATA_BYTES)).jsonObject)
    }

    private fun decodeJob(jobId: String, bytes: ByteArray): Job = decodeJobRecord(jobId, OracleJson.parse(bytes).jsonObject)

    internal fun decodeJobRecord(jobId: String, payload: JsonObject): Job {
        val jobDir = jobDirectory(jobId)
        require(payload.keys.all { it in setOf("id", "filename", "status", "created_at", "updated_at",
            "status_message", "size_bytes", "binary_path", "metadata") }) { "job metadata has unsupported fields" }
        require(payload.string("status") in VALID_STATUSES) { "job metadata has an invalid status" }
        require(payload.int("size_bytes") in 0..MAX_INPUT_BYTES) { "job metadata has an invalid input size" }
        require(payload.string("id") == jobId &&
            Path.of(payload.string("binary_path")) == jobDir.resolve("input.elf")
        ) { "job metadata identity does not match its store location" }
        return Job(
            id = payload.string("id"),
            filename = payload.string("filename"),
            status = payload.string("status"),
            createdAt = payload.string("created_at"),
            updatedAt = if ("updated_at" in payload) payload.string("updated_at") else payload.string("created_at"),
            statusMessage = payload.optionalString("status_message"),
            sizeBytes = payload.int("size_bytes"),
            binaryPath = Path.of(payload.string("binary_path")),
            metadata = payload.jsonObject("metadata").toElfMetadata(),
        )
    }

    @Synchronized
    fun recoveryInventory(): JobRecoveryInventory = inspectJobRecoveryInventory(root)

    @Synchronized
    fun list(): List<Job> = list(4096, 64L * 1024 * 1024)

    @Synchronized
    internal fun list(maximumEntries: Int, maximumMetadataBytes: Long): List<Job> {
        require(maximumEntries in 1..4096 && maximumMetadataBytes in 1..64L * 1024 * 1024)
        val jobs = ArrayList<Job>()
        try {
            scanJobs(maximumEntries, maximumMetadataBytes,
                { check(!Thread.currentThread().isInterrupted) }, jobs::add)
        } catch (_: Exception) {
            throw JobListingUnavailableException()
        }
        return jobs.sortedByDescending { it.createdAt }
    }

    @Synchronized
    fun updateStatus(jobId: String, status: String, message: String? = null): Job {
        require(status in VALID_STATUSES) { "invalid job status: $status" }
        val updated = get(jobId).copy(
            status = status,
            updatedAt = clock.instant().toString(),
            statusMessage = message?.replace(Regex("[\\r\\n]+"), " ")?.take(MAX_STATUS_MESSAGE_CHARACTERS),
        )
        persist(updated)
        return updated
    }

    fun reportsDirectory(jobId: String): Path = jobDirectory(jobId).resolve("reports").createDirectories()

    /** The caller first verifies run ownership through the durable attempt store. Reads never create directories. */
    internal fun runReportsDirectory(jobId: String, runId: String, create: Boolean = false): Path {
        require(runId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) { "invalid workflow report identity" }
        val job = jobDirectory(jobId)
        if (!Files.isDirectory(job, java.nio.file.LinkOption.NOFOLLOW_LINKS)) throw JobStoreException("job storage is unavailable")
        var current = job
        for (segment in listOf("reports", "runs", runId)) {
            current = current.resolve(segment)
            if (Files.exists(current, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isDirectory(current, java.nio.file.LinkOption.NOFOLLOW_LINKS)) throw JobStoreException("workflow report storage is invalid")
            } else if (create) Files.createDirectory(current)
        }
        return current
    }

    /**
     * Stages one reserved run-level sidecar beside the run's reports (written and forced, not yet visible under
     * its name). The caller rechecks its authority, then [StagedRunSidecar.publish]es it atomically and commits
     * its digest; a crash leaves at most an uncommitted file or a staging file, both reserved names.
     */
    internal fun stageRunSidecar(jobId: String, runId: String, name: String, bytes: ByteArray): StagedRunSidecar {
        require(name in RunSidecars.NAMES) { "unreserved run sidecar name" }
        val directory = runReportsDirectory(jobId, runId)
        val temporary = Files.createTempFile(directory, RunSidecars.stagingPrefix(name), RunSidecars.STAGING_SUFFIX)
        try { AtomicJobMetadataPublisher.writeAndForce(temporary, bytes) }
        catch (failure: Throwable) {
            try { Files.deleteIfExists(temporary) } catch (cleanup: Exception) { failure.addSuppressed(cleanup) }
            throw failure
        }
        return StagedRunSidecar(temporary, directory.resolve(name), directory)
    }

    internal fun resolveRunArtifact(jobId: String, runId: String, relativePath: String): Path {
        require(relativePath.isNotBlank() && !relativePath.contains('\\')) { "invalid workflow artifact path" }
        val segments = relativePath.split('/')
        require(segments.none { it.isBlank() || it == "." || it == ".." }) { "invalid workflow artifact path" }
        var current = runReportsDirectory(jobId, runId)
        for ((index, segment) in segments.withIndex()) {
            current = current.resolve(segment)
            val valid = if (index == segments.lastIndex) Files.isRegularFile(current, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                else Files.isDirectory(current, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            if (!valid) throw JobStoreException("workflow artifact is unavailable")
        }
        return current
    }

    fun resolveArtifact(jobId: String, relativePath: String): Path {
        require(relativePath.isNotBlank()) { "artifact path must not be blank" }
        require(relativePath.replace('\\', '/').startsWith("reports/")) { "only report artifacts may be downloaded" }
        val jobDir = jobDirectory(jobId).toAbsolutePath().normalize()
        val artifact = jobDir.resolve(relativePath).normalize()
        if (!artifact.startsWith(jobDir) || !artifact.isRegularFile()) {
            throw JobStoreException("artifact not found: $relativePath")
        }
        return artifact
    }

    /** Fixed selected layout only; service authorization and H reconciliation remain separate. */
    internal fun readRecordedRepairHistory(
        jobId: String,
        runId: String?,
        cancel: () -> Unit = {},
    ): RepairHistoryReadResult = readSelectedJobRecordedRepairHistory(root, jobId, runId, cancel)

    internal fun readArtifact(
        jobId: String,
        relativePath: String,
        maximumBytes: Long,
        distinguishInitialAbsence: Boolean = false,
    ): StableRegularFile {
        jobDirectory(jobId)
        require(relativePath.startsWith("reports/") && relativePath.length <= 4096 &&
            relativePath.none { it == '\\' || it.code < 32 || it.code == 127 } &&
            relativePath.split('/').let { parts ->
                parts.size <= 32 && parts.none { it.isBlank() || it == "." || it == ".." }
            }
        ) { "artifact path must be a canonical report path" }
        val hooks = artifactCaptureHooks
        return contained("artifact", preserveInitialAbsence = distinguishInitialAbsence) {
            readStableRegularFile(root, "$jobId/$relativePath", maximumBytes, afterAuthorization = hooks?.afterAuthorization,
                cancellationCheck = hooks?.cancellationCheck ?: {}).requireSingleName("artifact")
        }
    }

    /** Test seam only (null in production): drives the real pinned reader of this store's artifact captures. */
    internal class ArtifactCaptureHooks(val afterAuthorization: (() -> Unit)?, val cancellationCheck: () -> Unit)
    @Volatile internal var artifactCaptureHooks: ArtifactCaptureHooks? = null

    /**
     * The one containment boundary for job storage reads: every report, input, source and archive
     * adapter opens files through the descriptor-pinned primitives below and receives exactly one of
     * three outcomes - the bytes of an unchanged admitted file, [JobStoreException] when no admissible
     * regular file exists (missing, linked, special or outside the namespace), or
     * [ArtifactChangedException] when the file or any path binding changed during the read. Every
     * descriptor is closed before the outcome is returned, including on refusal.
     */
    private inline fun <T> contained(subject: String, preserveInitialAbsence: Boolean = false, read: () -> T): T = try {
        read()
    } catch (missing: decompengine.repair.StableRegularFileAbsentException) {
        if (preserveInitialAbsence) throw missing
        throw JobStoreException("$subject is unavailable or its path changed")
    } catch (_: decompengine.repair.StableRevalidationUnavailableException) {
        throw ArtifactRevalidationUnavailableException("$subject changed while it was read")
    } catch (_: decompengine.repair.StableFileChangedException) {
        throw ArtifactChangedException("$subject changed while it was read")
    } catch (_: decompengine.repair.StableFileUnavailableException) {
        throw JobStoreException("$subject is unavailable")
    } catch (_: decompengine.acp.LinuxRegularFileChangedException) {
        throw ArtifactObservedChangeException("$subject is unavailable or its path changed")
    } catch (_: decompengine.acp.LinuxPinnedBindingChangedException) {
        throw ArtifactObservedChangeException("$subject is unavailable or its path changed")
    } catch (_: IOException) {
        throw JobStoreException("$subject is unavailable or its path changed")
    }

    /** Stream one canonical report file through the pinned descriptor to a size/digest receipt. */
    internal fun artifactReceipt(
        jobId: String,
        relativePath: String,
        maximumBytes: Long,
        cancellationCheck: () -> Unit = {},
    ): ContainedFileReceipt {
        jobDirectory(jobId)
        requireCanonicalReportPath(relativePath)
        require(maximumBytes in 1..4L * 1024 * 1024 * 1024) { "receipt read limit is invalid" }
        val digest = contained("artifact") {
            decompengine.repair.hashStableRegularFile(root, "$jobId/$relativePath",
                declaredSize = { size -> if (size > maximumBytes) throw decompengine.repair.RepairBudgetExceededException("artifact exceeds its receipt limit") },
                readBytes = { _, total -> if (total > maximumBytes) throw decompengine.repair.RepairBudgetExceededException("artifact grew beyond its receipt limit") },
                cancellationCheck = cancellationCheck)
        }
        return ContainedFileReceipt(relativePath, digest.size, digest.sha256, digest.identity)
    }

    /**
     * Size/digest receipts for every regular file of one source-tree inventory. Two complete bounded
     * passes must agree on content and identity, and the inventory must be unchanged afterwards.
     * This detects in-place writes to already-receipted files as well as publication/deletion. Like
     * each observed digest, this is an observation, not an atomic filesystem snapshot or a committed
     * revision; detected changes produce an explicit [ArtifactChangedException].
     */
    internal fun sourceArchiveReceipts(
        jobId: String,
        layout: ArchiveTransportLayout,
        reportPrefix: String = "reports",
        maximumFileBytes: Long = 64L * 1024 * 1024,
        maximumTotalBytes: Long = 512L * 1024 * 1024,
        cancellationCheck: () -> Unit = {},
    ): SourceArchiveReceipts {
        require(maximumTotalBytes in 1..4L * 1024 * 1024 * 1024 && maximumFileBytes in 1..maximumTotalBytes)
        val inventory = sourceArchiveInventory(jobId, layout, reportPrefix)
        fun collectFiles(): Map<String, ContainedFileReceipt> {
            var total = 0L
            return inventory.filterValues { it.isRegularFile }.mapValues { (relative, identity) ->
                cancellationCheck()
                val receipt = try {
                    artifactReceipt(jobId, "$reportPrefix/source-tree/$relative",
                        minOf(maximumFileBytes, maximumTotalBytes - total).coerceAtLeast(1), cancellationCheck)
                } catch (failure: ArtifactChangedException) { throw failure } catch (_: JobStoreException) {
                    // It was inventoried a moment ago: its absence now is concurrent deletion, not a missing artifact.
                    throw ArtifactChangedException("source tree changed while it was inventoried")
                }
                if (receipt.identity != identity) throw ArtifactChangedException("source tree changed while it was inventoried")
                total = Math.addExact(total, receipt.sizeBytes)
                if (total > maximumTotalBytes) throw decompengine.repair.RepairBudgetExceededException("source tree exceeds its receipt budget")
                receipt
            }
        }
        val files = collectFiles()
        // Inode identities alone cannot detect an in-place overwrite after a file's descriptor closes.
        // Revalidate every size and digest inside this shared producer, not only in an archive consumer.
        val revalidated = try { collectFiles() } catch (_: decompengine.repair.RepairBudgetExceededException) {
            // The first bounded pass admitted these files. Growth beyond either allowance on
            // revalidation is a changed snapshot; initial oversized input remains a budget refusal.
            throw ArtifactChangedException("source tree changed while its receipts were collected")
        }
        if (revalidated != files) throw ArtifactChangedException("source tree changed while its receipts were collected")
        // The tree was admitted by the first pass: if it can no longer be inventoried (deleted, replaced by a link,
        // or grown past a bound), that is a concurrent change to this snapshot, not a missing artifact.
        val after = try { sourceArchiveInventory(jobId, layout, reportPrefix) } catch (failure: ArtifactChangedException) {
            throw failure
        } catch (_: JobStoreException) {
            throw ArtifactChangedException("source tree changed while it was inventoried")
        } catch (_: IllegalArgumentException) {
            throw ArtifactChangedException("source tree changed while it was inventoried")
        }
        if (after != inventory) throw ArtifactChangedException("source tree changed while it was inventoried")
        return SourceArchiveReceipts(inventory, files, files.values.sumOf { it.sizeBytes })
    }

    private fun requireCanonicalReportPath(relativePath: String) {
        require(relativePath.startsWith("reports/") && relativePath.length <= 4096 &&
            relativePath.none { it == '\\' || it.code < 32 || it.code == 127 } &&
            relativePath.split('/').let { parts ->
                parts.size <= 32 && parts.none { it.isBlank() || it == "." || it == ".." }
            }
        ) { "artifact path must be a canonical report path" }
    }

    internal fun verifyInput(jobId: String, expected: StableRegularFile) {
        jobDirectory(jobId)
        contained("job input") {
            decompengine.repair.verifyStableRegularFile(root, "$jobId/input.elf", MAX_INPUT_BYTES.toLong(), expected)
        }
    }

    internal fun streamCommittedArtifact(jobId: String, relativePath: String, maximumBytes: Long,
        sha256: String, size: Long, consume: (java.io.InputStream) -> Unit) {
        jobDirectory(jobId)
        requireCanonicalReportPath(relativePath)
        contained("artifact") {
            decompengine.repair.readCommittedStableRegularFile(root, "$jobId/$relativePath", maximumBytes, sha256, size, consume)
        }
    }

    internal fun compareArtifact(
        jobId: String, relativePath: String, maximumBytes: Long, expected: StableRegularFile,
        cancellationCheck: () -> Unit = {},
    ): decompengine.repair.StableComparison {
        jobDirectory(jobId)
        requireCanonicalReportPath(relativePath)
        return contained("artifact") {
            decompengine.repair.compareStableRegularFile(root, "$jobId/$relativePath", maximumBytes, expected, cancellationCheck)
        }
    }

    internal fun verifyArtifact(jobId: String, relativePath: String, maximumBytes: Long, expected: StableRegularFile) {
        jobDirectory(jobId)
        requireCanonicalReportPath(relativePath)
        contained("artifact") {
            decompengine.repair.verifyStableRegularFile(root, "$jobId/$relativePath", maximumBytes, expected)
        }
    }

    /**
     * Hash or stream one canonical report artifact through pinned descriptors without retaining its body.
     * [consume] sees bytes before the final identity/metadata revalidation; only a normal return confirms them.
     */
    internal fun streamArtifact(
        jobId: String,
        relativePath: String,
        declaredSize: (Long) -> Unit,
        consume: (ByteArray, Int) -> Unit,
        cancellationCheck: () -> Unit,
    ): decompengine.repair.StableFileDigest {
        jobDirectory(jobId)
        require(relativePath.startsWith("reports/") && relativePath.length <= 4096 &&
            relativePath.none { it == '\\' || it.code < 32 || it.code == 127 } &&
            relativePath.split('/').let { parts -> parts.size <= 32 && parts.none { it.isBlank() || it == "." || it == ".." } }
        ) { "artifact path must be a canonical report path" }
        return streamContainedFile(jobId, relativePath, declaredSize, consume, cancellationCheck)
    }

    /**
     * A bounded streaming SHA-256 receipt of one canonical report artifact: the same pinned-descriptor, single-name
     * and revalidation rules as [streamArtifact], without retaining or classifying the body.
     */
    internal fun digestArtifact(jobId: String, relativePath: String, maximumBytes: Long,
        namedOpenProbe: ((String) -> Unit)? = null): decompengine.repair.StableFileDigest {
        jobDirectory(jobId)
        requireCanonicalReportPath(relativePath)
        var authorized = -1L
        return try {
            decompengine.repair.hashStableRegularFile(root, "$jobId/$relativePath", { size ->
                if (size > maximumBytes) throw decompengine.repair.RepairBudgetExceededException("receipt exceeds read limit")
                authorized = size
            }, { _, total ->
                if (total > authorized) throw decompengine.repair.StableFileChangedException("artifact grew while it was read")
            }, {},
                validateMetadata = { descriptor ->
                    if (descriptor.identity.linkCount != 1) throw JobStoreException("artifact has more than one filesystem name")
                }, classifyUtf8 = false, chunkBytes = 256 * 1024, namedOpenProbe = namedOpenProbe)
        } catch (_: decompengine.repair.StableRevalidationUnavailableException) {
            // Revalidation failed without evidence of a change (descriptor exhaustion, an I/O fault): unavailable.
            throw JobStoreException("artifact is unavailable or its path changed")
        } catch (_: decompengine.repair.StableFileChangedException) {
            // A change observed while hashing is never "unavailable".
            throw ArtifactChangedException("artifact changed while it was hashed")
        } catch (_: decompengine.acp.LinuxRegularFileChangedException) {
            // Substitution or disappearance during named authentication, or a different object on reopen.
            throw ArtifactChangedException("artifact changed while it was authenticated")
        } catch (_: decompengine.repair.StableFileUnavailableException) {
            throw JobStoreException("artifact is unavailable")
        } catch (_: IOException) {
            throw JobStoreException("artifact is unavailable or its path changed")
        }
    }

    /** Inventory input reads retain the store's private upload ceiling, with the same admission accounting. */
    internal fun readArtifactInventoryInput(jobId: String, reserveBytes: (Long) -> Unit,
        cancellationCheck: () -> Unit): StableRegularFile =
        readArtifactInventoryFile(jobId, "input.elf", MAX_INPUT_BYTES.toLong(), reserveBytes, cancellationCheck)

    /** Catalog inventory reads use the same pinned streaming boundary, including input and failed-read accounting. */
    internal fun readArtifactInventoryFile(jobId: String, relativePath: String, maximumBytes: Long,
        reserveBytes: (Long) -> Unit, cancellationCheck: () -> Unit): StableRegularFile {
        require(maximumBytes in 1 until Int.MAX_VALUE.toLong())
        val bytes = java.io.ByteArrayOutputStream()
        val authorize: (Long) -> Unit = { size ->
            if (size > maximumBytes) throw decompengine.repair.RepairBudgetExceededException("artifact inventory file exceeds its byte limit")
            reserveBytes(size)
        }
        val consume: (ByteArray, Int) -> Unit = { chunk, count -> bytes.write(chunk, 0, count) }
        val digest = if (relativePath == "input.elf") {
            jobDirectory(jobId)
            streamContainedFile(jobId, relativePath, authorize, consume, cancellationCheck)
        } else streamArtifact(jobId, relativePath, authorize, consume, cancellationCheck)
        return StableRegularFile(bytes.toByteArray(), digest.sha256, digest.identity)
    }

    private fun streamContainedFile(jobId: String, relativePath: String, declaredSize: (Long) -> Unit,
        consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit): decompengine.repair.StableFileDigest {
        var authorized = -1L
        return try {
            // Refuse growth before a chunk past the initially authorized size is hashed or consumed, so byte ceilings
            // and page budgets cannot be exceeded while waiting for the final size revalidation.
            decompengine.repair.hashStableRegularFile(root, "$jobId/$relativePath", { size -> authorized = size; declaredSize(size) },
                { _, total -> require(total <= authorized) { "artifact grew while it was read" } },
                cancellationCheck,
                // Descriptor pinning contains the path, not the inode: refuse a second name (hard link to bytes
                // owned elsewhere) before any byte is declared or consumed, as the bounded readers do.
                validateMetadata = { descriptor ->
                    if (descriptor.identity.linkCount != 1) throw JobStoreException("artifact has more than one filesystem name")
                },
                consumeBytes = consume)
        } catch (_: IOException) {
            throw JobStoreException("artifact is unavailable or its path changed")
        }
    }

    internal fun readInput(jobId: String): StableRegularFile {
        jobDirectory(jobId)
        return contained("job input") { readStableRegularFile(root, "$jobId/input.elf", MAX_INPUT_BYTES.toLong()) }
    }

    /** Exact selected source namespace, using the same pinned-descriptor containment primitive. */
    internal fun readSourceInput(jobId: String, runId: String, sourcePath: String, maximumBytes: Long): StableRegularFile {
        jobDirectory(jobId)
        require(runId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) { "source attempt identity is invalid" }
        decompengine.project.requireNormalizedProjectPath(sourcePath, "selected source input")
        require(maximumBytes in 1..8L * 1024 * 1024) { "source input read limit is invalid" }
        return contained("source input") {
            readStableRegularFile(root, "$jobId/reports/runs/$runId/source-tree/$sourcePath", maximumBytes)
                .requireSingleName("source input")
        }
    }

    internal fun sourceArchiveInventory(
        jobId: String,
        layout: ArchiveTransportLayout,
        reportPrefix: String = "reports",
    ): Map<String, LinuxFileIdentity> {
        jobDirectory(jobId)
        require(reportPrefix == "reports" || reportPrefix.matches(Regex("reports/runs/[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) { "archive report prefix is invalid" }
        val inventory = sortedMapOf<String, LinuxFileIdentity>()
        var entries = 1
        var regularFiles = 0
        fun visit(directory: LinuxDescriptor, prefix: String, depth: Int) {
            require(depth <= 30) { "archive source inventory exceeds its depth bound" }
            inventory[prefix] = directory.identity
            val names = LinuxFilesystemSyscalls.directoryEntryNames(directory, 100_001 - entries).sorted()
            for (name in names) {
                require(++entries <= 100_000) { "archive source inventory exceeds its entry bound" }
                val relative = if (prefix.isEmpty()) name else "$prefix/$name"
                val selected = requireNotNull(LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, name)) {
                    "archive source entry disappeared"
                }
                selected.use { entry ->
                    require(!entry.identity.isSymbolicLink) { "archive source inventory contains a linked entry" }
                    if (relative in layout.excludedOutputRoots) {
                        // Omitted transport roots may be files (for example Ninja state files) or directories.
                    } else if (entry.identity.isDirectory) {
                        LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, name).use { child ->
                            require(child.identity == entry.identity) { "archive source directory changed" }
                            visit(child, relative, depth + 1)
                        }
                    } else {
                        require(entry.identity.isRegularFile) { "archive source inventory contains a nonregular entry" }
                        inventory[relative] = entry.identity
                        require(++regularFiles <= 2048) {
                            "archive source inventory exceeds its file-count bound"
                        }
                    }
                }
            }
            require(names == LinuxFilesystemSyscalls.directoryEntryNames(directory, 100_000).sorted() &&
                directory.identity == LinuxFilesystemSyscalls.identity(directory.fd)
            ) { "archive source inventory changed during enumeration" }
        }
        try {
            LinuxFilesystemSyscalls.openRoot(root).use { storeRoot ->
                LinuxFilesystemSyscalls.openDirectoryAt(storeRoot.fd, jobId).use { job ->
                    fun openSelected(parent: LinuxDescriptor, segments: List<String>) {
                        LinuxFilesystemSyscalls.openDirectoryAt(parent.fd, segments.first()).use { child ->
                            if (segments.size == 1) visit(child, "", 0) else openSelected(child, segments.drop(1))
                        }
                    }
                    openSelected(job, reportPrefix.split('/') + "source-tree")
                }
            }
        } catch (_: IOException) {
            throw JobStoreException("archive source inventory is unavailable or changed")
        }
        return inventory
    }

    internal fun sourceArchiveInventory(jobId: String, reportPrefix: String = "reports"): Map<String, LinuxFileIdentity> =
        sourceArchiveInventory(jobId, ArchiveTransportLayout(setOf("build"), emptySet()), reportPrefix)

    internal fun sourceArchiveInventory(jobId: String, layout: ArchiveTransportLayout): Map<String, LinuxFileIdentity> =
        sourceArchiveInventory(jobId, layout, "reports")

    @Synchronized
    fun recoverInterruptedJobs() = recoverInterruptedJobs { false }

    internal fun recoverInterruptedJobs(cancellation: () -> Boolean) =
        recoverInterruptedJobs(4096, 64L * 1024 * 1024, cancellation)

    /** Complete bounded inspection precedes every recovery write; errors never imply rollback. */
    @Synchronized
    internal fun recoverInterruptedJobs(
        maximumEntries: Int, maximumMetadataBytes: Long, cancellation: () -> Boolean = { false },
    ) {
        require(maximumEntries in 1..4096 && maximumMetadataBytes in 1..64L * 1024 * 1024)
        var statusUpdatesStarted = false
        fun checkCancellation() {
            if (Thread.currentThread().isInterrupted || cancellation()) {
                throw JobRecoveryCancelledException(statusUpdatesStarted)
            }
        }
        checkCancellation()
        val pending = ArrayList<Job>()
        try {
            scanJobs(maximumEntries, maximumMetadataBytes, { checkCancellation() }) { job ->
                check(job.status in VALID_STATUSES)
                if (job.status == "queued" || job.status == "analyzing") {
                    val recovered = job.copy(
                        status = "failed",
                        updatedAt = clock.instant().toString(),
                        statusMessage = "Analysis was interrupted before the server restarted",
                    )
                    // Legacy records may parse within the read limit but exceed the rewrite limit.
                    // Freeze the entire replacement, including its timestamp, before validating it.
                    encodeMetadata(recovered)
                    pending.add(recovered)
                }
            }
        } catch (cancelled: JobRecoveryCancelledException) {
            throw cancelled
        } catch (_: Exception) {
            throw JobStoreException("Job recovery inspection is incomplete; no recovery statuses were changed")
        }
        checkCancellation()
        pending.forEach { job ->
            checkCancellation()
            statusUpdatesStarted = true
            // Reuse the bounded inspection: updateStatus would read this metadata a second time.
            persist(job)
        }
        // A cancellation racing the final write begins after its admission check; report the
        // publication through the cancelled-after-status-updates failure instead of success.
        checkCancellation()
    }

    /** Shared read-only admission for complete listing and recovery inspection. */
    private fun scanJobs(
        maximumEntries: Int, maximumMetadataBytes: Long,
        checkProgress: () -> Unit, accept: (Job) -> Unit,
    ) {
        checkProgress()
        if (Files.notExists(root)) return
        var scanned = 0
        var remaining = maximumMetadataBytes
        val jobName = Regex("[a-f0-9]{32}")
        Files.newDirectoryStream(root).use { entries ->
            for (entry in entries) {
                checkProgress()
                check(++scanned <= maximumEntries)
                val id = entry.fileName.toString()
                if (!id.matches(jobName)) continue
                check(remaining > 0)
                val bytes = readStableRegularFile(root, "$id/job.json",
                    minOf(MAX_METADATA_BYTES.toLong(), remaining)).bytes
                remaining -= bytes.size
                accept(decodeJob(id, bytes))
            }
        }
        checkProgress()
    }

    private fun jobDirectory(jobId: String): Path {
        if (jobId.isBlank() || !jobId.matches(Regex("[a-f0-9]{32}"))) {
            throw JobStoreException("invalid job id: $jobId")
        }
        return root.resolve(jobId)
    }

    // Admissions must also fit every later record shape updateStatus can publish.
    private fun requireStatusUpdateHeadroom(job: Job) {
        val reserved = job.copy(
            status = "analyzing",
            updatedAt = MAXIMUM_UPDATE_TIMESTAMP,
            statusMessage = STATUS_MESSAGE_RESERVE,
        )
        try {
            OracleJson.canonicalBytes(reserved.toJson(), METADATA_LIMITS)
        } catch (_: StrictJsonException) {
            throw InvalidUploadException("job metadata exceeds the 256 KiB limit once later status updates are reserved")
        }
    }

    private fun persist(job: Job, jobDir: Path = jobDirectory(job.id).createDirectories()) {
        val bytes = encodeMetadata(job)
        val temporary = Files.createTempFile(jobDir, ".job-metadata-", ".tmp")
        try {
            metadataPublisher.writeAndForce(temporary, bytes)
            metadataPublisher.replace(temporary, jobDir.resolve("job.json"))
            metadataPublisher.confirmDirectory(jobDir)
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    private fun encodeMetadata(job: Job): ByteArray {
        // Bound the encoder's string-byte accounting allocation before it sees caller-provided text.
        require(job.filename.length <= MAX_METADATA_BYTES) { "job metadata exceeds the 256 KiB limit" }
        return try {
            OracleJson.canonicalBytes(job.toJson(), METADATA_LIMITS)
        } catch (_: StrictJsonException) {
            throw IllegalArgumentException("job metadata exceeds the 256 KiB limit or contains invalid JSON text")
        }
    }

    internal companion object {
        const val MAX_STATUS_MESSAGE_CHARACTERS = 500
        const val MAX_INPUT_BYTES = 32 * 1024 * 1024
        const val MAX_METADATA_BYTES = 256 * 1024
        val METADATA_LIMITS = StrictJsonLimits(
            maximumCanonicalBytes = MAX_METADATA_BYTES,
            maximumStringBytes = MAX_METADATA_BYTES,
            maximumTotalStringBytes = MAX_METADATA_BYTES,
            maximumDepth = 8,
            maximumNodes = 128,
        )
        val VALID_STATUSES = setOf("uploaded", "queued", "analyzing", "complete", "failed")
        val STATUS_MESSAGE_RESERVE = "\u0001".repeat(500)
        const val MAXIMUM_UPDATE_TIMESTAMP = "9999-12-31T23:59:59.999999999Z"
    }
}

/**
 * A second name can be a hard link created inside the job tree to bytes owned elsewhere. Descriptor
 * pinning contains the path, not the inode, so browser-readable job files must have exactly one name.
 */
private fun StableRegularFile.requireSingleName(kind: String): StableRegularFile {
    if (identity.linkCount != 1) throw JobStoreException("$kind has more than one filesystem name")
    return this
}

fun ElfMetadata.toJson(): JsonObject = buildJsonObject {
    put("format", format)
    put("endianness", endianness)
    put("elf_version", elfVersion.toLong())
    put("os_abi", osAbi)
    put("object_type", objectType)
    put("machine", machine)
    put("entry_point", entryPoint.toLong())
    put("elf_header_size", elfHeaderSize.toInt())
    put("program_header_count", programHeaderCount.toInt())
    put("section_header_count", sectionHeaderCount.toInt())
    put("section_name_table_index", sectionNameTableIndex.toInt())
}

private fun JsonObject.toElfMetadata(): ElfMetadata {
    require(keys == setOf("format", "endianness", "elf_version", "os_abi", "object_type", "machine",
        "entry_point", "elf_header_size", "program_header_count", "section_header_count", "section_name_table_index")) {
        "job ELF metadata has missing or unsupported fields"
    }
    fun unsignedShort(name: String): UShort = long(name).also {
        require(it in 0..65535) { "job ELF metadata integer is out of range" }
    }.toUShort()
    return ElfMetadata(
        format = string("format"),
        endianness = string("endianness"),
        elfVersion = long("elf_version").also {
            require(it in 0..UInt.MAX_VALUE.toLong()) { "job ELF metadata version is out of range" }
        }.toUInt(),
        osAbi = string("os_abi"),
        objectType = string("object_type"),
        machine = string("machine"),
        // Existing metadata encodes this ULong using its signed Long bit representation.
        entryPoint = long("entry_point").toULong(),
        elfHeaderSize = unsignedShort("elf_header_size"),
        programHeaderCount = unsignedShort("program_header_count"),
        sectionHeaderCount = unsignedShort("section_header_count"),
        sectionNameTableIndex = unsignedShort("section_name_table_index"),
    )
}

private fun JsonObject.string(name: String): String = getValue(name).jsonPrimitive.let {
    require(it.isString) { "job metadata requires a JSON string" }
    it.content
}
private fun JsonObject.optionalString(name: String): String? =
    if (get(name) == null || get(name) == JsonNull) null else string(name)
private fun JsonObject.int(name: String): Int = long(name).also {
    require(it in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) { "job metadata integer is out of range" }
}.toInt()
private fun JsonObject.long(name: String): Long = getValue(name).jsonPrimitive.let {
    require(!it.isString) { "job metadata requires a JSON integer" }
    requireNotNull(it.longOrNull) { "job metadata requires a JSON integer" }
}
private fun JsonObject.jsonObject(name: String): JsonObject = getValue(name).jsonObject

/** A staged run sidecar: [publish] atomically replaces its final name; [discard] removes whatever is still staged. */
internal class StagedRunSidecar internal constructor(private val temporary: Path, private val destination: Path, private val directory: Path) {
    fun publish() {
        AtomicJobMetadataPublisher.replace(temporary, destination)
        AtomicJobMetadataPublisher.confirmDirectory(directory)
    }
    fun discard() { Files.deleteIfExists(temporary) }
}

/**
 * Reserved run-level sidecar names: the final names under `reports/runs/<run>/` and their staging files. They are
 * server-owned accelerators, never legacy report artifacts: listings and the path-based attachment route refuse them.
 */
internal object RunSidecars {
    const val STRUCTURE_PROJECTION = "structure-projection-v1.bin"
    val NAMES = setOf(STRUCTURE_PROJECTION)
    const val STAGING_SUFFIX = ".staged"
    fun stagingPrefix(name: String) = ".$name."

    /** Whether [relativePath] (store-relative, e.g. `reports/runs/<run>/<name>`) names a reserved sidecar or its staging file. */
    fun isReserved(relativePath: String): Boolean {
        val segments = relativePath.split('/')
        if (segments.size != 4 || segments[0] != "reports" || segments[1] != "runs" || segments[2].isEmpty()) return false
        val name = segments[3]
        return name in NAMES || NAMES.any { name.startsWith(stagingPrefix(it)) && name.endsWith(STAGING_SUFFIX) }
    }
}
