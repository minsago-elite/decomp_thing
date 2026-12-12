package decompengine.oracle.fulltree

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.NativeLong
import com.sun.jna.Platform
import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.oracle.core.OracleArtifactLimits
import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.OracleSchemas
import decompengine.oracle.core.StrictJsonLimits
import java.io.InputStream
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.util.EnumSet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class FullTreeControlException(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Explicit implementation bounds for the Kotlin/JVM full-tree control plane.
 *
 * Archive-index and DWARF-metadata byte budgets charge exact UTF-8 payload bytes plus a fixed
 * per-record allowance. They bound attacker-controlled materialization but are not a JVM
 * resident-set guarantee; object-layout overhead and the cooperating process remain outside that
 * model. XZ decoder memory and on-disk DWARF scratch have independent enforced limits.
 */
data class FullTreeControlLimits(
    val maximumScopeBytes: Int = 1024 * 1024,
    val maximumSourceLockBytes: Int = 4 * 1024 * 1024,
    val maximumArtifactManifestBytes: Int = 32 * 1024 * 1024,
    val maximumBuildRecordBytes: Int = 4 * 1024 * 1024,
    val maximumInventoryBytes: Int = 32 * 1024 * 1024,
    val maximumSourceInventoryBytes: Int = 32 * 1024 * 1024,
    val maximumRichArtifactBytes: Long = 1024L * 1024L * 1024L,
    val maximumSourceArchiveBytes: Long = 512L * 1024L * 1024L,
    val maximumExpandedArchiveBytes: Long = 8L * 1024L * 1024L * 1024L,
    val maximumArchiveMembers: Int = 200_000,
    val maximumArchiveMetadataBytes: Int = 1024 * 1024,
    val maximumArchiveEntryBytes: Long = 512L * 1024L * 1024L,
    val maximumArchivePathBytes: Int = 4096,
    val maximumArchiveComponentBytes: Int = 255,
    val maximumArchiveLinkBytes: Int = 255,
    val maximumArchiveIndexBytes: Long = 64L * 1024L * 1024L,
    val maximumArchiveSelectedBytes: Int = 1024 * 1024,
    val maximumXzDecoderMemoryKiB: Int = 256 * 1024,
    val maximumDwarfSectionBytes: Long = 4L * 1024L * 1024L * 1024L,
    val maximumDwarfScratchBytes: Long = 8L * 1024L * 1024L * 1024L,
    val maximumDwarfMetadataBytes: Long = 256L * 1024L * 1024L,
    val maximumDwarfAttributeBytes: Int = 16 * 1024 * 1024,
    val maximumDwarfParseSteps: Long = 100_000_000L,
    val maximumCompilationUnits: Int = 1_000_000,
    val maximumAbbreviationDeclarationsPerUnit: Int = 100_000,
    val maximumAbbreviationAttributesPerUnit: Int = 10_000,
    val maximumWorkers: Int = 32,
) {
    init {
        require(maximumScopeBytes in 1..64 * 1024 * 1024)
        require(maximumSourceLockBytes in 1..64 * 1024 * 1024)
        require(maximumArtifactManifestBytes in 1..64 * 1024 * 1024)
        require(maximumBuildRecordBytes in 1..64 * 1024 * 1024)
        require(maximumInventoryBytes in 1..64 * 1024 * 1024)
        require(maximumSourceInventoryBytes in 1..64 * 1024 * 1024)
        require(maximumRichArtifactBytes in 1L..1024L * 1024L * 1024L)
        require(maximumSourceArchiveBytes in 1L..512L * 1024L * 1024L)
        require(maximumExpandedArchiveBytes in 1L..8L * 1024L * 1024L * 1024L)
        require(maximumArchiveMembers in 1..200_000)
        require(maximumArchiveMetadataBytes in 1..1024 * 1024)
        require(maximumArchiveEntryBytes in 1L..512L * 1024L * 1024L)
        require(maximumArchivePathBytes in 1..4096)
        require(maximumArchiveComponentBytes in 1..255)
        require(maximumArchiveLinkBytes in 1..255)
        require(maximumArchiveIndexBytes in 1L..64L * 1024L * 1024L)
        require(maximumArchiveSelectedBytes in 0..1024 * 1024)
        require(maximumXzDecoderMemoryKiB in 1..256 * 1024)
        require(maximumDwarfSectionBytes in 1L..8L * 1024L * 1024L * 1024L)
        require(maximumDwarfScratchBytes in 1L..16L * 1024L * 1024L * 1024L)
        require(maximumDwarfMetadataBytes in 1L..1024L * 1024L * 1024L)
        require(maximumDwarfAttributeBytes in 1..64 * 1024 * 1024)
        require(maximumDwarfParseSteps in 1L..1_000_000_000L)
        require(maximumCompilationUnits in 1..1_000_000)
        require(maximumAbbreviationDeclarationsPerUnit in 1..1_000_000)
        require(maximumAbbreviationAttributesPerUnit in 1..100_000)
        require(maximumWorkers in 1..32)
    }
}

internal val FULL_TREE_CODE_POINT_ORDER: Comparator<String> = Comparator { left, right ->
    var leftOffset = 0
    var rightOffset = 0
    while (leftOffset < left.length && rightOffset < right.length) {
        val leftPoint = Character.codePointAt(left, leftOffset)
        val rightPoint = Character.codePointAt(right, rightOffset)
        if (leftPoint != rightPoint) return@Comparator leftPoint.compareTo(rightPoint)
        leftOffset += Character.charCount(leftPoint)
        rightOffset += Character.charCount(rightPoint)
    }
    (left.length - leftOffset).compareTo(right.length - rightOffset)
}

internal fun readCanonicalControlObject(
    path: Path,
    maximumBytes: Int,
    label: String,
    schemaName: String? = null,
): Pair<JsonObject, ByteArray> {
    val bytes = try {
        OracleArtifacts.read(path, OracleArtifactLimits(maximumBytes)).bytes
    } catch (failure: Exception) {
        throw FullTreeControlException("cannot read authenticated $label", failure)
    }
    if (bytes.isEmpty()) throw FullTreeControlException("$label must not be empty")
    val document = try {
        OracleJson.parseCanonical(bytes, controlJsonLimits(maximumBytes)) as? JsonObject
            ?: throw FullTreeControlException("$label root must be an object")
    } catch (failure: FullTreeControlException) {
        throw failure
    } catch (failure: Exception) {
        throw FullTreeControlException("$label is not strict canonical JSON", failure)
    }
    if (schemaName != null) {
        try {
            OracleSchemas.validate(schemaName, document)
        } catch (failure: Exception) {
            throw FullTreeControlException("$label fails its bundled schema", failure)
        }
    }
    return document to bytes
}

internal fun snapshotControlObject(
    value: JsonObject,
    maximumBytes: Int,
    label: String,
    schemaName: String? = null,
    checkpoint: (String) -> Unit = {},
): Pair<JsonObject, ByteArray> {
    val bytes = try {
        OracleJson.canonicalBytes(value, controlJsonLimits(maximumBytes), checkpoint)
    } catch (failure: Exception) {
        throw FullTreeControlException("$label exceeds strict JSON limits", failure)
    }
    val snapshot = try {
        OracleJson.parseCanonical(bytes, controlJsonLimits(maximumBytes), checkpoint) as JsonObject
    } catch (failure: Exception) {
        throw FullTreeControlException("$label cannot be snapshotted as strict canonical JSON", failure)
    }
    if (schemaName != null) {
        try {
            checkpoint("before validating $label schema")
            OracleSchemas.validate(schemaName, snapshot)
            checkpoint("after validating $label schema")
        } catch (failure: Exception) {
            throw FullTreeControlException("$label fails its bundled schema", failure)
        }
    }
    return snapshot to bytes
}

internal fun controlJsonLimits(maximumBytes: Int): StrictJsonLimits = StrictJsonLimits(
    maximumInputBytes = maximumBytes,
    maximumCanonicalBytes = maximumBytes,
    maximumDepth = 128,
    maximumNodes = 1_000_000,
    maximumStringBytes = minOf(maximumBytes, 1024 * 1024),
    maximumTotalStringBytes = maximumBytes,
)

internal fun publishCanonicalControl(
    path: Path,
    document: JsonObject,
    maximumBytes: Int,
): ByteArray {
    val bytes = try {
        OracleJson.canonicalBytes(document, controlJsonLimits(maximumBytes))
    } catch (failure: Exception) {
        throw FullTreeControlException("control-plane output exceeds its canonical byte limit", failure)
    }
    try {
        OracleArtifacts.publishAtomically(path, bytes, OracleArtifactLimits(maximumBytes))
    } catch (failure: Exception) {
        throw FullTreeControlException("cannot atomically publish control-plane output", failure)
    }
    return bytes
}

internal fun requireDistinctControlOutput(
    output: Path,
    vararg inputs: Pair<String, Path>,
) {
    val normalizedOutput = output.toAbsolutePath().normalize()
    inputs.forEach { (label, input) ->
        if (normalizedOutput == input.toAbsolutePath().normalize()) {
            throw FullTreeControlException("control-plane output must not replace its $label input")
        }
    }
}

internal fun unsupportedForeignOwnerLeaseMessage(label: String, effectiveUid: Int, fileUid: Int): String =
    "$label has an unsupported foreign non-root owner and cannot be leased " +
        "(effectiveUid=$effectiveUid fileUid=$fileUid)"

private enum class MutationInvalidationScope { TARGETED, WATCH, GLOBAL }

private enum class MutationInvalidationReason {
    FILE_EVENT, PARENT_NAME_MATCH, PARENT_NAMELESS, BOUND_IGNORED, QUEUE_SENTINEL,
    QUEUE_OVERFLOW, UNKNOWN_WATCH, INCOMPATIBLE_BINDING, REMOVE_WATCH_ERROR,
    RETIRED_WATCH_REUSE, RETIRED_CAPACITY,
    READ_EOF, READ_ERROR, TRUNCATED_HEADER, INVALID_NAME_LENGTH, UNTERMINATED_NAME,
}

private data class MutationInvalidation(
    val registrationId: Long,
    val componentOrdinal: Int,
    val componentCount: Int,
    val componentRole: String,
    val parentDevice: Long,
    val parentInode: Long,
    val parentMountId: Long,
    val selectedDevice: Long,
    val selectedInode: Long,
    val selectedMountId: Long,
    val parentWatch: Int,
    val parentGeneration: Long,
    val fileWatch: Int,
    val fileGeneration: Long,
    val triggeringBindingKind: String,
    val triggeringGeneration: Long,
    val reason: MutationInvalidationReason,
    val scope: MutationInvalidationScope,
    val rawMask: Int,
    val watchDescriptor: Int,
    val nameLength: Int,
    val nameMatch: String,
    val sequence: Long,
    val elapsedNanos: Long,
    val operation: String = "EVENT",
    val errno: Int = 0,
    val readCount: Long = 0,
    val readOffset: Int = 0,
    val counterSaturated: Boolean = false,
    val watchHistory: String? = null,
)

private class MutationDiagnostic(message: String) : RuntimeException(message, null, false, false)

private const val MUTATION_DIAGNOSTIC_MAX_BYTES = 2 * 1024

private fun attachMutationDiagnostic(failure: FullTreeControlException, event: MutationInvalidation) {
    attachMutationDiagnostic(failure, event, null)
}

private fun attachMutationDiagnostic(
    failure: FullTreeControlException,
    event: MutationInvalidation,
    rejectingRegistrationId: Long?,
) {
    if (failure.suppressed.any { it is MutationDiagnostic }) return
    val message = buildString {
        append("stable-control mutation diagnostic: ")
        append("registration=").append(event.registrationId)
        append(", component=").append(event.componentOrdinal).append('/').append(event.componentCount)
        append(", role=").append(event.componentRole)
        append(", parent=").append(event.parentDevice).append(':').append(event.parentInode)
            .append(':').append(event.parentMountId)
        append(", selected=").append(event.selectedDevice).append(':').append(event.selectedInode)
            .append(':').append(event.selectedMountId)
        append(", parentWatch=").append(event.parentWatch).append('@').append(event.parentGeneration)
        append(", fileWatch=").append(event.fileWatch).append('@').append(event.fileGeneration)
        append(", trigger=").append(event.triggeringBindingKind).append('@').append(event.triggeringGeneration)
        append(", reason=").append(event.reason.name)
        append(", scope=").append(event.scope.name)
        append(", mask=").append(event.rawMask.toUInt().toString(16))
        append(", watch=").append(event.watchDescriptor)
        append(", nameLength=").append(event.nameLength)
        append(", nameMatch=").append(event.nameMatch)
        append(", sequence=").append(event.sequence)
        if (rejectingRegistrationId != null && rejectingRegistrationId != event.registrationId) {
            append(", rejectingRegistration=").append(rejectingRegistrationId)
        }
        append(", observedElapsedNanos=").append(event.elapsedNanos)
        append(", operation=").append(event.operation)
        append(", errno=").append(event.errno)
        append(", readCount=").append(event.readCount)
        append(", readOffset=").append(event.readOffset)
        append(", counterSaturated=").append(event.counterSaturated)
        event.watchHistory?.let { append(it) }
    }
    var bounded = message
    while (bounded.toByteArray(Charsets.UTF_8).size > MUTATION_DIAGNOSTIC_MAX_BYTES) {
        bounded = bounded.dropLast(1)
    }
    runCatching { failure.addSuppressed(MutationDiagnostic(bounded)) }
}

/** Stable bounded access to a descriptor-selected authenticated input. */
internal class StableControlFile private constructor(
    private val authenticatedSize: Long,
    private val maximumBytes: Long,
    private val label: String,
    private val parentChain: StableControlParentChain,
    private val name: String,
    private val readable: LinuxDescriptor,
    private val parentIdentity: LinuxFileIdentity,
    private val selectedIdentity: LinuxFileIdentity,
    private val readableIdentity: LinuxFileIdentity,
    private val lastModifiedTime: FileTime,
    private val selectedChangeTime: FileTime,
    private val mutationWatch: MutationRegistration,
    private val readLease: ReadLeaseRegistration,
    private val authenticationCheckpoint: (String) -> Unit,
) : AutoCloseable {
    private val initialSha256: String
    private var closed = false

    /** Initial descriptor-selected content identity, retained without reopening the pathname. */
    internal val authenticatedSha256: String
        get() {
            check(!closed) { "$label is already closed" }
            return initialSha256
        }

    val size: Long
        get() = authenticatedSize

    init {
        authenticationCheckpoint("before $label initial authentication")
        requireCurrentMetadata("$label initial selection")
        initialSha256 = digest(authenticationCheckpoint, "$label initial authentication")
        requireCurrentMetadata("$label initial authentication")
    }

    @Synchronized
    fun readAt(position: Long, destination: ByteArray, offset: Int, length: Int): Int {
        if (offset < 0 || length < 0 || offset > destination.size - length) {
            throw IndexOutOfBoundsException()
        }
        if (position < 0L || position > size) {
            throw FullTreeControlException("large control input read position exceeds its authenticated file")
        }
        if (length == 0) return 0
        if (position == size) return -1
        val requested = minOf(
            length.toLong(),
            size - position,
            STABLE_CONTROL_BUFFER_BYTES.toLong(),
        ).toInt()
        val read = readDescriptorAt(position, destination, offset, requested)
        if (read <= 0) throw FullTreeControlException("large control input ended during positional reading")
        return read
    }

    @Synchronized
    fun sha256(
        checkpoint: (String) -> Unit = {},
        label: String = "large control input",
    ): String = digest(checkpoint, label)

    private fun digest(
        checkpoint: (String) -> Unit,
        label: String,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STABLE_CONTROL_BUFFER_BYTES)
        var position = 0L
        while (position < size) {
            val requested = minOf(buffer.size.toLong(), size - position).toInt()
            val read = readDescriptorAt(position, buffer, 0, requested)
            if (read <= 0) throw FullTreeControlException("large control input ended while hashing")
            digest.update(buffer, 0, read)
            position = Math.addExact(position, read.toLong())
            checkpoint("while hashing $label")
            mutationWatch.requireQuiet(label)
        }
        checkpoint("after hashing $label")
        mutationWatch.requireQuiet(label)
        return digest.digest().hex()
    }

    @Synchronized
    fun readExactly(
        offset: Long,
        length: Int,
        label: String,
        checkpoint: (String) -> Unit = {},
    ): ByteArray {
        if (offset < 0L || length < 0 || offset > size - length.toLong()) {
            throw FullTreeControlException("$label range exceeds its authenticated input")
        }
        val result = ByteArray(length)
        var position = offset
        var destinationOffset = 0
        while (destinationOffset < result.size) {
            val read = readDescriptorAt(position, result, destinationOffset, result.size - destinationOffset)
            if (read <= 0) throw FullTreeControlException("$label ended during a bounded read")
            position = Math.addExact(position, read.toLong())
            destinationOffset += read
            checkpoint("while reading $label")
        }
        checkpoint("after reading $label")
        return result
    }

    @Synchronized
    fun slice(offset: Long = 0L, length: Long = size): InputStream {
        if (offset < 0L || length < 0L || offset > size - length) {
            throw FullTreeControlException("large control input slice exceeds its authenticated file")
        }
        return object : InputStream() {
            private var position = offset
            private var remaining = length

            override fun read(): Int {
                val single = ByteArray(1)
                return if (read(single, 0, 1) < 0) -1 else single[0].toInt() and 0xff
            }

            override fun read(bytes: ByteArray, offsetInArray: Int, lengthInArray: Int): Int {
                if (offsetInArray < 0 || lengthInArray < 0 || offsetInArray > bytes.size - lengthInArray) {
                    throw IndexOutOfBoundsException()
                }
                if (lengthInArray == 0) return 0
                if (remaining == 0L) return -1
                val requested = minOf(lengthInArray.toLong(), remaining).toInt()
                val read = this@StableControlFile.readAt(position, bytes, offsetInArray, requested)
                if (read <= 0) throw FullTreeControlException("large control input ended during streaming")
                position = Math.addExact(position, read.toLong())
                remaining -= read.toLong()
                return read
            }
        }
    }

    @Synchronized
    fun requireSingleLink(label: String) {
        check(!closed) { "stable control file is closed" }
        readLease.requireHeld(label)
        val current = readable.whileOpen(LinuxFilesystemSyscalls::identity)
        if (current.linkCount != 1 || selectedIdentity.linkCount != 1) {
            throw FullTreeControlException("$label must remain a single-link regular file")
        }
        requireCurrentMetadata(label)
    }

    @Synchronized
    fun verifyUnchanged(label: String) {
        authenticationCheckpoint("before $label terminal authentication")
        requireCurrentMetadata("$label before terminal authentication")
        val terminalSha256 = digest(authenticationCheckpoint, "$label terminal authentication")
        requireCurrentMetadata("$label after terminal authentication")
        if (terminalSha256 != initialSha256) {
            throw FullTreeControlException("$label changed bytes during use")
        }
    }

    /** Checks the original path binding and mutation history without hashing or invoking callbacks. */
    @Synchronized
    internal fun requirePathAndIdentity(label: String) {
        check(!closed) { "stable control file is closed" }
        readLease.requireHeld(label)
        requireCurrentMetadata(label)
    }

    /**
     * Proves continuity of an already pinned inode across an intentional parent-directory rename.
     * Callers must separately authenticate the relocated pathname. This neither clears mutation
     * history nor changes the original path binding used by ordinary reads and [verifyUnchanged].
     */
    @Synchronized
    internal fun requireRetainedLeaseAndIdentity(label: String) {
        check(!closed) { "stable control file is closed" }
        readLease.requireHeld(label)
        val current = readable.whileOpen(LinuxFilesystemSyscalls::identity)
        if (!sameStableControlIdentity(selectedIdentity, current) ||
            !sameStableControlIdentity(readableIdentity, current)
        ) {
            throw FullTreeControlException("$label retained read descriptor changed identity or metadata")
        }
        requireStableControlFile(current, label)
        val attributes = descriptorAttributes(readable, label)
        val currentChangeTime = descriptorChangeTime(readable, label)
        if (
            attributes.size() != size || attributes.size() !in 1L..maximumBytes ||
            attributes.lastModifiedTime() != lastModifiedTime || !attributes.isRegularFile ||
            attributes.isSymbolicLink || currentChangeTime != selectedChangeTime
        ) {
            throw FullTreeControlException("$label changed size, type, timestamps, or retained read state")
        }
        readLease.requireHeld(label)
    }

    private fun readDescriptorAt(position: Long, destination: ByteArray, offset: Int, length: Int): Int {
        check(!closed) { "stable control file is closed" }
        readLease.requireHeld(label)
        mutationWatch.requireQuiet(label)
        requireStableContentChangeTime(label)
        val requested = minOf(length, STABLE_CONTROL_BUFFER_BYTES)
        val bytes = PositionedReader.read(readable, position, requested)
        requireStableContentChangeTime(label)
        mutationWatch.requireQuiet(label)
        readLease.requireHeld(label)
        bytes.copyInto(destination, offset)
        return bytes.size
    }

    private fun requireStableContentChangeTime(label: String) {
        if (descriptorChangeTime(readable, label) != selectedChangeTime) {
            throw FullTreeControlException("$label changed inode ctime while descriptor-bound bytes were in use")
        }
    }

    private fun requireCurrentMetadata(description: String) {
        check(!closed) { "stable control file is closed" }
        readLease.requireHeld(description)
        mutationWatch.requireQuiet(description)
        val currentReadable = readable.whileOpen(LinuxFilesystemSyscalls::identity)
        if (!sameStableControlIdentity(selectedIdentity, currentReadable) ||
            !sameStableControlIdentity(readableIdentity, currentReadable)
        ) {
            throw FullTreeControlException("$description retained read descriptor changed identity or metadata")
        }
        requireStableControlFile(currentReadable, description)
        val currentParent = openCurrentParent(description)
        currentParent.use { parent ->
            val currentParentIdentity = parent.whileOpen(LinuxFilesystemSyscalls::identity)
            if (!sameStableControlParentIdentity(parentIdentity, currentParentIdentity)) {
                throw FullTreeControlException("$description parent path changed identity or metadata")
            }
            requireStableControlParent(currentParentIdentity, "$description parent")
            val named = try {
                parent.whileOpen { parentFd ->
                    LinuxFilesystemSyscalls.openRegularFileAtOrNull(parentFd, name)
                }
            } catch (failure: Exception) {
                throw FullTreeControlException("$description named file cannot be authenticated", failure)
            } ?: throw FullTreeControlException("$description named file disappeared")
            named.use {
                val namedIdentity = named.whileOpen(LinuxFilesystemSyscalls::identity)
                if (!sameStableControlIdentity(selectedIdentity, namedIdentity)) {
                    throw FullTreeControlException("$description named file changed identity or metadata")
                }
            }
        }
        val attributes = descriptorAttributes(readable, description)
        val currentChangeTime = descriptorChangeTime(readable, description)
        if (
            attributes.size() != size || attributes.size() !in 1L..maximumBytes ||
            attributes.lastModifiedTime() != lastModifiedTime || !attributes.isRegularFile ||
            attributes.isSymbolicLink || currentChangeTime != selectedChangeTime
        ) {
            throw FullTreeControlException("$description changed size, type, timestamps, or retained read state")
        }
        mutationWatch.requireQuiet(description)
        readLease.requireHeld(description)
    }

    private fun openCurrentParent(description: String): LinuxDescriptor {
        var current: LinuxDescriptor? = null
        try {
            val openedRoot = LinuxFilesystemSyscalls.openRoot(STABLE_CONTROL_FILESYSTEM_ROOT)
            current = openedRoot
            val currentRootIdentity = openedRoot.whileOpen(LinuxFilesystemSyscalls::identity)
            if (!sameStableControlParentIdentity(parentChain.rootIdentity, currentRootIdentity)) {
                throw FullTreeControlException("$description filesystem root changed identity or metadata")
            }
            parentChain.components.forEach { component ->
                val openedParent = checkNotNull(current)
                val openedChild = openedParent.whileOpen { parentFd ->
                    LinuxFilesystemSyscalls.openDirectoryAt(parentFd, component.name)
                }
                openedParent.close()
                current = openedChild
                val childIdentity = openedChild.whileOpen(LinuxFilesystemSyscalls::identity)
                if (!sameStableControlParentIdentity(component.identity, childIdentity)) {
                    throw FullTreeControlException(
                        "$description parent component ${component.name} changed identity or metadata",
                    )
                }
            }
            val result = checkNotNull(current)
            current = null
            return result
        } catch (failure: FullTreeControlException) {
            throw failure
        } catch (failure: Exception) {
            throw FullTreeControlException("$description parent path cannot be authenticated", failure)
        } finally {
            current?.close()
        }
    }

    private fun descriptorAttributes(descriptor: LinuxDescriptor, label: String): BasicFileAttributes = try {
        descriptor.whileOpen { fd ->
            Files.readAttributes(
                LinuxFilesystemSyscalls.stableDescriptorPath(fd),
                BasicFileAttributes::class.java,
            )
        }
    } catch (failure: Exception) {
        throw FullTreeControlException("$label descriptor attributes are unavailable", failure)
    }

    private fun descriptorChangeTime(descriptor: LinuxDescriptor, label: String): FileTime = try {
        descriptor.whileOpen { fd ->
            val attributes = Files.readAttributes(
                LinuxFilesystemSyscalls.stableDescriptorPath(fd),
                "unix:ctime",
            )
            attributes["ctime"] as? FileTime
                ?: throw FullTreeControlException("$label descriptor change time is unavailable")
        }
    } catch (failure: FullTreeControlException) {
        throw failure
    } catch (failure: Exception) {
        throw FullTreeControlException("$label descriptor change time is unavailable", failure)
    }

    private fun requireStableControlParent(identity: LinuxFileIdentity, label: String) {
        if (
            !identity.isDirectory || identity.isRegularFile || identity.isSymbolicLink ||
            identity.linkCount < 1 || identity.mode and UNTRUSTED_CONTROL_WRITE_MODE != 0
        ) {
            throw FullTreeControlException("$label must be an identified directory without untrusted writes")
        }
    }

    private fun requireStableControlFile(identity: LinuxFileIdentity, label: String) {
        if (
            !identity.isRegularFile || identity.isDirectory || identity.isSymbolicLink ||
            identity.linkCount < 1 || identity.mode and UNTRUSTED_CONTROL_WRITE_MODE != 0
        ) {
            throw FullTreeControlException("$label must be an identified regular file without untrusted writes")
        }
    }

    private fun sameStableControlIdentity(first: LinuxFileIdentity, second: LinuxFileIdentity): Boolean =
        first.key == second.key &&
            first.mountId == second.mountId &&
            first.mode == second.mode &&
            first.uid == second.uid &&
            first.gid == second.gid &&
            first.linkCount == second.linkCount &&
            first.isRegularFile == second.isRegularFile &&
            first.isDirectory == second.isDirectory &&
            first.isSymbolicLink == second.isSymbolicLink

    /** Child-directory membership may change a directory's nlink without changing this pinned parent. */
    private fun sameStableControlParentIdentity(first: LinuxFileIdentity, second: LinuxFileIdentity): Boolean =
        first.key == second.key &&
            first.mountId == second.mountId &&
            first.mode == second.mode &&
            first.uid == second.uid &&
            first.gid == second.gid &&
            first.isRegularFile == second.isRegularFile &&
            first.isDirectory == second.isDirectory &&
            first.isSymbolicLink == second.isSymbolicLink

    private class StableControlParentChain(
        val rootIdentity: LinuxFileIdentity,
        val components: List<StableControlParentComponent>,
    )

    private class StableControlParentComponent(
        val name: String,
        val identity: LinuxFileIdentity,
    )

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        readLease.release()
        readable.close()
        mutationWatch.release()
    }

    private object PositionedReader {
        private val libc: PositionedReadLibC by lazy {
            Native.load(Platform.C_LIBRARY_NAME, PositionedReadLibC::class.java)
        }

        fun read(
            descriptor: LinuxDescriptor,
            position: Long,
            length: Int,
        ): ByteArray = Memory(length.toLong()).use { buffer ->
            var count: Long
            var error: Int
            while (true) {
                count = descriptor.whileOpen { fd ->
                    libc.pread(fd, buffer, NativeLong(length.toLong()), NativeLong(position)).toLong()
                }
                error = if (count < 0L) Native.getLastError() else 0
                if (count >= 0L || error != EINTR) break
            }
            if (count < 0L) {
                throw FullTreeControlException(
                    "descriptor-bound positional read failed with errno $error",
                )
            }
            if (count > length.toLong()) {
                throw FullTreeControlException("descriptor-bound positional read exceeded its requested byte range")
            }
            if (count == 0L) ByteArray(0) else buffer.getByteArray(0L, count.toInt())
        }

        private interface PositionedReadLibC : Library {
            fun pread(fd: Int, buffer: Memory, count: NativeLong, offset: NativeLong): NativeLong
        }

        private const val EINTR = 4
    }

    /**
     * Same-owner mutable inputs require kernel exclusion, not timestamp or fsnotify inference.
     *
     * Every same-UID source retains a Linux read lease for the guard lifetime. A dedicated daemon
     * thread owns the standard SIGIO lease-break signal and consumes it synchronously with
     * sigwait(3), so a hostile break request cannot deliver fatal SIGIO to an arbitrary JVM
     * thread. Standard signals may coalesce, so one notification conservatively poisons every
     * active lease. Every source outside the host-root trust boundary must acquire the kernel
     * exclusion. Permission checks cannot make an arbitrary foreign-owned file safe because its
     * owner may retain a descriptor or shared mapping after visible write permission is revoked.
     * A non-root process may use an unleased uid-0 file only when descriptor-relative access
     * checking proves its own credentials cannot write it; host root is already part of the TCB
     * because it can control the JVM directly.
     */
    private interface ReadLeaseRegistration {
        fun requireHeld(label: String)
        fun release()
    }

    private object ReadLeaseMonitor {
        private val libc: LeaseLibC by lazy { Native.load(Platform.C_LIBRARY_NAME, LeaseLibC::class.java) }
        private val ready = CountDownLatch(1)
        private val registrations = LinkedHashSet<Registration>()
        @Volatile private var monitorTid = -1
        @Volatile private var monitorFailure: Throwable? = null

        private class Registration(
            private val descriptor: LinuxDescriptor,
            private val leased: Boolean,
            private val broken: AtomicBoolean = AtomicBoolean(false),
        ) : ReadLeaseRegistration {
            override fun requireHeld(label: String) {
                if (!leased) return
                synchronized(ReadLeaseMonitor) {
                    requireMonitorAvailable(label)
                    if (this !in registrations || broken.get()) {
                        throw FullTreeControlException("$label read lease was broken")
                    }
                }
                val current = descriptor.whileOpen { fd -> libc.fcntl(fd, F_GETLEASE, 0) }
                if (current != F_RDLCK) {
                    broken.set(true)
                    throw FullTreeControlException("$label read lease is no longer held")
                }
            }

            override fun release() {
                broken.set(true)
                if (!leased) return
                descriptor.whileOpen { fd -> runCatching { libc.fcntl(fd, F_SETLEASE, F_UNLCK) } }
                synchronized(ReadLeaseMonitor) { registrations.remove(this) }
            }

            fun markBroken() = broken.set(true)
        }

        init {
            Thread.ofPlatform().daemon(true).name("stable-control-file-lease-monitor").start {
                val signals = Memory(SIGSET_BYTES.toLong())
                try {
                    if (libc.sigemptyset(signals) != 0 || libc.sigaddset(signals, LEASE_BREAK_SIGNAL) != 0) {
                        throw FullTreeControlException("cannot initialize stable-file lease signal set")
                    }
                    val maskResult = libc.pthread_sigmask(SIG_BLOCK, signals, null)
                    if (maskResult != 0) {
                        throw FullTreeControlException(
                            "cannot block stable-file lease signal (error=$maskResult)",
                        )
                    }
                    monitorTid = libc.gettid()
                    if (monitorTid <= 0) {
                        throw FullTreeControlException("stable-file lease monitor has no Linux thread id")
                    }
                } catch (failure: Throwable) {
                    monitorFailure = failure
                } finally {
                    ready.countDown()
                }
                if (monitorFailure != null) return@start
                val received = Memory(Int.SIZE_BYTES.toLong())
                while (true) {
                    val result = libc.sigwait(signals, received)
                    if (result != 0 || received.getInt(0L) != LEASE_BREAK_SIGNAL) {
                        synchronized(this) {
                            monitorFailure = FullTreeControlException(
                                "stable-file lease monitor stopped (error=$result)",
                            )
                            markAllBroken()
                        }
                        return@start
                    }
                    synchronized(this) { markAllBroken() }
                }
            }
        }

        fun acquire(
            descriptor: LinuxDescriptor,
            identity: LinuxFileIdentity,
            label: String,
        ): ReadLeaseRegistration {
            val effectiveUid = libc.geteuid()
            if (effectiveUid != 0 && identity.uid != effectiveUid) {
                if (identity.uid != 0) {
                    throw FullTreeControlException(
                        unsupportedForeignOwnerLeaseMessage(label, effectiveUid, identity.uid),
                    )
                }
                val writeDenied = descriptor.whileOpen { fd -> effectiveWriteAccessDenied(fd, label) }
                if (!writeDenied) {
                    throw FullTreeControlException(
                        "$label is host-root-owned but remains writable by the effective credentials",
                    )
                }
                return Registration(descriptor, leased = false)
            }
            awaitReady(label)
            val registration = Registration(descriptor, leased = true)
            synchronized(this) {
                requireMonitorAvailable(label)
                registrations.add(registration)
            }
            try {
                descriptor.whileOpen { fd ->
                    val owner = Memory(2L * Int.SIZE_BYTES)
                    owner.setInt(0L, F_OWNER_TID)
                    owner.setInt(Int.SIZE_BYTES.toLong(), monitorTid)
                    fcntlPointer(fd, F_SETOWN_EX, owner, "$label lease signal owner")
                    fcntlInt(fd, F_SETSIG, LEASE_BREAK_SIGNAL, "$label lease signal")
                    fcntlInt(fd, F_SETLEASE, F_RDLCK, "$label read lease")
                    if (libc.fcntl(fd, F_GETLEASE, 0) != F_RDLCK) {
                        throw FullTreeControlException("$label read lease was broken during acquisition")
                    }
                }
                registration.requireHeld(label)
                return registration
            } catch (failure: Throwable) {
                registration.markBroken()
                synchronized(this) { registrations.remove(registration) }
                descriptor.whileOpen { fd -> runCatching { libc.fcntl(fd, F_SETLEASE, F_UNLCK) } }
                if (failure is FullTreeControlException) throw failure
                throw FullTreeControlException("cannot acquire $label read lease", failure)
            }
        }

        private fun awaitReady(label: String) {
            try {
                ready.await()
            } catch (failure: InterruptedException) {
                Thread.currentThread().interrupt()
                throw FullTreeControlException("interrupted while starting $label read-lease monitor", failure)
            }
        }

        private fun requireMonitorAvailable(label: String) {
            monitorFailure?.let { failure ->
                throw FullTreeControlException("$label read-lease monitor is unavailable", failure)
            }
            if (monitorTid <= 0) throw FullTreeControlException("$label read-lease monitor is unavailable")
        }

        private fun markAllBroken() {
            registrations.forEach(Registration::markBroken)
        }

        private fun effectiveWriteAccessDenied(fd: Int, label: String): Boolean {
            val result = libc.syscall(
                NativeLong(SYS_FACCESSAT2.toLong()),
                fd,
                "",
                W_OK,
                AT_EMPTY_PATH or AT_EACCESS,
            ).toLong()
            if (result == 0L) return false
            val error = Native.getLastError()
            if (error == EACCES) return true
            throw FullTreeControlException(
                "cannot prove $label lacks effective write authority (errno=$error)",
            )
        }

        private fun fcntlInt(fd: Int, command: Int, argument: Int, label: String) {
            if (libc.fcntl(fd, command, argument) < 0) {
                val error = Native.getLastError()
                throw FullTreeControlException("cannot establish $label (errno=$error)")
            }
        }

        private fun fcntlPointer(fd: Int, command: Int, argument: Memory, label: String) {
            if (libc.fcntl(fd, command, argument) < 0) {
                val error = Native.getLastError()
                throw FullTreeControlException("cannot establish $label (errno=$error)")
            }
        }

        private interface LeaseLibC : Library {
            fun fcntl(fd: Int, command: Int, argument: Int): Int
            fun fcntl(fd: Int, command: Int, argument: Memory): Int
            fun geteuid(): Int
            fun gettid(): Int
            fun syscall(number: NativeLong, fd: Int, path: String, mode: Int, flags: Int): NativeLong
            fun sigemptyset(set: Memory): Int
            fun sigaddset(set: Memory, signal: Int): Int
            fun pthread_sigmask(how: Int, set: Memory, previous: Memory?): Int
            fun sigwait(set: Memory, signal: Memory): Int
        }

        private const val SIGSET_BYTES = 128
        private const val SIG_BLOCK = 0
        // Standard SIGIO cannot exhaust the realtime queue and fall back to fatal process delivery.
        // F_OWNER_TID confines it to the monitor thread, where it remains blocked for sigwait(3).
        private const val LEASE_BREAK_SIGNAL = 29 // Linux SIGIO on x86-64 and aarch64.
        private const val F_OWNER_TID = 0
        private const val F_SETSIG = 10
        private const val F_SETOWN_EX = 15
        private const val F_SETLEASE = 1024
        private const val F_GETLEASE = 1025
        private const val F_RDLCK = 0
        private const val F_UNLCK = 2
        private const val SYS_FACCESSAT2 = 439
        private const val W_OK = 2
        private const val AT_EACCESS = 0x200
        private const val AT_EMPTY_PATH = 0x1000
        private const val EACCES = 13
    }

    private interface MutationRegistration {
        fun requireQuiet(label: String)
        fun release()
        fun firstInvalidation(): MutationInvalidation?
        fun registrationId(): Long?
    }

    private class CompositeMutationRegistration(
        private val registrations: List<MutationRegistration>,
    ) : MutationRegistration {
        override fun release() {
            registrations.asReversed().forEach { registration -> runCatching { registration.release() } }
        }

        override fun firstInvalidation(): MutationInvalidation? = registrations
            .mapNotNull(MutationRegistration::firstInvalidation)
            .minByOrNull(MutationInvalidation::sequence)

        override fun registrationId(): Long? = null

        override fun requireQuiet(label: String) {
            for (registration in registrations) {
                try {
                    registration.requireQuiet(label)
                } catch (failure: FullTreeControlException) {
                    val event = firstInvalidation()
                    if (event != null) attachMutationDiagnostic(failure, event, registration.registrationId())
                    throw failure
                }
            }
        }
    }

    /** One process-wide inotify descriptor multiplexes every stable-file parent and inode watch. */
    private class MutationMonitor(private val libc: InotifyLibC, private val clock: () -> Long = System::nanoTime) {
        companion object {
            val instance: MutationMonitor by lazy {
                MutationMonitor(Native.load(Platform.C_LIBRARY_NAME, InotifyLibC::class.java))
            }

            private const val INOTIFY_READ_BYTES = 64 * 1024
            private const val MAX_RECENT_TRANSITIONS = 256
            private const val MAX_REPORTED_TRANSITIONS = 8
            private const val MAX_RETIRED_WATCHES = 256
            private const val INOTIFY_EVENT_HEADER_BYTES = 4 * Int.SIZE_BYTES
            private const val INOTIFY_QUEUE_WATCH = -1
            private const val O_NONBLOCK = 0x800
            private const val O_CLOEXEC = 0x80000
            private const val EAGAIN = 11
            private const val EINTR = 4
            private const val EINVAL = 22
            private const val IN_MODIFY = 0x00000002
            private const val IN_ATTRIB = 0x00000004
            private const val IN_CLOSE_WRITE = 0x00000008
            private const val IN_MOVED_FROM = 0x00000040
            private const val IN_MOVED_TO = 0x00000080
            private const val IN_CREATE = 0x00000100
            private const val IN_DELETE = 0x00000200
            private const val IN_DELETE_SELF = 0x00000400
            private const val IN_MOVE_SELF = 0x00000800
            private const val IN_Q_OVERFLOW = 0x00004000
            private const val IN_IGNORED = 0x00008000
            private const val IN_ONLYDIR = 0x01000000
            private const val FILE_MUTATION_MASK =
                IN_MODIFY or IN_ATTRIB or IN_CLOSE_WRITE or IN_DELETE_SELF or IN_MOVE_SELF
            private const val PARENT_MUTATION_MASK =
                IN_ONLYDIR or FILE_MUTATION_MASK or IN_MOVED_FROM or IN_MOVED_TO or IN_CREATE or IN_DELETE
        }

        private var descriptor = -1
        private var buffer: Memory? = null
        private var nextRegistrationId = 1L
        private var nextBindingGeneration = 1L
        private var bindingGenerationSaturated = false
        private var eventSequence = 0L
        private var sequenceSaturated = false
        private var retiredCapacityExceeded = false
        private val startedNanos = clock()
        private val registrations = HashMap<Long, Registration>()
        private val watches = HashMap<Int, WatchBinding>()
        private val retiredWatches = HashMap<Int, RetiredWatch>()
        private val transitions = ArrayDeque<WatchTransition>(MAX_RECENT_TRANSITIONS)
        private var transitionWindowTruncated = false

        private class Registration(
            private val owner: MutationMonitor,
            val id: Long,
            val selectedNameBytes: ByteArray,
            val parentIdentity: LinuxFileIdentity,
            val selectedIdentity: LinuxFileIdentity,
            val componentOrdinal: Int,
            val componentCount: Int,
            var parentWatch: Int = -1,
            var parentGeneration: Long = 0L,
            var fileWatch: Int = -1,
            var fileGeneration: Long = 0L,
            var changed: Boolean = false,
            var firstEvent: MutationInvalidation? = null,
        ) : MutationRegistration {
            override fun requireQuiet(label: String) {
                owner.requireQuiet(this, label)
            }

            override fun release() {
                owner.release(this)
            }
            override fun firstInvalidation(): MutationInvalidation? = firstEvent
            override fun registrationId(): Long = id
        }

        private class WatchBinding(
            val kind: WatchKind,
            val generation: Long,
            val registrations: MutableSet<Long> = LinkedHashSet(),
        )

        private data class RetiredWatch(val kind: WatchKind, val generation: Long)

        private data class EventObservation(
            val sequence: Long,
            val elapsedNanos: Long,
            val rawMask: Int,
            val watchDescriptor: Int,
            val nameLength: Int,
            val triggeringBindingKind: String,
            val triggeringGeneration: Long,
            val counterSaturated: Boolean,
        )

        private enum class Transition {
            BOUND, SHARED, ADD_ERROR, REFUSED_ALIAS, REFUSED_RETIRED, REFUSED_INCOMPATIBLE,
            RETIRED, RETIRE_CAPACITY, REMOVE_OK, REMOVE_ERROR, IGNORED_LIVE, IGNORED_RETIRED,
        }

        private data class WatchTransition(
            val watch: Int,
            val transition: Transition,
            val kind: WatchKind,
            val generation: Long,
            val errno: Int,
        )

        private fun record(watch: Int, transition: Transition, kind: WatchKind, generation: Long, errno: Int = 0) {
            // Failed add calls return -1, which is not a registered watch identity. Keep their
            // errno in the thrown add-failure summary, but never put the sentinel in watch history.
            if (watch < 0 && transition == Transition.ADD_ERROR) return
            if (transitions.size == MAX_RECENT_TRANSITIONS) {
                transitions.removeFirst()
                transitionWindowTruncated = true
            }
            transitions.addLast(WatchTransition(watch, transition, kind, generation, errno))
        }

        // A miss after global window eviction cannot establish that a descriptor was never
        // registered. Within the window, report the most recent matches oldest to newest.
        private fun watchHistory(watch: Int): String {
            val recent = transitions.asReversed().asSequence().filter { it.watch == watch }
                .take(MAX_REPORTED_TRANSITIONS + 1).toList()
            val entries = recent.take(MAX_REPORTED_TRANSITIONS).asReversed().joinToString(",") {
                "${it.transition}:${it.kind}@${it.generation}:${it.errno}"
            }
            return ", transitionWindowTruncated=$transitionWindowTruncated" +
                ", matchingTransitionsOmitted=${recent.size > MAX_REPORTED_TRANSITIONS}, watchHistory=[$entries]"
        }

        private enum class WatchKind { PARENT, FILE }

        @Synchronized
        fun register(
            parent: LinuxDescriptor,
            selected: LinuxDescriptor,
            name: String,
            label: String,
            componentOrdinal: Int,
            componentCount: Int,
            earlierRegistrations: List<MutationRegistration> = emptyList(),
        ): MutationRegistration {
            var registration: Registration? = null
            try {
                ensureOpen(label)
                if (retiredCapacityExceeded) {
                    throw FullTreeControlException("$label mutation monitor exceeded retired watch capacity")
                }
                // Keep this drain inside the catch boundary: while a later component is being
                // installed, it may observe and retain an invalidation for an earlier component
                // before the same read fails on a later record.
                drain(label)
                val opened = Registration(
                    this,
                    nextRegistrationId++,
                    name.toByteArray(Charsets.UTF_8),
                    parent.identity,
                    selected.identity,
                    componentOrdinal,
                    componentCount,
                )
                registration = opened
                registrations[opened.id] = opened
                val parentWatch = parent.whileOpen { fd ->
                    libc.inotify_add_watch(
                        descriptor,
                        LinuxFilesystemSyscalls.stableDescriptorPath(fd).toString(),
                        PARENT_MUTATION_MASK,
                    )
                }
                if (parentWatch < 0) {
                    val error = Native.getLastError()
                    record(parentWatch, Transition.ADD_ERROR, WatchKind.PARENT, 0, error)
                    throw FullTreeControlException(
                        "cannot register $label parent mutation watch (errno=$error)",
                    )
                }
                val parentBinding = bind(parentWatch, WatchKind.PARENT, opened.id, label)
                opened.parentWatch = parentWatch
                opened.parentGeneration = parentBinding.generation

                val fileWatch = selected.whileOpen { fd ->
                    libc.inotify_add_watch(
                        descriptor,
                        LinuxFilesystemSyscalls.stableDescriptorPath(fd).toString(),
                        FILE_MUTATION_MASK,
                    )
                }
                if (fileWatch < 0 || fileWatch == parentWatch) {
                    val error = Native.getLastError()
                    if (fileWatch < 0) {
                        record(fileWatch, Transition.ADD_ERROR, WatchKind.FILE, 0, error)
                    } else {
                        record(fileWatch, Transition.REFUSED_ALIAS, WatchKind.FILE, 0)
                    }
                    throw FullTreeControlException(
                        "cannot register $label file mutation watch (errno=$error)",
                    )
                }
                val fileBinding = bind(fileWatch, WatchKind.FILE, opened.id, label)
                opened.fileWatch = fileWatch
                opened.fileGeneration = fileBinding.generation
                drain(label)
                if (opened.changed) {
                    throw FullTreeControlException("$label mutated while its watches were registered")
                }
                return opened
            } catch (failure: Throwable) {
                if (failure is FullTreeControlException) {
                    val earliest = (earlierRegistrations.asSequence().mapNotNull(MutationRegistration::firstInvalidation) +
                        listOfNotNull(registration?.firstEvent).asSequence())
                        .minByOrNull(MutationInvalidation::sequence)
                    if (earliest != null) {
                        attachMutationDiagnostic(failure, earliest, registration?.id)
                    }
                }
                registration?.let { opened ->
                    registrations.remove(opened.id)
                    unbind(opened.parentWatch, opened.id)
                    unbind(opened.fileWatch, opened.id)
                }
                throw failure
            }
        }

        @Synchronized
        fun requireQuiet(registration: Registration, label: String) {
            if (registrations[registration.id] !== registration) {
                throw FullTreeControlException("$label mutation watch is no longer registered")
            }
            drain(label)
            if (registration.changed) {
                throw FullTreeControlException("$label mutated while descriptor-bound bytes were in use")
            }
        }

        @Synchronized
        fun release(registration: Registration) {
            if (registrations.remove(registration.id) !== registration) return
            runCatching { drain("stable control file") }
            unbind(registration.parentWatch, registration.id)
            unbind(registration.fileWatch, registration.id)
        }

        private fun ensureOpen(label: String) {
            if (descriptor >= 0) return
            val opened = libc.inotify_init1(O_NONBLOCK or O_CLOEXEC)
            if (opened < 0) {
                throw FullTreeControlException("cannot open $label mutation monitor (errno=${Native.getLastError()})")
            }
            descriptor = opened
            buffer = try {
                Memory(INOTIFY_READ_BYTES.toLong())
            } catch (failure: Throwable) {
                descriptor = -1
                libc.close(opened)
                throw failure
            }
        }

        private fun bind(watch: Int, kind: WatchKind, registrationId: Long, label: String): WatchBinding {
            val retired = retiredWatches[watch]
            if (retired != null) {
                record(watch, Transition.REFUSED_RETIRED, kind, 0)
                val observation = observeEvent(watch, 0, 0, retired.kind.name, retired.generation)
                markAllChanged(
                    observation,
                    MutationInvalidationReason.RETIRED_WATCH_REUSE,
                    MutationInvalidationScope.GLOBAL,
                )
                // inotify_add_watch has already created or selected this descriptor. It cannot
                // be represented safely while queued records for the retired generation remain.
                // Remove the newly returned watch best-effort; refusal remains authoritative even
                // if this cleanup itself fails.
                removeWatch(watch, kind, 0)
                throw FullTreeControlException("$label mutation monitor reused a retired watch")
            }
            val binding = watches[watch]
            if (binding != null && binding.kind != kind) {
                record(watch, Transition.REFUSED_INCOMPATIBLE, kind, 0)
                val event = observeEvent(watch, 0, 0, binding.kind.name, binding.generation)
                markAllChanged(
                    event,
                    MutationInvalidationReason.INCOMPATIBLE_BINDING,
                    MutationInvalidationScope.GLOBAL,
                )
                throw FullTreeControlException("$label mutation monitor reused an incompatible watch")
            }
            return watches.getOrPut(watch) {
                WatchBinding(kind, allocateBindingGeneration())
            }.also {
                it.registrations.add(registrationId)
                record(watch, if (binding == null) Transition.BOUND else Transition.SHARED, kind, it.generation)
            }
        }

        private fun allocateBindingGeneration(): Long {
            val generation = nextBindingGeneration
            if (generation == Long.MAX_VALUE) bindingGenerationSaturated = true else nextBindingGeneration++
            return generation
        }

        private fun unbind(watch: Int, registrationId: Long) {
            if (watch < 0) return
            val binding = watches[watch] ?: return
            binding.registrations.remove(registrationId)
            if (binding.registrations.isNotEmpty()) return
            watches.remove(watch)
            if (retiredWatches.size < MAX_RETIRED_WATCHES) {
                retiredWatches[watch] = RetiredWatch(binding.kind, binding.generation)
                record(watch, Transition.RETIRED, binding.kind, binding.generation)
            } else {
                record(watch, Transition.RETIRE_CAPACITY, binding.kind, binding.generation)
                retiredCapacityExceeded = true
                val observation = observeEvent(watch, 0, 0, binding.kind.name, binding.generation)
                markAllChanged(
                    observation,
                    MutationInvalidationReason.RETIRED_CAPACITY,
                    MutationInvalidationScope.GLOBAL,
                )
            }
            removeWatch(watch, binding.kind, binding.generation)
            runCatching { drain("stable control file") }
        }

        private fun removeWatch(watch: Int, kind: WatchKind, generation: Long) {
            val result = libc.inotify_rm_watch(descriptor, watch)
            if (result == 0) {
                record(watch, Transition.REMOVE_OK, kind, generation)
                return
            }
            val error = Native.getLastError()
            record(watch, Transition.REMOVE_ERROR, kind, generation, error)
            if (error != EINVAL) {
                val observation = observeEvent(watch, 0, 0, "${kind.name}_REMOVE", generation)
                markAllChanged(
                    observation,
                    MutationInvalidationReason.REMOVE_WATCH_ERROR,
                    MutationInvalidationScope.GLOBAL,
                    error,
                )
            }
        }

        private fun drain(label: String) {
            val ownedBuffer = buffer ?: throw FullTreeControlException("$label mutation monitor is unavailable")
            while (true) {
                val count = libc.read(descriptor, ownedBuffer, NativeLong(INOTIFY_READ_BYTES.toLong())).toLong()
                val error = if (count < 0L) Native.getLastError() else 0
                when {
                    count > 0L -> inspectEvents(ownedBuffer, count.toInt(), label)
                    count == 0L -> {
                        val observation = observeEvent(-1, 0, 0, "READ", 0)
                        markAllChanged(
                            observation,
                            MutationInvalidationReason.READ_EOF,
                            MutationInvalidationScope.GLOBAL,
                            readCount = count,
                        )
                        throw FullTreeControlException("$label mutation monitor ended unexpectedly")
                    }
                    error == EINTR -> continue
                    error == EAGAIN -> return
                    else -> {
                        val observation = observeEvent(-1, 0, 0, "READ", 0)
                        markAllChanged(
                            observation,
                            MutationInvalidationReason.READ_ERROR,
                            MutationInvalidationScope.GLOBAL,
                            error,
                            readCount = count,
                        )
                        throw FullTreeControlException("$label mutation monitor failed with errno $error")
                    }
                }
            }
        }

        private fun inspectEvents(buffer: Memory, count: Int, label: String) {
            var offset = 0
            while (offset < count) {
                if (count - offset < INOTIFY_EVENT_HEADER_BYTES) {
                    malformedEvent(label, "truncated", MutationInvalidationReason.TRUNCATED_HEADER, offset)
                }
                val watch = buffer.getInt(offset.toLong())
                val mask = buffer.getInt((offset + Int.SIZE_BYTES).toLong())
                val nameLength = buffer.getInt((offset + 3 * Int.SIZE_BYTES).toLong())
                if (nameLength < 0 || nameLength > count - offset - INOTIFY_EVENT_HEADER_BYTES) {
                    malformedEvent(
                        label,
                        "invalid-length",
                        MutationInvalidationReason.INVALID_NAME_LENGTH,
                        offset,
                        observeEvent(watch, mask, nameLength, watches[watch]?.kind?.name ?: "UNKNOWN", watches[watch]?.generation ?: 0L),
                    )
                }
                val binding = watches[watch]
                val observation = observeEvent(
                    watch,
                    mask,
                    nameLength,
                    binding?.kind?.name ?: if (watch == INOTIFY_QUEUE_WATCH) "QUEUE" else "UNKNOWN",
                    binding?.generation ?: 0L,
                )
                if (watch == INOTIFY_QUEUE_WATCH) {
                    markAllChanged(
                        observation,
                        MutationInvalidationReason.QUEUE_SENTINEL,
                        MutationInvalidationScope.GLOBAL,
                    )
                } else if (mask and IN_Q_OVERFLOW != 0) {
                    markAllChanged(
                        observation,
                        MutationInvalidationReason.QUEUE_OVERFLOW,
                        MutationInvalidationScope.GLOBAL,
                    )
                } else {
                    dispatchEvent(buffer, offset, watch, mask, nameLength, label, observation)
                }
                offset = Math.addExact(offset, Math.addExact(INOTIFY_EVENT_HEADER_BYTES, nameLength))
            }
        }

        private fun dispatchEvent(
            buffer: Memory,
            offset: Int,
            watch: Int,
            mask: Int,
            nameLength: Int,
            label: String,
            observation: EventObservation,
        ) {
            val binding = watches[watch]
            if (binding == null) {
                val retired = retiredWatches[watch]
                if (retired != null) {
                    if (nameLength > 0) {
                        val retiredName = buffer.getByteArray(
                            (offset + INOTIFY_EVENT_HEADER_BYTES).toLong(),
                            nameLength,
                        )
                        if (retiredName.indexOf(0) < 0) {
                            malformedEvent(
                                label,
                                "unterminated-name",
                                MutationInvalidationReason.UNTERMINATED_NAME,
                                offset,
                                observation,
                            )
                        }
                    }
                    if (mask and IN_IGNORED != 0) {
                        retiredWatches.remove(watch)
                        record(watch, Transition.IGNORED_RETIRED, retired.kind, retired.generation)
                    }
                    return
                }
                markAllChanged(
                    observation,
                    MutationInvalidationReason.UNKNOWN_WATCH,
                    MutationInvalidationScope.GLOBAL,
                    watchHistory = watchHistory(watch),
                )
                return
            }
            if (mask and IN_IGNORED != 0) {
                record(watch, Transition.IGNORED_LIVE, binding.kind, binding.generation)
                binding.registrations.forEach {
                    markChanged(
                        registrations[it], observation, MutationInvalidationReason.BOUND_IGNORED,
                        MutationInvalidationScope.WATCH, "MATCH",
                    )
                }
                watches.remove(watch)
                return
            }
            if (binding.kind == WatchKind.FILE) {
                binding.registrations.forEach {
                    markChanged(
                        registrations[it], observation, MutationInvalidationReason.FILE_EVENT,
                        MutationInvalidationScope.TARGETED, "LEAF",
                    )
                }
            } else {
                if (nameLength == 0) {
                    binding.registrations.forEach {
                        markChanged(
                            registrations[it], observation, MutationInvalidationReason.PARENT_NAMELESS,
                            MutationInvalidationScope.WATCH, "NAMELESS",
                        )
                    }
                    return
                }
                val paddedName = buffer.getByteArray(
                    (offset + INOTIFY_EVENT_HEADER_BYTES).toLong(),
                    nameLength,
                )
                val terminator = paddedName.indexOf(0)
                if (terminator < 0) {
                    malformedEvent(
                        label,
                        "unterminated-name",
                        MutationInvalidationReason.UNTERMINATED_NAME,
                        offset,
                        observation,
                    )
                }
                val eventName = paddedName.copyOf(terminator)
                binding.registrations.forEach { id ->
                    val registration = registrations[id]
                    if (registration != null && eventName.contentEquals(registration.selectedNameBytes)) {
                        markChanged(
                            registration, observation, MutationInvalidationReason.PARENT_NAME_MATCH,
                            MutationInvalidationScope.TARGETED, "MATCH",
                        )
                    }
                }
            }
        }

        private fun malformedEvent(
            label: String,
            detail: String,
            reason: MutationInvalidationReason,
            offset: Int,
            existing: EventObservation? = null,
            rawWatch: Int = -1,
            rawMask: Int = 0,
            rawNameLength: Int = 0,
        ): Nothing {
            val observation = existing ?: observeEvent(rawWatch, rawMask, rawNameLength, "MALFORMED", 0)
            markAllChanged(
                observation,
                reason,
                MutationInvalidationScope.GLOBAL,
                readOffset = offset,
            )
            throw FullTreeControlException("$label mutation monitor returned a $detail event")
        }

        private fun markAllChanged(
            observation: EventObservation,
            reason: MutationInvalidationReason,
            scope: MutationInvalidationScope,
            errno: Int = 0,
            readCount: Long = 0,
            readOffset: Int = 0,
            watchHistory: String? = null,
        ) {
            registrations.values.forEach {
                markChanged(it, observation, reason, scope, "UNKNOWN", errno, readCount, readOffset, watchHistory)
            }
        }

        private fun markChanged(
            registration: Registration?,
            observation: EventObservation,
            reason: MutationInvalidationReason,
            scope: MutationInvalidationScope,
            nameMatch: String,
            errno: Int = 0,
            readCount: Long = 0,
            readOffset: Int = 0,
            watchHistory: String? = null,
        ) {
            if (registration == null) return
            registration.changed = true
            if (registration.firstEvent != null) return
            registration.firstEvent = MutationInvalidation(
                registration.id,
                registration.componentOrdinal,
                registration.componentCount,
                if (registration.componentOrdinal + 1 == registration.componentCount) "SELECTED_LEAF" else "ANCESTOR_EDGE",
                registration.parentIdentity.key.device,
                registration.parentIdentity.key.inode,
                registration.parentIdentity.mountId,
                registration.selectedIdentity.key.device,
                registration.selectedIdentity.key.inode,
                registration.selectedIdentity.mountId,
                registration.parentWatch,
                registration.parentGeneration,
                registration.fileWatch,
                registration.fileGeneration,
                observation.triggeringBindingKind,
                observation.triggeringGeneration,
                reason,
                scope,
                observation.rawMask,
                observation.watchDescriptor,
                observation.nameLength,
                nameMatch,
                observation.sequence,
                observation.elapsedNanos,
                if (reason in setOf(
                        MutationInvalidationReason.READ_EOF,
                        MutationInvalidationReason.READ_ERROR,
                        MutationInvalidationReason.TRUNCATED_HEADER,
                        MutationInvalidationReason.INVALID_NAME_LENGTH,
                        MutationInvalidationReason.UNTERMINATED_NAME,
                    )
                ) "READ_OR_PARSE" else "EVENT",
                errno,
                readCount,
                readOffset,
                observation.counterSaturated,
                watchHistory,
            )
        }

        private fun observeEvent(
            watch: Int,
            mask: Int,
            nameLength: Int,
            bindingKind: String,
            bindingGeneration: Long,
        ): EventObservation {
            val saturated = eventSequence == Long.MAX_VALUE
            if (!saturated) eventSequence++
            return EventObservation(
                eventSequence,
                (clock() - startedNanos).coerceAtLeast(0L),
                mask,
                watch,
                nameLength,
                bindingKind,
                bindingGeneration,
                sequenceSaturated || saturated || bindingGenerationSaturated,
            ).also { if (saturated) sequenceSaturated = true }
        }

        private interface InotifyLibC : Library {
            fun inotify_init1(flags: Int): Int
            fun inotify_add_watch(descriptor: Int, path: String, mask: Int): Int
            fun inotify_rm_watch(descriptor: Int, watch: Int): Int
            fun read(descriptor: Int, buffer: Memory, count: NativeLong): NativeLong
            fun close(descriptor: Int): Int
        }

    }

    private enum class OpenFaultPoint {
        AFTER_FILE_PINNED,
    }

    companion object {
        fun open(path: Path, maximumBytes: Long, label: String): StableControlFile =
            openDescriptorBound(path, maximumBytes, label, null)

        /** Cooperative authentication checks; the callback is never invoked during close or cleanup. */
        fun openWithCheckpoint(
            path: Path,
            maximumBytes: Long,
            label: String,
            checkpoint: (String) -> Unit,
        ): StableControlFile = openDescriptorBoundWithCheckpoint(path, maximumBytes, label, null, checkpoint)

        private fun openDescriptorBound(
            path: Path,
            maximumBytes: Long,
            label: String,
            faultInjector: ((OpenFaultPoint) -> Unit)?,
        ): StableControlFile = openDescriptorBoundWithCheckpoint(path, maximumBytes, label, faultInjector, {})

        private fun openDescriptorBoundWithCheckpoint(
            path: Path,
            maximumBytes: Long,
            label: String,
            faultInjector: ((OpenFaultPoint) -> Unit)?,
            checkpoint: (String) -> Unit,
        ): StableControlFile {
            val normalized = path.toAbsolutePath().normalize()
            if (normalized.fileName == null || normalized.parent == null) {
                throw FullTreeControlException("$label must name a file")
            }
            if (maximumBytes <= 0L) {
                throw FullTreeControlException("$label maximum byte limit must be positive")
            }
            val directoryDescriptors = ArrayDeque<LinuxDescriptor>()
            var selected: LinuxDescriptor? = null
            var readable: LinuxDescriptor? = null
            var mutationWatch: MutationRegistration? = null
            var readLease: ReadLeaseRegistration? = null
            try {
                LinuxFilesystemSyscalls.requireSupported(normalized)
                if (Path.of(normalized.toString()).toAbsolutePath().normalize() != normalized) {
                    throw FullTreeControlException(
                        "$label path cannot be represented without changing its exact Linux name bytes",
                    )
                }
                val selectedName = normalized.fileName.toString()
                val parentComponentNames = normalized.parent.map { component -> component.toString() }
                if (parentComponentNames.size > STABLE_CONTROL_MAXIMUM_PARENT_COMPONENTS) {
                    throw FullTreeControlException(
                        "$label parent path exceeds the stable component limit " +
                            "$STABLE_CONTROL_MAXIMUM_PARENT_COMPONENTS",
                    )
                }
                val openedRoot = LinuxFilesystemSyscalls.openRoot(STABLE_CONTROL_FILESYSTEM_ROOT)
                directoryDescriptors.addLast(openedRoot)
                val rootIdentity = openedRoot.whileOpen(LinuxFilesystemSyscalls::identity)
                requireStableControlDirectory(rootIdentity, "$label filesystem root")
                val parentComponents = ArrayList<StableControlParentComponent>(parentComponentNames.size)
                parentComponentNames.forEach { componentName ->
                    val openedDirectory = directoryDescriptors.last().whileOpen { parentFd ->
                        LinuxFilesystemSyscalls.openDirectoryAt(parentFd, componentName)
                    }
                    directoryDescriptors.addLast(openedDirectory)
                    val componentIdentity = openedDirectory.whileOpen(LinuxFilesystemSyscalls::identity)
                    requireStableControlDirectory(componentIdentity, "$label parent component $componentName")
                    parentComponents += StableControlParentComponent(componentName, componentIdentity)
                }
                val parentChain = StableControlParentChain(rootIdentity, parentComponents)
                val openedParent = directoryDescriptors.last()
                val parentIdentity = openedParent.whileOpen(LinuxFilesystemSyscalls::identity)
                requireStableControlParent(parentIdentity, "$label parent")
                val openedSelected = openedParent.whileOpen { parentFd ->
                    LinuxFilesystemSyscalls.openRegularFileAtOrNull(
                        parentFd,
                        selectedName,
                    )
                } ?: throw FullTreeControlException("$label is unavailable")
                selected = openedSelected
                val selectedIdentity = openedSelected.whileOpen(LinuxFilesystemSyscalls::identity)
                requireStableControlFile(selectedIdentity, label)
                val attributes = descriptorAttributes(openedSelected, label)
                if (attributes.size() !in 1L..maximumBytes) {
                    throw FullTreeControlException("$label must contain 1..$maximumBytes bytes")
                }
                val selectedChangeTime = descriptorChangeTime(openedSelected, label)
                val openedMutationWatch = registerMutationWatches(
                    directoryDescriptors.toList(),
                    parentComponentNames,
                    openedSelected,
                    selectedName,
                    label,
                )
                mutationWatch = openedMutationWatch
                requirePinnedParentChain(
                    directoryDescriptors.toList(),
                    parentChain,
                    label,
                )
                openedMutationWatch.requireQuiet(label)
                val watchedIdentity = openedSelected.whileOpen(LinuxFilesystemSyscalls::identity)
                val watchedAttributes = descriptorAttributes(openedSelected, label)
                if (
                    !sameStableControlIdentity(selectedIdentity, watchedIdentity) ||
                    watchedAttributes.size() != attributes.size() ||
                    watchedAttributes.lastModifiedTime() != attributes.lastModifiedTime() ||
                    descriptorChangeTime(openedSelected, label) != selectedChangeTime
                ) {
                    throw FullTreeControlException("$label mutated while its descriptor watches were installed")
                }
                faultInjector?.invoke(OpenFaultPoint.AFTER_FILE_PINNED)
                val openedReadable = LinuxFilesystemSyscalls.openReadableFrom(openedSelected)
                readable = openedReadable
                val readableIdentity = openedReadable.whileOpen(LinuxFilesystemSyscalls::identity)
                if (!sameStableControlIdentity(selectedIdentity, readableIdentity)) {
                    throw FullTreeControlException("$label readable descriptor differs from its selected inode")
                }
                if (descriptorChangeTime(openedReadable, label) != selectedChangeTime) {
                    throw FullTreeControlException("$label mutated while its readable descriptor was opened")
                }
                val openedReadLease = ReadLeaseMonitor.acquire(openedReadable, readableIdentity, label)
                readLease = openedReadLease
                openedMutationWatch.requireQuiet(label)
                if (
                    !sameStableControlIdentity(
                        selectedIdentity,
                        openedReadable.whileOpen(LinuxFilesystemSyscalls::identity),
                    ) || descriptorChangeTime(openedReadable, label) != selectedChangeTime
                ) {
                    throw FullTreeControlException("$label mutated before its read lease was established")
                }
                val constructor = StableControlFile::class.java.declaredConstructors.single {
                    !it.isSynthetic && it.parameterCount == STABLE_CONTROL_CONSTRUCTOR_PARAMETERS
                }
                check(constructor.trySetAccessible())
                val result = try {
                    constructor.newInstance(
                        attributes.size(),
                        maximumBytes,
                        label,
                        parentChain,
                        selectedName,
                        openedReadable,
                        parentIdentity,
                        selectedIdentity,
                        readableIdentity,
                        attributes.lastModifiedTime(),
                        selectedChangeTime,
                        openedMutationWatch,
                        openedReadLease,
                        checkpoint,
                    ) as StableControlFile
                } catch (failure: InvocationTargetException) {
                    throw failure.targetException
                }
                openedSelected.close()
                selected = null
                closeDirectories(directoryDescriptors)
                readable = null
                mutationWatch = null
                readLease = null
                return result
            } catch (failure: Throwable) {
                val ownedMutationWatch = mutationWatch
                var mutationEvent = ownedMutationWatch?.firstInvalidation()
                var capturedDiagnostic: MutationDiagnostic? = failure.suppressed
                    .firstOrNull { it is MutationDiagnostic } as? MutationDiagnostic
                if (mutationEvent == null && ownedMutationWatch != null) {
                    val diagnosticFailure = runCatching {
                        ownedMutationWatch.requireQuiet("stable control file rollback diagnostic")
                    }.exceptionOrNull()
                    capturedDiagnostic = diagnosticFailure?.suppressed?.firstOrNull {
                        it is MutationDiagnostic
                    } as? MutationDiagnostic
                    mutationEvent = ownedMutationWatch.firstInvalidation()
                }
                val reportedFailure = if (failure is FullTreeControlException) {
                    failure
                } else {
                    FullTreeControlException("cannot open $label through its pinned descriptor", failure)
                }
                if (reportedFailure.suppressed.none { it is MutationDiagnostic }) {
                    if (capturedDiagnostic != null) {
                        runCatching { reportedFailure.addSuppressed(capturedDiagnostic) }
                    } else if (mutationEvent != null) {
                        attachMutationDiagnostic(reportedFailure, mutationEvent)
                    }
                }
                val ownedLease = readLease
                if (ownedLease != null) ownedLease.release()
                readable?.close()
                selected?.close()
                closeDirectories(directoryDescriptors)
                mutationWatch?.release()
                throw reportedFailure
            }
        }

        private fun registerMutationWatches(
            directoryDescriptors: List<LinuxDescriptor>,
            parentComponentNames: List<String>,
            selected: LinuxDescriptor,
            selectedName: String,
            label: String,
        ): MutationRegistration {
            check(directoryDescriptors.size == parentComponentNames.size + 1)
            val registrations = ArrayDeque<MutationRegistration>()
            try {
                parentComponentNames.forEachIndexed { index, componentName ->
                    registrations.addLast(
                        MutationMonitor.instance.register(
                            directoryDescriptors[index],
                            selected,
                            componentName,
                            label,
                            index,
                            parentComponentNames.size + 1,
                            registrations.toList(),
                        ),
                    )
                }
                registrations.addLast(
                    MutationMonitor.instance.register(
                        directoryDescriptors.last(),
                        selected,
                        selectedName,
                        label,
                        parentComponentNames.size,
                        parentComponentNames.size + 1,
                        registrations.toList(),
                    ),
                )
                return CompositeMutationRegistration(registrations.toList())
            } catch (failure: Throwable) {
                registrations.asReversed().forEach { registration -> runCatching { registration.release() } }
                throw failure
            }
        }

        private fun requirePinnedParentChain(
            directoryDescriptors: List<LinuxDescriptor>,
            parentChain: StableControlParentChain,
            label: String,
        ) {
            check(directoryDescriptors.size == parentChain.components.size + 1)
            directoryDescriptors.forEachIndexed { index, descriptor ->
                val expected = if (index == 0) {
                    parentChain.rootIdentity
                } else {
                    parentChain.components[index - 1].identity
                }
                val current = descriptor.whileOpen(LinuxFilesystemSyscalls::identity)
                if (!sameStableControlParentIdentity(expected, current)) {
                    throw FullTreeControlException("$label parent descriptor chain changed identity or metadata")
                }
                requireStableControlDirectory(current, "$label parent descriptor component")
            }
            parentChain.components.forEachIndexed { index, component ->
                val named = directoryDescriptors[index].whileOpen { parentFd ->
                    LinuxFilesystemSyscalls.openDirectoryAt(parentFd, component.name)
                }
                named.use {
                    val namedIdentity = named.whileOpen(LinuxFilesystemSyscalls::identity)
                    if (!sameStableControlParentIdentity(component.identity, namedIdentity)) {
                        throw FullTreeControlException(
                            "$label parent component ${component.name} moved while its watch was installed",
                        )
                    }
                }
            }
        }

        private fun closeDirectories(directoryDescriptors: ArrayDeque<LinuxDescriptor>) {
            while (directoryDescriptors.isNotEmpty()) directoryDescriptors.removeLast().close()
        }

        private fun descriptorAttributes(
            descriptor: LinuxDescriptor,
            label: String,
        ): BasicFileAttributes = try {
            descriptor.whileOpen { fd ->
                Files.readAttributes(
                    LinuxFilesystemSyscalls.stableDescriptorPath(fd),
                    BasicFileAttributes::class.java,
                )
            }
        } catch (failure: Exception) {
            throw FullTreeControlException("$label descriptor attributes are unavailable", failure)
        }

        private fun descriptorChangeTime(descriptor: LinuxDescriptor, label: String): FileTime = try {
            descriptor.whileOpen { fd ->
                val attributes = Files.readAttributes(
                    LinuxFilesystemSyscalls.stableDescriptorPath(fd),
                    "unix:ctime",
                )
                attributes["ctime"] as? FileTime
                    ?: throw FullTreeControlException("$label descriptor change time is unavailable")
            }
        } catch (failure: FullTreeControlException) {
            throw failure
        } catch (failure: Exception) {
            throw FullTreeControlException("$label descriptor change time is unavailable", failure)
        }

        private fun sameStableControlIdentity(first: LinuxFileIdentity, second: LinuxFileIdentity): Boolean =
            first.key == second.key &&
                first.mountId == second.mountId &&
                first.mode == second.mode &&
                first.uid == second.uid &&
                first.gid == second.gid &&
                first.linkCount == second.linkCount &&
                first.isRegularFile == second.isRegularFile &&
                first.isDirectory == second.isDirectory &&
                first.isSymbolicLink == second.isSymbolicLink

        private fun sameStableControlParentIdentity(first: LinuxFileIdentity, second: LinuxFileIdentity): Boolean =
            first.key == second.key &&
                first.mountId == second.mountId &&
                first.mode == second.mode &&
                first.uid == second.uid &&
                first.gid == second.gid &&
                first.isRegularFile == second.isRegularFile &&
                first.isDirectory == second.isDirectory &&
                first.isSymbolicLink == second.isSymbolicLink

        private fun requireStableControlDirectory(identity: LinuxFileIdentity, label: String) {
            if (
                !identity.isDirectory || identity.isRegularFile || identity.isSymbolicLink ||
                identity.linkCount < 1
            ) {
                throw FullTreeControlException("$label must be an identified directory")
            }
        }

        private fun requireStableControlParent(identity: LinuxFileIdentity, label: String) {
            if (
                !identity.isDirectory || identity.isRegularFile || identity.isSymbolicLink ||
                identity.linkCount < 1 || identity.mode and UNTRUSTED_CONTROL_WRITE_MODE != 0
            ) {
                throw FullTreeControlException("$label must be an identified directory without untrusted writes")
            }
        }

        private fun requireStableControlFile(identity: LinuxFileIdentity, label: String) {
            if (
                !identity.isRegularFile || identity.isDirectory || identity.isSymbolicLink ||
                identity.linkCount < 1 || identity.mode and UNTRUSTED_CONTROL_WRITE_MODE != 0
            ) {
                throw FullTreeControlException("$label must be an identified regular file without untrusted writes")
            }
        }
    }
}

internal fun requireStableDirectory(path: Path, label: String): Pair<Path, Any> {
    val normalized = path.toAbsolutePath().normalize()
    val attributes = try {
        Files.readAttributes(normalized, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    } catch (failure: Exception) {
        throw FullTreeControlException("$label is unavailable", failure)
    }
    if (!attributes.isDirectory || attributes.isSymbolicLink || attributes.fileKey() == null) {
        throw FullTreeControlException("$label must be an identified real directory")
    }
    if (normalized.toRealPath() != normalized) throw FullTreeControlException("$label path contains a symbolic link")
    val permissions = Files.getFileAttributeView(
        normalized,
        PosixFileAttributeView::class.java,
        LinkOption.NOFOLLOW_LINKS,
    )?.readAttributes()?.permissions()
        ?: throw FullTreeControlException("$label requires POSIX permissions")
    if (permissions.any { it in UNTRUSTED_CONTROL_WRITE_PERMISSIONS }) {
        throw FullTreeControlException("$label is writable by an untrusted principal")
    }
    return normalized to attributes.fileKey()
}

internal fun JsonObject.controlObject(name: String): JsonObject = this[name] as? JsonObject
    ?: throw FullTreeControlException("control document field $name is not an object")

internal fun JsonObject.controlArray(name: String): JsonArray = this[name] as? JsonArray
    ?: throw FullTreeControlException("control document field $name is not an array")

internal fun JsonObject.controlString(name: String): String {
    val primitive = this[name] as? JsonPrimitive
        ?: throw FullTreeControlException("control document field $name is not a string")
    if (!primitive.isString) throw FullTreeControlException("control document field $name is not a string")
    return primitive.content
}

internal fun JsonObject.controlLong(name: String): Long {
    val primitive = this[name] as? JsonPrimitive
        ?: throw FullTreeControlException("control document field $name is not an integer")
    if (primitive.isString || primitive.content.any { it in ".eE" }) {
        throw FullTreeControlException("control document field $name is not an integer")
    }
    return primitive.content.toLongOrNull()
        ?: throw FullTreeControlException("control document field $name exceeds the supported integer range")
}

internal fun JsonArray.controlObjects(
    label: String,
    checkpoint: (String) -> Unit = {},
): List<JsonObject> {
    val result = ArrayList<JsonObject>(size)
    forEachIndexed { index, value ->
        if (index % 4_096 == 0) checkpoint("while reading $label")
        result += value as? JsonObject ?: throw FullTreeControlException("$label contains a non-object")
    }
    checkpoint("after reading $label")
    return result
}

internal fun JsonElement.controlString(label: String): String {
    val primitive = this as? JsonPrimitive
        ?: throw FullTreeControlException("$label is not a string")
    if (!primitive.isString) throw FullTreeControlException("$label is not a string")
    return primitive.content
}

internal fun requireControlDigest(value: String, label: String) {
    if (!value.matches(CONTROL_SHA256)) throw FullTreeControlException("$label digest is invalid")
}

internal fun ByteArray.hex(): String = joinToString("") { byte ->
    (byte.toInt() and 0xff).toString(16).padStart(2, '0')
}

private val CONTROL_SHA256 = Regex("[0-9a-f]{64}")
private val STABLE_CONTROL_FILESYSTEM_ROOT = Path.of("/")
private const val STABLE_CONTROL_BUFFER_BYTES = 1024 * 1024
private const val STABLE_CONTROL_CONSTRUCTOR_PARAMETERS = 14
private const val STABLE_CONTROL_MAXIMUM_PARENT_COMPONENTS = 256
private const val UNTRUSTED_CONTROL_WRITE_MODE = 0x12 // group/other write
private val UNTRUSTED_CONTROL_WRITE_PERMISSIONS: Set<PosixFilePermission> = EnumSet.of(
    PosixFilePermission.GROUP_WRITE,
    PosixFilePermission.OTHERS_WRITE,
)
