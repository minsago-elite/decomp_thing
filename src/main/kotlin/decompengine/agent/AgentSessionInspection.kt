package decompengine.agent

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFileKey
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.acp.LinuxSyscallException
import decompengine.acp.permissions
import decompengine.oracle.core.OracleJson
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest

/** Read-only classification of a retained journal; see [AgentSessionJournal.inspect]. */
sealed interface AgentSessionInspection {
    /**
     * A cleanup-verified conversation with at least one completed turn of its current session, whose durable
     * workspace hashes still match and whose record did not change while it was inspected. This is an upper
     * bound: the peer must still advertise session/load and present the recorded identity.
     */
    data class Resumable(
        val journalSha256: String,
        val workflowSha256: String,
        val taskId: String,
        val completedTurns: Int,
        val acceptedRevisionSha256: String?,
    ) : AgentSessionInspection
    data class Refused(val reason: AgentSessionInspectionRefusal) : AgentSessionInspection
}

enum class AgentSessionInspectionRefusal {
    /** No journal record and no interrupted first publication exist. */
    MISSING,
    /**
     * The record, its commitment, structure, permissions, publication state or directory identity is not a
     * complete trusted journal filed where it was found.
     */
    TAMPERED,
    /** The session is quarantined, failed to load, or retains a quarantine manifest. */
    QUARANTINED,
    /** The last process's cleanup was never verified, including a process that may still be running. */
    CLEANUP_UNVERIFIED,
    /** The workspace differs from, or cannot be hashed against, the journal's durable inventory. */
    WORKSPACE_UNVERIFIED,
    /** A well-formed journal with no completed turn of its current session to load. */
    NOT_RESUMABLE,
}

/** Where a journal was filed: the workflow directory name and the SHA-256 of its task identity. */
data class AgentSessionJournalBinding(val workflowSha256: String, val taskIdSha256: String) {
    init { requireSessionDigest(workflowSha256); requireSessionDigest(taskIdSha256) }
}

/** An inspection ran out of time. Like interruption it always propagates and is never a refusal. */
class AgentSessionInspectionDeadlineException(message: String) : RuntimeException(message)

/** Test-only observation of inspection progress; production passes [NONE]. Events never change the result. */
internal fun interface AgentSessionInspectionProbe {
    fun event(name: String)

    companion object {
        val NONE = AgentSessionInspectionProbe {}
        /** Suffixed with the snapshot ordinal: 1 before the workspace hash, 2 for the recheck. */
        const val RECORD_PINNED = "record-pinned:"
        /** Suffixed with the member's relative path. */
        const val MEMBER_PINNED = "member-pinned:"
        /** After a member's bytes are hashed and before its name is revalidated. */
        const val MEMBER_HASHED = "member-hashed:"
        const val MEMBER_REVALIDATED = "member-revalidated:"
        const val WORKSPACE_HASHED = "workspace-hashed"
    }
}

/**
 * Descriptor-relative, read-only journal inspection. Every ancestor is pinned by an `O_NOFOLLOW` directory
 * open, so a swapped ancestor cannot redirect a later read. Entries are first pinned with `O_PATH`, which is
 * inert: closing it never releases a POSIX lock. Type, permissions, link count and the lock inode are checked
 * on that pinned inode before any readable handle exists, and readable handles reopen only the pinned inode
 * with `O_NONBLOCK`, so a raced FIFO, link or alias of `session.lock` is refused without being opened. After
 * each read the names are revalidated with no-follow `O_PATH` handles, so a publication after the pin refuses.
 *
 * Threat model. Inspection is an advisory, point-in-time, read-only check. The journal directory is private to
 * its owner (same uid), and the owner's publication protocol (fsynced pending file, atomic rename, lock held for
 * the whole session) is trusted. A hostile same-uid process that renames entries inside the owner's journal is
 * out of scope, because it could already rewrite anything there. Residual risk under that model: such a process
 * could rename the lock inode over `session.json` between the alias check and the readable reopen, and closing
 * that handle would release the owner's POSIX lock; the owner protocol never renames its lock. A Resumable
 * result therefore authorizes nothing by itself: any live resume (#2020,
 * https://github.com/minsago-elite/decomp_thing/issues/2020) MUST revalidate the journal under the owner's own
 * lock, through [AgentSessionJournal.open] and [AgentSessionJournal.reconcileWorkspace], before acting on it.
 */
internal object AgentSessionInspector {
    private const val MAXIMUM_MEMBER_BYTES = 16L * 1024 * 1024
    private const val MAXIMUM_INVENTORY_BYTES = 32L * 1024 * 1024
    private const val WORKSPACE_DEADLINE_NANOS = 10_000_000_000L
    private val LOADABLE_PHASES = setOf("TURN_FINISHED", "ACCEPTED", "REJECTED", "SESSION_READY")
    private val PHASES = LOADABLE_PHASES + setOf("NEW", "LOAD_FAILED", "PROMPT_RUNNING", "TURN_INTERRUPTED", "QUARANTINED")
    private val COMPLETED_OUTCOMES = setOf(AgentStopReason.COMPLETED.name, AgentStopReason.NO_CHANGES.name)

    fun inspect(directory: Path, roots: List<AgentWorkspaceRoot>, checkActive: () -> Unit,
        binding: AgentSessionJournalBinding?): AgentSessionInspection {
        require(directory.isAbsolute && directory == directory.normalize()) { "session directory must be absolute and normalized" }
        LinuxFilesystemSyscalls.requireSupported(directory)
        val pinned = try {
            pinDirectory(directory, checkActive)
        } catch (failure: LinuxSyscallException) {
            return refuse(if (failure.errno == LinuxFilesystemSyscalls.ENOENT) AgentSessionInspectionRefusal.MISSING
                else AgentSessionInspectionRefusal.TAMPERED)
        } catch (failure: IOException) {
            return refuse(AgentSessionInspectionRefusal.TAMPERED)
        }
        return pinned.use { inspect(it, roots, checkActive, binding) }
    }

    /** Inspects a pinned journal directory; [probe] receives the test events named in [AgentSessionInspectionProbe]. */
    fun inspect(directory: LinuxDescriptor, roots: List<AgentWorkspaceRoot>, checkActive: () -> Unit,
        binding: AgentSessionJournalBinding?, probe: AgentSessionInspectionProbe = AgentSessionInspectionProbe.NONE,
        clock: () -> Long = System::nanoTime): AgentSessionInspection =
        inspectRecord(directory, roots, checkActive, binding, probe, clock).let { (inspection, retained) ->
            retained?.close()
            inspection
        }

    /**
     * As [inspect], also returning the verified record's `O_PATH` descriptor, held open since the recheck read it,
     * for a caller's final consistency pass. While it is open the inode cannot be freed, so its number cannot be
     * recycled by later owner publications. The caller owns it and must close it; refusals return none.
     */
    internal fun inspectRecord(directory: LinuxDescriptor, roots: List<AgentWorkspaceRoot>, checkActive: () -> Unit,
        binding: AgentSessionJournalBinding?, probe: AgentSessionInspectionProbe = AgentSessionInspectionProbe.NONE,
        clock: () -> Long = System::nanoTime): Pair<AgentSessionInspection, LinuxDescriptor?> {
        fun refused(reason: AgentSessionInspectionRefusal) = refuse(reason) to null
        val first = when (val snapshot = snapshot(directory, checkActive, binding, probe, 1)) {
            is Snapshot.Refused -> return refused(snapshot.reason)
            is Snapshot.Record -> snapshot
        }
        stateRefusal(first)?.let { return refused(it) }
        val observed = try {
            captureWorkspace(first.journal.workspaceFiles, roots, first.lock, checkActive, clock, probe)
        } catch (failure: InterruptedException) {
            throw failure
        } catch (failure: AgentSessionInspectionDeadlineException) {
            throw failure
        } catch (_: IOException) {
            return refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        } catch (_: IllegalArgumentException) {
            return refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        }
        if (observed != first.journal.workspaceFiles) return refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        val journal = first.journal
        if (journal.sessionId == null || journal.phase !in LOADABLE_PHASES || journal.completedSessionIds.none { it == journal.sessionId }) {
            return refused(AgentSessionInspectionRefusal.NOT_RESUMABLE)
        }
        probe.event(AgentSessionInspectionProbe.WORKSPACE_HASHED)
        checkActive()
        // The owner may have published while the workspace was hashed: only an unchanged record verifies.
        val second = when (val snapshot = snapshot(directory, checkActive, binding, probe, 2, retain = true)) {
            is Snapshot.Refused -> return refused(
                if (snapshot.reason == AgentSessionInspectionRefusal.MISSING) AgentSessionInspectionRefusal.TAMPERED else snapshot.reason)
            is Snapshot.Record -> snapshot
        }
        val retained = checkNotNull(second.retained)
        var returned = false
        try {
            // A quarantine manifest can appear beside an unchanged record, so the state is classified again either way.
            stateRefusal(second)?.let { return refused(it) }
            if (second.recordKey != first.recordKey || !second.bytes.contentEquals(first.bytes) || second.lock.key != first.lock.key) {
                return refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
            }
            checkActive()
            returned = true
            return AgentSessionInspection.Resumable(journal.sha256, journal.workflowSha256, journal.taskId,
                journal.completedTurns, journal.acceptedRevisionSha256) to retained
        } finally {
            if (!returned) retained.close()
        }
    }

    /**
     * Whether [directory]'s `session.json` is still the inode [retained] pins, and that inode is still linked once.
     * [retained] keeps the inode allocated, so equal numbers cannot come from a recycled inode.
     */
    internal fun stillNamesRetainedRecord(directory: LinuxDescriptor, retained: LinuxDescriptor): Boolean {
        val pinned = retained.whileOpen(LinuxFilesystemSyscalls::identity)
        return pinned.key == retained.identity.key && pinned.isRegularFile && pinned.linkCount == 1 &&
            namedKey(directory, "session.json") == pinned.key
    }

    private fun stateRefusal(record: Snapshot.Record): AgentSessionInspectionRefusal? = when {
        record.quarantineManifest || record.journal.phase in setOf("QUARANTINED", "LOAD_FAILED") -> AgentSessionInspectionRefusal.QUARANTINED
        !record.journal.cleanupVerified -> AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED
        else -> null
    }

    private sealed interface Snapshot {
        data class Refused(val reason: AgentSessionInspectionRefusal) : Snapshot
        /** [retained] is the record's still-open `O_PATH` descriptor when the snapshot was asked to retain it. */
        class Record(val recordKey: LinuxFileKey, val bytes: ByteArray, val journal: InspectedJournal, val lock: LinuxFileIdentity,
            val quarantineManifest: Boolean, val retained: LinuxDescriptor? = null) : Snapshot
    }

    /**
     * One pinned, bounded read of the record. Pending markers are checked before absence is reported and again
     * after the read, and the record and lock names are revalidated after it: a publication after the pin shows
     * as a new inode and is refused as unverified rather than read as current.
     */
    private fun snapshot(directory: LinuxDescriptor, checkActive: () -> Unit, binding: AgentSessionJournalBinding?,
        probe: AgentSessionInspectionProbe, ordinal: Int, retain: Boolean = false): Snapshot = try {
        checkActive()
        val directoryIdentity = directory.whileOpen(LinuxFilesystemSyscalls::identity)
        if (!directoryIdentity.isDirectory || directoryIdentity.key != directory.identity.key) throw IOException("session directory changed")
        if (pendingPublication(directory)) {
            Snapshot.Refused(AgentSessionInspectionRefusal.TAMPERED)
        } else {
            val record = pathAt(directory, "session.json")
            if (record == null) Snapshot.Refused(AgentSessionInspectionRefusal.MISSING) else {
                var kept = false
                try {
                requirePrivate(directoryIdentity, directory = true)
                val lock = (pathAt(directory, "session.lock") ?: throw IOException("session lock is missing")).use { lock ->
                    lock.identity.also { requirePrivate(it, directory = false) }
                }
                requirePrivate(record.identity, directory = false)
                // Refuse an alias of the lock before any readable handle could release the owner's POSIX lock.
                if (record.identity.key == lock.key) throw IOException("session record aliases its lock")
                probe.event("${AgentSessionInspectionProbe.RECORD_PINNED}$ordinal")
                val bytes = LinuxFilesystemSyscalls.openReadableFrom(record).use { readable ->
                    LinuxFilesystemSyscalls.read(readable, AgentSessionJournal.MAXIMUM_RECORD_BYTES, checkActive)
                }
                val journal = InspectedJournal(AgentSessionJournal.decode(bytes))
                if (binding != null && (journal.workflowSha256 != binding.workflowSha256 ||
                        sessionDigest(journal.taskId.toByteArray()) != binding.taskIdSha256)) {
                    throw IOException("session journal is filed under another workflow or task")
                }
                checkActive()
                when {
                    pendingPublication(directory) -> Snapshot.Refused(AgentSessionInspectionRefusal.TAMPERED)
                    namedKey(directory, "session.json") != record.identity.key || namedKey(directory, "session.lock") != lock.key ->
                        Snapshot.Refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
                    else -> Snapshot.Record(record.identity.key, bytes, journal, lock, exists(directory, "quarantine.json"),
                        record.takeIf { retain }).also { kept = retain }
                }
                } finally {
                    if (!kept) record.close()
                }
            }
        }
    } catch (failure: InterruptedException) {
        throw failure
    } catch (failure: AgentSessionInspectionDeadlineException) {
        throw failure
    } catch (_: Exception) {
        Snapshot.Refused(AgentSessionInspectionRefusal.TAMPERED)
    }

    /** Pins each component of an absolute path without following links. */
    fun pinDirectory(path: Path, checkActive: () -> Unit): LinuxDescriptor {
        var current = LinuxFilesystemSyscalls.openRoot(path.root)
        try {
            for (component in path) {
                checkActive()
                val next = current.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, component.toString()) }
                current.close()
                current = next
            }
            return current
        } catch (failure: Throwable) {
            current.close()
            throw failure
        }
    }

    private fun pathAt(directory: LinuxDescriptor, name: String): LinuxDescriptor? =
        directory.whileOpen { LinuxFilesystemSyscalls.openPathAtOrNull(it, name) }

    private fun exists(directory: LinuxDescriptor, name: String): Boolean = pathAt(directory, name)?.use { true } ?: false

    /** The inode a name denotes now, through a no-follow `O_PATH` handle, or null when it is absent. */
    internal fun namedKey(directory: LinuxDescriptor, name: String): LinuxFileKey? = pathAt(directory, name)?.use { it.identity.key }

    internal fun pendingPublication(directory: LinuxDescriptor): Boolean =
        exists(directory, "session.json.pending") || exists(directory, "quarantine.json.pending")

    private fun requirePrivate(identity: LinuxFileIdentity, directory: Boolean) {
        if (identity.isSymbolicLink || (if (directory) !identity.isDirectory else !identity.isRegularFile) ||
            identity.mode.permissions and 0x3f != 0 || (!directory && identity.linkCount != 1)) {
            throw IOException("session evidence must have private permissions and unaliased files")
        }
    }

    /**
     * Descriptor-relative workspace hash with the owner's bounds: 16 MiB per member, 32 MiB in all and ten
     * seconds, checked again after the last filesystem operation. Members must be unaliased regular files on the
     * root's mount and never the journal's lock inode, and each name must still denote the hashed inode afterwards.
     */
    private fun captureWorkspace(files: Map<AgentWorkspacePath, String?>, roots: List<AgentWorkspaceRoot>,
        lock: LinuxFileIdentity, checkActive: () -> Unit, clock: () -> Long,
        probe: AgentSessionInspectionProbe): Map<AgentWorkspacePath, String?> {
        require(files.size in 1..4096)
        val started = clock()
        val check = {
            checkActive()
            if (clock() - started >= WORKSPACE_DEADLINE_NANOS) {
                throw AgentSessionInspectionDeadlineException("session inventory exceeded its ten-second deadline")
            }
        }
        var remaining = MAXIMUM_INVENTORY_BYTES
        val pinnedRoots = mutableMapOf<String, LinuxDescriptor>()
        try {
            val observed = try {
                files.keys.associateWith { file ->
                check()
                val root = roots.singleOrNull { it.id == file.rootId } ?: throw IllegalArgumentException("unknown workspace root")
                val rootDescriptor = pinnedRoots.getOrPut(root.id) { pinDirectory(root.path, check) }
                val components = file.relativePath.split('/')
                require(components.none { it.isEmpty() || it == "." || it == ".." })
                var parent: LinuxDescriptor? = null
                try {
                    for (component in components.dropLast(1)) {
                        check()
                        val from = parent ?: rootDescriptor
                        val next = try {
                            from.whileOpen { LinuxFilesystemSyscalls.openDirectoryAt(it, component) }
                        } catch (failure: LinuxSyscallException) {
                            if (failure.errno == LinuxFilesystemSyscalls.ENOENT) return@associateWith null
                            throw failure
                        }
                        parent?.close()
                        parent = next
                    }
                    val directory = parent ?: rootDescriptor
                    val entry = pathAt(directory, components.last()) ?: return@associateWith null
                    val (digest, bytes) = entry.use {
                        probe.event("${AgentSessionInspectionProbe.MEMBER_PINNED}${file.relativePath}")
                        hashMember(it, rootDescriptor.identity, lock, minOf(MAXIMUM_MEMBER_BYTES, remaining), check)
                            .also { _ ->
                                probe.event("${AgentSessionInspectionProbe.MEMBER_HASHED}${file.relativePath}")
                                if (namedKey(directory, components.last()) != it.identity.key) {
                                    throw IOException("session workspace member was replaced while it was hashed")
                                }
                            }
                    }
                    probe.event("${AgentSessionInspectionProbe.MEMBER_REVALIDATED}${file.relativePath}")
                    remaining -= bytes
                    digest
                } finally {
                    parent?.close()
                }
            }
            } catch (failure: IOException) {
                // A read or revalidation that failed after the bound expired is a deadline, never a refusal.
                check()
                throw failure
            } catch (failure: IllegalArgumentException) {
                check()
                throw failure
            }
            // The elapsed bound also covers the last member's read and revalidation.
            check()
            return observed
        } finally {
            pinnedRoots.values.forEach(LinuxDescriptor::close)
        }
    }

    private fun hashMember(entry: LinuxDescriptor, root: LinuxFileIdentity, lock: LinuxFileIdentity, budget: Long,
        check: () -> Unit): Pair<String, Long> {
        val identity = entry.identity
        if (!identity.isRegularFile || identity.isSymbolicLink || identity.linkCount != 1 ||
            identity.mountId != root.mountId || identity.key == lock.key) {
            throw IOException("session workspace member is not an unaliased regular file")
        }
        val before = attributes(entry)
        val digest = MessageDigest.getInstance("SHA-256")
        val sink = object : OutputStream() {
            override fun write(byte: Int) = digest.update(byte.toByte())
            override fun write(bytes: ByteArray, offset: Int, length: Int) = digest.update(bytes, offset, length)
        }
        val count = LinuxFilesystemSyscalls.copyReadableTo(entry, sink, budget, cancellationCheck = check)
        val after = attributes(entry)
        if (count != before.size() || before.size() != after.size() || before.lastModifiedTime() != after.lastModifiedTime()) {
            throw IOException("session workspace changed during hashing")
        }
        return digest.digest().joinToString("") { "%02x".format(it) } to count
    }

    private fun attributes(entry: LinuxDescriptor): BasicFileAttributes = entry.whileOpen {
        Files.readAttributes(LinuxFilesystemSyscalls.stableDescriptorPath(it), BasicFileAttributes::class.java)
    }

    private fun refuse(reason: AgentSessionInspectionRefusal) = AgentSessionInspection.Refused(reason)

    /**
     * Every field inspection reads, type-checked once. A commitment is a digest, not a signature, so a malformed
     * committed record is refused as tampering rather than coerced.
     */
    private class InspectedJournal(state: JsonObject) {
        val sha256 = sessionDigest(OracleJson.canonicalBytes(state))
        val phase = text(state, "phase").also { require(it in PHASES) }
        val cleanupVerified = state.getValue("cleanupVerified").jsonPrimitive.also { require(!it.isString) }.boolean
        val workspaceFiles = parseFiles(state.getValue("workspaceFiles").jsonArray)
        val sessionId = if (state.getValue("sessionId") == JsonNull) null else sessionReference(text(state, "sessionId"))
        val workflowSha256 = text(state, "workflowSha256").also(::requireSessionDigest)
        val taskId = text(state, "taskId").also { require(it.isNotBlank() && it.toByteArray().size <= 256) }
        val acceptedRevisionSha256 = if (state.getValue("acceptedRevisionSha256") == JsonNull) null
            else text(state, "acceptedRevisionSha256").also(::requireSessionDigest)
        /** The session of each completed turn, in order; only completed outcomes are ever recorded. */
        val completedSessionIds = state.getValue("turns").jsonArray.map { element ->
            val turn = element.jsonObject
            require(turn.keys == setOf("requestSha256", "sessionId", "lastEventSequence", "outcome"))
            requireSessionDigest(text(turn, "requestSha256"))
            require(turn.getValue("lastEventSequence").jsonPrimitive.also { require(!it.isString) }.long >= -1L)
            require(text(turn, "outcome") in COMPLETED_OUTCOMES)
            sessionReference(text(turn, "sessionId"))
        }
        val completedTurns = completedSessionIds.size

        init {
            require(state.getValue("lastEventSequence").jsonPrimitive.also { require(!it.isString) }.long >= -1L)
            state.getValue("decisions").jsonArray.forEach { element ->
                val decision = element.jsonObject
                require(decision.keys == setOf("decision", "previousSessionIdSha256", "conversationRestored"))
                text(decision, "decision")
                if (decision.getValue("previousSessionIdSha256") != JsonNull) requireSessionDigest(text(decision, "previousSessionIdSha256"))
                decision.getValue("conversationRestored").jsonPrimitive.also { require(!it.isString) }.boolean
            }
        }

        private fun sessionReference(id: String): String = id.also { require(it.isNotBlank() && it.toByteArray().size <= 4096) }
        private fun text(state: JsonObject, key: String): String =
            (state.getValue(key) as JsonPrimitive).also { require(it.isString) }.content
    }
}
