package decompengine.builtin

import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.builtin.provider.boundedProviderJson
import decompengine.builtin.provider.parseProviderObject
import decompengine.builtin.provider.writeProviderValue
import kotlinx.serialization.json.*
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest

/** Trusted workflow identities, never inferred from provider prose or a transcript being inspected. */
class BuiltinJournalIdentity(
    val provider: String,
    val model: String,
    val sourceSha256: String,
    val stageSha256: String,
    val acceptedRevisionSha256: String,
) {
    init {
        require(provider.matches(Regex("[A-Za-z0-9._/-]{1,128}")))
        require(model.matches(Regex("[A-Za-z0-9._/:-]{1,256}")))
        listOf(sourceSha256, stageSha256, acceptedRevisionSha256).forEach { require(it.matches(Regex("[a-f0-9]{64}"))) }
    }
    override fun toString() = "BuiltinJournalIdentity(redacted)"
}

/** A fresh file in an existing private workflow directory outside every tool workspace. */
class BuiltinJournalConfiguration(
    val path: Path,
    val identity: BuiltinJournalIdentity,
    val maximumBytes: Long = 64L * 1024 * 1024,
    val maximumRecordBytes: Int = 8 * 1024 * 1024,
    val maximumRecords: Int = 10_000,
) {
    init {
        require(path.isAbsolute && path.normalize() == path)
        require(maximumBytes in 1024..256L * 1024 * 1024)
        require(maximumRecordBytes in 512..32 * 1024 * 1024 && maximumRecordBytes <= maximumBytes)
        require(maximumRecords in 2..100_000)
    }
    override fun toString() = "BuiltinJournalConfiguration(redacted)"
}

data class BuiltinJournalCommitment(val records: Int, val bytes: Long, val headSha256: String)
data class BuiltinJournalEvidence(val commitment: BuiltinJournalCommitment, val complete: Boolean, val indeterminate: Boolean)

internal enum class BuiltinJournalKind {
    START, STATE, CHECKPOINT, RESUME, MODEL_REQUEST, MODEL_RETRY, MODEL_RESPONSE, POLICY,
    TOOL_REQUEST, TOOL_RESULT, VALIDATION_REQUEST, VALIDATION_RESULT, TERMINAL,
}

/** No raw failure causes, paths, configuration or payloads escape through execution receipts. */
internal class BuiltinJournalException : RuntimeException("Built-in journal unavailable or invalid")

/**
 * One JVM-wide lease per journal path, taken before any channel on that path is opened and held until it closes.
 * POSIX record locks belong to the process: when a same-JVM contender's tryLock is refused and it closes its own
 * channel, Linux also drops the lock held through the first channel. Contenders are refused before they open one.
 *
 * The lease is keyed by path, not by the opened file. Workflow maintenance must keep the journal path (the file and
 * its parent) fixed until every holder closes; live relocation is unsupported. Binding the lease to the opened
 * file's identity is future work.
 */
/**
 * Runs cleanup without replacing a pending failure. A cleanup Error is attached to [primary] as suppressed, or thrown
 * when nothing is pending. Ordinary cleanup exceptions stay sanitized: they never replace the outcome or escape.
 */
internal inline fun cleanupPreserving(primary: Throwable?, cleanup: () -> Unit) {
    try {
        cleanup()
    } catch (_: Exception) {
        // The caller decides the outcome; raw journal or session failures are not exposed.
    } catch (failure: Throwable) {
        if (primary == null) throw failure
        if (failure !== primary) primary.addSuppressed(failure)
    }
}

internal object BuiltinJournalLeases {
    private val held = java.util.concurrent.ConcurrentHashMap.newKeySet<Path>()

    class Lease internal constructor(private val key: Path) : AutoCloseable {
        private val released = java.util.concurrent.atomic.AtomicBoolean(false)
        override fun close() { if (released.compareAndSet(false, true)) held.remove(key) }
    }

    /** The parent is verified as a real path first; the journal itself is single-link and may not exist yet. */
    fun acquire(path: Path): Lease {
        val key = path.parent.toRealPath().resolve(path.fileName.toString())
        check(held.add(key)) { "Journal lease held" }
        return Lease(key)
    }
}

internal class BuiltinJournal private constructor(
    private val configuration: BuiltinJournalConfiguration,
    private val lease: BuiltinJournalLeases.Lease,
    private val channel: FileChannel,
    private val lock: FileLock,
    private val fileKey: Any,
    private val redactor: BuiltinRedactor,
) : AutoCloseable {
    private var count = 0
    private var bytes = 0L
    private var head = "0".repeat(64)
    private var pending: BuiltinJournalKind? = null
    private var terminal = false
    private var broken = false
    /** Last committed characters that a following frame could complete into a declared spelling. */
    private var tail = ""
    val evidence get() = BuiltinJournalEvidence(BuiltinJournalCommitment(count, bytes, head), terminal && !broken, pending != null)

    @Synchronized
    fun append(kind: BuiltinJournalKind, payload: JsonObject = buildJsonObject {}): Unit = guarded {
        check(!broken && !terminal && count < configuration.maximumRecords)
        verifyFile(configuration.path, fileKey)
        check(channel.size() == bytes && channel.position() == bytes)
        val nextPending = transition(pending, kind, count)
        // Records are schema-owned and never rewritten here: content fields arrive already redacted
        // through [content]. Any declared spelling left anywhere, envelope included, fails closed.
        val body = buildJsonObject {
            put("version", 1); put("sequence", count); put("previous", head)
            put("kind", kind.name); put("payload", payload)
        }
        val checksum = hash(encode(body, configuration.maximumRecordBytes))
        val record = JsonObject(body + ("sha256" to JsonPrimitive(checksum)))
        check(redactor.compliant(record))
        val frame = encode(record, configuration.maximumRecordBytes) + byteArrayOf(10)
        // Serialization escapes (for example a tab written as \t) can spell a secret the tree never
        // contained, so the exact bytes, joined to the previous frame, are scanned before writing.
        val text = tail + frame.decodeToString(throwOnInvalidSequence = true)
        check(!redactor.matches(text))
        check(frame.size <= configuration.maximumBytes - bytes)
        val buffer = ByteBuffer.wrap(frame)
        while (buffer.hasRemaining()) check(channel.write(buffer) > 0)
        channel.force(true)
        verifyFile(configuration.path, fileKey)
        count++; bytes += frame.size; head = checksum; pending = nextPending; tail = text.takeLast(redactor.carry)
        terminal = kind == BuiltinJournalKind.TERMINAL
    }

    /** Match-only predicate on an original value: does any declared spelling occur in it? */
    fun declares(value: String): Boolean = guarded { redactor.matches(value) }

    /** Harness-designated content (provider, tool and caller values) only; schema-owned fields never pass here. */
    fun content(value: JsonElement): JsonElement = guarded { redactor.redactContent(value) }

    private inline fun <T> guarded(block: () -> T): T = try { block() } catch (_: Exception) {
        broken = true
        throw BuiltinJournalException()
    }

    private var closed = false

    /** Idempotent, so every exit path may close; the lease is released even if unlocking or closing throws. */
    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        guarded { try { lock.release() } finally { try { channel.close() } finally { lease.close() } } }
    }

    companion object {
        /** A committed prefix written under older or weaker rules is never exported or extended (envelopes included). */
        internal fun compliantRecords(records: List<JsonObject>, redactor: BuiltinRedactor) = records.all(redactor::compliant)

        /** The exact committed bytes, frame separators included, must not spell a declared secret. */
        internal fun compliantBytes(bytes: ByteArray, redactor: BuiltinRedactor) =
            !redactor.matches(bytes.decodeToString(throwOnInvalidSequence = true))

        internal class CommittedScan(val sha256: String, val bytes: Long, val clean: Boolean, val carry: String)

        /**
         * Stream committed bytes once from the channel's current position: a digest plus a match-only scan
         * over the same reads, holding only a bounded carry rather than the prefix.
         */
        internal fun scanCommitted(channel: FileChannel, limit: Long, redactor: BuiltinRedactor): CommittedScan {
            val digest = MessageDigest.getInstance("SHA-256")
            val scan = BuiltinStreamingScan(redactor)
            val buffer = ByteBuffer.allocate(8192)
            var read = 0L
            while (true) {
                buffer.clear()
                val size = channel.read(buffer)
                if (size < 0) break
                check(size > 0 && size <= limit - read)
                read += size; digest.update(buffer.array(), 0, size); scan.update(buffer.array(), 0, size)
            }
            val clean = scan.finish()
            return CommittedScan(digest.digest().joinToString("") { "%02x".format(it) }, read, clean, scan.carry)
        }

        /** Re-read the inspected journal without following links and stream-scan its exact committed bytes. */
        internal fun compliantCommittedBytes(configuration: BuiltinJournalConfiguration, inspection: BuiltinJournalInspection,
            expected: BuiltinJournalCommitment, redactor: BuiltinRedactor): Boolean {
            check(expected.bytes in 1..configuration.maximumBytes)
            // Hold the JVM-wide lease for as long as this channel is open (see BuiltinJournalLeases).
            val scanned = BuiltinJournalLeases.acquire(configuration.path).use { _ ->
                FileChannel.open(configuration.path, READ, NOFOLLOW_LINKS).use { channel ->
                    check(channel.size() == expected.bytes)
                    scanCommitted(channel, expected.bytes, redactor)
                }
            }
            check(scanned.bytes == expected.bytes && scanned.sha256 == inspection.contentSha256)
            return scanned.clean
        }

        fun open(configuration: BuiltinJournalConfiguration, request: AgentExecutionRequest, secrets: List<String>): BuiltinJournal {
            var lease: BuiltinJournalLeases.Lease? = null
            var channel: FileChannel? = null
            var transferred = false
            var primary: Throwable? = null
            try {
                verifyParent(configuration.path)
                lease = BuiltinJournalLeases.acquire(configuration.path)
                // Refuse inadmissible secrets before creating any file; the lease is released on every failure.
                val redactor = BuiltinRedactor(secrets)
                val parent = configuration.path.parent
                request.workspaceRoots.forEach {
                    val root = it.path.toAbsolutePath().normalize()
                    check(!parent.startsWith(root))
                    if (Files.exists(root)) check(!parent.startsWith(root.toRealPath()))
                }
                channel = FileChannel.open(configuration.path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                val lock = channel.tryLock() ?: error("Locked")
                val key = Files.readAttributes(configuration.path, BasicFileAttributes::class.java, NOFOLLOW_LINKS).fileKey()
                    ?: error("File identity unavailable")
                val journal = BuiltinJournal(configuration, lease, channel, lock, key, redactor)
                val identity = identity(configuration.identity, AgentExecutionRequestBinding.capture(request))
                // Identities must remain usable for exact trusted comparison; do not persist secret-bearing configuration.
                check(redactor.compliant(identity))
                journal.append(BuiltinJournalKind.START, identity)
                FileChannel.open(parent, READ).use { it.force(true) }
                transferred = true
                return journal
            } catch (refused: BuiltinSecretAdmissionException) {
                primary = refused; throw refused // Keep the sanitized configuration reason.
            } catch (_: Exception) {
                throw BuiltinJournalException().also { primary = it }
            } catch (failure: Throwable) {
                primary = failure; throw failure
            } finally {
                // Until ownership transfers, release on every Throwable: a leaked lease refuses this path until JVM exit.
                if (!transferred) cleanupPreserving(primary) { try { channel?.close() } finally { lease?.close() } }
            }
        }

        /** Inspection only. No side effect or session restart is performed by reading a journal. */
        fun inspect(configuration: BuiltinJournalConfiguration, binding: AgentExecutionRequestBinding,
            expected: BuiltinJournalCommitment): BuiltinJournalInspection {
            try {
                verifyParent(configuration.path)
                val key = Files.readAttributes(configuration.path, BasicFileAttributes::class.java, NOFOLLOW_LINKS).fileKey() ?: error("No identity")
                verifyFile(configuration.path, key)
                BuiltinJournalLeases.acquire(configuration.path).use { _ -> FileChannel.open(configuration.path, READ, WRITE, NOFOLLOW_LINKS).use { channel ->
                    (channel.tryLock() ?: error("Active writer")).use {
                        val records = mutableListOf<JsonObject>()
                        val inspection = inspectChannel(configuration, binding, expected, channel) { _, _, record ->
                            records += record
                        }
                        verifyFile(configuration.path, key)
                        return BuiltinJournalInspection(records.toList(), inspection.complete, inspection.indeterminate,
                            inspection.contentSha256)
                    }
                } }
            } catch (_: Exception) { throw BuiltinJournalException() }
        }

        private class ChannelInspection(val complete: Boolean, val indeterminate: Boolean, val contentSha256: String)

        /**
         * Verify each frame once on an already leased, exclusively locked channel. The caller decides
         * which verified records to retain: archives need all records, but reopening needs only the tail.
         * Does not close the channel (reopen retains append authority).
         */
        private fun inspectChannel(configuration: BuiltinJournalConfiguration, binding: AgentExecutionRequestBinding,
            expected: BuiltinJournalCommitment, channel: FileChannel,
            accept: (Int, BuiltinJournalKind, JsonObject) -> Unit): ChannelInspection {
            check(expected.bytes in 1..configuration.maximumBytes && expected.records in 1..configuration.maximumRecords)
            check(channel.position() == 0L && channel.size() == expected.bytes)
            var count = 0
            var bytes = 0L
            var previous = "0".repeat(64)
            var pending: BuiltinJournalKind? = null
            var terminal = false
            val contentDigest = MessageDigest.getInstance("SHA-256")
            val input = java.io.BufferedInputStream(java.nio.channels.Channels.newInputStream(channel))
            val frame = java.io.ByteArrayOutputStream()
            while (true) {
                val next = input.read()
                if (next < 0) break
                check(++bytes <= expected.bytes && !terminal && count < expected.records)
                if (next != 10) {
                    check(frame.size() < configuration.maximumRecordBytes); frame.write(next); continue
                }
                val raw = frame.toByteArray(); frame.reset()
                contentDigest.update(raw); contentDigest.update(10.toByte())
                val record = parseProviderObject(raw.decodeToString(throwOnInvalidSequence = true), configuration.maximumRecordBytes)
                check(record.keys == setOf("version", "sequence", "previous", "kind", "payload", "sha256"))
                check(record["version"] == JsonPrimitive(1) && record["sequence"] == JsonPrimitive(count))
                check(record["previous"] == JsonPrimitive(previous))
                val checksum = hash(encode(JsonObject(record - "sha256"), configuration.maximumRecordBytes))
                check(record["sha256"] == JsonPrimitive(checksum))
                check(raw.contentEquals(encode(record, configuration.maximumRecordBytes)))
                val kind = BuiltinJournalKind.valueOf(record.getValue("kind").jsonPrimitive.content)
                pending = transition(pending, kind, count)
                record.getValue("payload").jsonObject
                if (count == 0) check(record["payload"] == identity(configuration.identity, binding))
                accept(count, kind, record)
                count++; previous = checksum; terminal = kind == BuiltinJournalKind.TERMINAL
            }
            check(frame.size() == 0 && bytes == expected.bytes && count == expected.records && previous == expected.headSha256)
            return ChannelInspection(terminal, pending != null, contentDigest.digest().joinToString("") { byte -> "%02x".format(byte) })
        }

        /** Verify the prefix and recheck its exact bytes under the exclusive lock retained for appends. */
        fun reopenCheckpoint(configuration: BuiltinJournalConfiguration, request: AgentExecutionRequest,
            expected: BuiltinJournalCommitment, secrets: List<String>): Pair<BuiltinJournal, JsonObject> {
            var lease: BuiltinJournalLeases.Lease? = null
            var channel: FileChannel? = null
            var transferred = false
            var primary: Throwable? = null
            try {
                verifyParent(configuration.path)
                val key = Files.readAttributes(configuration.path, BasicFileAttributes::class.java, NOFOLLOW_LINKS).fileKey() ?: error("No identity")
                verifyFile(configuration.path, key)
                lease = BuiltinJournalLeases.acquire(configuration.path)
                channel = FileChannel.open(configuration.path, READ, WRITE, NOFOLLOW_LINKS)
                val lock = channel.tryLock() ?: error("Active writer")
                // Sanitized admission, then check the active policy on every parsed record without retaining history.
                val redactor = BuiltinRedactor(secrets)
                var checkpoint: JsonObject? = null
                val inspection = inspectChannel(configuration, AgentExecutionRequestBinding.capture(request), expected, channel) { index, kind, record ->
                    check(redactor.compliant(record))
                    if (index == expected.records - 1 && kind == BuiltinJournalKind.CHECKPOINT) {
                        checkpoint = record.getValue("payload").jsonObject
                    }
                }
                val payload = checkNotNull(checkpoint)
                check(!inspection.complete && !inspection.indeterminate)
                verifyParent(configuration.path); verifyFile(configuration.path, key)
                check(channel.size() == expected.bytes)
                // The tree check above cannot see serialization escapes; digest and scan the exact bytes in one
                // streamed pass under the same lock, keeping only a bounded carry.
                channel.position(0)
                val scanned = scanCommitted(channel, expected.bytes, redactor)
                check(scanned.bytes == expected.bytes && scanned.sha256 == inspection.contentSha256)
                check(scanned.clean)
                verifyFile(configuration.path, key)
                val journal = BuiltinJournal(configuration, lease, channel, lock, key, redactor)
                journal.count = expected.records; journal.bytes = expected.bytes; journal.head = expected.headSha256
                journal.tail = scanned.carry
                val restored = journal to payload
                transferred = true
                return restored
            } catch (refused: BuiltinSecretAdmissionException) {
                primary = refused; throw refused // Keep the sanitized configuration reason.
            } catch (_: Exception) {
                throw BuiltinJournalException().also { primary = it }
            } catch (failure: Throwable) {
                primary = failure; throw failure
            } finally {
                if (!transferred) cleanupPreserving(primary) { try { channel?.close() } finally { lease?.close() } }
            }
        }

        private fun transition(pending: BuiltinJournalKind?, kind: BuiltinJournalKind, count: Int): BuiltinJournalKind? {
            check((count == 0) == (kind == BuiltinJournalKind.START))
            return when (kind) {
                BuiltinJournalKind.MODEL_REQUEST, BuiltinJournalKind.TOOL_REQUEST, BuiltinJournalKind.VALIDATION_REQUEST -> {
                    check(pending == null); kind
                }
                BuiltinJournalKind.MODEL_RESPONSE -> { check(pending == BuiltinJournalKind.MODEL_REQUEST); null }
                BuiltinJournalKind.MODEL_RETRY -> { check(pending == BuiltinJournalKind.MODEL_REQUEST); pending }
                BuiltinJournalKind.TOOL_RESULT -> { check(pending == BuiltinJournalKind.TOOL_REQUEST); null }
                BuiltinJournalKind.VALIDATION_RESULT -> { check(pending == BuiltinJournalKind.VALIDATION_REQUEST); null }
                BuiltinJournalKind.CHECKPOINT -> { check(pending == null); null }
                else -> pending // Terminal failure never resolves an indeterminate operation.
            }
        }

        internal fun identity(value: BuiltinJournalIdentity, binding: AgentExecutionRequestBinding) = buildJsonObject {
            put("contractVersion", binding.contractVersion); put("requestSha256", binding.requestSha256)
            put("accessPolicySha256", binding.accessPolicySha256); put("provider", value.provider); put("model", value.model)
            put("sourceSha256", value.sourceSha256); put("stageSha256", value.stageSha256)
            put("acceptedRevisionSha256", value.acceptedRevisionSha256)
        }

        /** Pure archive inspection: no path lookup, lock acquisition, truncation or recovery effect. */
        internal fun inspectRecords(records: JsonArray, expectedIdentity: JsonObject, expected: BuiltinJournalCommitment,
            maximumRecordBytes: Int, maximumBytes: Long, maximumRecords: Int): BuiltinJournalInspection = guarded {
            check(records.size == expected.records && expected.records in 1..maximumRecords && expected.bytes in 1..maximumBytes)
            var previous = "0".repeat(64)
            var pending: BuiltinJournalKind? = null
            var terminal = false
            var bytes = 0L
            val contentDigest = MessageDigest.getInstance("SHA-256")
            val verified = records.mapIndexed { index, element ->
                check(!terminal)
                val record = element.jsonObject
                check(record.keys == setOf("version", "sequence", "previous", "kind", "payload", "sha256"))
                check(record["version"] == JsonPrimitive(1) && record["sequence"] == JsonPrimitive(index))
                check(record["previous"] == JsonPrimitive(previous))
                val checksum = hash(encode(JsonObject(record - "sha256"), maximumRecordBytes))
                check(record["sha256"] == JsonPrimitive(checksum))
                val kind = BuiltinJournalKind.valueOf(record.getValue("kind").jsonPrimitive.content)
                pending = transition(pending, kind, index)
                record.getValue("payload").jsonObject
                if (index == 0) check(record["payload"] == expectedIdentity)
                val raw = encode(record, maximumRecordBytes)
                check(raw.size.toLong() + 1 <= maximumBytes - bytes)
                bytes += raw.size + 1
                contentDigest.update(raw); contentDigest.update(10.toByte())
                previous = checksum; terminal = kind == BuiltinJournalKind.TERMINAL
                record
            }
            check(bytes == expected.bytes && previous == expected.headSha256)
            BuiltinJournalInspection(verified, terminal, pending != null, contentDigest.digest().joinToString("") { "%02x".format(it) })
        }

        private fun verifyParent(path: Path) {
            val parent = path.parent
            check(parent.toRealPath() == parent)
            check(Files.getPosixFilePermissions(parent, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rwx------"))
            check(Files.getOwner(parent) == java.nio.file.FileSystems.getDefault().userPrincipalLookupService.lookupPrincipalByName(System.getProperty("user.name")))
        }

        private fun verifyFile(path: Path, key: Any) {
            val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            check(attrs.isRegularFile && attrs.fileKey() == key)
            check(Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) == 1)
            check(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------"))
        }

        private fun encode(value: JsonObject, maximumBytes: Int) = boundedProviderJson(maximumBytes) { it.writeCanonical(value) }
        private fun com.fasterxml.jackson.core.JsonGenerator.writeCanonical(value: JsonElement, depth: Int = 0) {
            check(depth <= 64)
            when (value) {
                is JsonObject -> {
                    writeStartObject()
                    value.toSortedMap().forEach { (key, child) -> writeFieldName(key); writeCanonical(child, depth + 1) }
                    writeEndObject()
                }
                is JsonArray -> { writeStartArray(); value.forEach { writeCanonical(it, depth + 1) }; writeEndArray() }
                else -> writeProviderValue(value)
            }
        }
        private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }
}

internal class BuiltinJournalInspection(val records: List<JsonObject>, val complete: Boolean, val indeterminate: Boolean, val contentSha256: String) {
    // A checkpoint followed by any operation is not a restart authorization. Workflow restoration is a separate capability.
    val endsAtCheckpoint get() = records.lastOrNull()?.get("kind") == JsonPrimitive(BuiltinJournalKind.CHECKPOINT.name) && !indeterminate
    override fun toString() = "BuiltinJournalInspection(records=${records.size}, complete=$complete, indeterminate=$indeterminate)"
}
