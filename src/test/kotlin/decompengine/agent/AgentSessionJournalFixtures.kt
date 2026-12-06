package decompengine.agent

import decompengine.oracle.core.OracleJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlin.io.path.isRegularFile

/**
 * Deterministic schema-1 session journals written byte for byte, without an agent, process or the journal's
 * own writer. Every value is fixed, so the same arguments always produce the same record and commitment.
 */
internal object AgentSessionJournalFixtures {
    const val ROOT_ID = "project"
    const val SESSION_ID = "fixture-session"
    val WORKFLOW_SHA256 = sha("fixture-workflow")
    val REQUEST_SHA256 = sha("fixture-request")

    fun sha(text: String): String = sha(text.toByteArray())
    fun sha(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** Fields a real journal holds after one completed, cleanup-verified turn. Overrides replace them. */
    fun completedState(
        taskId: String,
        workspaceFiles: Map<String, String?>,
        workflowSha256: String = WORKFLOW_SHA256,
        overrides: Map<String, JsonElement> = emptyMap(),
    ): JsonObject {
        val identity = buildJsonObject { put("agent", "fixture-agent"); put("protocol", "1") }
        val base = buildJsonObject {
            put("schemaVersion", 1)
            put("workflowSha256", workflowSha256)
            put("taskId", taskId)
            put("workspaceFiles", JsonArray(workspaceFiles.toSortedMap().map { (path, digest) ->
                buildJsonObject {
                    put("rootId", ROOT_ID)
                    put("path", path)
                    put("sha256", digest?.let(::JsonPrimitive) ?: JsonNull)
                }
            }))
            put("acceptedRevisionSha256", JsonNull)
            put("acceptedRequestSha256", JsonNull)
            put("acceptedReceiptSha256", JsonNull)
            put("agentIdentitySha256", sha(OracleJson.canonicalBytes(identity)))
            put("agentIdentity", identity)
            put("sessionId", SESSION_ID)
            put("phase", "TURN_FINISHED")
            put("decision", "new-initial")
            put("decisions", JsonArray(listOf(buildJsonObject {
                put("decision", "new-initial")
                put("previousSessionIdSha256", JsonNull)
                put("conversationRestored", false)
            })))
            put("conversationRestored", false)
            put("cleanupVerified", true)
            put("pendingRequestSha256", REQUEST_SHA256)
            put("lastEventSequence", 3L)
            put("turns", JsonArray(listOf(buildJsonObject {
                put("requestSha256", REQUEST_SHA256)
                put("sessionId", SESSION_ID)
                put("lastEventSequence", 3L)
                put("outcome", "COMPLETED")
            })))
        }
        return JsonObject(base + overrides)
    }

    /** The committed bytes the journal writer would publish for [state]. */
    fun encode(state: JsonObject): ByteArray =
        OracleJson.canonicalBytes(JsonObject(state + ("sha256" to JsonPrimitive(sha(OracleJson.canonicalBytes(state))))))

    /** Writes a private journal directory holding `session.json` and `session.lock`, as the owner leaves it. */
    fun write(directory: Path, state: JsonObject): Path {
        Files.createDirectories(directory)
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
        privateFile(directory.resolve("session.lock"), ByteArray(0))
        privateFile(directory.resolve("session.json"), encode(state))
        return directory
    }

    /** The owner's publication shape: a new private inode renamed over the record. */
    fun publish(directory: Path, state: JsonObject) {
        val pending = directory.resolve("publish.tmp")
        privateFile(pending, encode(state))
        Files.move(pending, directory.resolve("session.json"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    fun privateFile(path: Path, bytes: ByteArray) {
        Files.write(path, bytes)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
    }

    /** Every entry below [root] with its bytes and modification time, for exact no-write assertions. */
    fun tree(root: Path): Map<String, Pair<String, Long>> = Files.walk(root).use { paths ->
        paths.toList().associate { path ->
            val bytes = if (path.isRegularFile(NOFOLLOW_LINKS)) sha(Files.readAllBytes(path)) else "directory"
            root.relativize(path).toString() to (bytes to Files.getLastModifiedTime(path, NOFOLLOW_LINKS).toMillis())
        }
    }
}
