package decompengine.agent

import decompengine.agent.AgentSessionJournalFixtures.completedState
import decompengine.agent.AgentSessionJournalFixtures.privateFile
import decompengine.agent.AgentSessionJournalFixtures.publish
import decompengine.agent.AgentSessionJournalFixtures.sha
import decompengine.agent.AgentSessionJournalFixtures.write
import decompengine.oracle.core.OracleJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.time.Duration
import kotlin.test.*

/** Deterministic regressions for the five #2051 review blockers; fixture journals only. */
class AgentSessionJournalInspectRegressionTest {
    @TempDir lateinit var temporary: Path

    private val content = "int f(void) { return 1; }\n"
    private val source get() = temporary.resolve("source-tree").also { Files.createDirectories(it) }
    private val roots get() = listOf(AgentWorkspaceRoot(AgentSessionJournalFixtures.ROOT_ID, source))
    private val journal get() = temporary.resolve("sessions").resolve(AgentSessionJournalFixtures.WORKFLOW_SHA256)
    private val binding = AgentSessionJournalBinding(AgentSessionJournalFixtures.WORKFLOW_SHA256, sha("module-a"))

    private fun state(overrides: Map<String, JsonElement> = emptyMap()) =
        completedState("module-a", mapOf("module.c" to sha(content)), overrides = overrides)

    private fun fixture(overrides: Map<String, JsonElement> = emptyMap()): Path {
        Files.writeString(source.resolve("module.c"), content)
        return write(journal, state(overrides))
    }


    private fun refusal(reason: AgentSessionInspectionRefusal) = AgentSessionInspection.Refused(reason)

    private fun inspectPinned(afterWorkspaceHashed: () -> Unit = {}, clock: () -> Long = System::nanoTime,
        checkActive: () -> Unit = {}, probe: (String) -> Unit = {}): AgentSessionInspection =
        AgentSessionInspector.pinDirectory(journal, {}).use { pinned ->
            AgentSessionInspector.inspect(pinned, roots, checkActive, binding, { event ->
                probe(event)
                if (event == AgentSessionInspectionProbe.WORKSPACE_HASHED) afterWorkspaceHashed()
            }, clock)
        }

    /** Kernel POSIX locks held on [file]'s inode, as `/proc/locks` reports them. */
    private fun kernelLocks(file: Path): List<String> {
        val inode = (Files.getAttribute(file, "unix:ino") as Number).toLong()
        // Drop the ordinal: other processes' locks renumber the table between reads.
        return Files.readAllLines(Path.of("/proc/locks")).map { it.trim().split(Regex("\\s+")) }
            .filter { fields -> fields.any { it.endsWith(":$inode") } }.map { it.drop(1).joinToString(" ") }
    }

    private fun mkfifo(path: Path) {
        val process = ProcessBuilder("mkfifo", "-m", "600", path.toString()).redirectErrorStream(true).start()
        assertEquals(0, process.waitFor(), String(process.inputStream.readAllBytes()))
    }

    // Blocker 1: descriptor-relative reads.

    @Test
    fun `a FIFO raced in as the record or a workspace member is refused without blocking`() {
        assertTimeoutPreemptively(Duration.ofSeconds(30)) {
            fixture()
            Files.delete(journal.resolve("session.json"))
            mkfifo(journal.resolve("session.json"))
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots))
            Files.delete(journal.resolve("session.json"))
            fixture()
            Files.delete(source.resolve("module.c"))
            mkfifo(source.resolve("module.c"))
            assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), AgentSessionJournal.inspect(journal, roots))
        }
    }

    @Test
    fun `aliases of the session lock are refused before any readable open, so the owner keeps its POSIX lock`() {
        Files.writeString(source.resolve("module.c"), "live\n")
        val continuation = AgentSessionContinuation(journal, AgentSessionJournalFixtures.WORKFLOW_SHA256, "module-a",
            mapOf(AgentWorkspacePath(AgentSessionJournalFixtures.ROOT_ID, "module.c") to sha("live\n")))
        AgentSessionJournal.open(continuation).use {
            val lock = journal.resolve("session.lock")
            val held = kernelLocks(lock)
            assertTrue(held.isNotEmpty(), "the fixture owner must hold a kernel lock")
            // A workspace member hard-linked to the lock: hashing it through a closing handle would drop the lock.
            Files.delete(source.resolve("module.c"))
            Files.createLink(source.resolve("module.c"), lock)
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots),
                "a lock with a second name is no longer an unaliased private lock")
            assertEquals(held, kernelLocks(lock))
            Files.delete(source.resolve("module.c"))
            // The record itself replaced by an alias of the lock.
            val record = journal.resolve("session.json")
            val saved = Files.readAllBytes(record)
            Files.delete(record)
            Files.createLink(record, lock)
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots))
            assertEquals(held, kernelLocks(lock))
            Files.delete(record)
            privateFile(record, saved)
        }
    }

    @Test
    fun `a workspace member on another inode alias or behind a linked directory is refused`() {
        fixture()
        Files.createLink(temporary.resolve("module-alias.c"), source.resolve("module.c"))
        assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), AgentSessionJournal.inspect(journal, roots))
        Files.delete(temporary.resolve("module-alias.c"))
        // A nested member whose parent directory is swapped for a link.
        val nested = "nested/module.c"
        Files.createDirectories(source.resolve("nested"))
        Files.writeString(source.resolve(nested), content)
        write(journal, completedState("module-a", mapOf(nested to sha(content))))
        assertIs<AgentSessionInspection.Resumable>(AgentSessionJournal.inspect(journal, roots))
        Files.move(source.resolve("nested"), temporary.resolve("elsewhere"))
        Files.createSymbolicLink(source.resolve("nested"), temporary.resolve("elsewhere"))
        assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), AgentSessionJournal.inspect(journal, roots))
    }

    @Test
    fun `a swapped ancestor cannot redirect the pinned recheck`() {
        fixture()
        val original = sha(OracleJson.canonicalBytes(state()))
        val sessions = temporary.resolve("sessions")
        val decoy = temporary.resolve("decoy")
        val inspection = inspectPinned(afterWorkspaceHashed = {
            // Swap the ancestor for a link to a decoy whose record differs.
            Files.move(sessions, temporary.resolve("sessions-moved"))
            write(decoy.resolve(AgentSessionJournalFixtures.WORKFLOW_SHA256),
                state(mapOf("lastEventSequence" to JsonPrimitive(9L))))
            Files.createSymbolicLink(sessions, decoy)
        })
        assertEquals(original, assertIs<AgentSessionInspection.Resumable>(inspection).journalSha256)
        // Inspected afresh by name, the linked ancestor is refused rather than followed.
        assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots))
    }

    // Blocker 2: the record is rechecked after hashing.

    @Test
    fun `a journal the owner changes while the workspace is hashed does not verify`() {
        val cases = listOf<Pair<(Path) -> Unit, AgentSessionInspectionRefusal>>(
            { dir: Path -> publish(dir, state(mapOf("cleanupVerified" to JsonPrimitive(false)))) } to AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED,
            { dir: Path -> privateFile(dir.resolve("session.json.pending"), "partial".toByteArray()) } to AgentSessionInspectionRefusal.TAMPERED,
            { dir: Path -> privateFile(dir.resolve("quarantine.json"), "{}".toByteArray()) } to AgentSessionInspectionRefusal.QUARANTINED,
            { dir: Path -> publish(dir, state(mapOf("phase" to JsonPrimitive("QUARANTINED")))) } to AgentSessionInspectionRefusal.QUARANTINED,
            // A clean but different record no longer describes the workspace that was hashed.
            { dir: Path -> publish(dir, state(mapOf("lastEventSequence" to JsonPrimitive(9L)))) } to AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED,
            { dir: Path -> Files.delete(dir.resolve("session.json")) } to AgentSessionInspectionRefusal.TAMPERED,
        )
        for ((change, expected) in cases) {
            temporary.resolve("sessions").toFile().deleteRecursively()
            fixture()
            assertEquals(refusal(expected), inspectPinned(afterWorkspaceHashed = { change(journal) }), "$expected")
        }
        temporary.resolve("sessions").toFile().deleteRecursively()
        fixture()
        assertIs<AgentSessionInspection.Resumable>(inspectPinned())
    }

    // Round 2, finding 2: names are revalidated after each read.

    @Test
    fun `an owner publication after the record or a member is pinned does not verify`() {
        // Same bytes on a new inode: only the post-read name revalidation can see this publication.
        for (ordinal in 1..2) {
            fixture()
            assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), inspectPinned(probe = { event ->
                if (event == "${AgentSessionInspectionProbe.RECORD_PINNED}$ordinal") publish(journal, state())
            }), "record pinned $ordinal")
            fixture()
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), inspectPinned(probe = { event ->
                if (event == "${AgentSessionInspectionProbe.RECORD_PINNED}$ordinal") {
                    privateFile(journal.resolve("session.json.pending"), "partial".toByteArray())
                }
            }), "pending after record pinned $ordinal")
            Files.delete(journal.resolve("session.json.pending"))
        }
        fixture()
        assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), inspectPinned(probe = { event ->
            if (event == "${AgentSessionInspectionProbe.MEMBER_PINNED}module.c") {
                val replacement = source.resolve("module.c.new")
                Files.writeString(replacement, content)
                Files.move(replacement, source.resolve("module.c"), ATOMIC_MOVE, REPLACE_EXISTING)
            }
        }))
        fixture()
        assertIs<AgentSessionInspection.Resumable>(inspectPinned())
    }

    // Round 2, finding 4: the workspace bound is checked after the last filesystem operation.

    @Test
    fun `the workspace deadline is checked after the last member is read and revalidated`() {
        fixture()
        var expired = false
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            inspectPinned(clock = { if (expired) 11_000_000_000L else 0L }, probe = { event ->
                if (event == "${AgentSessionInspectionProbe.MEMBER_REVALIDATED}module.c") expired = true
            })
        }
    }

    @Test
    fun `a replacement seen after the workspace bound expired is a deadline, not a refusal`() {
        fixture()
        var expired = false
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            inspectPinned(clock = { if (expired) 11_000_000_000L else 0L }, probe = { event ->
                if (event == "${AgentSessionInspectionProbe.MEMBER_HASHED}module.c") {
                    // The bound expires during the final lookup, which also observes a replacement.
                    expired = true
                    val replacement = source.resolve("module.c.new")
                    Files.writeString(replacement, content)
                    Files.move(replacement, source.resolve("module.c"), ATOMIC_MOVE, REPLACE_EXISTING)
                }
            })
        }
        // Within the bound, the same replacement is an ordinary refusal.
        fixture()
        assertEquals(refusal(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED), inspectPinned(probe = { event ->
            if (event == "${AgentSessionInspectionProbe.MEMBER_HASHED}module.c") {
                val replacement = source.resolve("module.c.new")
                Files.writeString(replacement, content)
                Files.move(replacement, source.resolve("module.c"), ATOMIC_MOVE, REPLACE_EXISTING)
            }
        }))
    }

    // Blocker 3: a resumable journal needs a completed turn of its current session.

    @Test
    fun `a loadable phase without a completed turn of the current session is not resumable`() {
        fixture(mapOf("phase" to JsonPrimitive("SESSION_READY"), "turns" to JsonArray(emptyList())))
        assertEquals(refusal(AgentSessionInspectionRefusal.NOT_RESUMABLE), AgentSessionJournal.inspect(journal, roots))
        // A completed turn from an older session does not make the current session loadable.
        val older = buildJsonObject {
            put("requestSha256", AgentSessionJournalFixtures.REQUEST_SHA256)
            put("sessionId", "older-session")
            put("lastEventSequence", 3L)
            put("outcome", "COMPLETED")
        }
        fixture(mapOf("phase" to JsonPrimitive("SESSION_READY"), "turns" to JsonArray(listOf(older))))
        assertEquals(refusal(AgentSessionInspectionRefusal.NOT_RESUMABLE), AgentSessionJournal.inspect(journal, roots))
        fixture(mapOf("turns" to JsonArray(listOf(JsonObject(older + ("outcome" to JsonPrimitive("NO_CHANGES"))),
            JsonObject(older + ("sessionId" to JsonPrimitive(AgentSessionJournalFixtures.SESSION_ID)))))))
        assertIs<AgentSessionInspection.Resumable>(AgentSessionJournal.inspect(journal, roots))
    }

    @Test
    fun `malformed session ids, turns and decisions are refused as tampering`() {
        val turn = state().getValue("turns").let { (it as JsonArray).single() as JsonObject }
        val decision = state().getValue("decisions").let { (it as JsonArray).single() as JsonObject }
        val malformed = listOf<Map<String, JsonElement>>(
            mapOf("sessionId" to JsonPrimitive(" ")),
            mapOf("sessionId" to JsonPrimitive("x".repeat(4097))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn - "outcome")))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn + ("extra" to JsonPrimitive(1)))))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn + ("requestSha256" to JsonPrimitive("not-a-digest")))))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn + ("outcome" to JsonPrimitive("CANCELLED")))))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn + ("lastEventSequence" to JsonPrimitive("3")))))),
            mapOf("turns" to JsonArray(listOf(JsonObject(turn + ("sessionId" to JsonPrimitive("")))))),
            mapOf("turns" to JsonArray(listOf(JsonPrimitive("turn")))),
            mapOf("decisions" to JsonArray(listOf(JsonObject(decision - "conversationRestored")))),
            mapOf("phase" to JsonPrimitive("UNKNOWN_PHASE")),
        )
        for (overrides in malformed) {
            fixture(overrides)
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots), "$overrides")
        }
    }

    // Blocker 4: refusal precedence.

    @Test
    fun `an interrupted first publication is tampered rather than missing`() {
        Files.createDirectories(journal)
        privateFile(journal.resolve("session.json.pending"), "partial".toByteArray())
        assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots))
        Files.delete(journal.resolve("session.json.pending"))
        privateFile(journal.resolve("quarantine.json.pending"), "partial".toByteArray())
        assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots))
        Files.delete(journal.resolve("quarantine.json.pending"))
        assertEquals(refusal(AgentSessionInspectionRefusal.MISSING), AgentSessionJournal.inspect(journal, roots))
    }

    @Test
    fun `a misfiled journal is tampered before its state is classified`() {
        fixture(mapOf("phase" to JsonPrimitive("QUARANTINED")))
        assertEquals(refusal(AgentSessionInspectionRefusal.QUARANTINED), AgentSessionJournal.inspect(journal, roots, binding = binding))
        for (misfiled in listOf(AgentSessionJournalBinding(sha("other-workflow"), sha("module-a")),
                AgentSessionJournalBinding(AgentSessionJournalFixtures.WORKFLOW_SHA256, sha("module-b")))) {
            assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED), AgentSessionJournal.inspect(journal, roots, binding = misfiled))
        }
        fixture(mapOf("cleanupVerified" to JsonPrimitive(false)))
        assertEquals(refusal(AgentSessionInspectionRefusal.TAMPERED),
            AgentSessionJournal.inspect(journal, roots, binding = AgentSessionJournalBinding(sha("other-workflow"), sha("module-a"))))
    }

    // Blocker 5: deadlines and cancellation propagate.

    @Test
    fun `the workspace hash deadline and cancellation propagate instead of refusing`() {
        fixture()
        var now = 0L
        assertFailsWith<AgentSessionInspectionDeadlineException> {
            inspectPinned(clock = { now.also { now += 11_000_000_000L } })
        }
        var calls = 0
        // The first polls belong to the record read; cancel once the workspace hash has started.
        assertFailsWith<InterruptedException> {
            inspectPinned(clock = { calls++; 0L }, checkActive = { if (calls > 0) throw InterruptedException("cancelled") })
        }
        assertIs<AgentSessionInspection.Resumable>(inspectPinned())
    }
}
