package decompengine.agent

import decompengine.agent.AgentSessionJournalFixtures.completedState
import decompengine.agent.AgentSessionJournalFixtures.encode
import decompengine.agent.AgentSessionJournalFixtures.privateFile
import decompengine.agent.AgentSessionJournalFixtures.sha
import decompengine.agent.AgentSessionJournalFixtures.tree
import decompengine.agent.AgentSessionJournalFixtures.write
import decompengine.oracle.core.OracleJson
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

class AgentSessionJournalInspectTest {
    @TempDir lateinit var temporary: Path

    private val source get() = temporary.resolve("source-tree").also { Files.createDirectories(it) }
    private val roots get() = listOf(AgentWorkspaceRoot(AgentSessionJournalFixtures.ROOT_ID, source))
    private val journal get() = temporary.resolve("sessions").resolve("journal")

    private fun fixture(overrides: Map<String, JsonElement> = emptyMap(), content: String = "int f(void) { return 1; }\n"): Path {
        Files.writeString(source.resolve("module.c"), content)
        return write(journal, completedState("module-a", mapOf("module.c" to sha(content)), overrides = overrides))
    }

    private fun inspect(directory: Path = journal) = AgentSessionJournal.inspect(directory, roots)
    private fun refused(reason: AgentSessionInspectionRefusal, directory: Path = journal) =
        assertEquals(AgentSessionInspection.Refused(reason), inspect(directory))

    @Test
    fun `a completed cleanup-verified journal over an unchanged workspace is resumable`() {
        val directory = fixture()
        val resumable = assertIs<AgentSessionInspection.Resumable>(inspect(directory))
        assertEquals(AgentSessionJournalFixtures.WORKFLOW_SHA256, resumable.workflowSha256)
        assertEquals("module-a", resumable.taskId)
        assertEquals(1, resumable.completedTurns)
        assertNull(resumable.acceptedRevisionSha256)
        // The identity is the journal's own commitment, so an identical fixture always has the same identity.
        val state = completedState("module-a", mapOf("module.c" to sha("int f(void) { return 1; }\n")))
        assertEquals(sha(OracleJson.canonicalBytes(state)), resumable.journalSha256)
        assertEquals(resumable, inspect(directory))
    }

    @Test
    fun `every loadable phase is resumable and every other clean phase is not`() {
        for (phase in listOf("TURN_FINISHED", "ACCEPTED", "REJECTED", "SESSION_READY")) {
            fixture(mapOf("phase" to JsonPrimitive(phase)))
            assertIs<AgentSessionInspection.Resumable>(inspect(), phase)
        }
        for (phase in listOf("NEW", "TURN_INTERRUPTED", "PROMPT_RUNNING")) {
            fixture(mapOf("phase" to JsonPrimitive(phase)))
            refused(AgentSessionInspectionRefusal.NOT_RESUMABLE)
        }
        fixture(mapOf("sessionId" to JsonNull))
        refused(AgentSessionInspectionRefusal.NOT_RESUMABLE)
    }

    @Test
    fun `quarantined, failed-load and half-quarantined journals map to quarantine`() {
        fixture(mapOf("phase" to JsonPrimitive("QUARANTINED"), "decision" to JsonPrimitive("unexplained-workspace-edits")))
        refused(AgentSessionInspectionRefusal.QUARANTINED)
        fixture(mapOf("phase" to JsonPrimitive("LOAD_FAILED"), "decision" to JsonPrimitive("load-failed-no-implicit-fallback")))
        refused(AgentSessionInspectionRefusal.QUARANTINED)
        // A crash between the manifest and the phase change still leaves the session quarantined.
        fixture()
        privateFile(journal.resolve("quarantine.json"), "{}".toByteArray())
        refused(AgentSessionInspectionRefusal.QUARANTINED)
    }

    @Test
    fun `unverified process cleanup maps to cleanup unverified before the workspace is read`() {
        fixture(mapOf("cleanupVerified" to JsonPrimitive(false), "phase" to JsonPrimitive("PROMPT_RUNNING")))
        Files.writeString(source.resolve("module.c"), "edited by an unfinished process\n")
        refused(AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED)
    }

    @Test
    fun `edited, removed or unreadable workspace members map to workspace unverified`() {
        fixture()
        Files.writeString(source.resolve("module.c"), "unexplained edit\n")
        refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        fixture()
        Files.delete(source.resolve("module.c"))
        refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        fixture()
        Files.delete(source.resolve("module.c"))
        Files.createSymbolicLink(source.resolve("module.c"), temporary.resolve("elsewhere.c"))
        refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED)
        Files.delete(source.resolve("module.c"))
        // A journal whose inventory names a root this workspace does not declare cannot be verified either.
        fixture()
        assertEquals(AgentSessionInspection.Refused(AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED),
            AgentSessionJournal.inspect(journal, listOf(AgentWorkspaceRoot("other", source))))
    }

    @Test
    fun `a missing journal maps to missing`() {
        refused(AgentSessionInspectionRefusal.MISSING, temporary.resolve("absent"))
        Files.createDirectories(journal)
        refused(AgentSessionInspectionRefusal.MISSING)
    }

    @Test
    fun `tampered journals are refused without trusting any field`() {
        val directory = fixture()
        val record = directory.resolve("session.json")
        val honest = Files.readAllBytes(record)
        // Same structure, one changed field, stale commitment.
        val forged = String(honest).replace("TURN_FINISHED", "SESSION_READY").toByteArray()
        assertFalse(forged.contentEquals(honest))
        privateFile(record, forged)
        refused(AgentSessionInspectionRefusal.TAMPERED)
        // A recomputed commitment over an unknown field.
        val extra = completedState("module-a", mapOf("module.c" to sha("int f(void) { return 1; }\n")),
            overrides = mapOf("injected" to JsonPrimitive("value")))
        privateFile(record, encode(extra))
        refused(AgentSessionInspectionRefusal.TAMPERED)
        // A recomputed commitment is only a digest: mistyped fields are still refused, never coerced.
        for ((key, value) in listOf("cleanupVerified" to JsonPrimitive("true"), "phase" to JsonNull, "sessionId" to JsonPrimitive(7))) {
            privateFile(record, encode(completedState("module-a", mapOf("module.c" to sha("int f(void) { return 1; }\n")),
                overrides = mapOf(key to value))))
            refused(AgentSessionInspectionRefusal.TAMPERED)
        }
        // Non-canonical bytes, truncation and an oversized record.
        privateFile(record, String(honest).replace(",", ", ").toByteArray())
        refused(AgentSessionInspectionRefusal.TAMPERED)
        privateFile(record, honest.copyOf(honest.size / 2))
        refused(AgentSessionInspectionRefusal.TAMPERED)
        privateFile(record, ByteArray(1024 * 1024 + 1) { ' '.code.toByte() })
        refused(AgentSessionInspectionRefusal.TAMPERED)
        // Shared permissions, a missing lock, an interrupted publication and a linked record.
        privateFile(record, honest)
        assertIs<AgentSessionInspection.Resumable>(inspect())
        Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-r--r--"))
        refused(AgentSessionInspectionRefusal.TAMPERED)
        privateFile(record, honest)
        Files.delete(directory.resolve("session.lock"))
        refused(AgentSessionInspectionRefusal.TAMPERED)
        privateFile(directory.resolve("session.lock"), ByteArray(0))
        for (pending in listOf("session.json.pending", "quarantine.json.pending")) {
            privateFile(directory.resolve(pending), "partial".toByteArray())
            refused(AgentSessionInspectionRefusal.TAMPERED)
            Files.delete(directory.resolve(pending))
        }
        val elsewhere = temporary.resolve("elsewhere.json")
        privateFile(elsewhere, honest)
        Files.delete(record)
        Files.createSymbolicLink(record, elsewhere)
        refused(AgentSessionInspectionRefusal.TAMPERED)
    }

    @Test
    fun `inspect performs no writes and records no quarantine or decision`() {
        val cases = listOf<Pair<Map<String, JsonElement>, AgentSessionInspectionRefusal?>>(
            emptyMap<String, JsonElement>() to null,
            mapOf("cleanupVerified" to JsonPrimitive(false)) to AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED,
            mapOf("phase" to JsonPrimitive("QUARANTINED")) to AgentSessionInspectionRefusal.QUARANTINED,
            mapOf("phase" to JsonPrimitive("TURN_INTERRUPTED")) to AgentSessionInspectionRefusal.NOT_RESUMABLE,
        )
        for ((overrides, expected) in cases) {
            val directory = fixture(overrides)
            if (expected == null) Files.writeString(source.resolve("module.c"), "unexplained edit\n")
            val before = tree(temporary)
            val decisionBefore = Files.readAllBytes(directory.resolve("session.json"))
            repeat(2) {
                val observed = inspect(directory)
                val reason = expected ?: AgentSessionInspectionRefusal.WORKSPACE_UNVERIFIED
                assertEquals(AgentSessionInspection.Refused(reason), observed)
            }
            assertEquals(before, tree(temporary), "inspect changed the retained evidence for $overrides")
            assertFalse(Files.exists(directory.resolve("quarantine.json")), "inspect recorded a quarantine manifest")
            assertContentEquals(decisionBefore, Files.readAllBytes(directory.resolve("session.json")), "inspect recorded a decision")
        }

        // Contrast: the owner's mutating reconciliation of the same evidence does quarantine and record a decision.
        val directory = fixture()
        Files.writeString(source.resolve("module.c"), "unexplained edit\n")
        val continuation = AgentSessionContinuation(directory, AgentSessionJournalFixtures.WORKFLOW_SHA256, "module-a",
            mapOf(AgentWorkspacePath(AgentSessionJournalFixtures.ROOT_ID, "module.c") to sha("int f(void) { return 1; }\n")))
        AgentSessionJournal.open(continuation).use { owner ->
            assertFails { owner.reconcileWorkspace(roots) }
            assertEquals("unexplained-workspace-edits", owner.decision)
        }
        assertTrue(Files.exists(directory.resolve("quarantine.json")))
        refused(AgentSessionInspectionRefusal.QUARANTINED)
    }

    @Test
    fun `inspect never disturbs a live owner's lock`() {
        Files.writeString(source.resolve("module.c"), "live\n")
        val continuation = AgentSessionContinuation(journal, AgentSessionJournalFixtures.WORKFLOW_SHA256, "module-a",
            mapOf(AgentWorkspacePath(AgentSessionJournalFixtures.ROOT_ID, "module.c") to sha("live\n")))
        AgentSessionJournal.open(continuation).use { owner ->
            refused(AgentSessionInspectionRefusal.NOT_RESUMABLE)
            owner.processStarting(AgentSessionJournalFixtures.REQUEST_SHA256)
            // The running owner has recorded unverified cleanup; inspection reports it and the owner keeps writing.
            refused(AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED)
            owner.promptStarting()
            refused(AgentSessionInspectionRefusal.CLEANUP_UNVERIFIED)
        }
    }
}
