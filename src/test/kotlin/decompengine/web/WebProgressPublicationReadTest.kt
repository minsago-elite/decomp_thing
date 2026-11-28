package decompengine.web

import decompengine.jobs.AgentProgressJournal
import decompengine.jobs.ArtifactChangedException
import decompengine.jobs.JobStore
import decompengine.jobs.JobStoreException
import decompengine.repair.RepairBudgetExceededException
import decompengine.repair.StableFileChangedException
import decompengine.repair.readStableRegularFile
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

/** Deterministic journal-publication read-failure control; the historical appended-SSE cause (#514) remains unproved. */
class WebProgressPublicationReadTest {
    private val jobId = "a".repeat(32)
    private val artifactPath = "reports/runs/run_fixture/${AgentProgressJournal.FILE_NAME}"

    private fun withJournal(block: (Path, Path) -> Unit) {
        val root = Files.createTempDirectory(Files.createDirectories(Path.of("build/test-fixtures")), "web-progress-publication-")
        try {
            val journal = root.resolve(jobId).resolve(artifactPath)
            Files.createDirectories(journal.parent)
            Files.writeString(journal, "{\"generation\":1}")
            block(root, journal)
        } finally { root.toFile().deleteRecursively() }
    }

    private fun republish(journal: Path, text: String) {
        val temporary = journal.resolveSibling("publication.next")
        Files.writeString(temporary, text)
        Files.move(temporary, journal, ATOMIC_MOVE, REPLACE_EXISTING)
    }

    @Test fun `an atomic republication during a pinned read refuses that read and a re-read observes the new journal`() = withJournal { root, journal ->
        val relative = "$jobId/$artifactPath"
        // The writer's rename lands after the descriptor was read but before its path binding is revalidated.
        assertFailsWith<StableFileChangedException> {
            readStableRegularFile(root, relative, 1024, afterRead = { republish(journal, "{\"generation\":2}") })
        }
        val calls = AtomicInteger()
        val bytes = readAcrossJournalPublication {
            val hook: (() -> Unit)? = if (calls.incrementAndGet() == 1) ({ republish(journal, "{\"generation\":3}") }) else null
            try {
                readStableRegularFile(root, relative, 1024, afterRead = hook).bytes
            } catch (failure: StableFileChangedException) {
                // Translate the deterministic reader-hook failure as JobStore does in production.
                throw ArtifactChangedException(failure.message.orEmpty())
            }
        }
        assertEquals(2, calls.get())
        assertEquals("{\"generation\":3}", bytes.decodeToString())
    }

    @Test fun `re-reads are bounded and the final failure is reported unchanged`() {
        val calls = AtomicInteger()
        val finalFailure = ArtifactChangedException("last binding change")
        val failure = assertFailsWith<ArtifactChangedException> {
            readAcrossJournalPublication<ByteArray> {
                if (calls.incrementAndGet() == JOURNAL_READ_ATTEMPTS) throw finalFailure
                throw ArtifactChangedException("binding changed")
            }
        }
        assertEquals(JOURNAL_READ_ATTEMPTS, calls.get())
        assertSame(finalFailure, failure)
        calls.set(0)
        assertFailsWith<ArtifactChangedException> {
            readAcrossJournalPublication<ByteArray>(attempts = 1) { calls.incrementAndGet(); throw finalFailure }
        }
        assertEquals(1, calls.get())
        assertFailsWith<IllegalArgumentException> { readAcrossJournalPublication(attempts = 0) { 1 } }
        assertFailsWith<IllegalArgumentException> { readAcrossJournalPublication(attempts = JOURNAL_READ_ATTEMPTS + 1) { 1 } }
    }

    @Test fun `permanent storage refusal is propagated after one read`() = withJournal { root, journal ->
        val store = JobStore(root)
        Files.delete(journal)
        val calls = AtomicInteger()
        val failure = assertFailsWith<JobStoreException> {
            readAcrossJournalPublication {
                calls.incrementAndGet()
                store.readArtifact(jobId, artifactPath, 1024).bytes
            }
        }
        assertEquals(1, calls.get())
        assertFalse(failure is ArtifactChangedException)
    }

    @Test fun `budget refusals and interruption are never retried`() {
        val calls = AtomicInteger()
        assertFailsWith<RepairBudgetExceededException> {
            readAcrossJournalPublication<ByteArray> { calls.incrementAndGet(); throw RepairBudgetExceededException("over limit") }
        }
        assertEquals(1, calls.get())
        calls.set(0)
        try {
            assertFailsWith<ArtifactChangedException> {
                readAcrossJournalPublication<ByteArray> {
                    calls.incrementAndGet(); Thread.currentThread().interrupt(); throw ArtifactChangedException("interrupted read")
                }
            }
            assertEquals(1, calls.get())
        } finally { Thread.interrupted() }
    }
}
