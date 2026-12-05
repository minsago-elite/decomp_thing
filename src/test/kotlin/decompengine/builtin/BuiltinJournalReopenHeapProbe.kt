package decompengine.builtin

import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentWorkspaceRoot
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.file.Path

internal fun largeReopenConfiguration(path: Path) = BuiltinJournalConfiguration(
    path, BuiltinJournalIdentity("fixture", "scripted-v1", "a".repeat(64), "b".repeat(64), "c".repeat(64)),
    maximumBytes = 128L * 1024 * 1024, maximumRecordBytes = 2 * 1024 * 1024,
)

internal fun largeReopenRequest() = AgentExecutionRequest("inspect source",
    listOf(AgentWorkspaceRoot("project", Path.of("/fixture/project"))), emptyList(), AgentAccessPolicy(emptyList()))

internal fun largeReopenCheckpoint() = buildJsonObject { put("state", "final checkpoint") }

/** Real journal reopen in a fresh JVM with a heap smaller than the on-disk prefix. */
object BuiltinJournalReopenHeapProbe {
    @JvmStatic fun main(args: Array<String>) {
        val configuration = largeReopenConfiguration(Path.of(args[0]))
        val commitment = BuiltinJournalCommitment(args[1].toInt(), args[2].toLong(), args[3])
        check(Runtime.getRuntime().maxMemory() <= 64L * 1024 * 1024)
        check(commitment.bytes > Runtime.getRuntime().maxMemory())
        val (journal, payload) = BuiltinJournal.reopenCheckpoint(configuration, largeReopenRequest(), commitment,
            listOf("absent-fixture-token"))
        journal.use {
            check(payload == largeReopenCheckpoint())
            check(it.evidence == BuiltinJournalEvidence(commitment, complete = false, indeterminate = false))
            it.append(BuiltinJournalKind.RESUME)
            check(it.evidence.commitment.records == commitment.records + 1)
            check(it.evidence.commitment.bytes > commitment.bytes)
        }
        println("REOPENED records=${commitment.records} bytes=${commitment.bytes} heap=${Runtime.getRuntime().maxMemory()}")
    }
}
