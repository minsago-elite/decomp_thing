package decompengine.jobs

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFilesystemSyscalls as Fs
import decompengine.acp.LinuxResourceLimitException
import decompengine.acp.permissions
import java.nio.file.Path

internal fun evidenceContinuationStagePrefix(runId: String) = ".resume-$runId-"

/** One bounded inventory for the exclusive startup owner, admitted before any status or filesystem mutation. */
internal class EvidenceContinuationRecovery(private val root: Path, private val budget: WorkflowStartupRecoveryBudget) {
    private var entriesLeft = 200_000
    private data class Entry(val name: String, val identity: LinuxFileIdentity, val children: List<Entry>)

    fun prepare(snapshot: WorkflowJobSnapshot): (() -> Unit)? {
        val run = snapshot.latestRun ?: return null
        if (run.workflow != WorkflowKind.RECONSTRUCT || run.harnessCapabilityId != "evidence-only" ||
            run.startedAt == null || (run.state.terminal && run.state != WorkflowRunState.INTERRUPTED) ||
            run.recovery?.restores != WorkflowResumeRestoration.PROJECT_EVIDENCE) return null
        val predecessor = snapshot.attempts.singleOrNull { it.runId == run.previousRunId } ?: return null
        val model = predecessor.evidenceModel ?: return null
        if (model.modelSha256 != run.recovery.checkpointSha256) return null

        val prefix = evidenceContinuationStagePrefix(run.runId)
        val jobId = snapshot.jobId
        return withJob(jobId) { job ->
            val names = names(job, 4096).filter {
                it.startsWith(prefix) && it.removePrefix(prefix).let { suffix -> suffix.toULongOrNull()?.toString() == suffix }
            }
            if (names.isEmpty()) return@withJob null
            requireOwned(names.size == 1) // One admitted run owns at most one private workspace.
            val jobIdentity = job.identity
            val stage = inspect(job, names.single(), 0, jobIdentity)
            val cleanup: () -> Unit = {
                withJob(jobId) { current ->
                    requireOwned(sameDirectory(current.identity, jobIdentity))
                    remove(current, stage)
                    Fs.synchronize(current)
                }
            }
            cleanup
        }
    }

    private fun <T> withJob(jobId: String, work: (LinuxDescriptor) -> T): T =
        Fs.openRoot(root).use { store ->
            Fs.openDirectoryAt(store.fd, jobId).use {
                requireOwned(it.identity.mountId == store.identity.mountId && it.identity.uid == store.identity.uid)
                work(it)
            }
        }

    private fun names(directory: LinuxDescriptor, limit: Int): List<String> = try {
        Fs.directoryEntryNames(directory, limit) {
            budget.checkpoint()
            if (entriesLeft-- <= 0) limitExceeded()
        }
    } catch (_: LinuxResourceLimitException) { limitExceeded() }

    private fun inspect(parent: LinuxDescriptor, name: String, depth: Int, owner: LinuxFileIdentity): Entry {
        budget.checkpoint()
        if (depth > 64) limitExceeded()
        // Charge identity, name and tree storage before retaining any part of the cleanup plan.
        budget.retain(256L + 2L * name.length)
        return Fs.openPathAtOrNull(parent.fd, name).use { pinned ->
            val id = pinned?.identity ?: unavailable()
            requireOwned(id.uid == owner.uid && id.mountId == owner.mountId)
            if (depth <= 1) requireOwned(id.isDirectory && id.mode.permissions == 0x1c0)
            val children = if (id.isDirectory) Fs.openDirectoryAt(parent.fd, name).use { dir ->
                requireOwned(dir.identity == id)
                val children = names(dir, if (depth == 0) 1 else 200_000)
                if (depth == 0) requireOwned(children.all { it == "output" })
                children.map { inspect(dir, it, depth + 1, owner) }
            } else {
                requireOwned(id.isRegularFile && id.linkCount == 1)
                emptyList()
            }
            Entry(name, id, children)
        }
    }

    private fun remove(parent: LinuxDescriptor, entry: Entry) {
        budget.checkpoint()
        Fs.openPathAtOrNull(parent.fd, entry.name).use { pinned ->
            requireOwned(pinned?.identity == entry.identity)
            if (entry.identity.isDirectory) {
                Fs.openDirectoryAt(parent.fd, entry.name).use { dir ->
                    requireOwned(dir.identity == entry.identity)
                    entry.children.forEach { remove(dir, it) }
                    budget.checkpoint()
                    Fs.synchronize(dir)
                    Fs.openPathAtOrNull(parent.fd, entry.name).use { current ->
                        requireOwned(current != null && sameDirectory(current.identity, dir.identity))
                        Fs.removeDirectory(parent.fd, entry.name)
                    }
                }
            } else Fs.unlink(parent.fd, entry.name)
        }
    }

    // Removing children changes a directory's link count. Its owner, mode, device/inode and mount must still match.
    private fun sameDirectory(current: LinuxFileIdentity, expected: LinuxFileIdentity) =
        current == expected.copy(linkCount = current.linkCount)

    private fun requireOwned(ok: Boolean) { if (!ok) unavailable() }
    private fun unavailable(): Nothing = throw WorkflowStoreException("STARTUP_RECOVERY_INCOMPLETE",
        "Continuation staging ownership could not be verified. Preserve storage before reopening.")
    private fun limitExceeded(): Nothing = throw WorkflowStoreException("STORE_LIMIT", "Continuation staging exceeds its startup recovery limit.")
}
