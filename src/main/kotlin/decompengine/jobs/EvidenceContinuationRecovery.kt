package decompengine.jobs

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFilesystemSyscalls as Fs
import decompengine.acp.LinuxResourceLimitException
import decompengine.acp.permissions
import decompengine.project.ContinuationBuildStage
import java.nio.file.Files
import java.nio.file.Path

private const val STAGE_PREFIX = ".resume-build-v2-"
internal fun evidenceContinuationStagePrefix(runId: String) = "$STAGE_PREFIX$runId-"

/** One bounded inventory for the exclusive startup owner, admitted before any status or filesystem mutation. */
internal class EvidenceContinuationRecovery(
    private val root: Path,
    private val budget: WorkflowStartupRecoveryBudget,
    private val openStage: (Int, String) -> LinuxDescriptor = Fs::openDirectoryAt,
) {
    private var entriesLeft = 200_000
    private data class Entry(val name: String, val identity: LinuxFileIdentity, val children: List<Entry>)

    fun prepare(snapshot: WorkflowJobSnapshot): (() -> Unit)? {
        // A retry may already have superseded an interrupted or infrastructure-failed owner.
        val eligible = snapshot.attempts.filter { run ->
            run.workflow == WorkflowKind.RECONSTRUCT && run.harnessCapabilityId == "evidence-only" &&
                run.startedAt != null && (!run.state.terminal || run.state == WorkflowRunState.INTERRUPTED ||
                run.state == WorkflowRunState.FAILED && run.terminalReason == WorkflowTerminalReason.INFRASTRUCTURE_FAILED ||
                run.state == WorkflowRunState.CANCELLED) &&
                run.recovery?.restores == WorkflowResumeRestoration.PROJECT_EVIDENCE
        }
        if (eligible.isEmpty()) return null
        val attempts = snapshot.attempts.associateBy { it.runId }
        val owners = eligible.filter { run ->
            val model = attempts[run.previousRunId]?.evidenceModel
            model != null && model.modelSha256 == run.recovery?.checkpointSha256
        }.associateBy { it.runId }
        if (owners.isEmpty()) return null
        val jobId = snapshot.jobId
        return withJob(jobId) { job ->
            val seen = mutableSetOf<String>()
            val jobIdentity = job.identity
            val stages = names(job, 4096).mapNotNull { name ->
                if (!name.startsWith(STAGE_PREFIX)) return@mapNotNull null
                val runId = name.removePrefix(STAGE_PREFIX).substringBeforeLast('-')
                val suffix = name.substringAfterLast('-')
                if (runId !in owners || suffix.toULongOrNull()?.toString() != suffix) return@mapNotNull null
                requireOwned(seen.add(runId))
                withQuietStage(job, name) { stage, identity ->
                    budget.retain(256L + 2L * name.length)
                    val children = names(stage, 1)
                    requireOwned(children.all { it == "output" })
                    Entry(name, identity, children.map { inspect(stage, it, 1, jobIdentity) })
                }
            }
            if (stages.isEmpty()) return@withJob null
            val cleanup: () -> Unit = {
                withJob(jobId) { current ->
                    requireOwned(sameDirectory(current.identity, jobIdentity))
                    stages.forEach { stage ->
                        withQuietStage(current, stage.name) { locked, identity ->
                            requireOwned(sameDirectory(identity, stage.identity))
                            if (identity == stage.identity && matchesChildren(locked, stage)) {
                                removeDirectory(current, locked, stage)
                                Fs.synchronize(current)
                            }
                        }
                    }
                }
            }
            cleanup
        }
    }

    /** A contended lock or a surviving marker defers this stage without inspecting its live tree. */
    private fun <T> withQuietStage(job: LinuxDescriptor, name: String, work: (LinuxDescriptor, LinuxFileIdentity) -> T): T? {
        budget.checkpoint()
        return openStage(job.fd, name).use { stage ->
            requireOwned(stage.identity.uid == job.identity.uid && stage.identity.mountId == job.identity.mountId)
            val quiet = ContinuationBuildStage.claimQuiet(stage)
            // The supervisor may have removed its marker since open, changing the stage's link count.
            val identity = Fs.identity(stage.fd)
            requireOwned(identity.uid == job.identity.uid && identity.mountId == job.identity.mountId &&
                identity.mode.permissions == 0x1c0 && identity.linkCount > 0)
            if (quiet) work(stage, identity) else null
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
            if (depth == 1) requireOwned(id.isDirectory && id.mode.permissions == 0x1c0)
            val children = if (id.isDirectory) Fs.openDirectoryAt(parent.fd, name).use { dir ->
                requireOwned(dir.identity == id)
                names(dir, 200_000).map { inspect(dir, it, depth + 1, owner) }
            } else {
                requireOwned(id.isRegularFile && id.linkCount == 1)
                emptyList()
            }
            Entry(name, id, children)
        }
    }

    // Check the entire admitted tree before the first unlink, while holding the lock through deletion.
    // Exact cardinality plus a descriptor lookup for every admitted name also detects extra names.
    private fun matchesChildren(dir: LinuxDescriptor, entry: Entry): Boolean {
        var count = 0
        Files.newDirectoryStream(Fs.descriptorPath(dir)).use { names ->
            for (ignored in names) {
                budget.checkpoint()
                if (++count > entry.children.size) return false
            }
        }
        if (count != entry.children.size) return false
        return entry.children.all { child ->
            budget.checkpoint()
            Fs.openPathAtOrNull(dir.fd, child.name).use { pinned ->
                pinned?.identity == child.identity && (!child.identity.isDirectory ||
                    Fs.openDirectoryAt(dir.fd, child.name).use { subdir ->
                        subdir.identity == child.identity && matchesChildren(subdir, child)
                    })
            }
        }
    }

    private fun remove(parent: LinuxDescriptor, entry: Entry) {
        budget.checkpoint()
        Fs.openPathAtOrNull(parent.fd, entry.name).use { pinned ->
            requireOwned(pinned?.identity == entry.identity)
            if (entry.identity.isDirectory) {
                Fs.openDirectoryAt(parent.fd, entry.name).use { dir ->
                    removeDirectory(parent, dir, entry)
                }
            } else Fs.unlink(parent.fd, entry.name)
        }
    }

    private fun removeDirectory(parent: LinuxDescriptor, dir: LinuxDescriptor, entry: Entry) {
        requireOwned(Fs.identity(dir.fd) == entry.identity)
        entry.children.forEach { remove(dir, it) }
        budget.checkpoint()
        Fs.synchronize(dir)
        Fs.openPathAtOrNull(parent.fd, entry.name).use { current ->
            requireOwned(current != null && sameDirectory(current.identity, entry.identity))
            Fs.removeDirectory(parent.fd, entry.name)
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
