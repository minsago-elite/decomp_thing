package decompengine.web

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFilesystemSyscalls as Fs
import decompengine.acp.LinuxSyscallException
import decompengine.jobs.evidenceContinuationStagePrefix
import decompengine.jobs.WorkflowTerminalReason
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively

internal fun checkEvidenceContinuation(stage: String) {
    if (Thread.currentThread().isInterrupted) throw InterruptedException(stage)
}

/**
 * All path-based writers, including the build child and progress journal, run inside a freshly
 * created owner-private workspace in the job directory, outside its report namespace. The public report path never serves
 * as their working directory. Publish the finished directory in one no-replace rename after the
 * bounded executor has joined its worker. Only return its candidate and model after the destination
 * binding and the directory syncs succeed.
 */
@OptIn(ExperimentalPathApi::class)
internal fun publishEvidenceContinuation(
    context: DurableWebWorkflowContext,
    synchronize: (LinuxDescriptor) -> Unit = Fs::synchronize,
    generate: (Path) -> DurableWebWorkflowOutcome,
): DurableWebWorkflowOutcome {
    val refused = DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED)
    val root = context.job.binaryPath.parent.parent
    val run = context.attempt.runId
    val parts = listOf(context.job.id, "reports", "runs")
    require(context.attempt.jobId == context.job.id && context.job.binaryPath == root.resolve("${context.job.id}/input.elf"))
    require(run.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")) &&
        context.reportsDirectory == root.resolve("${context.job.id}/reports/runs/$run"))

    val parents = mutableListOf<LinuxDescriptor>()
    try {
        parents += Fs.openRoot(root)
        for (name in parts) parents += Fs.openDirectoryAt(parents.last().fd, name)
        val runs = parents.last()
        if (Fs.openPathAtOrNull(runs.fd, run)?.use { true } == true) return refused

        val privateMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val staging = Files.createTempDirectory(Fs.descriptorPath(parents[1]), evidenceContinuationStagePrefix(run), privateMode)
        try {
            Fs.openRoot(staging).use { owner ->
                val workspace = Files.createDirectory(Fs.descriptorPath(owner).resolve("output"), privateMode)
                Fs.openDirectoryAt(owner.fd, "output").use { output ->
                    val result = generate(workspace)
                    checkEvidenceContinuation("before installing continuation output")
                    if (!sameDirectoryChain(root, parts, parents)) return refused
                    try {
                        Fs.renameNoReplace(owner.fd, "output", runs.fd, run)
                    } catch (failure: LinuxSyscallException) {
                        if (failure.errno == Fs.EEXIST) return refused
                        throw failure
                    }
                    synchronize(owner)
                    synchronize(output)
                    for (parent in parents.asReversed()) synchronize(parent)
                    if (!sameDirectoryChain(root, parts + run, parents + output)) return refused
                    return result
                }
            }
        } finally {
            staging.deleteRecursively()
        }
    } finally {
        parents.asReversed().forEach { it.close() }
    }
}

private fun sameDirectoryChain(root: Path, names: List<String>, expected: List<LinuxDescriptor>): Boolean {
    val opened = mutableListOf<LinuxDescriptor>()
    try {
        opened += Fs.openRoot(root)
        for (name in names) opened += Fs.openDirectoryAt(opened.last().fd, name)
        return opened.indices.all { index ->
            val current = opened[index].identity
            val original = expected[index].identity
            current.key == original.key && current.mountId == original.mountId
        }
    } catch (_: LinuxSyscallException) {
        return false
    } finally {
        opened.asReversed().forEach { it.close() }
    }
}
