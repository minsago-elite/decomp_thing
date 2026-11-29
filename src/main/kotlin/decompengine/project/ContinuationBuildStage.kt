package decompengine.project

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileKey
import decompengine.acp.LinuxFilesystemSyscalls as Fs
import decompengine.analysis.ExportSupervisorHelper

/** Native compilers for one continuation share the stage named by its open directory descriptor. */
internal class ContinuationBuildStage(private val key: LinuxFileKey) {
    fun start(builder: ProcessBuilder): Process {
        val project = builder.directory().toPath().toRealPath()
        val command = ExportSupervisorHelper.continuationBuildCommand(builder.command(), key)
        val supervisor = startSupervisedExportProcess(command, project) {
            environment().clear()
            environment().putAll(builder.environment())
            redirectErrorStream(builder.redirectErrorStream())
        }
        try {
            supervisor.outputStream.write(byteArrayOf('1'.code.toByte(), '\n'.code.toByte()))
            supervisor.outputStream.flush()
        } catch (failure: Throwable) {
            supervisor.outputStream.close()
            throw failure
        }
        return supervisor
    }

    companion object {
        /** Hold the lock by keeping this descriptor open until all publication or cleanup is finished. */
        fun claimQuiet(directory: LinuxDescriptor): Boolean =
            Fs.tryExclusiveLock(directory) && Fs.openPathAtOrNull(directory.fd, ".build-active")?.use { true } != true
    }
}
