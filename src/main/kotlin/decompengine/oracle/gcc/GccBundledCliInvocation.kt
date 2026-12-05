package decompengine.oracle.gcc

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.oracle.core.OracleJson
import decompengine.oracle.fulltree.FullTreeDiskScratchPolicy
import java.nio.file.Path
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

internal data class GccBundledCliOptions(
    val engineId: String, val binary: Path, val profile: Path, val archive: Path,
    val output: Path, val scratch: Path, val diskPolicy: FullTreeDiskScratchPolicy,
    val resumeAfterCheckpoint: Long?, val fullRecoveryExport: Boolean = false,
    val runtimeDiagnostics: Boolean = false,
    val nativeCallObservations: Boolean = false,
    val nativeInterfaceObservations: Boolean = false,
    /** A later invocation's selection of one unfinished interrupted operation; never part of a retained invocation. */
    val recoverOperationId: String? = null,
) {
    val commandName: String get() = when {
        nativeInterfaceObservations -> "gcc-engine-interface-observations"
        nativeCallObservations -> "gcc-engine-native-calls"
        runtimeDiagnostics -> "gcc-engine-runtime-diagnostic"
        fullRecoveryExport -> "gcc-engine-full-export"
        else -> "gcc-engine-plan"
    }

    companion object {
        fun engineUsage(fullRecoveryExport: Boolean, runtimeDiagnostics: Boolean = false,
            nativeCallObservations: Boolean = false, nativeInterfaceObservations: Boolean = false): String = when {
            nativeInterfaceObservations -> "driver"
            runtimeDiagnostics -> "cc1"
            fullRecoveryExport || nativeCallObservations -> "<cc1|driver>"
            else -> "<cc1|lto1>"
        }

        fun engineArgumentUsage(fullRecoveryExport: Boolean, nativeCallObservations: Boolean = false,
            nativeInterfaceObservations: Boolean = false): String =
            engineUsage(fullRecoveryExport = fullRecoveryExport, nativeCallObservations = nativeCallObservations,
                nativeInterfaceObservations = nativeInterfaceObservations)
                .removeSurrounding("<", ">")

        fun parse(arguments: List<String>, fullRecoveryExport: Boolean = false,
            runtimeDiagnostics: Boolean = false, nativeCallObservations: Boolean = false,
            nativeInterfaceObservations: Boolean = false): GccBundledCliOptions {
            require(!runtimeDiagnostics || fullRecoveryExport) { "runtime diagnostics require full recovery" }
            require(!nativeCallObservations || (!fullRecoveryExport && !runtimeDiagnostics)) {
                "distinct export commands cannot be combined"
            }
            require(!nativeInterfaceObservations || (!fullRecoveryExport && !runtimeDiagnostics && !nativeCallObservations)) {
                "interface observations require their distinct command"
            }
            require(arguments.size in 2..32 && arguments.sumOf { it.toByteArray().size.toLong() + 1 } <= 65536)
            val positionals = mutableListOf<String>()
            val values = linkedMapOf<String, String>()
            val allowed = setOf("--profile", "--ghidra-archive", "--output", "--scratch", "--resume-after-checkpoint",
                "--scratch-min-bytes", "--scratch-max-bytes", "--scratch-min-inodes", "--scratch-max-inodes", "--recover-operation")
            var index = 0
            while (index < arguments.size) {
                val argument = arguments[index++]
                require(argument.isNotBlank() && argument.none { it.code < 32 || it.code == 127 })
                if (argument.startsWith('-')) {
                    require(argument in allowed && argument !in values) { "unknown or duplicate option: $argument" }
                    require(index < arguments.size && !arguments[index].startsWith('-')) { "$argument requires a value" }
                    val value = arguments[index++]
                    require(value.isNotBlank() && value.none { it.code < 32 || it.code == 127 })
                    values[argument] = value
                } else positionals += argument
            }
            require(positionals.size == 2 && positionals[0] in setOf("cc1", "lto1", "driver")) {
                "expected cc1, lto1 or driver and its stripped binary"
            }
            require(!fullRecoveryExport || positionals[0] in setOf("cc1", "driver")) {
                "full-recovery structural export requires cc1 or driver"
            }
            require(!runtimeDiagnostics || positionals[0] == "cc1") { "runtime diagnostics require cc1" }
            require(positionals[0] != "driver" || fullRecoveryExport || nativeCallObservations || nativeInterfaceObservations) {
                "driver admission requires a fresh full-recovery or native-call export"
            }
            require(!nativeCallObservations || positionals[0] in setOf("cc1", "driver")) {
                "native call observations require cc1 or driver"
            }
            require(!nativeInterfaceObservations || positionals[0] == "driver") { "interface observations require driver" }
            fun path(value: String) = Path.of(value).toAbsolutePath().normalize()
            fun required(name: String) = path(requireNotNull(values[name]) { "$name is required" })
            fun number(name: String, default: Long? = null): Long? = values[name]?.let {
                require(it.matches(Regex("[1-9][0-9]*"))) { "$name requires a positive decimal integer" }
                it.toLong()
            } ?: default
            val threshold = number("--resume-after-checkpoint")?.also { GccBundledCheckpointTrigger(it) }
            require(!fullRecoveryExport || threshold == null) { "full-recovery export cannot resume from a planning checkpoint" }
            require(!nativeCallObservations || threshold == null) { "native call observations cannot resume from a planning checkpoint" }
            require(!nativeInterfaceObservations || threshold == null) { "interface observations require a fresh uninterrupted operation" }
            val recovery = values["--recover-operation"]?.also {
                require(it.matches(Regex("[a-f0-9]{64}"))) { "--recover-operation requires a 64-character lowercase hex operation ID" }
                require(!fullRecoveryExport && !runtimeDiagnostics && !nativeCallObservations && !nativeInterfaceObservations && threshold != null) {
                    "--recover-operation requires the original interrupted gcc-engine-plan selection with --resume-after-checkpoint"
                }
            }
            return GccBundledCliOptions(positionals[0], path(positionals[1]), required("--profile"), required("--ghidra-archive"),
                required("--output"), required("--scratch"), FullTreeDiskScratchPolicy(
                    number("--scratch-min-bytes", 8L * 1024 * 1024 * 1024)!!,
                    number("--scratch-max-bytes", 64L * 1024 * 1024 * 1024)!!,
                    number("--scratch-min-inodes", 32768)!!, number("--scratch-max-inodes", 1_000_000)!!), threshold,
                fullRecoveryExport = fullRecoveryExport, runtimeDiagnostics = runtimeDiagnostics,
                nativeCallObservations = nativeCallObservations, nativeInterfaceObservations = nativeInterfaceObservations, recoverOperationId = recovery).also {
                require(it.diskPolicy.maximumFilesystemBytes <= 1024L * 1024 * 1024 * 1024 &&
                    it.diskPolicy.maximumFilesystemInodes <= 2_000_000)
                require(!nativeInterfaceObservations || (it.diskPolicy.maximumFilesystemBytes <= 64L * 1024 * 1024 * 1024 &&
                    it.diskPolicy.maximumFilesystemInodes <= 1_000_000 &&
                    it.diskPolicy.requiredAvailableBytes >= 8L * 1024 * 1024 * 1024 &&
                    it.diskPolicy.requiredAvailableInodes >= 32768)) { "interface observations require the existing selected scratch limits" }
                require(!it.output.startsWith(it.scratch) && !it.scratch.startsWith(it.output)) { "output and scratch must be disjoint" }
                listOf(it.binary, it.profile, it.archive).forEach { input ->
                    require(!input.startsWith(it.output) && !input.startsWith(it.scratch)) { "inputs must be outside output and scratch" }
                }
            }
        }
    }
}

/** The launcher's process working directory: its canonical path and the identity of the directory it names. */
internal data class GccBundledCliWorkingDirectory(val path: Path, val identity: LinuxFileIdentity) {
    init {
        require(path.isAbsolute && path.normalize() == path) { "CLI working directory must be canonical" }
    }

    fun toJson(): JsonObject = JsonObject(mapOf(
        "path" to JsonPrimitive(path.toString()), "device" to JsonPrimitive(identity.key.device),
        "inode" to JsonPrimitive(identity.key.inode), "mountId" to JsonPrimitive(identity.mountId),
        "uid" to JsonPrimitive(identity.uid), "gid" to JsonPrimitive(identity.gid), "mode" to JsonPrimitive(identity.mode),
    ))

    companion object {
        /** Exported by the installed start script: the physical launch directory, captured before Java started. */
        const val LAUNCH_DIRECTORY_VARIABLE = "LLM_BIN_PATCH_LAUNCH_DIRECTORY"

        /**
         * Pins the kernel's working directory for this process with O_PATH, then requires its canonical path to
         * name that same directory (device, inode and mount). Neither step needs read permission, so a searchable
         * but unreadable working directory is admitted. When the start script exported the launch directory, the
         * pinned directory must be that one by canonical path, device and inode, so a JVM that moved its working
         * directory before this code ran is refused rather than bound. Without the variable (a direct `java`
         * launch) the kernel's working directory is bound as captured.
         */
        fun current(environment: (String) -> String? = System::getenv): GccBundledCliWorkingDirectory =
            LinuxFilesystemSyscalls.openCurrentWorkingDirectoryPath().use { cwd ->
                val path = Path.of("").toAbsolutePath().toRealPath()
                val named = LinuxFilesystemSyscalls.openAbsolutePathOrNull(path)
                    ?: throw IllegalArgumentException("CLI working directory path no longer exists")
                named.use { selected ->
                    require(selected.identity.isDirectory && selected.identity.key == cwd.identity.key &&
                        selected.identity.mountId == cwd.identity.mountId) {
                        "CLI working directory path differs from the process working directory"
                    }
                }
                environment(LAUNCH_DIRECTORY_VARIABLE)?.let { exported ->
                    val launched = Path.of(exported)
                    val physical = try {
                        launched.takeIf { it.isAbsolute && it.normalize() == it }?.toRealPath()
                    } catch (failure: java.io.IOException) {
                        throw IllegalArgumentException("$LAUNCH_DIRECTORY_VARIABLE names no directory", failure)
                    }
                    require(physical == launched) { "$LAUNCH_DIRECTORY_VARIABLE must name a canonical physical directory" }
                    val launchedIdentity = LinuxFilesystemSyscalls.openAbsolutePathOrNull(launched)?.use { it.identity }
                        ?: throw IllegalArgumentException("$LAUNCH_DIRECTORY_VARIABLE names no directory")
                    require(launched == path && launchedIdentity.isDirectory && launchedIdentity.key == cwd.identity.key) {
                        "CLI working directory differs from the launcher's physical working directory"
                    }
                }
                GccBundledCliWorkingDirectory(path, cwd.identity)
            }
    }
}

/** Immutable CLI selection, working directory and directory identity, committed as part of the operation request. */
internal class GccBundledCliInvocation(val options: GccBundledCliOptions, arguments: List<String>,
    identities: Map<Path, LinuxFileIdentity>,
    val workingDirectory: GccBundledCliWorkingDirectory = GccBundledCliWorkingDirectory.current()) {
    private val directories = java.util.Map.copyOf(identities)
    val path: Path = options.output.resolve("invocation.json")
    private val encoded = OracleJson.canonicalBytes(JsonObject(mapOf(
        "provider" to JsonPrimitive(if (options.nativeInterfaceObservations) "gcc-bundled-cli-invocation-v3" else "gcc-bundled-cli-invocation-v2"),
        "schemaVersion" to JsonPrimitive(if (options.nativeInterfaceObservations) 3 else 2),
        "workingDirectory" to workingDirectory.toJson(),
        "argv" to JsonArray((listOf(options.commandName) + arguments)
            .map(::JsonPrimitive)),
        "engineId" to JsonPrimitive(options.engineId), "binary" to JsonPrimitive(options.binary.toString()),
        "profile" to JsonPrimitive(options.profile.toString()), "archive" to JsonPrimitive(options.archive.toString()),
        "output" to JsonPrimitive(options.output.toString()), "scratch" to JsonPrimitive(options.scratch.toString()),
        "resumeMode" to JsonPrimitive(if (options.resumeAfterCheckpoint == null) "fresh" else "same-owner-checkpoint"),
        "resumeAfterCheckpoint" to JsonPrimitive(options.resumeAfterCheckpoint),
        "directories" to JsonArray(directories.entries.sortedBy { it.key.toString() }.map { (path, identity) ->
            JsonObject(mapOf("path" to JsonPrimitive(path.toString()), "device" to JsonPrimitive(identity.key.device),
                "inode" to JsonPrimitive(identity.key.inode), "mountId" to JsonPrimitive(identity.mountId),
                "uid" to JsonPrimitive(identity.uid), "gid" to JsonPrimitive(identity.gid), "mode" to JsonPrimitive(identity.mode)))
        }),
    )))
    val canonicalBytes: ByteArray get() = encoded.copyOf()

    init {
        require(options.recoverOperationId == null) { "a later-invocation recovery selection is never a retained invocation" }
        require(directories.keys == setOf(options.output, options.output.resolve("inputs"), options.output.resolve("journal")))
        require(GccBundledCliOptions.parse(arguments, fullRecoveryExport = options.fullRecoveryExport,
            runtimeDiagnostics = options.runtimeDiagnostics, nativeCallObservations = options.nativeCallObservations,
            nativeInterfaceObservations = options.nativeInterfaceObservations) == options) {
            "CLI argv differs from its selected options"
        }
    }

    fun requireCurrent() {
        directories.forEach { (path, expected) ->
            require(path.toRealPath() == path)
            LinuxFilesystemSyscalls.openRoot(path).use { current ->
                require(current.identity.copy(linkCount = expected.linkCount) == expected) { "CLI directory identity changed" }
            }
        }
    }

    /** A separately opened output descriptor must denote the output directory recorded at invocation. */
    fun requireOutputDescriptor(output: LinuxDescriptor) {
        val expected = directories.getValue(options.output)
        val current = LinuxFilesystemSyscalls.identity(output.fd)
        require(output.identity.copy(linkCount = expected.linkCount) == expected &&
            current.copy(linkCount = expected.linkCount) == expected) { "CLI output descriptor differs from its recorded identity" }
    }

    fun requireCheckpointSelection(minimumCompletedFunctions: Long) {
        require(options.resumeAfterCheckpoint == minimumCompletedFunctions) {
            "checkpoint threshold differs from the bound CLI selection"
        }
    }
}
