package decompengine.analysis

import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Properties

internal data class GhidraPostScript(val name: String, val arguments: List<String>)

internal data class GhidraInvocation(
    val project: Path,
    val projectName: String,
    val input: Path,
    val scripts: Path,
    val postScripts: List<GhidraPostScript>,
) {
    fun arguments(): List<String> = listOf(
        "analyze", project.absolute(), projectName, input.absolute(), scripts.absolute(),
    ) + postScripts.flatMap { listOf(it.name, it.arguments.size.toString()) + it.arguments }
}

/**
 * Diagnostic-only analyzer-variant census. The worker fixes the two script names; this request
 * selects no exporter, produces no program model and carries no qualification authority.
 */
internal data class GhidraEntryCensusInvocation(
    val project: Path,
    val projectName: String,
    val input: Path,
    val scripts: Path,
    val output: Path,
    val disabledAnalyzers: List<String>,
    val analysisThreads: Int,
) {
    init {
        require(projectName.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "Entry-census project name is invalid" }
        require(analysisThreads in 1..MAXIMUM_ANALYSIS_THREADS) { "Entry-census analysis thread count is out of range" }
        require(disabledAnalyzers.size <= 256 && disabledAnalyzers.distinct().size == disabledAnalyzers.size) {
            "Entry-census disabled analyzers are duplicated or exceed their bound"
        }
        disabledAnalyzers.forEach { name ->
            // One comma-separated worker argument carries the selection, so a name cannot contain one.
            require(name.isNotEmpty() && name.length <= 256 && name == name.trim() && ',' !in name &&
                name.none { it.code < 0x20 || it.code == 0x7f }) { "Entry-census disabled analyzer name is invalid" }
        }
    }

    /** [staging] is the launcher-owned private directory beside [output] that this one invocation stages into. */
    fun arguments(staging: Path): List<String> {
        val directory = staging.toAbsolutePath().normalize()
        require(directory.parent == output.toAbsolutePath().normalize().parent &&
            directory.fileName.toString().startsWith(STAGING_PREFIX)) { "Entry-census staging directory is not beside the output" }
        return listOf(
            OPERATION, project.absolute(), projectName, input.absolute(), scripts.absolute(), output.absolute(),
            directory.toString(),
        ) + if (disabledAnalyzers.isEmpty()) emptyList() else listOf(disabledAnalyzers.joinToString(","))
    }

    companion object {
        const val OPERATION = "analyze-entry-census-v1"
        const val STAGING_PREFIX = ".entry-census-staging-"
        /** The one file the worker writes into its staging directory. */
        const val STAGED_NAME = "function-census.json"
        const val MAXIMUM_ANALYSIS_THREADS = 64
        val SCRIPTS = listOf("DisableAnalyzers.java", "FunctionCensus.java")
    }
}

class BundledGhidra private constructor(val root: Path) {
    val release: Path = root.resolve("ghidra_${VERSION}_PUBLIC")

    fun probeCommand(): List<String> = probeCommand {}

    internal fun probeCommand(checkpoint: (String) -> Unit): List<String> {
        val libraries = BundledGhidraVerificationProcess().verifyAndGetLibraries(root, checkpoint)
        val command = workerCommand(checkpoint, libraries) + "probe"
        checkpoint("before returning bundled Ghidra probe command")
        return command
    }

    internal fun analysisCommand(invocation: GhidraInvocation): List<String> = analysisCommand(invocation) {}

    /** The internal callback may abort preparation; it cannot supply verification results. */
    internal fun analysisCommand(invocation: GhidraInvocation, checkpoint: (String) -> Unit): List<String> {
        val libraries = BundledGhidraVerificationProcess().verifyAndGetLibraries(root, checkpoint)
        val command = workerCommand(checkpoint, libraries) + invocation.arguments()
        checkpoint("before returning bundled Ghidra analysis command")
        return command
    }

    /** Diagnostic-only: the same verified bundle and worker prefix as [analysisCommand], with the fixed census operation. */
    internal fun entryCensusCommand(
        invocation: GhidraEntryCensusInvocation,
        staging: Path,
        checkpoint: (String) -> Unit = {},
    ): List<String> {
        val libraries = BundledGhidraVerificationProcess().verifyAndGetLibraries(root, checkpoint)
        val worker = workerCommand(checkpoint, libraries)
        // The only variable JVM option is the explicit, bounded analysis thread count; the launcher
        // clears inherited JVM option variables instead of accepting caller-selected options.
        val command = listOf(worker.first(), "-Dcpu.core.override=${invocation.analysisThreads}") + worker.drop(1) +
            invocation.arguments(staging)
        checkpoint("before returning bundled Ghidra entry-census command")
        return command
    }

    /** Only the generic exporter uses this opt-in gate; existing probe/oracle commands stay unchanged. */
    internal fun analysisCommandForOwnedLaunch(invocation: GhidraInvocation, checkpoint: (String) -> Unit): List<String> {
        val libraries = BundledGhidraVerificationProcess().verifyAndGetLibraries(root, checkpoint)
        val command = workerCommand(checkpoint, libraries) + "await-parent-launch" + invocation.arguments()
        checkpoint("before returning owned bundled Ghidra analysis command")
        return command
    }

    private fun workerCommand(checkpoint: (String) -> Unit, libraries: List<Path>): List<String> {
        val bridge = root.resolve("decomp-ghidra-bridge.jar")
        require(libraries.isNotEmpty()) { "Bundled Ghidra libraries are missing; rebuild installDist" }
        val classPath = listOf(bridge) + libraries
        classPath.forEach { checkpoint("after visiting bundled Ghidra library inventory path") }
        checkpoint("before checking bundled Ghidra Java worker")
        val java = Path.of(System.getProperty("java.home"), "bin", if (File.separatorChar == '\\') "java.exe" else "java")
        require(Files.isExecutable(java)) { "The application JDK has no executable Java worker: $java" }
        checkpoint("after checking bundled Ghidra Java worker")
        val prefix = GhidraWorkerCommand.prefix(java, release, classPath)
        val command = listOf(prefix.first(), "-XX:-UsePerfData") + bundledGhidraDirectoryOptions() + prefix.drop(1)
        checkpoint("after preparing bundled Ghidra worker command")
        return command
    }

    internal fun verify() = verify {}

    /** Cooperative cancellation only; all bundle validation remains local to this method. */
    internal fun verify(checkpoint: (String) -> Unit) {
        verifiedLibraryPaths(checkpoint)
    }

    /** Called only by the short-lived verifier worker; the parent enforces the in-flight deadline. */
    internal fun verifiedLibraryPaths(checkpoint: (String) -> Unit): List<Path> =
        verifiedLibraryPaths(checkpoint, null)

    /** Uses the caller-authenticated manifest snapshot to select and verify this same tree. */
    internal fun verifiedLibraryPathsFromManifestSnapshot(
        manifestBytes: ByteArray,
        checkpoint: (String) -> Unit,
    ): List<Path> = verifiedLibraryPaths(checkpoint, manifestBytes)

    private fun verifiedLibraryPaths(checkpoint: (String) -> Unit, manifestBytes: ByteArray?): List<Path> {
        checkpoint("before bundled Ghidra verification")
        val manifest = root.resolve("bundle.sha256")
        if (manifestBytes == null) {
            require(Files.isRegularFile(manifest, LinkOption.NOFOLLOW_LINKS) && Files.size(manifest) <= 4L * 1024 * 1024) {
                "Bundled Ghidra is missing at $root; rebuild or reinstall the complete application distribution"
            }
        } else {
            require(manifestBytes.isNotEmpty() && manifestBytes.size <= 4 * 1024 * 1024) {
                "Authenticated bundled Ghidra checksum manifest exceeds its bound"
            }
        }
        val expectedPaths = mutableSetOf<String>()
        checkpoint("before reading bundled Ghidra checksum manifest")
        val manifestInput = manifestBytes?.let(::ByteArrayInputStream)
            ?: Files.newInputStream(manifest, LinkOption.NOFOLLOW_LINKS)
        val records = manifestInput.use { input ->
            BufferedReader(InputStreamReader(
                CheckpointInputStream(input, checkpoint, "bundled Ghidra checksum manifest"),
                StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT),
            )).readLines()
        }
        checkpoint("after reading bundled Ghidra checksum manifest")
        records.forEach { record ->
            checkpoint("before checking bundled Ghidra checksum record")
            require(record.length > 66 && record.substring(0, 64).matches(Regex("[0-9a-f]{64}")) && record.substring(64, 66) == "  ") {
                "Invalid bundled Ghidra checksum record"
            }
            val relative = record.substring(66)
            val path = root.resolve(relative).normalize()
            require(!Path.of(relative).isAbsolute && path.startsWith(root) && path != root && expectedPaths.add(relative)) {
                "Unsafe or duplicate bundled Ghidra path"
            }
            var component = path
            while (component != root) {
                checkpoint("before checking bundled Ghidra path component")
                require(!Files.isSymbolicLink(component)) { "Linked bundled Ghidra file: $relative" }
                component = checkNotNull(component.parent)
                checkpoint("after checking bundled Ghidra path component")
            }
            require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) { "Missing bundled Ghidra file: $relative" }
            val digest = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    checkpoint("before reading bundled Ghidra file: $relative")
                    val count = input.read(buffer)
                    checkpoint("after reading bundled Ghidra file: $relative")
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            require(digest.digest().joinToString("") { "%02x".format(it) } == record.substring(0, 64)) {
                "Corrupt bundled Ghidra file: $relative"
            }
            checkpoint("after checking bundled Ghidra checksum record")
        }
        val actualPaths = mutableSetOf<String>()
        visitPaths(root, "file inventory", checkpoint) { path ->
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) && path != manifest) {
                actualPaths += root.relativize(path).joinToString("/")
            }
        }
        require(actualPaths == expectedPaths && "decomp-ghidra-bridge.jar" in expectedPaths) { "Bundled Ghidra file inventory changed" }
        checkpoint("before reading bundled Ghidra application properties")
        val properties = Properties().apply {
            Files.newInputStream(release.resolve("Ghidra/application.properties")).use { input ->
                load(CheckpointInputStream(input, checkpoint, "bundled Ghidra application properties"))
            }
        }
        checkpoint("after reading bundled Ghidra application properties")
        require(properties.getProperty("application.version") == VERSION && properties.getProperty("application.release.name") == "PUBLIC") {
            "Bundled Ghidra version does not match the application"
        }
        checkpoint("after bundled Ghidra verification")
        val ghidraTree = Path.of("ghidra_${VERSION}_PUBLIC", "Ghidra")
        return expectedPaths.asSequence()
            .map(Path::of)
            .filter { path ->
                path.startsWith(ghidraTree) && path.parent?.fileName?.toString() == "lib" &&
                    path.fileName.toString().endsWith(".jar")
            }
            .sortedBy { it.joinToString("/") }
            .map(root::resolve)
            .toList()
    }

    private fun visitPaths(path: Path, label: String, checkpoint: (String) -> Unit, visit: (Path) -> Unit) {
        checkpoint("before opening bundled Ghidra $label")
        Files.walk(path).use { paths ->
            val iterator = paths.iterator()
            while (true) {
                checkpoint("before advancing bundled Ghidra $label")
                val hasNext = iterator.hasNext()
                checkpoint("after advancing bundled Ghidra $label")
                if (!hasNext) break
                visit(iterator.next())
                checkpoint("after visiting bundled Ghidra $label path")
            }
        }
        checkpoint("after reading bundled Ghidra $label")
    }

    companion object {
        const val VERSION = "12.1.3"
        const val ARCHIVE_SHA256 = "93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54"
        const val WORKER_CLASS = "decompengine.ghidra.BundledGhidraWorker"

        fun locate(): BundledGhidra {
            val developmentBundle = System.getProperty("decompengine.ghidra.bundle")
            val location = Path.of(BundledGhidra::class.java.protectionDomain.codeSource.location.toURI())
            return at(developmentBundle?.let(Path::of) ?: location.parent.parent.resolve("libexec/ghidra"))
        }

        internal fun at(root: Path): BundledGhidra = BundledGhidra(root.toAbsolutePath().normalize())
    }
}

/** Forward only the parent's explicit directory policy, independent of the child's working directory. */
internal fun bundledGhidraDirectoryOptions(): List<String> {
    val workingDirectory = Path.of("").toAbsolutePath().normalize()
    return listOf("user.home", "java.io.tmpdir", "jna.tmpdir").mapNotNull { name ->
        val value = System.getProperty(name)
        require(value != null || name == "jna.tmpdir") { "Missing bundled Ghidra parent directory property: $name" }
        value?.let {
            require(it.isNotBlank() && it.none { character -> character.code < 0x20 || character.code == 0x7f }) {
                "Invalid bundled Ghidra parent directory property: $name"
            }
            val path = workingDirectory.resolve(Path.of(it)).normalize()
            require(path.isAbsolute) { "Bundled Ghidra parent directory is not absolute: $name" }
            "-D$name=$path"
        }
    }
}

/** Bounds each properties read; the owning use block closes the underlying stream without callbacks. */
private class CheckpointInputStream(
    private val input: InputStream,
    private val checkpoint: (String) -> Unit,
    private val label: String,
) : InputStream() {
    override fun read(): Int {
        checkpoint("before reading $label bytes")
        val value = input.read()
        checkpoint("after reading $label bytes")
        return value
    }

    override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
        checkpoint("before reading $label bytes")
        val count = input.read(bytes, offset, minOf(length, 65536))
        checkpoint("after reading $label bytes")
        return count
    }
}

private fun Path.absolute(): String = toAbsolutePath().normalize().toString()
