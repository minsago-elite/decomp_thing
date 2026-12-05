package decompengine.analysis

import java.io.File
import java.io.IOException
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.time.Duration
import java.util.concurrent.TimeUnit

internal data class GhidraEntryCensusRequest(val invocation: GhidraEntryCensusInvocation, val timeout: Duration)

/**
 * Diagnostic-only launcher for the cc1 analyzer-variant census (#1713). It runs the application's
 * verified bundled Ghidra through the isolated direct-API worker; no Ghidra launcher script, external
 * installation or `GHIDRA_HOME` participates. The census never selects a production analyzer profile.
 */
internal object GhidraEntryCensusDiagnostic {
    const val COMMAND = "ghidra-entry-census-diagnostic"
    const val USAGE = "usage: llm_bin_patch $COMMAND --input <elf> --scripts <directory> --project <directory> " +
        "--output <fresh-census.json> --timeout-minutes <1..180> --analysis-threads <1..64> [--disable <analyzer>[,<analyzer>...]]"
    const val TIMEOUT_EXIT_CODE = 124
    /** The worker's distinct outcome when the destination holds another capture's publication. */
    const val PUBLICATION_CONFLICT_EXIT_CODE = 73
    private const val MAXIMUM_TIMEOUT_MINUTES = 180L
    private val OPTIONS = setOf(
        "--input", "--scripts", "--project", "--output", "--timeout-minutes", "--analysis-threads", "--disable",
    )
    // Neither an external installation selector nor inherited JVM options reach the worker.
    private val CLEARED_VARIABLES = listOf(
        "GHIDRA_HOME", "GHIDRA_INSTALL_DIR", "CLASSPATH", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
    )

    fun parse(args: List<String>): GhidraEntryCensusRequest {
        require(args.size % 2 == 0) { "every entry-census option requires one value" }
        val values = LinkedHashMap<String, String>()
        for ((name, value) in args.chunked(2).map { it[0] to it[1] }) {
            require(name in OPTIONS) { "unknown entry-census option" }
            require(value.isNotEmpty() && values.put(name, value) == null) { "entry-census option is empty or repeated" }
        }
        fun path(name: String): Path = Path.of(requireNotNull(values[name]) { "missing entry-census option $name" })
            .toAbsolutePath().normalize()
        val input = path("--input")
        val scripts = path("--scripts")
        val project = path("--project")
        val output = path("--output")
        val minutes = requireNotNull(values["--timeout-minutes"]) { "missing entry-census option --timeout-minutes" }
        require(minutes.matches(Regex("[1-9][0-9]{0,2}")) && minutes.toLong() <= MAXIMUM_TIMEOUT_MINUTES) {
            "entry-census timeout must be 1..$MAXIMUM_TIMEOUT_MINUTES minutes"
        }
        val threads = requireNotNull(values["--analysis-threads"]) { "missing entry-census option --analysis-threads" }
        require(threads.matches(Regex("[1-9][0-9]?")) && threads.toInt() <= GhidraEntryCensusInvocation.MAXIMUM_ANALYSIS_THREADS) {
            "entry-census analysis threads must be 1..${GhidraEntryCensusInvocation.MAXIMUM_ANALYSIS_THREADS}"
        }
        require(Files.isRegularFile(input, LinkOption.NOFOLLOW_LINKS)) { "entry-census input is not a regular file" }
        GhidraEntryCensusInvocation.SCRIPTS.forEach { name ->
            require(Files.isRegularFile(scripts.resolve(name), LinkOption.NOFOLLOW_LINKS)) {
                "entry-census scripts directory has no regular $name"
            }
        }
        // An existing destination is not a usage error: the worker's no-replace publication owns that outcome.
        require(output.parent != null && Files.isDirectory(output.parent, LinkOption.NOFOLLOW_LINKS)) {
            "entry-census output parent is not an existing directory"
        }
        val disabled = values["--disable"]?.split(",") ?: emptyList()
        return GhidraEntryCensusRequest(
            GhidraEntryCensusInvocation(project, "experiment", input, scripts, output, disabled, threads.toInt()),
            Duration.ofMinutes(minutes.toLong()),
        )
    }

    /** The complete command: usage errors are 2, a worker that could not start is 1, otherwise [run]'s result. */
    fun execute(
        args: List<String>,
        parentEnvironment: Map<String, String> = System.getenv(),
        diagnostics: PrintStream = System.err,
        commandFactory: (GhidraEntryCensusInvocation, Path) -> List<String> = DEFAULT_COMMAND_FACTORY,
    ): Int {
        val request = try {
            parse(args)
        } catch (failure: IllegalArgumentException) {
            diagnostics.println(failure.message)
            diagnostics.println(USAGE)
            return 2
        }
        return try {
            run(request, parentEnvironment, diagnostics, commandFactory)
        } catch (failure: Exception) {
            diagnostics.println("bundled Ghidra entry census could not start: ${failure.message}")
            1
        }
    }

    /**
     * Returns the worker's exit code, or [TIMEOUT_EXIT_CODE] after stopping a worker that outlived its bound.
     * The worker alone publishes, atomically and without replacement, and reports
     * [PUBLICATION_CONFLICT_EXIT_CODE] when another capture holds the destination, whenever that capture published.
     *
     * The launcher creates the invocation's private staging directory beside the destination. Removing it is
     * best-effort and can delete only what this diagnostic created: it happens solely after the worker exited by
     * itself having published or conflicted, see [removeOwnStaging]. After a timeout, a stop, a start failure or
     * any other outcome the directory is left in place and its path is reported.
     */
    fun run(
        request: GhidraEntryCensusRequest,
        parentEnvironment: Map<String, String> = System.getenv(),
        diagnostics: PrintStream = System.err,
        commandFactory: (GhidraEntryCensusInvocation, Path) -> List<String> = DEFAULT_COMMAND_FACTORY,
    ): Int {
        val invocation = request.invocation
        val staging = Files.createTempDirectory(invocation.output.parent, GhidraEntryCensusInvocation.STAGING_PREFIX)
        val created = Files.readAttributes(staging, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS).fileKey()
        fun retained(outcome: String) = diagnostics.println("bundled Ghidra entry census $outcome; staging retained at $staging")
        val process = try {
            ProcessBuilder(commandFactory(invocation, staging)).apply {
                environment().clear()
                environment().putAll(parentEnvironment - CLEARED_VARIABLES.toSet())
                redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
                redirectOutput(ProcessBuilder.Redirect.INHERIT)
                redirectError(ProcessBuilder.Redirect.INHERIT)
            }.start()
        } catch (failure: Exception) {
            retained("worker was not started")
            throw failure
        }
        val exited = try {
            process.waitFor(request.timeout.toMillis(), TimeUnit.MILLISECONDS)
        } catch (interrupted: InterruptedException) {
            stop(process)
            retained("was interrupted and its worker stopped")
            throw interrupted
        }
        if (!exited) {
            val stopped = stop(process)
            retained("exceeded its ${request.timeout.toMinutes()}-minute bound and its worker " +
                if (stopped) "was stopped" else "could not be confirmed stopped")
            return TIMEOUT_EXIT_CODE
        }
        val exitCode = process.exitValue()
        if (exitCode != 0 && exitCode != PUBLICATION_CONFLICT_EXIT_CODE) {
            retained("worker exited $exitCode")
            return exitCode
        }
        removeOwnStaging(staging, created)?.let { reason -> retained("finished with exit $exitCode, but $reason") }
        return exitCode
    }

    /** Stops a worker that outlived its bound, with the descendants it had; true when the worker itself is gone. */
    private fun stop(process: Process): Boolean {
        val descendants = process.descendants().toList()
        process.destroyForcibly()
        descendants.forEach { it.destroyForcibly() }
        return process.waitFor(TERMINATION_WAIT_SECONDS, TimeUnit.SECONDS)
    }

    /**
     * Best-effort and unable to delete anything this diagnostic did not create. It never enumerates or recurses:
     * it removes only the worker's staged census by its exact name, then the directory itself, non-recursively.
     * The path must still be the very directory this launcher created, so a symbolic link or replacement directory
     * is never followed; and because a non-empty directory cannot be deleted, one holding anything else (such as a
     * temporary file the census script did not remove itself) is preserved. Returns why the directory remains.
     */
    private fun removeOwnStaging(staging: Path, created: Any?): String? = try {
        val attributes = Files.readAttributes(staging, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        val staged = staging.resolve(GhidraEntryCensusInvocation.STAGED_NAME)
        when {
            created == null || !attributes.isDirectory || attributes.fileKey() != created ->
                "the staging path is no longer the directory this launcher created"
            Files.exists(staged, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(staged, LinkOption.NOFOLLOW_LINKS) ->
                "its staged census is not a regular file"
            else -> {
                Files.deleteIfExists(staged)
                Files.delete(staging)
                null
            }
        }
    } catch (failure: IOException) {
        "the staging directory could not be removed ($failure)"
    }

    private const val TERMINATION_WAIT_SECONDS = 10L
    private val DEFAULT_COMMAND_FACTORY: (GhidraEntryCensusInvocation, Path) -> List<String> = { invocation, staging ->
        BundledGhidra.locate().entryCensusCommand(invocation, staging)
    }
}
