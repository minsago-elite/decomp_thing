package decompengine.analysis

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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
        commandFactory: (GhidraEntryCensusInvocation, Path) -> List<String> = DEFAULT_COMMAND_FACTORY,
    ): Int {
        val request = try {
            parse(args)
        } catch (failure: IllegalArgumentException) {
            System.err.println(failure.message)
            System.err.println(USAGE)
            return 2
        }
        return try {
            run(request, parentEnvironment, commandFactory)
        } catch (failure: Exception) {
            System.err.println("bundled Ghidra entry census could not start: ${failure.message}")
            1
        }
    }

    /**
     * Returns the worker's exit code, or [TIMEOUT_EXIT_CODE] after stopping a worker that outlived its bound.
     * The worker alone publishes, atomically and without replacement, and reports
     * [PUBLICATION_CONFLICT_EXIT_CODE] when another capture holds the destination, whenever that capture published.
     *
     * This launcher owns the invocation's private staging directory beside the destination. A worker that is
     * stopped cannot clean up after itself, so the directory is removed here, on every exit, once the worker
     * and its descendants are confirmed terminated; if that cannot be confirmed it is retained and reported.
     */
    fun run(
        request: GhidraEntryCensusRequest,
        parentEnvironment: Map<String, String> = System.getenv(),
        commandFactory: (GhidraEntryCensusInvocation, Path) -> List<String> = DEFAULT_COMMAND_FACTORY,
    ): Int {
        val invocation = request.invocation
        val staging = Files.createTempDirectory(invocation.output.parent, GhidraEntryCensusInvocation.STAGING_PREFIX)
        var process: Process? = null
        val settled = AtomicBoolean()
        fun settle() {
            if (!settled.compareAndSet(false, true)) return
            if (process?.let(::stop) ?: true) removeStaging(staging)
            else System.err.println("bundled Ghidra entry-census worker termination is unconfirmed; staging retained at $staging")
        }
        // A cancelled or terminated launcher must not leave the analysis worker or its staging behind.
        val settleOnExit = Thread { settle() }
        Runtime.getRuntime().addShutdownHook(settleOnExit)
        try {
            val started = ProcessBuilder(commandFactory(invocation, staging)).apply {
                environment().clear()
                environment().putAll(parentEnvironment - CLEARED_VARIABLES.toSet())
                redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
                redirectOutput(ProcessBuilder.Redirect.INHERIT)
                redirectError(ProcessBuilder.Redirect.INHERIT)
            }.start()
            process = started
            if (started.waitFor(request.timeout.toMillis(), TimeUnit.MILLISECONDS)) return started.exitValue()
            System.err.println("bundled Ghidra entry census exceeded its ${request.timeout.toMinutes()}-minute bound")
            return TIMEOUT_EXIT_CODE
        } finally {
            settle()
            runCatching { Runtime.getRuntime().removeShutdownHook(settleOnExit) }
        }
    }

    /** Stops the worker tree and reports whether every member is confirmed terminated. */
    private fun stop(process: Process): Boolean {
        val descendants = process.descendants().toList()
        process.destroyForcibly()
        descendants.forEach { it.destroyForcibly() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TERMINATION_WAIT_SECONDS)
        if (!process.waitFor(TERMINATION_WAIT_SECONDS, TimeUnit.SECONDS)) return false
        for (descendant in descendants) {
            val remaining = deadline - System.nanoTime()
            if (!descendant.isAlive) continue
            if (remaining <= 0) return false
            try {
                descendant.onExit().get(remaining, TimeUnit.NANOSECONDS)
            } catch (_: java.util.concurrent.TimeoutException) {
                return false
            }
        }
        return true
    }

    /** Only the worker's staged census and the script's own temporary file can be here; neither is the publication. */
    private fun removeStaging(staging: Path) {
        try {
            Files.list(staging).use { entries -> entries.forEach(Files::delete) }
            Files.delete(staging)
        } catch (failure: Exception) {
            System.err.println("bundled Ghidra entry-census staging could not be removed at $staging: ${failure.message}")
        }
    }

    private const val TERMINATION_WAIT_SECONDS = 10L
    private val DEFAULT_COMMAND_FACTORY: (GhidraEntryCensusInvocation, Path) -> List<String> = { invocation, staging ->
        BundledGhidra.locate().entryCensusCommand(invocation, staging)
    }
}
