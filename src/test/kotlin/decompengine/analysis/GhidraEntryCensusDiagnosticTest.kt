package decompengine.analysis

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue

class GhidraEntryCensusDiagnosticTest {
    private fun withWork(block: (Path) -> Unit) {
        val parent = Path.of("build/ghidra-entry-census-tests").toAbsolutePath().normalize().createDirectories()
        val root = Files.createTempDirectory(parent, "census-")
        try {
            block(root)
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun arguments(root: Path, vararg extra: String): List<String> {
        val scripts = root.resolve("scripts").createDirectories()
        GhidraEntryCensusInvocation.SCRIPTS.forEach { scripts.resolve(it).writeText("// fixture\n") }
        val input = root.resolve("input.elf").also { it.writeText("fixture") }
        return listOf("--input", input.toString(), "--scripts", scripts.toString(), "--project", root.resolve("project").toString(),
            "--output", root.resolve("function-census.json").toString(), "--timeout-minutes", "170", "--analysis-threads", "4") + extra
    }

    @Test
    fun `parses the exact diagnostic request without admitting unknown repeated or unbounded options`() = withWork { root ->
        val base = arguments(root)
        val baseline = GhidraEntryCensusDiagnostic.parse(base)
        assertEquals(Duration.ofMinutes(170), baseline.timeout)
        assertEquals(emptyList(), baseline.invocation.disabledAnalyzers)
        assertEquals(4, baseline.invocation.analysisThreads)
        assertEquals(root.resolve("function-census.json"), baseline.invocation.output)
        val lean = GhidraEntryCensusDiagnostic.parse(
            base + listOf("--disable", "Decompiler Switch Analysis,Call Convention ID,Stack,x86 Constant Reference Analyzer"))
        assertEquals(listOf("Decompiler Switch Analysis", "Call Convention ID", "Stack", "x86 Constant Reference Analyzer"),
            lean.invocation.disabledAnalyzers)
        assertEquals("Decompiler Switch Analysis,Call Convention ID,Stack,x86 Constant Reference Analyzer",
            lean.invocation.arguments(root.resolve(GhidraEntryCensusInvocation.STAGING_PREFIX + "fixture")).last())
        fun without(name: String) = base.chunked(2).filter { it[0] != name }.flatten()
        val rejected = listOf(
            base + "--disable", base + listOf("--ghidra-home", "/opt/ghidra"), base + listOf("--input", base[1]),
            base + listOf("--disable", ""), base + listOf("--disable", "Stack,"), base + listOf("--disable", "Stack,Stack"),
            base + listOf("--disable", " Stack"),
            without("--input"), without("--scripts"), without("--project"), without("--output"), without("--timeout-minutes"),
            without("--analysis-threads"),
        ) + listOf("0", "181", "1000", "-1", "1.5", "ten", "010").map { without("--timeout-minutes") + listOf("--timeout-minutes", it) } +
            listOf("0", "65", "100", "-1", "04", "four").map { without("--analysis-threads") + listOf("--analysis-threads", it) }
        for (request in rejected) {
            assertFailsWith<IllegalArgumentException>(request.toString()) { GhidraEntryCensusDiagnostic.parse(request) }
        }
    }

    private fun stagingLeftovers(directory: Path): List<String> = Files.list(directory).use { paths ->
        paths.map { it.fileName.toString() }.filter { it.startsWith(GhidraEntryCensusInvocation.STAGING_PREFIX) }.sorted().toList()
    }

    @Test
    fun `refuses missing inputs and incomplete script directories but leaves an existing destination to the worker`() = withWork { root ->
        val base = arguments(root)
        val output = root.resolve("function-census.json")
        // An existing destination is the worker's publication conflict, not a usage error.
        output.writeText("previous evidence\n")
        assertEquals(output, GhidraEntryCensusDiagnostic.parse(base).invocation.output)
        assertEquals("previous evidence\n", output.readText())
        Files.delete(output)
        Files.createSymbolicLink(output, root.resolve("missing"))
        assertEquals(output, GhidraEntryCensusDiagnostic.parse(base).invocation.output)
        Files.delete(output)
        GhidraEntryCensusDiagnostic.parse(base)
        val script = root.resolve("scripts/FunctionCensus.java")
        Files.delete(script)
        assertFailsWith<IllegalArgumentException> { GhidraEntryCensusDiagnostic.parse(base) }
        script.writeText("// fixture\n")
        Files.delete(root.resolve("input.elf"))
        assertFailsWith<IllegalArgumentException> { GhidraEntryCensusDiagnostic.parse(base) }
        root.resolve("input.elf").writeText("fixture")
        val orphan = base.chunked(2).filter { it[0] != "--output" }.flatten() +
            listOf("--output", root.resolve("absent/function-census.json").toString())
        assertFailsWith<IllegalArgumentException> { GhidraEntryCensusDiagnostic.parse(orphan) }
    }

    @Test
    fun `returns the worker outcome with a private staging directory that it removes on every exit`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        val observed = root.resolve("observed.txt")
        val stagings = mutableListOf<Path>()
        // The worker sees an existing, empty, private directory beside the destination and leaves files in it.
        fun worker(exit: Int): (GhidraEntryCensusInvocation, Path) -> List<String> = { invocation, staging ->
            assertEquals(request.invocation, invocation)
            assertEquals(invocation.output.parent, staging.parent)
            assertTrue(Files.isDirectory(staging, LinkOption.NOFOLLOW_LINKS) && Files.list(staging).use { it.findAny().isEmpty })
            assertEquals(invocation.arguments(staging)[6], staging.toString())
            stagings.add(staging)
            listOf("/bin/sh", "-c", "test -d '$staging' && echo staged > '$staging/function-census.json' && " +
                "echo temporary > '$staging/.function-census-1.json' && echo '$staging' >> '$observed'; exit $exit")
        }
        for (exit in listOf(0, 7, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)) {
            assertEquals(exit, GhidraEntryCensusDiagnostic.run(request, commandFactory = worker(exit)))
            assertEquals(emptyList(), stagingLeftovers(root), "exit $exit")
        }
        assertEquals(73, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)
        assertEquals(3, stagings.distinct().size, "every invocation has its own staging directory")
        assertEquals(stagings.map(Path::toString), observed.readText().lines().filter(String::isNotEmpty))
        assertFalse(Files.exists(request.invocation.output, LinkOption.NOFOLLOW_LINKS), "the launcher itself never publishes")
        // A worker that cannot be started leaves no staging behind either.
        assertFailsWith<IllegalStateException> {
            GhidraEntryCensusDiagnostic.run(request) { _, _ -> throw IllegalStateException("bundle unavailable") }
        }
        assertFailsWith<java.io.IOException> {
            GhidraEntryCensusDiagnostic.run(request) { _, _ -> listOf(root.resolve("absent-java").toString()) }
        }
        assertEquals(emptyList(), stagingLeftovers(root))
        // The launcher never forwards an external installation selector or inherited JVM options to the worker.
        val environment = root.resolve("environment.txt")
        val parent = System.getenv() + mapOf(
            "GHIDRA_HOME" to "/opt/ghidra", "GHIDRA_INSTALL_DIR" to "/opt/ghidra", "CLASSPATH" to "/opt/classes",
            "JAVA_TOOL_OPTIONS" to "-Xmx64G", "JDK_JAVA_OPTIONS" to "-Xmx64G", "_JAVA_OPTIONS" to "-Xmx64G",
            "DECOMP_CENSUS_KEPT" to "kept",
        )
        assertEquals(0, GhidraEntryCensusDiagnostic.run(request, parentEnvironment = parent, commandFactory = { _, _ ->
            listOf("/bin/sh", "-c", "test \"\$DECOMP_CENSUS_KEPT\" = kept && test -z \"\${GHIDRA_HOME+set}\${GHIDRA_INSTALL_DIR+set}\${CLASSPATH+set}" +
                "\${JAVA_TOOL_OPTIONS+set}\${JDK_JAVA_OPTIONS+set}\${_JAVA_OPTIONS+set}\" && echo clean > '$environment'")
        }))
        assertEquals("clean\n", environment.readText())
    }

    @Test
    fun `a worker stopped at its bound after staging began leaves neither a process nor a staging directory`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        val pidFile = root.resolve("worker.pid")
        val begun = root.resolve("staging-begun")
        var staging: Path? = null
        val started = System.nanoTime()
        val bounded = request.copy(timeout = Duration.ofSeconds(5))
        assertEquals(GhidraEntryCensusDiagnostic.TIMEOUT_EXIT_CODE, GhidraEntryCensusDiagnostic.run(bounded) { _, directory ->
            staging = directory
            // Mid-capture state: the script's temporary file and a staged census exist, and a child still runs.
            listOf("/bin/sh", "-c", "echo \$\$ > '$pidFile'; echo temporary > '$directory/.function-census-1.json'; " +
                "echo staged > '$directory/function-census.json'; echo begun > '$begun'; sleep 120 & wait")
        })
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(60))
        assertEquals("begun\n", begun.readText(), "the worker must have staged before the bound stopped it")
        val worker = ProcessHandle.of(pidFile.readText().trim().toLong())
        assertFalse(worker.isPresent && worker.get().isAlive, "a timed-out worker must not outlive the launcher")
        assertFalse(Files.exists(checkNotNull(staging), LinkOption.NOFOLLOW_LINKS), "the stopped worker's staging must be removed")
        assertEquals(emptyList(), stagingLeftovers(root))
        assertFalse(Files.exists(request.invocation.output, LinkOption.NOFOLLOW_LINKS), "a stopped capture publishes nothing")
    }

    @Test
    fun `the command reports a census published earlier as the worker's conflict and never as a usage error`() = withWork { root ->
        // The real worker source, compiled against inert Ghidra API doubles, behind the complete command.
        val classes = EntryCensusWorkerDoubles.compile(root.resolve("doubles").createDirectories())
        val temporary = root.resolve("tmp").createDirectories()
        val worker: (GhidraEntryCensusInvocation, Path) -> List<String> = { invocation, staging ->
            EntryCensusWorkerDoubles.command(classes, temporary, emptyMap(), invocation.arguments(staging))
        }
        val published = root.resolve("published").createDirectories()
        val base = arguments(root).chunked(2).filter { it[0] != "--output" }.flatten()
        val output = published.resolve("function-census.json")
        val command = base + listOf("--output", output.toString())
        output.writeText("earlier capture\n")
        assertEquals(73, GhidraEntryCensusDiagnostic.execute(command, commandFactory = worker))
        assertEquals("earlier capture\n", output.readText())
        assertEquals(listOf("function-census.json"), Files.list(published).use { paths -> paths.map { it.fileName.toString() }.toList() })
        // The same command against a fresh destination publishes exactly its own census and cleans up.
        Files.delete(output)
        assertEquals(0, GhidraEntryCensusDiagnostic.execute(command, commandFactory = worker))
        assertEquals("census of experiment\n", output.readText())
        assertEquals(listOf("function-census.json"), Files.list(published).use { paths -> paths.map { it.fileName.toString() }.toList() })
        assertEquals(73, GhidraEntryCensusDiagnostic.execute(command, commandFactory = worker))
        assertEquals("census of experiment\n", output.readText())
        // Usage errors and a worker that cannot start keep their own codes.
        assertEquals(2, GhidraEntryCensusDiagnostic.execute(command + "--disable", commandFactory = worker))
        assertEquals(1, GhidraEntryCensusDiagnostic.execute(command) { _, _ -> throw IllegalStateException("bundle unavailable") })
        assertEquals(emptyList(), stagingLeftovers(published))
    }

    @Test
    fun `installed command returns the publication conflict for a pre-existing census`() = withWork { root ->
        assumeTrue(System.getenv("RUN_REAL_GHIDRA") == "true", "the public command with the bundled Ghidra worker is opt-in")
        val home = root.resolve("home").createDirectories()
        val temporary = root.resolve("tmp").createDirectories()
        val published = root.resolve("published").createDirectories()
        val output = published.resolve("function-census.json").also { it.writeText("earlier capture\n") }
        val input = root.resolve("input.elf").also { it.writeText("fixture") }
        val log = root.resolve("command.log")
        val command = listOf(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-XX:-UsePerfData",
            "-Duser.home=$home", "-Djava.io.tmpdir=$temporary",
            "-Ddecompengine.ghidra.bundle=${System.getProperty("decompengine.ghidra.bundle")}",
            "-cp", System.getProperty("java.class.path"), "decompengine.MainKt", GhidraEntryCensusDiagnostic.COMMAND,
            "--input", input.toString(), "--scripts", Path.of("scripts/ghidra-analysis-experiment").toAbsolutePath().toString(),
            "--project", root.resolve("project").toString(), "--output", output.toString(),
            "--timeout-minutes", "10", "--analysis-threads", "2",
        )
        val process = ProcessBuilder(command).apply {
            for (name in listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "GHIDRA_HOME")) environment().remove(name)
            environment()["HOME"] = home.toString()
            environment()["TMPDIR"] = temporary.toString()
            environment()["XDG_CONFIG_HOME"] = home.toString()
            environment()["XDG_CACHE_HOME"] = home.toString()
            redirectErrorStream(true)
            redirectOutput(log.toFile())
        }.start()
        try {
            assertTrue(process.waitFor(600, TimeUnit.SECONDS), "installed entry-census command timed out")
            assertEquals(73, process.exitValue(), log.readText())
            assertTrue(log.readText().contains("Entry-census output already exists"), log.readText())
            assertEquals("earlier capture\n", output.readText())
            assertEquals(listOf("function-census.json"), Files.list(published).use { paths -> paths.map { it.fileName.toString() }.toList() })
            assertFalse(Files.exists(root.resolve("project"), LinkOption.NOFOLLOW_LINKS), "no analysis may begin")
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }
}
