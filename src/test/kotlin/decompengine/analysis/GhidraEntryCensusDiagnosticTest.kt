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

    private fun names(directory: Path): List<String> = Files.list(directory).use { paths ->
        paths.map { it.fileName.toString() }.sorted().toList()
    }

    private class Diagnostics {
        private val bytes = java.io.ByteArrayOutputStream()
        val stream = java.io.PrintStream(bytes, true, Charsets.UTF_8)
        fun text(): String = bytes.toString(Charsets.UTF_8)
    }

    /** A stand-in worker: `$1` is its staging directory, `$2` the staged census name, `$3` an optional extra path. */
    private fun shell(script: String, staging: Path, extra: Path? = null): List<String> =
        listOf("/bin/sh", "-c", script, "sh", staging.toString(), GhidraEntryCensusInvocation.STAGED_NAME) +
            listOfNotNull(extra?.toString())

    @Test
    fun `removes its private staging only after the worker itself published or conflicted`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        val stagings = mutableListOf<Path>()
        // The worker sees an existing, empty, private directory beside the destination and stages its one file there.
        fun worker(exit: Int, also: String = ""): (GhidraEntryCensusInvocation, Path) -> List<String> = { invocation, staging ->
            assertEquals(request.invocation, invocation)
            assertEquals(invocation.output.parent, staging.parent)
            assertTrue(Files.isDirectory(staging, LinkOption.NOFOLLOW_LINKS) && names(staging).isEmpty())
            assertEquals(invocation.arguments(staging)[6], staging.toString())
            stagings.add(staging)
            shell("echo staged > \"\$1/\$2\"; $also exit $exit", staging)
        }
        assertEquals(73, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)
        assertEquals("function-census.json", GhidraEntryCensusInvocation.STAGED_NAME)
        // Normal path: the worker exited by itself with a publication or a conflict.
        for (exit in listOf(0, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)) {
            val diagnostics = Diagnostics()
            assertEquals(exit, GhidraEntryCensusDiagnostic.run(request, diagnostics = diagnostics.stream, commandFactory = worker(exit)))
            assertEquals(emptyList(), stagingLeftovers(root), "exit $exit")
            assertEquals("", diagnostics.text())
        }
        assertFalse(Files.exists(request.invocation.output, LinkOption.NOFOLLOW_LINKS), "the launcher itself never publishes")
        // Any other worker outcome keeps the directory, untouched, and reports where it is.
        val failed = Diagnostics()
        assertEquals(7, GhidraEntryCensusDiagnostic.run(request, diagnostics = failed.stream, commandFactory = worker(7)))
        assertEquals("staged\n", stagings.last().resolve(GhidraEntryCensusInvocation.STAGED_NAME).readText())
        assertTrue(failed.text().contains("worker exited 7; staging retained at ${stagings.last()}\n"), failed.text())
        // Only the exact staged name is ever deleted: a directory holding anything else stays, with that content.
        val populated = Diagnostics()
        assertEquals(0, GhidraEntryCensusDiagnostic.run(request, diagnostics = populated.stream,
            commandFactory = worker(0, "echo keep > \"\$1/.function-census-1.json\"; mkdir \"\$1/nested\"; echo deep > \"\$1/nested/file\";")))
        assertEquals(listOf(".function-census-1.json", "nested"), names(stagings.last()))
        assertEquals("keep\n", stagings.last().resolve(".function-census-1.json").readText())
        assertEquals("deep\n", stagings.last().resolve("nested/file").readText())
        assertTrue(populated.text().contains("could not be removed") &&
            populated.text().contains("staging retained at ${stagings.last()}\n"), populated.text())
        // A worker that cannot be started leaves its staging in place and says where.
        val unstarted = Diagnostics()
        assertFailsWith<IllegalStateException> {
            GhidraEntryCensusDiagnostic.run(request, diagnostics = unstarted.stream) { _, staging ->
                stagings.add(staging)
                throw IllegalStateException("bundle unavailable")
            }
        }
        assertFailsWith<java.io.IOException> {
            GhidraEntryCensusDiagnostic.run(request, diagnostics = unstarted.stream) { _, staging ->
                stagings.add(staging)
                listOf(root.resolve("absent-java").toString())
            }
        }
        for (staging in stagings.takeLast(2)) {
            assertEquals(emptyList(), names(staging))
            assertTrue(unstarted.text().contains("worker was not started; staging retained at $staging\n"), unstarted.text())
        }
        assertEquals(stagings.size, stagings.distinct().size, "every invocation has its own staging directory")
        assertEquals(stagings.drop(2).map { it.fileName.toString() }.sorted(), stagingLeftovers(root))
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
    fun `a worker stopped at its bound after staging began is gone while its staging is preserved and reported`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        val pidFile = root.resolve("worker.pid")
        val begun = root.resolve("staging-begun")
        var staging: Path? = null
        val diagnostics = Diagnostics()
        val started = System.nanoTime()
        val bounded = request.copy(timeout = Duration.ofSeconds(5))
        assertEquals(GhidraEntryCensusDiagnostic.TIMEOUT_EXIT_CODE,
            GhidraEntryCensusDiagnostic.run(bounded, diagnostics = diagnostics.stream) { _, directory ->
                staging = directory
                // Mid-capture state: the script's temporary file and a staged census exist, and a child still runs.
                shell("echo \$\$ > \"\$3\"; echo temporary > \"\$1/.function-census-1.json\"; echo staged > \"\$1/\$2\"; " +
                    "echo begun > '$begun'; sleep 120 & wait", directory, pidFile)
            })
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(60))
        assertEquals("begun\n", begun.readText(), "the worker must have staged before the bound stopped it")
        val worker = ProcessHandle.of(pidFile.readText().trim().toLong())
        assertFalse(worker.isPresent && worker.get().isAlive, "a timed-out worker must not outlive the launcher")
        // Nothing is cleaned up after a stop: the directory and both files remain, and its path is reported.
        val retained = checkNotNull(staging)
        assertEquals(listOf(".function-census-1.json", GhidraEntryCensusInvocation.STAGED_NAME), names(retained))
        assertEquals("staged\n", retained.resolve(GhidraEntryCensusInvocation.STAGED_NAME).readText())
        assertEquals("temporary\n", retained.resolve(".function-census-1.json").readText())
        assertTrue(diagnostics.text().contains("bound and its worker was stopped; staging retained at $retained\n"), diagnostics.text())
        assertFalse(Files.exists(request.invocation.output, LinkOption.NOFOLLOW_LINKS), "a stopped capture publishes nothing")
    }

    @Test
    fun `a symbolic link or replacement at the staging path is never followed and its contents are untouched`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        val name = GhidraEntryCensusInvocation.STAGED_NAME
        fun victim(label: String): Path = root.resolve("victim-$label").createDirectories().also {
            it.resolve(name).writeText("victim census\n")
            it.resolve("other").writeText("victim data\n")
        }
        fun assertUntouched(directory: Path) {
            assertEquals(listOf(name, "other"), names(directory))
            assertEquals("victim census\n", directory.resolve(name).readText())
            assertEquals("victim data\n", directory.resolve("other").readText())
        }
        fun capture(exit: Int, script: String, extra: Path): Triple<Path, String, Int> {
            var staging: Path? = null
            val diagnostics = Diagnostics()
            val code = GhidraEntryCensusDiagnostic.run(request, diagnostics = diagnostics.stream) { _, directory ->
                staging = directory
                shell("echo staged > \"\$1/\$2\"; $script exit $exit", directory, extra)
            }
            return Triple(checkNotNull(staging), diagnostics.text(), code)
        }
        for (exit in listOf(0, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)) {
            // The staging path becomes a symbolic link to another directory that holds the same file name.
            val linked = victim("linked-$exit")
            val (link, linkReport, linkCode) = capture(exit, "mv \"\$1\" \"\$1.aside\"; ln -s \"\$3\" \"\$1\";", linked)
            assertEquals(exit, linkCode)
            assertTrue(Files.isSymbolicLink(link), "the link itself is left alone")
            assertUntouched(linked)
            assertEquals("staged\n", Path.of("$link.aside").resolve(name).readText())
            assertTrue(linkReport.contains("no longer the directory this launcher created; staging retained at $link\n"), linkReport)

            // The staging path becomes a different directory that holds the same file name.
            val (replaced, replacedReport, replacedCode) = capture(exit,
                "mv \"\$1\" \"\$1.aside\"; mkdir \"\$1\"; echo replacement > \"\$1/\$2\"; echo more > \"\$1/other\";", root)
            assertEquals(exit, replacedCode)
            assertEquals(listOf(name, "other"), names(replaced))
            assertEquals("replacement\n", replaced.resolve(name).readText())
            assertEquals("more\n", replaced.resolve("other").readText())
            assertTrue(replacedReport.contains("no longer the directory this launcher created; staging retained at $replaced\n"), replacedReport)

            // Inside the genuine directory, the staged name becomes a link to another file, or a directory.
            val target = victim("target-$exit")
            val (genuine, genuineReport, genuineCode) = capture(exit, "rm \"\$1/\$2\"; ln -s \"\$3/\$2\" \"\$1/\$2\";", target)
            assertEquals(exit, genuineCode)
            assertTrue(Files.isSymbolicLink(genuine.resolve(name)), "a linked staged name is not deleted")
            assertUntouched(target)
            assertTrue(genuineReport.contains("its staged census is not a regular file; staging retained at $genuine\n"), genuineReport)
            val (nested, nestedReport, nestedCode) = capture(exit, "rm \"\$1/\$2\"; mkdir \"\$1/\$2\"; echo inner > \"\$1/\$2/file\";", root)
            assertEquals(exit, nestedCode)
            assertEquals("inner\n", nested.resolve(name).resolve("file").readText())
            assertTrue(nestedReport.contains("its staged census is not a regular file; staging retained at $nested\n"), nestedReport)
        }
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
        val diagnostics = Diagnostics()
        fun execute(args: List<String>) = GhidraEntryCensusDiagnostic.execute(args, diagnostics = diagnostics.stream, commandFactory = worker)
        output.writeText("earlier capture\n")
        assertEquals(73, execute(command))
        assertEquals("earlier capture\n", output.readText())
        assertEquals(listOf("function-census.json"), names(published))
        // The same command against a fresh destination publishes exactly its own census and removes its staging.
        Files.delete(output)
        assertEquals(0, execute(command))
        assertEquals("census of experiment\n", output.readText())
        assertEquals(listOf("function-census.json"), names(published))
        assertEquals(73, execute(command))
        assertEquals("census of experiment\n", output.readText())
        assertEquals(listOf("function-census.json"), names(published))
        assertEquals("", diagnostics.text(), "normal outcomes retain nothing and report nothing")
        // Usage errors and a worker that cannot start keep their own codes; the latter reports its retained staging.
        assertEquals(2, execute(command + "--disable"))
        assertTrue(diagnostics.text().contains(GhidraEntryCensusDiagnostic.USAGE))
        assertEquals(emptyList(), stagingLeftovers(published))
        assertEquals(1, GhidraEntryCensusDiagnostic.execute(command, diagnostics = diagnostics.stream) { _, _ ->
            throw IllegalStateException("bundle unavailable")
        })
        val leftover = published.resolve(stagingLeftovers(published).single())
        assertTrue(diagnostics.text().contains("worker was not started; staging retained at $leftover\n") &&
            diagnostics.text().contains("could not start: bundle unavailable"), diagnostics.text())
        assertEquals("census of experiment\n", output.readText())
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
