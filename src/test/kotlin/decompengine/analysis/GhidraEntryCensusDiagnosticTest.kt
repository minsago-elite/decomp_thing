package decompengine.analysis

import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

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
            lean.invocation.arguments().last())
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

    @Test
    fun `refuses missing inputs incomplete script directories and existing or linked outputs`() = withWork { root ->
        val base = arguments(root)
        val output = root.resolve("function-census.json")
        output.writeText("previous evidence\n")
        assertFailsWith<IllegalArgumentException> { GhidraEntryCensusDiagnostic.parse(base) }
        assertEquals("previous evidence\n", output.readText())
        Files.delete(output)
        Files.createSymbolicLink(output, root.resolve("missing"))
        assertFailsWith<IllegalArgumentException> { GhidraEntryCensusDiagnostic.parse(base) }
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
    fun `returns the worker outcome and stops a worker that outlives its bound`() = withWork { root ->
        val request = GhidraEntryCensusDiagnostic.parse(arguments(root))
        var received: GhidraEntryCensusInvocation? = null
        assertEquals(0, GhidraEntryCensusDiagnostic.run(request) { received = it; listOf("/bin/sh", "-c", "exit 0") })
        assertEquals(request.invocation, received)
        assertEquals(7, GhidraEntryCensusDiagnostic.run(request) { listOf("/bin/sh", "-c", "exit 7") })
        // The worker's distinct publication-conflict outcome reaches the caller unchanged.
        assertEquals(73, GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE)
        assertEquals(GhidraEntryCensusDiagnostic.PUBLICATION_CONFLICT_EXIT_CODE,
            GhidraEntryCensusDiagnostic.run(request) { listOf("/bin/sh", "-c", "exit 73") })
        // The launcher never forwards an external installation selector or inherited JVM options to the worker.
        val environment = root.resolve("environment.txt")
        val parent = System.getenv() + mapOf(
            "GHIDRA_HOME" to "/opt/ghidra", "GHIDRA_INSTALL_DIR" to "/opt/ghidra", "CLASSPATH" to "/opt/classes",
            "JAVA_TOOL_OPTIONS" to "-Xmx64G", "JDK_JAVA_OPTIONS" to "-Xmx64G", "_JAVA_OPTIONS" to "-Xmx64G",
            "DECOMP_CENSUS_KEPT" to "kept",
        )
        assertEquals(0, GhidraEntryCensusDiagnostic.run(request, parentEnvironment = parent, commandFactory = {
            listOf("/bin/sh", "-c", "test \"\$DECOMP_CENSUS_KEPT\" = kept && test -z \"\${GHIDRA_HOME+set}\${GHIDRA_INSTALL_DIR+set}\${CLASSPATH+set}" +
                "\${JAVA_TOOL_OPTIONS+set}\${JDK_JAVA_OPTIONS+set}\${_JAVA_OPTIONS+set}\" && echo clean > '$environment'")
        }))
        assertEquals("clean\n", environment.readText())
        val pidFile = root.resolve("worker.pid")
        val started = System.nanoTime()
        val bounded = request.copy(timeout = Duration.ofMillis(1500))
        assertEquals(GhidraEntryCensusDiagnostic.TIMEOUT_EXIT_CODE, GhidraEntryCensusDiagnostic.run(bounded) {
            listOf("/bin/sh", "-c", "echo \$\$ > '$pidFile'; sleep 120 & wait")
        })
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(60))
        val worker = ProcessHandle.of(pidFile.readText().trim().toLong())
        assertFalse(worker.isPresent && worker.get().isAlive, "a timed-out worker must not outlive the launcher")
    }
}
