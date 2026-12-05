package decompengine.analysis

import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText
import kotlin.test.assertEquals

/**
 * Compiles the real `BundledGhidraWorker` source against inert Ghidra API doubles, so the worker's
 * entry-census publication can be exercised without loading Ghidra or analyzing anything.
 */
internal object EntryCensusWorkerDoubles {
    /** Returns the class directory holding the real worker and its doubles. */
    fun compile(work: Path): Path {
        fun source(name: String, text: String): Path = work.resolve("stubs").resolve(name).also {
            it.parent.createDirectories()
            it.writeText(text.trimIndent())
        }
        val stubs = listOf(
            source("generic/stl/Pair.java", """
                package generic.stl;
                public class Pair<A, B> {
                    public final A first; public final B second;
                    public Pair(A first, B second) { this.first = first; this.second = second; }
                }
            """),
            source("ghidra/GhidraApplicationLayout.java", """
                package ghidra;
                public class GhidraApplicationLayout { public GhidraApplicationLayout(java.io.File bundle) {} }
            """),
            source("ghidra/framework/HeadlessGhidraApplicationConfiguration.java", """
                package ghidra.framework;
                public class HeadlessGhidraApplicationConfiguration {}
            """),
            source("ghidra/framework/Application.java", """
                package ghidra.framework;
                public class Application {
                    public static void initializeApplication(Object layout, Object configuration) {}
                    public static String getApplicationVersion() { return "stub"; }
                }
            """),
            source("ghidra/program/util/DefaultLanguageService.java", """
                package ghidra.program.util;
                public class DefaultLanguageService {
                    public static DefaultLanguageService getLanguageService() { return new DefaultLanguageService(); }
                    public java.util.List<Object> getLanguageDescriptions(boolean deprecated) { return java.util.List.of(1); }
                }
            """),
            // Stands in for Ghidra plus the census script: it publishes as the script does (a complete
            // staged file and a no-replace link) and, like Ghidra, logs a script failure and returns normally.
            source("ghidra/app/util/headless/HeadlessAnalyzer.java", """
                package ghidra.app.util.headless;
                import generic.stl.Pair;
                import java.nio.file.Files;
                import java.nio.file.LinkOption;
                import java.nio.file.Path;
                import java.util.List;
                public class HeadlessAnalyzer {
                    public static class Options {
                        List<String> directories; List<Pair<String, String[]>> pre, post;
                        public void enableOverwriteOnConflict(boolean value) {}
                        public void setScriptDirectories(List<String> value) { directories = value; }
                        public void setPreScriptsWithArgs(List<Pair<String, String[]>> value) { pre = value; }
                        public void setPostScriptsWithArgs(List<Pair<String, String[]>> value) { post = value; }
                    }
                    private static final HeadlessAnalyzer INSTANCE = new HeadlessAnalyzer();
                    private final Options options = new Options();
                    public static HeadlessAnalyzer getInstance() { return INSTANCE; }
                    public Options getOptions() { return options; }
                    public boolean checkAnalysisTimedOut() { return false; }
                    public void processLocal(String location, String name, String folder, List<java.io.File> files) throws Exception {
                        if (!options.pre.get(0).first.equals("DisableAnalyzers.java") || options.pre.size() != 1 ||
                            !options.post.get(0).first.equals("FunctionCensus.java") || options.post.size() != 1) {
                            throw new IllegalStateException("unexpected census scripts");
                        }
                        // With a gate, every capture has passed its destination check before any may publish.
                        String gateProperty = System.getProperty("census.stub.gate");
                        if (gateProperty != null) {
                            Path gate = Path.of(gateProperty);
                            Files.createFile(gate.resolve("ready-" + name));
                            long deadline = System.nanoTime() + 60_000_000_000L;
                            while (!Files.exists(gate.resolve("go"))) {
                                if (System.nanoTime() > deadline) throw new IllegalStateException("gate timed out");
                                Thread.sleep(5);
                            }
                        }
                        try {
                            if (System.getProperty("census.stub.mode", "publish").equals("fail")) {
                                throw new IllegalArgumentException("disabled analyzer was not verified");
                            }
                            Path output = Path.of(options.post.get(0).second[0]);
                            if (Files.exists(output, LinkOption.NOFOLLOW_LINKS)) {
                                throw new IllegalArgumentException("census output already exists");
                            }
                            Path staged = Files.createTempFile(output.getParent(), ".function-census-", ".json");
                            try {
                                Files.writeString(staged, "census of " + name + "\n");
                                Files.createLink(output, staged);
                            } finally {
                                Files.deleteIfExists(staged);
                            }
                        } catch (Exception scriptFailure) {
                            System.err.println("ERROR REPORT SCRIPT ERROR: " + scriptFailure);
                        }
                    }
                }
            """),
        )
        val classes = work.resolve("classes").createDirectories()
        val worker = Path.of("ghidra-bridge/src/main/java/decompengine/ghidra/BundledGhidraWorker.java").toAbsolutePath()
        val compilerOutput = java.io.ByteArrayOutputStream()
        val compiler = checkNotNull(javax.tools.ToolProvider.getSystemJavaCompiler())
        assertEquals(0, compiler.run(null, compilerOutput, compilerOutput, "-proc:none", "-encoding", "UTF-8",
            "-d", classes.toString(), worker.toString(), *stubs.map(Path::toString).toTypedArray()),
            compilerOutput.toString(Charsets.UTF_8))
        return classes
    }

    /** A worker JVM command; [properties] select the double's gate (`census.stub.gate`) and mode (`census.stub.mode`). */
    fun command(classes: Path, temporary: Path, properties: Map<String, String>, workerArguments: List<String>): List<String> =
        listOf(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx64m", "-XX:-UsePerfData",
            "-Duser.home=$temporary", "-Djava.io.tmpdir=$temporary",
        ) + properties.map { (name, value) -> "-D$name=$value" } +
            listOf("-cp", classes.toString(), BundledGhidra.WORKER_CLASS, temporary.resolve("bundle").toString()) + workerArguments
}
