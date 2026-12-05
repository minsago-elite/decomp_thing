package decompengine.analysis

import decompengine.oracle.core.OracleJson
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Properties
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class AnalysisIoHelperBuildV1Test {
    @Test fun `actual compiler builds the closed analysis source policy executable tuple`() = withAnalysisBuildDirectory { root ->
        // Model a configurable compiler under a developer's home, not /usr/bin. The wrapper
        // is a cooperating build principal and still invokes the real compiler for both builds.
        val compilerExecutable = root.resolve("developer-home/toolchain/cc")
        Files.createDirectories(compilerExecutable.parent)
        Files.writeString(compilerExecutable, "#!/bin/sh\nexec '${analysisTestCompiler().toString().replace("'", "'\\''")}' \"\$@\"\n")
        Files.setPosixFilePermissions(compilerExecutable, PosixFilePermissions.fromString("rwxr-xr-x"))
        val output = Files.createDirectory(root.resolve("output"))
        val tuple = AnalysisIoHelperBuildV1.build(compilerExecutable, analysisTestSource(), output)
        val metadata = tuple.parent
        val propertiesBytes = Files.readAllBytes(tuple)
        val lines = propertiesBytes.toString(Charsets.US_ASCII).lineSequence().filter(String::isNotEmpty).toList()
        assertEquals(11, lines.size)
        assertEquals(11, lines.map { it.substringBefore('=') }.toSet().size)
        val properties = Properties().apply { propertiesBytes.inputStream().use(::load) }
        assertEquals(setOf("schemaVersion", "sourcePath", "sourceSha256", "buildPolicySha256", "helperSha256", "helperBytes",
            "architecture", "binaryName", "buildRecordPath", "buildRecordBytes", "buildRecordSha256"), properties.stringPropertyNames())
        assertEquals("analysis-native-io/source.c", properties.getProperty("sourcePath"))
        assertEquals("analysis-native-io/build-v1.json", properties.getProperty("buildRecordPath"))
        val source = Files.readAllBytes(metadata.resolve("source.c"))
        assertTrue(source.contentEquals(Files.readAllBytes(analysisTestSource())))
        assertEquals(ANALYSIS_IO_REVIEWED_SOURCE_SHA256, properties.getProperty("sourceSha256"))
        val policy = Files.readAllBytes(metadata.resolve("build-policy.txt"))
        assertTrue(policy.contentEquals(ANALYSIS_IO_BUILD_POLICY.toByteArray(Charsets.US_ASCII)))
        assertEquals(analysisBuildSha256(policy), properties.getProperty("buildPolicySha256"))
        val recordBytes = Files.readAllBytes(metadata.resolve("build-v1.json"))
        assertEquals(recordBytes.size.toString(), properties.getProperty("buildRecordBytes"))
        assertEquals(analysisBuildSha256(recordBytes), properties.getProperty("buildRecordSha256"))
        val record = OracleJson.parseCanonical(recordBytes) as JsonObject
        assertEquals(setOf("schemaVersion", "kind", "binaryName", "architecture", "sourceSha256", "buildPolicySha256",
            "helperSha256", "helperBytes", "compiler", "compilation"), record.keys)
        val helper = Files.readAllBytes(output.resolve(ANALYSIS_IO_BINARY_NAME))
        verifyAnalysisIoStaticElf(helper)
        assertEquals(analysisBuildSha256(helper), properties.getProperty("helperSha256"))
        assertEquals(helper.size.toString(), properties.getProperty("helperBytes"))
        assertEquals("${analysisBuildSha256(helper)}  $ANALYSIS_IO_BINARY_NAME\n", Files.readString(output.resolve("$ANALYSIS_IO_BINARY_NAME.sha256")))
        listOf("sourceSha256", "buildPolicySha256", "helperSha256", "architecture", "binaryName").forEach {
            assertEquals(JsonPrimitive(properties.getProperty(it)), record[it])
        }
        assertEquals(JsonPrimitive(helper.size), record["helperBytes"])
        val compiler = record.getValue("compiler") as JsonObject
        assertEquals(JsonPrimitive(ANALYSIS_IO_RECORDED_COMPILER), compiler["path"])
        assertEquals(JsonPrimitive(Files.size(compilerExecutable)), compiler["bytes"])
        assertEquals(JsonPrimitive(analysisBuildSha256(Files.readAllBytes(compilerExecutable))), compiler["sha256"])
        assertEquals(kotlinx.serialization.json.JsonArray(listOf(ANALYSIS_IO_RECORDED_COMPILER, "--version").map(::JsonPrimitive)),
            compiler["versionCommand"])
        val compilation = record.getValue("compilation") as JsonObject
        assertEquals(JsonPrimitive(30000), compilation["timeoutMillis"])
        listOf(compiler, compilation).forEach {
            val result = it.getValue("result") as JsonObject
            assertEquals(JsonPrimitive(0), result["exitCode"])
            assertEquals(kotlinx.serialization.json.JsonNull, result["signal"])
        }
        // Shipped records name the private build directory by a fixed token, never by host path.
        val recordText = recordBytes.decodeToString()
        assertTrue(root.toString() !in recordText && "analysis-io-build" !in recordText, recordText)
        assertEquals(analysisRecordedArguments().map(::JsonPrimitive),
            (compilation.getValue("arguments") as kotlinx.serialization.json.JsonArray).toList())
        val environment = compilation.getValue("environment") as JsonObject
        assertEquals(JsonPrimitive("$ANALYSIS_IO_RECORDED_BUILD_ROOT/home"), environment["HOME"])
        assertEquals(JsonPrimitive("$ANALYSIS_IO_RECORDED_BUILD_ROOT/tmp"), environment["TMPDIR"])
        // Relocating identical compiler bytes must not change the shipped metadata either.
        val relocatedCompiler = Files.copy(compilerExecutable, root.resolve("relocated-cc"))
        val rebuilt = AnalysisIoHelperBuildV1.build(relocatedCompiler, analysisTestSource(), Files.createDirectory(root.resolve("rebuilt")))
        for (name in listOf("source.c", "build-policy.txt", "build-v1.json", tuple.fileName.toString())) {
            assertTrue(Files.readAllBytes(metadata.resolve(name)).contentEquals(Files.readAllBytes(rebuilt.resolveSibling(name))), name)
        }
    }

    @Test fun `compiler banner path text is neutralized in shipped metadata while the raw output stays committed`() = withAnalysisBuildDirectory { root ->
        // A toolchain may print its installation, SDK or include roots in `--version`; none of that
        // is under the checkout, so only the producer can keep it out of the shipped record.
        val banner = "cc 1.0 ('/home/builder/sdk') -I/home/builder/include \"/opt/sdk\" C:\\Users\\builder\\sdk " +
            "\\\\buildhost\\share\\sdk D:sdk %2Fhome%2Fbuilder%2Fsdk -ID:sdk v: 1.0\nInstalledDir: /home/builder/sdk/bin\n"
        val compilerExecutable = root.resolve("cc")
        Files.writeString(compilerExecutable, "#!/bin/sh\nif [ \"\$1\" = --version ]; then cat <<'BANNER'\n${banner}BANNER\nexit 0; fi\n" +
            "exec '${analysisTestCompiler().toString().replace("'", "'\\''")}' \"\$@\"\n")
        Files.setPosixFilePermissions(compilerExecutable, PosixFilePermissions.fromString("rwxr-xr-x"))
        val tuple = AnalysisIoHelperBuildV1.build(compilerExecutable, analysisTestSource(), Files.createDirectory(root.resolve("output")))
        val recordBytes = Files.readAllBytes(tuple.resolveSibling("build-v1.json"))
        val record = OracleJson.parseCanonical(recordBytes) as JsonObject
        val compiler = record.getValue("compiler") as JsonObject
        val token = ANALYSIS_IO_RECORDED_REDACTED_PATH
        assertEquals(JsonPrimitive("cc 1.0 $token $token $token $token $token $token $token $token v: 1.0"), compiler["version"])
        val result = compiler.getValue("result") as JsonObject
        assertEquals(JsonPrimitive(banner.encodeToByteArray().size), result["stdoutBytes"])
        assertEquals(JsonPrimitive(analysisBuildSha256(banner.encodeToByteArray())), result["stdoutSha256"])
        for (name in listOf("build-v1.json", tuple.fileName.toString())) {
            val text = Files.readString(tuple.resolveSibling(name))
            assertTrue("builder" !in text && "/opt" !in text && root.toString() !in text, text)
            assertTrue('\\' !in text && "buildhost" !in text && "Users" !in text && "D:sdk" !in text, text)
            assertTrue("%2F" !in text && "-ID:" !in text, text)
        }
        // The installed verifier accepts the neutralized record and refuses the raw banner even
        // when the tuple's record size and digest are rebound to the rewritten bytes.
        val properties = AnalysisNativeIoHelper.parseProperties(Files.readAllBytes(tuple))
        AnalysisNativeIoHelper.verifyBuildRecord(recordBytes, properties)
        for (version in listOf(banner.lineSequence().first(), "cc 1.0 -I/home/builder/include", "cc 1.0 sdk/bin",
            "cc SDK C:\\Users\\builder\\sdk", "cc \\\\buildhost\\share\\sdk", "cc sdk\\bin", "cc D:sdk", "cc ('C:sdk')",
            "cc %2Fhome%2Fbuilder%2Fsdk", "cc %2fhome%2fbuilder", "cc %5CUsers%5cbuilder", "cc -ID:sdk", "cc -isystemD:sdk", "cc v:1.0")) {
            val rewritten = OracleJson.canonicalBytes(JsonObject(record + ("compiler" to JsonObject(compiler + ("version" to JsonPrimitive(version))))))
            val rebound = properties + mapOf("buildRecordBytes" to rewritten.size.toString(), "buildRecordSha256" to analysisBuildSha256(rewritten))
            assertFailsWith<IllegalArgumentException>(version) { AnalysisNativeIoHelper.verifyBuildRecord(rewritten, rebound) }
        }
        // A label whose colon ends its token is not a drive designator and stays acceptable.
        for (version in listOf("cc v: 1.0", "cc 1.0 v:")) {
            AnalysisNativeIoHelper.verifyBuildRecord(OracleJson.canonicalBytes(JsonObject(record +
                ("compiler" to JsonObject(compiler + ("version" to JsonPrimitive(version)))))), properties)
        }
    }

    @Test fun `recorded compiler version drops every slash bearing run and stays bounded`() {
        val token = ANALYSIS_IO_RECORDED_REDACTED_PATH
        assertEquals("cc (Distribution 14.2.0-1) 14.2.0", analysisRecordedCompilerVersion("cc (Distribution 14.2.0-1) 14.2.0"))
        for (run in listOf("/home/builder/sdk", "'/home/builder/sdk'", "(\"/home/builder/sdk\")", "-I/home/builder/sdk", "--sysroot=/opt/sdk",
            "~/sdk", "sdk/bin", "file:///home/builder/sdk", "https://example.invalid/toolchain.git", "/",
            "C:\\Users\\builder\\sdk", "'C:\\Users\\builder\\sdk'", "-IC:\\sdk", "\\\\buildhost\\share\\sdk", "sdk\\bin", "\\", "D:sdk",
            "(D:sdk)", "--sysroot=D:sdk", "%2Fhome%2Fbuilder%2Fsdk", "%2fhome%2fbuilder", "%5CUsers%5cbuilder", "C%3A%5CUsers",
            "-ID:sdk", "-LD:sdk", "-isystemD:sdk", "'-ID:sdk'", "--sysroot:D:sdk", "'C:'", "v:1.0")) {
            assertEquals("cc 1.0 $token end", analysisRecordedCompilerVersion("cc 1.0 $run end"), run)
        }
        assertEquals("$token $token", analysisRecordedCompilerVersion("/home/my user/sdk"))
        // A colon after a longer word or a number, or one that ends its token, is ordinary banner
        // text. Only `v:1.0` above is over-neutralized: it cannot be told from a drive-relative path.
        for (plain in listOf("cc: (Distribution 4:14.2.0-1) 14.2.0", "cc 1.0 target:x86_64 epoch 1:2", "cc v: 1.0", "cc 1.0 v:",
            "cc C: 1.0", "x86_64-pc-linux-gnu-gcc:release (Distribution 100% 2F) 16.2.1", "cc -v: 1.0")) {
            assertTrue(!analysisVersionCarriesPathText(plain), plain)
            assertEquals(plain, analysisRecordedCompilerVersion(plain))
        }
        assertFailsWith<IllegalArgumentException> { analysisRecordedCompilerVersion("/ ".repeat(2048)) }
    }

    @Test fun `substituted source failed compiler and writable compiler cannot publish a tuple`() = withAnalysisBuildDirectory { root ->
        val source = root.resolve("decomp_analysis_io_helper.c")
        Files.writeString(source, "int main(void) { return 0; }\n")
        val output = Files.createDirectory(root.resolve("output"))
        assertFailsWith<IllegalArgumentException> { AnalysisIoHelperBuildV1.build(analysisTestCompiler(), source, output) }
        assertTrue(Files.list(output).use { it.toList().isEmpty() })
        assertFailsWith<IllegalArgumentException> {
            AnalysisIoHelperBuildV1.build(Path.of("/usr/bin/false").toRealPath(), analysisTestSource(), output)
        }
        assertTrue(Files.list(output).use { it.toList().isEmpty() })
        val writableCompiler = Files.copy(analysisTestCompiler(), root.resolve("compiler"))
        Files.setPosixFilePermissions(writableCompiler, PosixFilePermissions.fromString("rwxrwxr-x"))
        assertFailsWith<IllegalArgumentException> { AnalysisIoHelperBuildV1.build(writableCompiler, analysisTestSource(), output) }
        assertTrue(Files.list(output).use { it.toList().isEmpty() })
        assertFailsWith<UnsupportedOperationException> { (ANALYSIS_IO_COMPILER_ARGUMENTS as MutableList<String>)[0] = "foreign" }
    }

    @Test fun `static executable guard rejects malformed or dynamic artifacts`() {
        val helper = Files.readAllBytes(Path.of(System.getProperty("decompengine.analysis.io.testHelper")))
        verifyAnalysisIoStaticElf(helper)
        val bad = helper.copyOf(); bad[4] = 1
        assertFailsWith<IllegalArgumentException> { verifyAnalysisIoStaticElf(bad) }
        val dynamic = helper.copyOf(); val elf = java.nio.ByteBuffer.wrap(dynamic).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        elf.putInt(elf.getLong(32).toInt(), 3)
        assertFailsWith<IllegalArgumentException> { verifyAnalysisIoStaticElf(dynamic) }
    }
}

private fun analysisTestCompiler(): Path = Path.of(System.getProperty("decompengine.analysis.io.testCompiler", "/usr/bin/cc")).toRealPath()
private fun analysisTestSource(): Path = Path.of("src/main/c/decomp_analysis_io_helper.c").toAbsolutePath()
private inline fun withAnalysisBuildDirectory(block: (Path) -> Unit) {
    val parent = Path.of("build/analysis-native-verification").toAbsolutePath(); Files.createDirectories(parent)
    val root = Files.createTempDirectory(parent, "producer-test-")
    try { block(root) } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
}
