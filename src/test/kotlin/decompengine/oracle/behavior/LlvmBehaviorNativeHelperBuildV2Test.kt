package decompengine.oracle.behavior

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LlvmBehaviorNativeHelperBuildV2Test {
    @Test fun `JVM callers cannot rewrite the compiler recipe`() {
        assertFailsWith<UnsupportedOperationException> { (NATIVE_HELPER_ARGUMENT_TEMPLATE as MutableList<String>)[0] = "foreign" }
        assertFailsWith<UnsupportedOperationException> { (NATIVE_HELPER_INSTALLED_NAMES as MutableList<String>)[0] = "foreign" }
    }
    @Test fun `actual compiler produces the closed v2 build record and deployment provenance`() = withNativeHelperTestDirectory { root ->
        // Configurable compilers can live under a developer's home. Keep the actual compiler
        // execution while measuring this cooperating wrapper, rather than assuming /usr/bin.
        val compilerExecutable = root.resolve("developer-home/toolchain/cc")
        Files.createDirectories(compilerExecutable.parent)
        Files.writeString(compilerExecutable, "#!/bin/sh\nexec '${nativeHelperTestCompiler().toString().replace("'", "'\\''")}' \"\$@\"\n")
        Files.setPosixFilePermissions(compilerExecutable, PosixFilePermissions.fromString("rwxr-xr-x"))
        val output = Files.createDirectory(root.resolve("output"))
        LlvmBehaviorNativeHelperBuildV2.build(compilerExecutable, nativeHelperTestSource(), output)
        val source = Files.readAllBytes(output.resolve(NATIVE_HELPER_SOURCE_NAME))
        val build = Files.readAllBytes(output.resolve(NATIVE_HELPER_BUILD_NAME))
        val reference = Files.readAllBytes(output.resolve(NATIVE_HELPER_REFERENCE_NAME))
        val parsed = parseNativeHelperReference(reference, source, build)
        val artifact = LlvmBehaviorNativeHelperArtifactVerifier.verify(output.resolve(NATIVE_HELPER_NAME), output.resolve(NATIVE_HELPER_CHECKSUM_NAME))
        assertEquals(artifact.helperSha256, parsed.files.getValue(NATIVE_HELPER_NAME).sha256)
        assertEquals(Files.readAllBytes(nativeHelperTestSource()).toList(), source.toList())
        val record = OracleJson.parseCanonical(build) as JsonObject
        assertEquals(helperStrings(NATIVE_HELPER_ARGUMENT_TEMPLATE), record["argumentTemplate"])
        val deployment = OracleJson.parseCanonical(reference) as JsonObject
        val compiler = deployment.getValue("compiler") as JsonObject
        assertEquals(JsonPrimitive(NATIVE_HELPER_RECORDED_COMPILER), compiler["path"])
        assertEquals(JsonPrimitive(Files.size(compilerExecutable)), compiler["bytes"])
        assertEquals(JsonPrimitive(OracleArtifacts.sha256(Files.readAllBytes(compilerExecutable))), compiler["sha256"])
        assertEquals(helperStrings(listOf(NATIVE_HELPER_RECORDED_COMPILER, "--version")), compiler["versionCommand"])
        assertEquals(JsonPrimitive(NATIVE_HELPER_RECORDED_COMPILER), (record.getValue("compiler") as JsonObject)["executable"])
        assertEquals(helperStrings(nativeHelperRecordedArguments()),
            (deployment.getValue("compilation") as JsonObject)["arguments"])
        // The shipped reference and build record must not contain either host directory.
        val referenceText = reference.decodeToString()
        assertTrue(root.toString() !in referenceText && "native-helper-build-" !in referenceText, referenceText)
        assertTrue(root.toString() !in build.decodeToString())
        val rebuilt = Files.createDirectory(root.resolve("rebuilt"))
        val relocatedCompiler = Files.copy(compilerExecutable, root.resolve("relocated-cc"))
        LlvmBehaviorNativeHelperBuildV2.build(relocatedCompiler, nativeHelperTestSource(), rebuilt)
        for (name in listOf(NATIVE_HELPER_SOURCE_NAME, NATIVE_HELPER_BUILD_NAME, NATIVE_HELPER_REFERENCE_NAME)) {
            assertTrue(Files.readAllBytes(output.resolve(name)).contentEquals(Files.readAllBytes(rebuilt.resolve(name))), name)
        }
        assertFalse(artifact.digestPinnedByReference)
        assertFalse(artifact.startAuthorized)
        val schema = OracleJson.parse(Files.readAllBytes(Path.of("oracle/llvm-behavior-native-sandbox-policy-v2.schema.json").toAbsolutePath())) as JsonObject
        val properties = schema.getValue("properties") as JsonObject
        val staticFields = listOf("schemaVersion", "kind", "authority", "acpBoundary", "backend", "environment", "container",
            "roles", "mountProfiles", "cgroup", "rlimits", "workspace", "captures", "unboundRuntimeInputs", "claims")
        val policy = JsonObject(staticFields.associateWith { (properties.getValue(it) as JsonObject).getValue("const") } +
            ("helper" to JsonObject(mapOf("fileName" to JsonPrimitive(NATIVE_HELPER_NAME), "checksumFileName" to JsonPrimitive(NATIVE_HELPER_CHECKSUM_NAME),
                "bytes" to JsonPrimitive(artifact.helperBytes), "sha256" to JsonPrimitive(artifact.helperSha256),
                "checksumSha256" to JsonPrimitive(artifact.checksumSha256), "protocol" to JsonPrimitive(artifact.protocol),
                "containerPath" to JsonPrimitive("/decomp-llvm-behavior-helper"), "preExecFrame" to JsonPrimitive("behavior-preexec-v2:"),
                "source" to helperFileRecord(NATIVE_HELPER_SOURCE_NAME, source), "buildRecord" to helperFileRecord(NATIVE_HELPER_BUILD_NAME, build)))))
        val policyPath = output.resolve("llvm-behavior-native-sandbox-policy-v2.json")
        Files.write(policyPath, OracleJson.canonicalBytes(policy))
        val validated = LlvmBehaviorNativeSandboxPolicyV2Verifier.verify(policyPath, output.resolve(NATIVE_HELPER_NAME),
            output.resolve(NATIVE_HELPER_CHECKSUM_NAME), output.resolve(NATIVE_HELPER_SOURCE_NAME), output.resolve(NATIVE_HELPER_BUILD_NAME))
        assertTrue(validated.helperPolicyDraftValidated)
        assertFalse(validated.referencePinned)
        assertFalse(validated.startAuthorized)
        assertFalse(validated.scoringAuthority)
        assertFalse(validated.releaseEligible)
    }

    @Test fun `compiler banner path text is neutralized in both shipped records while the raw output stays committed`() = withNativeHelperTestDirectory { root ->
        // A toolchain may print its installation, SDK or include roots in `--version`; none of that
        // is under the checkout, so only the producer can keep it out of the shipped records.
        val banner = "cc 1.0 ('/home/builder/sdk') -I/home/builder/include \"/opt/sdk\" C:\\Users\\builder\\sdk " +
            "\\\\buildhost\\share\\sdk D:sdk %2Fhome%2Fbuilder%2Fsdk -ID:sdk v: 1.0\nInstalledDir: /home/builder/sdk/bin\n"
        val compilerExecutable = root.resolve("cc")
        Files.writeString(compilerExecutable, "#!/bin/sh\nif [ \"\$1\" = --version ]; then cat <<'BANNER'\n${banner}BANNER\nexit 0; fi\n" +
            "exec '${nativeHelperTestCompiler().toString().replace("'", "'\\''")}' \"\$@\"\n")
        Files.setPosixFilePermissions(compilerExecutable, PosixFilePermissions.fromString("rwxr-xr-x"))
        val output = Files.createDirectory(root.resolve("output"))
        LlvmBehaviorNativeHelperBuildV2.build(compilerExecutable, nativeHelperTestSource(), output)
        val source = Files.readAllBytes(output.resolve(NATIVE_HELPER_SOURCE_NAME))
        val build = Files.readAllBytes(output.resolve(NATIVE_HELPER_BUILD_NAME))
        val reference = Files.readAllBytes(output.resolve(NATIVE_HELPER_REFERENCE_NAME))
        parseNativeHelperReference(reference, source, build)
        val record = OracleJson.parseCanonical(build) as JsonObject
        val deployment = OracleJson.parseCanonical(reference) as JsonObject
        val compiler = deployment.getValue("compiler") as JsonObject
        val token = NATIVE_HELPER_RECORDED_REDACTED_PATH
        val recorded = JsonPrimitive("cc 1.0 $token $token $token $token $token $token $token $token v: 1.0")
        assertEquals(recorded, compiler["version"])
        assertEquals(recorded, (record.getValue("compiler") as JsonObject)["version"])
        assertEquals(helperFileRecord("stdout", banner.encodeToByteArray()), (compiler.getValue("result") as JsonObject)["stdout"])
        for (bytes in listOf(build, reference)) {
            val text = bytes.decodeToString()
            assertTrue("builder" !in text && "/opt" !in text && root.toString() !in text, text)
            assertTrue('\\' !in text && "buildhost" !in text && "Users" !in text && "D:sdk" !in text, text)
            assertTrue("%2F" !in text && "-ID:" !in text, text)
        }
        // Rebinding the build-record identity and closure cannot reintroduce the raw banner.
        fun rebound(version: String): Pair<ByteArray, ByteArray> {
            val rewrittenBuild = OracleJson.canonicalBytes(JsonObject(record + ("compiler" to JsonObject(
                (record.getValue("compiler") as JsonObject) + ("version" to JsonPrimitive(version))))))
            val unsigned = JsonObject(deployment - "closureSha256" + ("compiler" to JsonObject(compiler + ("version" to JsonPrimitive(version)))) +
                ("buildRecord" to helperFileRecord(NATIVE_HELPER_BUILD_NAME, rewrittenBuild)))
            return OracleJson.canonicalBytes(JsonObject(unsigned + ("closureSha256" to JsonPrimitive(
                OracleArtifacts.sha256(OracleJson.canonicalBytes(unsigned)))))) to rewrittenBuild
        }
        for (version in listOf(banner.lineSequence().first(), "cc 1.0 -I/home/builder/include", "cc 1.0 sdk/bin",
            "cc SDK C:\\Users\\builder\\sdk", "cc \\\\buildhost\\share\\sdk", "cc sdk\\bin", "cc D:sdk", "cc ('C:sdk')",
            "cc %2Fhome%2Fbuilder%2Fsdk", "cc %2fhome%2fbuilder", "cc %5CUsers%5cbuilder", "cc -ID:sdk", "cc -isystemD:sdk", "cc v:1.0")) {
            val (rewritten, rewrittenBuild) = rebound(version)
            val failure = assertFailsWith<IllegalArgumentException>(version) { parseNativeHelperReference(rewritten, source, rewrittenBuild) }
            assertTrue(failure.message.orEmpty().contains("path text"), failure.message)
        }
        // A label whose colon ends its token is not a drive designator and stays acceptable.
        for (version in listOf("cc v: 1.0", "cc 1.0 v:")) {
            val (rewritten, rewrittenBuild) = rebound(version)
            parseNativeHelperReference(rewritten, source, rewrittenBuild)
        }
    }

    @Test fun `recorded compiler version drops every slash bearing run and stays bounded`() {
        val token = NATIVE_HELPER_RECORDED_REDACTED_PATH
        assertEquals("cc (Distribution 14.2.0-1) 14.2.0", nativeHelperRecordedCompilerVersion("cc (Distribution 14.2.0-1) 14.2.0"))
        for (run in listOf("/home/builder/sdk", "'/home/builder/sdk'", "(\"/home/builder/sdk\")", "-I/home/builder/sdk", "--sysroot=/opt/sdk",
            "~/sdk", "sdk/bin", "file:///home/builder/sdk", "https://example.invalid/toolchain.git", "/",
            "C:\\Users\\builder\\sdk", "'C:\\Users\\builder\\sdk'", "-IC:\\sdk", "\\\\buildhost\\share\\sdk", "sdk\\bin", "\\", "D:sdk",
            "(D:sdk)", "--sysroot=D:sdk", "%2Fhome%2Fbuilder%2Fsdk", "%2fhome%2fbuilder", "%5CUsers%5cbuilder", "C%3A%5CUsers",
            "-ID:sdk", "-LD:sdk", "-isystemD:sdk", "'-ID:sdk'", "--sysroot:D:sdk", "'C:'", "v:1.0")) {
            assertEquals("cc 1.0 $token end", nativeHelperRecordedCompilerVersion("cc 1.0 $run end"), run)
        }
        assertEquals("$token $token", nativeHelperRecordedCompilerVersion("/home/my user/sdk"))
        // A colon after a longer word or a number, or one that ends its token, is ordinary banner
        // text. Only `v:1.0` above is over-neutralized: it cannot be told from a drive-relative path.
        for (plain in listOf("cc: (Distribution 4:14.2.0-1) 14.2.0", "cc 1.0 target:x86_64 epoch 1:2", "cc v: 1.0", "cc 1.0 v:",
            "cc C: 1.0", "x86_64-pc-linux-gnu-gcc:release (Distribution 100% 2F) 16.2.1", "cc -v: 1.0")) {
            assertTrue(!nativeHelperVersionCarriesPathText(plain), plain)
            assertEquals(plain, nativeHelperRecordedCompilerVersion(plain))
        }
        assertFailsWith<IllegalArgumentException> { nativeHelperRecordedCompilerVersion("/ ".repeat(2048)) }
    }

    @Test fun `substituted source and failed compiler never publish deployment authority`() = withNativeHelperTestDirectory { root ->
        val source = root.resolve(NATIVE_HELPER_SOURCE_NAME)
        Files.writeString(source, "int main(void) { return 0; }\n")
        val output = Files.createDirectory(root.resolve("output"))
        assertFailsWith<IllegalArgumentException> { LlvmBehaviorNativeHelperBuildV2.build(nativeHelperTestCompiler(), source, output) }
        assertEquals(emptyList(), Files.list(output).use { it.toList() })
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorNativeHelperBuildV2.build(Path.of("/usr/bin/false").toRealPath(), nativeHelperTestSource(), output)
        }
        assertEquals(emptyList(), Files.list(output).use { it.toList() })
        val writableCompiler = Files.copy(nativeHelperTestCompiler(), root.resolve("compiler"))
        Files.setPosixFilePermissions(writableCompiler, PosixFilePermissions.fromString("rwxrwxr-x"))
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorNativeHelperBuildV2.build(writableCompiler, nativeHelperTestSource(), output)
        }
        assertEquals(emptyList(), Files.list(output).use { it.toList() })
    }

    @Test fun `compiler child environment clears inherited include and tool redirection`() = withNativeHelperTestDirectory { root ->
        val poison = Files.createDirectory(root.resolve("poison"))
        Files.writeString(poison.resolve("stdio.h"), "#error inherited include path reached helper compilation\n")
        val output = Files.createDirectory(root.resolve("output"))
        val javaExecutable = Path.of(System.getProperty("java.home"), "bin/java")
        val command = listOf(javaExecutable.toString(), "-XX:-UsePerfData", "-Djava.io.tmpdir=${root}", "-Djna.tmpdir=${root}",
            "-Duser.home=$root", "-Djna.nosys=true", "-Djna.nounpack=true",
            "-Djna.boot.library.path=${nativeHelperTestNativeDirectory()}", "-cp", System.getProperty("java.class.path"),
            "decompengine.oracle.behavior.LlvmBehaviorNativeHelperBuildV2Cli", nativeHelperTestCompiler().toString(),
            nativeHelperTestSource().toString(), output.toString())
        val builder = ProcessBuilder(command).redirectErrorStream(true).redirectOutput(root.resolve("child.log").toFile())
        builder.environment()["CPATH"] = poison.toString()
        builder.environment()["GCC_EXEC_PREFIX"] = poison.toString() + "/"
        builder.environment()["LIBRARY_PATH"] = poison.toString()
        builder.environment()["TMPDIR"] = root.toString()
        builder.environment()["HOME"] = root.toString()
        builder.environment().remove("JAVA_TOOL_OPTIONS")
        builder.environment().remove("JDK_JAVA_OPTIONS")
        val child = builder.start()
        try {
            assertTrue(child.waitFor(90, java.util.concurrent.TimeUnit.SECONDS), "helper producer child exceeded its deadline")
            assertEquals(0, child.exitValue(), Files.readString(root.resolve("child.log")))
        } finally { if (child.isAlive) { child.destroyForcibly(); child.waitFor(5, java.util.concurrent.TimeUnit.SECONDS) } }
        val source = Files.readAllBytes(output.resolve(NATIVE_HELPER_SOURCE_NAME))
        val build = Files.readAllBytes(output.resolve(NATIVE_HELPER_BUILD_NAME))
        val reference = OracleJson.parseCanonical(Files.readAllBytes(output.resolve(NATIVE_HELPER_REFERENCE_NAME))) as JsonObject
        parseNativeHelperReference(OracleJson.canonicalBytes(reference), source, build)
        assertEquals(JsonPrimitive(false), reference["compilerToolchainClosureAuthenticated"])
        assertEquals(nativeHelperFalseClaims(), reference["claims"])
    }
}

internal fun nativeHelperTestCompiler(): Path = Path.of(System.getProperty("decompengine.oracle.behavior.nativeHelperCompiler", "/usr/bin/cc")).toRealPath()
internal fun nativeHelperTestSource(): Path = Path.of("src/main/c/$NATIVE_HELPER_SOURCE_NAME").toAbsolutePath().normalize()
internal fun nativeHelperTestNativeDirectory(): Path = Path.of(System.getProperty("decompengine.oracle.nativeLibraryDirectory",
    "build/native/oracle")).toAbsolutePath().normalize()
internal fun withNativeHelperTestDirectory(block: (Path) -> Unit) {
    val parent = Path.of("build/native-helper-test-work").toAbsolutePath().normalize()
    Files.createDirectories(parent)
    val root = Files.createTempDirectory(parent, "check-", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    try { block(root) } finally { root.toFile().deleteRecursively() }
}
