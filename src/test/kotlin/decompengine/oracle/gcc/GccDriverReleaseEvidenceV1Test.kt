package decompengine.oracle.gcc

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.release.ReleaseEvidenceV1
import decompengine.oracle.release.ReleaseRatio
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertEquals

class GccDriverReleaseEvidenceV1Test {
    private val profile = Path.of("oracle/gcc/16.2.0")

    @Test
    fun checkedReferenceNeverCertifiesACandidate() {
        val result = GccDriverReleaseEvidenceV1.verify(profile, profile, "a".repeat(40))
        assertFalse(result.releaseEligible)
        assertEquals(71, result.checks.keys.count { it.startsWith("run-1/case/") })
        assertEquals("missing", result.checks["run-1/case/compile-file"])
        assertEquals("unresolved", result.checks["real-compile-link-and-produced-program-observations"])
    }

    @TempDir lateinit var root: Path

    companion object {
        private val phaseCaptures by lazy {
            val bytes = Files.readAllBytes(Path.of("oracle/gcc/16.2.0/orchestration-phase-reference.json"))
            OracleJson.parse(bytes).jsonObject.getValue("cases").jsonArray.map { it.jsonObject }
                .associate { it.getValue("id").jsonPrimitive.content to it.getValue("observed").jsonObject }
        }
        private val checked by lazy { GccDriverReleaseEvidenceV1.loadPolicy(Path.of("oracle/gcc/16.2.0")) }
    }
    private val truth = checked.structural
    private val baseCases = checked.expectedCases.filterKeys { '/' !in it }
    private val revision = "a".repeat(40)
    private val pins = mutableMapOf<String, String?>()
    private val artifacts = mapOf("sourceArchive" to "source.archive", "buildArchive" to "build.archive",
        "executable" to "candidate.executable", "modules" to "module-revisions.json")
    private lateinit var executable: String

    private fun write(name: String, bytes: ByteArray): String {
        Files.write(root.resolve(name), bytes)
        return OracleArtifacts.sha256(bytes)
    }

    private fun receipt(role: String, fields: JsonObjectBuilder.() -> Unit) {
        val record = buildJsonObject {
            put("schemaVersion", 1)
            put("contractSha256", checked.contractSha256)
            put("role", role)
            fields()
        }
        pins[role] = write("$role.json", OracleJson.canonicalBytes(record))
    }

    private fun population(role: String, starts: Set<String> = truth.starts, calls: Set<String> = truth.edges,
                           symbols: Set<String> = truth.aliases) {
        receipt(role) {
            if (role == "candidate-populations") put("buildSha256", pins.getValue("candidate-build"))
            putJsonObject("populations") {
                fun ids(values: Set<String>) = JsonArray(values.map(::JsonPrimitive))
                put("functionStarts", ids(starts))
                put("callEdges", ids(calls))
                put("survivingSymbols", ids(symbols))
            }
        }
    }

    private fun run(role: String, cases: Map<String, JsonObject> = baseCases,
        buildId: String = OracleArtifacts.sha256("build-$role".toByteArray()),
        image: String = checked.toolchainImageDigest, extension: Boolean = false, plans: Map<String, String> = checked.plans) {
        receipt(role) {
            put("operationId", OracleArtifacts.sha256(role.toByteArray()))
            put("buildOperationId", buildId)
            put("buildExitCode", 0)
            put("executableSha256", executable)
            put("executorImageDigest", image)
            put("buildSha256", pins.getValue("candidate-build"))
            putJsonObject("workflowReferences") {
                for (workflow in checked.workflowGaps) pins[workflow]?.let { put(workflow, it) }
            }
            putJsonObject("cases") {
                for ((id, observed) in cases) putJsonObject(id) {
                    put("planSha256", plans.getValue(id))
                    put("observed", observed)
                }
            }
            if (extension) put("releaseEligible", true)
        }
    }

    private fun setupEvidence() {
        val identities = artifacts.mapValues { (role, name) ->
            val bytes = if (role == "modules") """{"driver":"$revision"}""".toByteArray() else name.toByteArray()
            JsonPrimitive(write(name, bytes))
        }
        executable = identities.getValue("executable").content
        receipt("candidate-build") {
            put("revision", revision)
            put("toolchainImageDigest", checked.toolchainImageDigest)
            put("exitCode", 0)
            put("artifacts", JsonObject(identities))
        }
        population("reference-populations")
        population("candidate-populations")
        run("run-1")
        run("run-2")
    }

    private fun evaluate(target: String = revision) =
        ReleaseEvidenceV1(checked.copy(admissions = checked.admissions + pins), root).evaluate(target)

    @Test
    fun independentReceiptsRecomputeAllFiveThresholdsAndBothCompleteCaseSets() {
        setupEvidence()
        val result = evaluate()
        assertEquals(5, result.measurements.size)
        assertEquals(ReleaseRatio(3284, 3284), result.measurements["function-start-precision"])
        assertEquals(ReleaseRatio(6, 6), result.measurements["surviving-symbol-identity"])
        assertEquals(ReleaseRatio(5536, 5536), result.measurements["call-edge-recall"])
        assertEquals(142, result.checks.keys.count { "/case/" in it })
        assertEquals(result.checks, evaluate().checks)
        population("candidate-populations", emptySet(), emptySet(), emptySet())
        val absent = evaluate()
        assertEquals("unproven", absent.checks["call-edge-precision"])
        assertEquals("failed", absent.checks["call-edge-recall"])
        assertTrue(listOf("surviving-symbol-identity", "function-start-precision", "function-start-recall")
            .all { absent.checks[it] == "failed" })
    }

    @Test
    fun exactThresholdsStillApplyToCompleteKnownEvidence() {
        setupEvidence()
        val starts = truth.starts.take(19).toSet()
        val exact = truth.edges.take(18).toSet()
        val coveredCaller = truth.starts.first { it !in truth.coverageGaps }
        val fabricated = truth.starts.asSequence().map { "$coveredCaller>$it" }
            .filter { it !in truth.edges }.take(3).toList()
        population("candidate-populations", starts + "0x1", exact + fabricated.take(2))
        val boundary = evaluate()
        assertEquals(ReleaseRatio(19, 20), boundary.measurements["function-start-precision"])
        assertEquals(ReleaseRatio(18, 20), boundary.measurements["call-edge-precision"])
        assertEquals("passed", boundary.checks["function-start-precision"])
        assertEquals("passed", boundary.checks["call-edge-precision"])
        population("candidate-populations", starts + setOf("0x1", "0x2"), exact + fabricated)
        val below = evaluate()
        assertEquals("failed", below.checks["function-start-precision"])
        assertEquals("failed", below.checks["call-edge-precision"])
    }

    @Test
    fun omissionsFromAdmittedFunctionAndAliasDenominatorsAreRefused() {
        setupEvidence()
        val five = truth.aliases - truth.aliases.first()
        population("candidate-populations", symbols = five)
        assertEquals(ReleaseRatio(5, 6), evaluate().measurements["surviving-symbol-identity"])
        population("reference-populations", symbols = five)
        assertEquals("failed", evaluate().checks["reference-populations"])
        population("reference-populations", starts = truth.starts - truth.starts.first())
        assertEquals("failed", evaluate().checks["reference-populations"])
    }

    @Test
    fun unknownEdgesBlockPrecisionWhileIncompleteCoverageStillAllowsPositiveMatches() {
        setupEvidence()
        fun extras(caller: String, n: Int) = truth.starts.asSequence().map { "$caller>$it" }
            .filter { it !in truth.edges }.take(n).toSet()
        val exact = truth.edges.take(95).toSet()
        val unknown = extras(truth.coverageGaps.keys.first(), 5)
        val extra = "0x0>0x0"
        population("candidate-populations", calls = exact + unknown + extra)
        val bounded = evaluate()
        assertEquals("unproven", bounded.checks["call-edge-precision"])
        assertEquals(null, bounded.measurements["call-edge-precision"])
        assertEquals(unknown, bounded.callOutcomes?.unknown)
        assertEquals(setOf(extra), bounded.callOutcomes?.excluded)
        assertEquals(ReleaseRatio(95, 5536), bounded.measurements["call-edge-recall"])
        val fabricated = extras(truth.starts.first { it !in truth.coverageGaps }, 5)
        population("candidate-populations", calls = exact + fabricated)
        assertEquals("passed", evaluate().checks["call-edge-precision"])
        assertEquals(fabricated, evaluate().callOutcomes?.fabricated)
    }

    @Test
    fun omissionsAndDifferentObservedOutputsRemainBlockingInEachRun() {
        setupEvidence()
        val original = checked.expectedCases.getValue("compile-file")
        val missing = baseCases - "linking"
        for ((field, mutation) in mapOf("exitCode" to JsonPrimitive(42), "stdout" to JsonNull,
            "stderr" to JsonNull, "artifacts" to JsonArray(emptyList()))) {
            val changed = JsonObject(original + (field to mutation))
            run("run-2", missing + ("compile-file" to changed))
            val result = evaluate()
            assertEquals("missing", result.checks["run-2/case/linking"])
            assertEquals("failed", result.checks["run-2/case/compile-file"])
            assertEquals("passed", result.checks["run-1/case/compile-file"])
        }
        run("run-2", extension = true)
        assertEquals("failed", evaluate().checks["run-2"])
    }

    @Test
    fun staleUntrustedFailedAndReusedEvidenceCannotCertify() {
        setupEvidence()
        assertEquals("untrusted", GccDriverReleaseEvidenceV1.verify(profile, root, revision).checks["candidate-build"])
        assertEquals("stale", evaluate("b".repeat(40)).checks["candidate-build"])
        run("run-2", image = "different")
        assertEquals("stale", evaluate().checks["run-2"])
        run("run-2", buildId = OracleArtifacts.sha256("build-run-1".toByteArray()))
        assertEquals("failed", evaluate().checks["run-2"])
        Files.writeString(root.resolve("run-1.json"), """{"passed":true}""")
        assertEquals("untrusted", evaluate().checks["run-1"])
        for (name in artifacts.values) {
            val original = Files.readAllBytes(root.resolve(name))
            Files.writeString(root.resolve(name), "substitute")
            assertEquals("untrusted", evaluate().checks["candidate-build"], name)
            Files.write(root.resolve(name), original)
        }
    }

    private fun streamBytes(value: JsonObject) = Base64.getDecoder().decode(value.getValue("base64").jsonPrimitive.content)

    private fun rawStream(text: String): JsonObject {
        val bytes = text.toByteArray(Charsets.ISO_8859_1)
        return buildJsonObject {
            put("bytes", bytes.size)
            put("sha256", OracleArtifacts.sha256(bytes))
            put("base64", Base64.getEncoder().encodeToString(bytes))
        }
    }

    private fun driverObservation(key: String, expected: JsonObject): JsonObject {
        val capture = phaseCaptures[key.substringAfter('/')] ?: return expected
        fun original(stream: JsonObject) = rawStream(Regex("""<tmp-([0-9]+)>""").replace(
            streamBytes(stream).toString(Charsets.ISO_8859_1),
        ) { "/tmp/cc" + it.groupValues[1].padStart(6, '0') })
        return buildJsonObject {
            put("exitCode", expected.getValue("exitCode"))
            put("artifacts", expected.getValue("artifacts"))
            for (stream in listOf("stdout", "stderr")) put(stream, original(expected.getValue(stream).jsonObject))
            for (mode in listOf("plan", "executedPhases")) {
                val result = capture.getValue(mode).jsonObject
                putJsonObject(mode) {
                    put("exitCode", result.getValue("exitCode"))
                    put("stderr", original(result.getValue("stderr").jsonObject))
                }
            }
        }
    }

    private fun qualifyWorkflows(omit: Set<String> = emptySet()): Map<String, JsonObject> {
        val cases = baseCases.toMutableMap()
        for (workflow in checked.workflowGaps) {
            receipt(workflow) {
                putJsonObject("cases") {
                    for ((key, observed) in checked.expectedCases.filterKeys { it.startsWith("$workflow/") && it !in omit }) {
                        val artifacts = observed.getValue("artifacts").jsonArray.map {
                            JsonObject(it.jsonObject + ("mode" to JsonPrimitive("0o644")))
                        }
                        val expected = JsonObject(observed + ("artifacts" to JsonArray(artifacts)))
                        cases[key] = driverObservation(key, expected)
                        putJsonObject(key.substringAfter('/')) {
                            put("planSha256", checked.plans.getValue(key))
                            put("expected", expected)
                        }
                    }
                }
            }
        }
        return cases
    }

    @Test
    fun correctObjectStillRequiresTheDeclaredPlanAndVerbosePhaseArguments() {
        setupEvidence()
        val cases = qualifyWorkflows()
        run("run-1", cases)
        val key = cases.keys.single { it.endsWith("/compile-to-object") }
        val correct = cases.getValue(key)
        for (mode in listOf("plan", "executedPhases")) {
            run("run-2", cases + (key to JsonObject(correct - mode)))
            assertEquals("failed", evaluate().checks["run-2/case/$key"], "missing $mode")
            val original = correct.getValue(mode).jsonObject
            val text = streamBytes(original.getValue("stderr").jsonObject).toString(Charsets.ISO_8859_1)
            val changed = text.lineSequence().joinToString("\n") { line ->
                if (line.startsWith(' ') && line.contains("/cc1 ")) line.replace("-quiet", "-wrong-cc1-argument") else line
            }
            assertTrue(changed.contains("-wrong-cc1-argument"))
            val altered = JsonObject(original + ("stderr" to rawStream(changed)))
            run("run-2", cases + (key to JsonObject(correct + (mode to altered))))
            assertEquals("failed", evaluate().checks["run-2/case/$key"], "wrong $mode arguments")
        }
    }

    private fun withTranscript(raw: JsonObject, mode: String, change: (String) -> String): JsonObject {
        val result = raw.getValue(mode).jsonObject
        val text = streamBytes(result.getValue("stderr").jsonObject).toString(Charsets.ISO_8859_1)
        val changed = JsonObject(result + ("stderr" to rawStream(change(text))))
        return JsonObject(raw + (mode to changed))
    }

    @Test
    fun decodedPhaseOperandsRequireRealTemporaryPathsAndShareOneStemTablePerStream() {
        val key = checked.expectedCases.keys.single { it.endsWith("/link-multiple-sources") }
        val raw = driverObservation(key, checked.expectedCases.getValue(key))
        val expected = checked.candidateObservation(key, raw)
        for (mode in listOf("plan", "executedPhases")) {
            val quoted = withTranscript(raw, mode) {
                it.replace("/tmp/cc000001.s", "/tmp/c\"\"cAb123Z.s")
                    .replace("/tmp/cc000004.res", "/tmp/ccAb12\"\"3Y.res")
            }
            assertEquals(expected, checked.candidateObservation(key, quoted), mode)
            for (forged in listOf("<tm\"\"p-1>.s", "<tmp-\\1>.s")) {
                val bad = withTranscript(raw, mode) { it.replace("/tmp/cc000001.s", forged) }
                assertFailsWith<IllegalArgumentException>(mode) { checked.candidateObservation(key, bad) }
            }
            val earlierStem = withTranscript(raw, mode) { "temporary: /tmp/cc000002.o\n$it" }
            assertFailsWith<IllegalArgumentException>(mode) { checked.candidateObservation(key, earlierStem) }
            val swapped = withTranscript(raw, mode) { it.replaceFirst("/tmp/cc000001.s", "/tmp/ccOther1.s") }
            assertFailsWith<IllegalArgumentException>(mode) { checked.candidateObservation(key, swapped) }
        }
    }

    @Test
    fun indentedDiagnosticsAndCommandsAreBoundToTheirPinnedTranscriptPositions() {
        val key = checked.expectedCases.keys.single { it.endsWith("/failure-compile") }
        val raw = driverObservation(key, checked.expectedCases.getValue(key))
        val verbose = streamBytes(raw.getValue("executedPhases").jsonObject.getValue("stderr").jsonObject).toString(Charsets.ISO_8859_1)
        assertTrue("\n /usr/include\n" in verbose && "\n    1 | int main" in verbose && "\n\tcompiled by " in verbose)
        assertEquals(checked.expectedCases.getValue(key), checked.candidateObservation(key, raw))
        for (mode in listOf("plan", "executedPhases")) {
            for (line in listOf(" /unlisted/cc1 -E file.c", " mysterytool", "\t/unlisted/as", " '/unterminated")) {
                val extra = withTranscript(raw, mode) { it.trimEnd('\n') + "\n$line\n" }
                assertFailsWith<IllegalArgumentException>("$mode $line") { checked.candidateObservation(key, extra) }
            }
            val malformed = withTranscript(raw, mode) { it.replaceFirst(" -quiet", " '-quiet") }
            assertFailsWith<IllegalArgumentException>(mode) { checked.candidateObservation(key, malformed) }
        }
        val outsideSearchList = withTranscript(raw, "executedPhases") { it.replace("#include <...> search starts here:", "finished searching") }
        assertFailsWith<IllegalArgumentException> { checked.candidateObservation(key, outsideSearchList) }
        for (unexpected in listOf("/unexpected/tool", "'/unclosed")) {
            val bad = withTranscript(raw, "executedPhases") { it.replace("\n /usr/include\n", "\n $unexpected\n") }
            assertFailsWith<IllegalArgumentException> { checked.candidateObservation(key, bad) }
        }
    }

    @Test
    fun pipedVerboseAssemblerBannerCanMoveOnlyAmongConcurrentCompilerDiagnostics() {
        val key = checked.expectedCases.keys.single { it.endsWith("/compile-pipe") }
        val expected = checked.expectedCases.getValue(key)
        val raw = driverObservation(key, expected)
        val mode = "executedPhases"
        val lines = streamBytes(raw.getValue(mode).jsonObject.getValue("stderr").jsonObject)
            .toString(Charsets.ISO_8859_1).split('\n')
        val banner = lines.single { it.startsWith("GNU assembler version ") }
        val first = lines.indexOf(banner)
        val footer = lines.indexOfFirst { it.startsWith("COMPILER_PATH=") }
        val withoutBanner = lines.toMutableList().apply { removeAt(first) }
        fun moveBanner(position: Int) = withoutBanner.toMutableList().apply { add(position, banner) }.joinToString("\n")
        fun observation(transcript: String) = checked.candidateObservation(key, withTranscript(raw, mode) { transcript })

        // Line 27 was the most frequent ordering in the 576-run pinned-toolchain capture.
        assertEquals("df768146f56e667ffbd166c704f0300db7e44223852df7f927351bd1551e575e",
            OracleArtifacts.sha256(moveBanner(26).toByteArray(Charsets.ISO_8859_1)))
        for (position in first until footer) assertEquals(expected, observation(moveBanner(position)))
        for (invalid in listOf(moveBanner(first - 1), moveBanner(footer), withoutBanner.joinToString("\n"),
            moveBanner(first + 1).replace(banner, "$banner\n$banner"), moveBanner(first + 1).replace(banner, "$banner!"),
            moveBanner(first + 1).replace("End of search list.", "changed diagnostic"))) {
            assertFailsWith<IllegalArgumentException> { observation(invalid) }
        }
        val planWithBanner = withTranscript(raw, "plan") { it + banner + "\n" }
        assertFailsWith<IllegalArgumentException> { checked.candidateObservation(key, planWithBanner) }
        val sequentialKey = checked.expectedCases.keys.single { it.endsWith("/compile-to-object") }
        val sequential = driverObservation(sequentialKey, checked.expectedCases.getValue(sequentialKey))
        val misplaced = withTranscript(sequential, mode) {
            val reordered = it.split('\n').toMutableList()
            val slot = reordered.indexOf(banner)
            reordered.add(slot - 1, reordered.removeAt(slot))
            reordered.joinToString("\n")
        }
        assertFailsWith<IllegalArgumentException> { checked.candidateObservation(sequentialKey, misplaced) }
    }

    @Test
    fun extraUnindentedCommandsAndDiagnosticsFailEveryOrchestrationCase() {
        for (id in phaseCaptures.keys) {
            val key = checked.expectedCases.keys.single { it.endsWith("/$id") }
            val raw = driverObservation(key, checked.expectedCases.getValue(key))
            for (mode in listOf("plan", "executedPhases")) {
                for (line in listOf("/usr/bin/as --extra", "fatal error: unexpected diagnostic")) {
                    val extra = withTranscript(raw, mode) { it.trimEnd('\n') + "\n$line\n" }
                    assertFailsWith<IllegalArgumentException>("$key $mode $line") { checked.candidateObservation(key, extra) }
                }
            }
        }
    }

    @Test
    fun onlyPinnedTemporaryNamesNormalizeInAuthenticatedRawDriverDiagnostics() {
        setupEvidence()
        val cases = qualifyWorkflows()
        run("run-1", cases)
        val key = cases.keys.single { it.endsWith("/failure-link-undefined-symbol") }
        val correct = cases.getValue(key)
        val text = streamBytes(correct.getValue("stderr").jsonObject).toString(Charsets.ISO_8859_1)
        assertTrue("/tmp/cc000001.o" in text)
        for ((name, verdict) in mapOf("/tmp/ccAb123Z.o" to "passed", "/tmp/ccAb123ZZ.o" to "failed",
            "/tmp/ccAb12_Z.o" to "failed", "/tmp/ccAb123Z.s" to "failed", "<tmp-1>.o" to "failed")) {
            val changed = rawStream(text.replace("/tmp/cc000001.o", name))
            run("run-2", cases + (key to JsonObject(correct + ("stderr" to changed))))
            assertEquals(verdict, evaluate().checks["run-2/case/$key"], name)
        }
    }

    @Test
    fun bothRunsRequireTheFullPinnedCaseAndPlanInventory() {
        setupEvidence()
        val cases = qualifyWorkflows()
        assertEquals(71, cases.size)
        run("run-1", cases)
        run("run-2", cases)
        assertTrue(evaluate().checks.values.all { it == "passed" })
        val representatives = listOf("print-search-dirs", "malformed-source", "dependency-M", "include-search",
            "compile-to-assembly", "link-single-produced-program")
        for (id in representatives) {
            val key = cases.keys.single { it.endsWith("/$id") }
            val reduced = qualifyWorkflows(setOf(key))
            run("run-1", reduced)
            run("run-2", reduced)
            assertEquals("failed", evaluate().checks[key.substringBefore('/')], key)
            qualifyWorkflows()
            run("run-1", reduced)
            run("run-2", reduced)
            val incomplete = evaluate()
            for (role in listOf("run-1", "run-2")) assertEquals("missing", incomplete.checks["$role/case/$key"])
        }
        val wrongPlans = checked.plans.mapValues { "c".repeat(64) }
        run("run-1", cases)
        run("run-2", cases, plans = wrongPlans)
        val wrong = evaluate()
        for (key in cases.keys) assertEquals("stale", wrong.checks["run-2/case/$key"])
    }

    @Test
    fun profileAndAdmissionsCannotBeReplacedByManifestClaims() {
        assertEquals("missing", GccDriverReleaseEvidenceV1.verify(root, root, revision).checks["checked-profile"])
        Files.copy(profile.resolve("release-evidence-contract.json"), root.resolve("release-evidence-contract.json"))
        Files.writeString(root.resolve("release-admissions-v1.json"), """{"releaseEligible":true}""")
        assertEquals("untrusted", GccDriverReleaseEvidenceV1.verify(root, root, revision).checks["checked-profile"])
    }
}
