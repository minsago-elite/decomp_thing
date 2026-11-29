package decompengine.oracle.gcc

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.release.ReleaseEvidenceV1
import decompengine.oracle.release.ReleaseRatio
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.assertFalse
import kotlin.test.assertEquals

class GccDriverReleaseEvidenceV1Test {
    private val profile = Path.of("oracle/gcc/16.2.0")

    @Test
    fun checkedReferenceNeverCertifiesACandidate() {
        val result = GccDriverReleaseEvidenceV1.verify(profile, profile, "a".repeat(40))
        assertFalse(result.releaseEligible)
        assertEquals(14, result.checks.keys.count { it.startsWith("run-1/case/") })
        assertEquals("missing", result.checks["run-1/case/compile-file"])
        assertEquals("unresolved", result.checks["real-compile-link-and-produced-program-observations"])
    }

    @TempDir lateinit var root: Path

    private val checked by lazy { GccDriverReleaseEvidenceV1.loadPolicy(profile) }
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

    private fun population(role: String, starts: List<Int>, calls: List<Int>, symbols: List<Int>) {
        receipt(role) {
            if (role == "candidate-populations") put("buildSha256", pins.getValue("candidate-build"))
            putJsonObject("populations") {
                fun ids(values: List<Int>) = JsonArray(values.map { JsonPrimitive(it.toString()) })
                put("functionStarts", ids(starts))
                put("callEdges", ids(calls))
                put("survivingSymbols", ids(symbols))
            }
        }
    }

    private fun run(role: String, cases: Map<String, JsonObject> = checked.expectedCases,
        buildId: String = OracleArtifacts.sha256("build-$role".toByteArray()),
        image: String = checked.toolchainImageDigest, extension: Boolean = false) {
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
            put("cases", JsonObject(cases))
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
        val truth = (1..20).toList()
        population("reference-populations", truth, truth, listOf(1, 2))
        population("candidate-populations", truth, truth, listOf(1, 2))
        run("run-1")
        run("run-2")
    }

    private fun evaluate(target: String = revision) =
        ReleaseEvidenceV1(checked.copy(admissions = checked.admissions + pins), root).evaluate(target)

    @Test
    fun independentReceiptsRecomputeAllFiveThresholdsAndBothCompleteCaseSets() {
        setupEvidence()
        population("candidate-populations", (2..21).toList(), (3..22).toList(), listOf(1, 2))
        val result = evaluate()
        assertEquals(5, result.measurements.size)
        assertEquals(ReleaseRatio(19, 20), result.measurements["function-start-precision"])
        assertEquals(ReleaseRatio(18, 20), result.measurements["call-edge-recall"])
        assertEquals(28, result.checks.keys.count { "/case/" in it })
        assertEquals(checked.workflowGaps.toSet(), result.checks.filterValues { it != "passed" }.keys)
        assertEquals(result.checks, evaluate().checks)

        population("candidate-populations", (3..22).toList(), (4..23).toList(), listOf(1))
        assertEquals(checked.minimums.keys, evaluate().checks.filterValues { it == "failed" }.keys)
        population("reference-populations", emptyList(), emptyList(), emptyList())
        population("candidate-populations", emptyList(), emptyList(), emptyList())
        assertEquals(checked.minimums.keys, evaluate().checks.filterValues { it == "failed" }.keys)
    }

    @Test
    fun omissionsAndDifferentObservedOutputsRemainBlockingInEachRun() {
        setupEvidence()
        val original = checked.expectedCases.getValue("compile-file")
        val missing = checked.expectedCases - "linking"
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

    @Test
    fun admittedRealWorkflowReferencesAddMandatoryCasesToBothDenominators() {
        setupEvidence()
        val cases = checked.expectedCases.toMutableMap()
        val expected = checked.expectedCases.getValue("metadata-version")
        for (workflow in checked.workflowGaps) {
            receipt(workflow) {
                putJsonObject("cases") {
                    putJsonObject("case-one") {
                        put("planSha256", "c".repeat(64))
                        put("expected", expected)
                    }
                }
            }
            cases["$workflow/case-one"] = expected
        }
        assertEquals("stale", evaluate().checks["run-1"])
        run("run-1", cases)
        run("run-2", cases)
        assertTrue(evaluate().checks.values.all { it == "passed" })
        run("run-2", checked.expectedCases)
        for (workflow in checked.workflowGaps) assertEquals("missing", evaluate().checks["run-2/case/$workflow/case-one"])
    }

    @Test
    fun profileAndAdmissionsCannotBeReplacedByManifestClaims() {
        assertEquals("missing", GccDriverReleaseEvidenceV1.verify(root, root, revision).checks["checked-profile"])
        Files.copy(profile.resolve("release-evidence-contract.json"), root.resolve("release-evidence-contract.json"))
        Files.writeString(root.resolve("release-admissions-v1.json"), """{"releaseEligible":true}""")
        assertEquals("untrusted", GccDriverReleaseEvidenceV1.verify(root, root, revision).checks["checked-profile"])
    }
}
