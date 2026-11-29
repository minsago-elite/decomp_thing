package decompengine.oracle.gcc

import decompengine.oracle.core.OracleJson
import decompengine.oracle.release.*
import java.nio.file.Path
import kotlinx.serialization.json.*

/** The only release entry point accepts artifact locations and the revision under consideration. */
internal class GccDriverReleaseEvidenceV1 private constructor(evaluation: ReleaseEvidenceResult) {
    val checks = evaluation.checks
    val build = evaluation.build
    val measurements = evaluation.measurements
    val releaseEligible = checks.isNotEmpty() && checks.values.all { it == "passed" }

    companion object {
        private const val CONTRACT = "e51231b2167fcfc536b4b403035676b7c14b87896bb5cfce86bfa21e6bea9fea"
        private const val ADMISSIONS = "3919edd72126e8fbecfc8cb93801f50237fe2f66ac71dfa2b1e6f3c4936b918f"

        fun verify(profile: Path, evidence: Path, candidateRevision: String): GccDriverReleaseEvidenceV1 {
            val evaluation = try {
                ReleaseEvidenceV1(loadPolicy(profile), evidence).evaluate(candidateRevision)
            } catch (e: EvidenceRefusal) {
                ReleaseEvidenceResult(mapOf("checked-profile" to e.state))
            } catch (_: IllegalArgumentException) {
                ReleaseEvidenceResult(mapOf("checked-profile" to "failed"))
            }
            return GccDriverReleaseEvidenceV1(evaluation)
        }

        internal fun loadPolicy(profile: Path): ReleaseEvidencePolicy {
            fun read(name: String, pin: String, bound: Int = 128 * 1024) = checkedBytes(profile, name, pin, bound)
            val contract = OracleJson.parse(read("release-evidence-contract.json", CONTRACT)).jsonObject
            val index = OracleJson.parse(read("release-admissions-v1.json", ADMISSIONS)).jsonObject
            require(index.keys == setOf("schemaVersion", "contractSha256", "admissions"))
            require(index["schemaVersion"] == JsonPrimitive(1) && index.string("contractSha256") == CONTRACT)
            val admissions = index.getValue("admissions").jsonObject

            val provenance = contract.getValue("provenance").jsonObject
            val oracle = provenance.getValue("oracle").jsonObject
            fun checkedRecord(record: JsonObject, limit: Int = 128 * 1024) =
                read(record.string("path"), record.string("sha256"), limit)
            for (name in listOf("sourceLock", "buildRecord", "artifactManifest")) checkedRecord(oracle.getValue(name).jsonObject)
            val executable = oracle.getValue("artifactManifest").jsonObject.string("strippedArtifactSha256")
            read("artifacts/gcc-driver.stripped", executable, 4 * 1024 * 1024)
            val inputs = provenance.getValue("checkedInputs").jsonArray.map { it.jsonObject }.associateBy { it.string("path") }
            checkedRecord(inputs.getValue("function-recovery-oracle.json"), 16 * 1024 * 1024)
            fun cases(name: String) = OracleJson.parse(checkedRecord(inputs.getValue(name))).jsonObject
                .getValue("cases").jsonArray.map { it.jsonObject }
            val expected = cases("behavior-corpus.json").associate { it.string("id") to it.getValue("expected").jsonObject }
            val reference = cases("behavior-corpus-evidence.json")
            val behavior = contract.getValue("behavior").jsonObject
            val workflows = behavior.getValue("mandatoryWorkflowGaps").jsonArray.map { it.jsonPrimitive.content }
            require(admissions.keys == setOf("reference-populations", "candidate-populations", "candidate-build", "run-1", "run-2") + workflows)
            val required = behavior.getValue("caseIds").jsonArray.map { it.jsonPrimitive.content }
            require(expected.keys == required.toSet() && reference.map { it.string("id") }.sorted() == required.sorted())
            for (row in reference) {
                require(row.string("status") == "passed" && JsonObject(row - "id" - "status") == expected.getValue(row.string("id")))
            }

            return ReleaseEvidencePolicy(
                contractSha256 = CONTRACT,
                toolchainImageDigest = oracle.getValue("buildRecord").jsonObject.string("toolchainImageDigest"),
                minimums = contract.getValue("structuralThresholds").jsonArray.map { it.jsonObject }.associate {
                    it.string("id") to it.getValue("minimum").jsonPrimitive.content.toBigDecimal()
                },
                expectedCases = expected,
                workflowGaps = workflows,
                admissions = admissions.mapValues { (key, value) -> if (value == JsonNull) null else admissions.string(key) },
            )
        }
    }
}
