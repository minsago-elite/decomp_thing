package decompengine.oracle.structural

import decompengine.oracle.core.OracleJson
import decompengine.oracle.structural.SameLinkSourceFixture.A
import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.B
import decompengine.oracle.structural.SameLinkSourceFixture.BASE
import decompengine.oracle.structural.SameLinkSourceFixture.C
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.fn
import decompengine.oracle.structural.SameLinkSourceFixture.obj
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlin.test.*
import kotlinx.serialization.json.*

internal object SameLinkSourceJoin {
    private val fixture = SameLinkSourceFixture

    data class Material(val source: SameLinkSourceBinding, val recovery: SameLinkSourceFixture.Recovery)
    data class Projection(val report: JsonObject, val input: ByteArray, val observation: ByteArray, val fragment: ByteArray,
                          val reportBytes: ByteArray)
    data class Expected(val case: String, val document: JsonObject) {
        val source = document.text("sourceSealSha256")
        val recovery = document.text("recoverySealSha256")
        val stripped = document.text("expectedInputSha256")
        val model = document.text("expectedModelSha256")
        val oracle = document.text("expectedOracleSha256")
        val status = document.text("status")
    }

    private val caseDocuments by lazy {
        val path = "/oracle/structural/same-link-source/cases.json"
        val bytes = checkNotNull(SameLinkSourceJoin::class.java.getResourceAsStream(path)).use { it.readAllBytes() }
        val data = row(bytes)
        require(compact(data).contentEquals(bytes))
        data
    }

    fun expected(case: String): Expected {
        val data = caseDocuments.getValue(case).jsonObject
        require(data.text("provider") == "call-pair-same-link-fixture-expectations-v1" &&
            data["schemaVersion"] == JsonPrimitive(1) &&
            data["subject"] == JsonArray(listOf(str("fixture"), str(case))))
        return Expected(case, data)
    }

    private fun recovery(case: String): SameLinkSourceFixture.Recovery {
        val data = sameLinkResource("recovery/cases.json").getValue(case).jsonObject
        val stripped = sameLinkBlob(sameLinkResource("recovery/stripped.json"), data.text("inputSha256"))
        val sites = data.getValue("sites").jsonArray.map { item ->
            val (instruction, target) = item.jsonArray
            instruction.jsonPrimitive.int to target.jsonPrimitive.int
        }
        val owner = data.getValue("owner").jsonPrimitive.intOrNull
        return fixture.recovery(stripped, fixture.modelBytes(stripped), sites, owner)
    }

    // Mutations deliberately prepare a payload before presenting it to the gated readers.
    fun material(case: String) = Material(SameLinkSourceBinding.author(case), recovery(case))

    fun events(expected: Expected) =
        SameLinkSourceAccess.expectations(expected.case, expected.source, expected.stripped, expected.recovery)

    fun run(case: String, expected: Expected, history: List<SameLinkSourceFixture.Event> = events(expected),
            beforeSource: (SameLinkSourceAccess) -> Unit = {}): Projection =
        execute(expected, history, expected.source, expected.recovery, { SameLinkSourceBinding.author(case) },
            { recovery(case) }, beforeSource) { it }.also { verifyOutputs(expected, it) }

    fun run(material: Material, expected: Expected, history: List<SameLinkSourceFixture.Event> = events(expected),
            suppliedSourceSeal: String? = expected.source, suppliedRecoverySeal: String? = expected.recovery,
            observation: (ByteArray) -> ByteArray = { it }): Projection =
        execute(expected, history, suppliedSourceSeal, suppliedRecoverySeal, { material.source },
            { material.recovery }, {}, observation).also { verifyOutputs(expected, it) }

    private fun execute(expected: Expected, history: List<SameLinkSourceFixture.Event>, suppliedSourceSeal: String?,
                suppliedRecoverySeal: String?, openSource: () -> SameLinkSourceBinding,
                openRecovery: () -> SameLinkSourceFixture.Recovery, beforeSource: (SameLinkSourceAccess) -> Unit,
                observation: (ByteArray) -> ByteArray): Projection {
        require(suppliedSourceSeal != null && suppliedRecoverySeal != null) { "missing-input" }
        require(suppliedSourceSeal == expected.source && suppliedRecoverySeal == expected.recovery) { "identity-mismatch" }
        val case = expected.case
        val access = SameLinkSourceAccess(events(expected), history)
        beforeSource(access)
        val source = access.access("source-author", "open", "source", case, listOf(expected.source),
            "source-material-audit", openSource)
        access.access("source-author", "seal", "source", case, listOf(source.commitment), "source-seal-audit") {
            require(source.case == case) { "selected-binding-mismatch" }
            source.verify(suppliedSourceSeal)
        }
        val native = access.access("recovery-author", "open", "stripped", case, listOf(expected.stripped),
            "stripped-material-audit", openRecovery)
        val strippedHash = sha(native.stripped)
        require(strippedHash == expected.stripped && expected.model == sha(native.model)) { "selected-binding-mismatch" }
        val recoverySeal = sha(compact(native.document(arr(str("fixture"), str(case)))))
        val frozen = access.access("recovery-author", "seal", "recovery", case, listOf(recoverySeal),
            "native-freeze-audit") { native.freeze() }
        val combined = listOf(source.commitment, recoverySeal)
        access.access("fixture-authorizer", "authorize", "combined", case, combined, "fixture-authorization-audit") {
            require(frozen.productionVerified == false) { "selected-binding-mismatch" }
        }
        access.access("fixture-joiner", "open", "combined", case, combined, "first-combined-open-audit") {
            require(source.stripped.contentEquals(native.stripped) && expected.oracle == sha(source.oracle)) {
                "selected-binding-mismatch"
            }
        }
        access.verifyCompleted()
        require(source.census("dwarf").text("status") == "complete" &&
            source.census("machine").text("status") == "complete") { "dependency-unavailable" }
        val edges = source.document.rows("associations")
        val incident = edges.flatMap { listOf(it.text("dwarf"), it.text("machine")) }.toSet()
        require(edges.none { it.text("status") == "conflict" } &&
            source.document.rows("groups").none { group ->
                str("coordinate-conflict") in group.getValue("reasons").jsonArray &&
                    group.getValue("members").jsonArray.any { it.jsonArray[1].jsonPrimitive.content !in incident }
            }) { "coordinate-conflict" }
        require(expected.status == "replay" && expected.document.getValue("reasons").jsonArray.isEmpty())
        return fixture.withOracle(source.oracle) { oracle ->
            require(oracle.scope == "fixture" && oracle.artifactManifestSha256 == null &&
                oracle.snapshot.sha256 == expected.oracle)
            SameLinkSourceProjection.verifyFunctionEvidence(source, oracle)
            for ((twin, bytes) in listOf("rich" to source.rich, "stripped" to native.stripped)) {
                val artifact = oracle.artifacts.getValue(twin)
                require(sha(bytes) == artifact.inputSha256 && fixture.ranges == artifact.executableRvaRanges &&
                    BASE == artifact.elfImageBase)
            }
            require(decompengine.project.NativeCallAddressV1(1, "0".repeat(16)) == native.bindings.imageBase)
            val observed = StructuralBoundaryReplayV1.observeSelected(oracle, "stripped", native.model, BASE)
            val verified = StructuralBoundaryReplayV1.verifySelected(oracle, "stripped", native.model, BASE,
                observation(observed.canonicalBytes))
            require(expected.document["expectedObservation"] ==
                sameLinkFileBinding("replay/observation.json", verified.canonicalBytes)) { "replay-output-mismatch" }
            val observationDocument = row(verified.canonicalBytes)
            require(listOf("complete", "scored", "releaseEligible").all {
                observationDocument[it] == JsonPrimitive(false)
            } && "productionVerified" !in observationDocument)
            val boundary = StructuralSelectedBoundaryProjectionV1.fromObservation(verified.canonicalBytes)
            require(!boundary.productionVerified && boundary.inputSha256 == expected.stripped &&
                boundary.programModelSha256 == expected.model && boundary.programModelBytes == native.model.size.toLong() &&
                boundary.functionOracleSha256 == expected.oracle && boundary.executableRvaRanges == fixture.ranges &&
                boundary.twin == "stripped" && boundary.selectedModelImageBase == BASE &&
                boundary.boundaryObservationSha256 == sha(verified.canonicalBytes))
            require(setOf(fn(A), fn(B), fn(C)) == boundary.recoveredFunctions.keys + boundary.ignoredRecoveredIds)
            require(oracle.document.rows("functions").map { it.text("id") }.toSet() ==
                boundary.oracleFunctions.keys + boundary.excludedOracleIds)
            val raw = row(frozen.rawObservationBytes).rows("records")
            val sequence = List(3) { "function" } + List(raw.size - 6) { "site" } + List(3) { "function-summary" }
            require(raw.map { it.text("recordKind") } == sequence)
            val fragmentBytes = frozen.project(boundary)
            val fragment = row(fragmentBytes)
            val binding = obj("inputSha256" to str(expected.stripped), "programModelSha256" to str(expected.model),
                "boundaryObservationSha256" to str(sha(verified.canonicalBytes)), "externalNamespaceSha256" to JsonNull)
            require(binding == fragment["binding"])
            val limits = StructuralCallPopulationLimitsV1()
            val input = OracleJson.canonicalBytes(SameLinkSourceProjection.compose(source, oracle, boundary, fragment),
                limits.json())
            val report = StructuralCallPopulationV1.derive(input, boundary, limits)
            StructuralCallPopulationV1.validateReport(input, boundary, report, limits)
            val result = row(report)
            for (flag in listOf("productionVerified", "scored", "complete", "releaseEligible",
                "negativeCoverageAuthenticated", "otherTwinAvailable")) require(result[flag] == JsonPrimitive(false))
            require(result.text("authority") == "untrusted-population-projection")
            Projection(result, input, verified.canonicalBytes, fragmentBytes, report)
        }
    }

    private fun verifyOutputs(expected: Expected, projection: Projection) {
        val outputs = listOf(
            Triple("expectedObservation", "replay/observation.json", projection.observation),
            Triple("expectedFragment", "replay/fragment.json", projection.fragment),
            Triple("expectedLedgerInput", "replay/ledger-input.json", projection.input),
            Triple("expectedLedgerReport", "replay/ledger-report.json", projection.reportBytes),
        )
        for ((field, path, bytes) in outputs) {
            require(expected.document[field] == sameLinkFileBinding(path, bytes)) { "replay-output-mismatch" }
        }
    }

    fun externalStop(material: Material, expected: Expected, reason: String): ByteArray {
        val available = material.source.files + mapOf(
            "source/binding.json" to material.source.bytes,
            "recovery/native-manifest.json" to material.recovery.manifest,
            "recovery/native-calls.json" to material.recovery.observations,
            "recovery/model.json" to material.recovery.model,
        )
        return compact(obj("schemaVersion" to JsonPrimitive(1), "provider" to str("call-pair-same-link-fixture-stop-v1"),
            "subject" to expected.document.getValue("subject"),
            "evidence" to JsonArray(available.toSortedMap().map { (path, data) -> sameLinkFileBinding(path, data) }),
            "reasons" to JsonArray(listOf(str(reason)))))
    }

    fun assertCounts(value: Projection, exact: Int, oracle: Int, recovered: Int, raw: Int, unresolved: Int) {
        val metrics = value.report.getValue("metrics").jsonObject
        assertEquals(JsonPrimitive(exact), metrics["exact"])
        assertEquals(JsonPrimitive(oracle), metrics["oracleDenominator"])
        assertEquals(JsonPrimitive(recovered), metrics["recoveredDenominator"])
        assertEquals(JsonPrimitive(raw), value.report["rawObservationCount"])
        assertEquals(JsonPrimitive(raw), value.report["rawObservationDispositionCount"])
        assertEquals(JsonPrimitive(unresolved), value.report["unresolvedRecoveredCount"])
    }
}

class SameLinkSourceJoinTest {
    @Test
    fun `Adjacent calls reach the unchanged reader chain from frozen native source`() {
        val case = "adjacent"
        val expected = SameLinkSourceJoin.expected(case)
        val first = SameLinkSourceJoin.run(case, expected)
        val second = SameLinkSourceJoin.run(case, expected)
        SameLinkSourceJoin.assertCounts(first, 2, 2, 2, 6, 0)
        assertContentEquals(first.observation, second.observation)
        assertContentEquals(first.fragment, second.fragment)
        assertContentEquals(first.input, second.input)
        assertContentEquals(first.reportBytes, second.reportBytes)
        val sites = row(first.input).rows("oracleSites")
        val source = SameLinkSourceJoin.material(case).source
        val gaps = row(first.input).rows("coverageGaps")
        val machineSource = source.document.getValue("machine").jsonObject.text("id")
        assertEquals(source.census("machine").rows("gaps").map { it.text("id") }.sorted(), gaps.map { it.text("id") })
        assertEquals(2, gaps.size)
        assertTrue(gaps.all { it.text("sourceId") == machineSource && it.text("reason") == "unclaimed-range" &&
            it["callerId"] == JsonNull })
        assertEquals(setOf("oa"), sites.map { it.text("callerId") }.toSet())
        assertEquals(setOf("ob", "oc"), sites.map { it.getValue("targets").jsonArray.single().jsonObject.text("id") }.toSet())
    }
}
