package decompengine.oracle.fulltree

import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.OracleArtifacts
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class FullTreeBaselineRegressionCliTest {
    private val fixture = Path.of("oracle/fixtures/full-tree-baseline-regression").toAbsolutePath().normalize()

    @Test
    fun `production comparisons gate all fixture outcomes and clean scratch`() =
        inControlTemporaryDirectory { root ->
            val scratch = Files.createDirectory(root.resolve("scratch"))
            for ((name, expected) in mapOf(
                "pass" to true, "regression" to false, "disappeared" to false,
                "swapped" to false, "excluded" to false, "denominator" to false,
                "allowed" to true, "allowed-regression" to false,
            )) {
                val report = FullTreeBaselineRegressionCli.compare(read(name), fixture, scratch)
                assertEquals(expected, report.passed, "$name: $report")
                assertEquals(listOf("function", "data", "call"), report.comparisons.map { it.subsystem })
                assertTrue(report.comparisons.take(2).all { it.status == BaselineGateStatus.PASSED }, "$name: $report")
                assertEquals(emptyList(), Files.list(scratch).use { it.toList() })
            }
        }

    @Test
    fun `invalid or missing inputs fail closed independently for every subsystem`() =
        inControlTemporaryDirectory { root ->
            val scratch = Files.createDirectory(root.resolve("scratch"))
            val document = read("pass")
            for (subsystem in listOf("function", "data", "call")) {
                for ((field, value) in mapOf("artifactSha256" to "0".repeat(64), "path" to "missing.json")) {
                    val pair = document.controlObject(subsystem)
                    val current = JsonObject(pair.controlObject("current") + (field to JsonPrimitive(value)))
                    val changed = JsonObject(document + (subsystem to JsonObject(pair + ("current" to current))))
                    val report = FullTreeBaselineRegressionCli.compare(changed, fixture, scratch)
                    assertFalse(report.passed)
                    assertEquals(listOf(subsystem), report.comparisons.filter { it.status == BaselineGateStatus.FAILED }.map { it.subsystem })
                    assertEquals(emptyList(), Files.list(scratch).use { it.toList() })
                }
            }
        }

    @Test
    fun `data mismatch substitutions and excluded population drift fail with unchanged score`() =
        inControlTemporaryDirectory { root ->
            val scratch = Files.createDirectory(root.resolve("scratch"))
            val document = read("pass")
            val pair = document.controlObject("data")
            val accepted = pair.controlObject("accepted")
            val report = OracleJson.parse(Files.readAllBytes(fixture.resolve(accepted.controlString("path")))) as JsonObject
            val mismatches = report.controlArray("mismatches").controlObjects("fixture mismatches")
            val original = mismatches.first()
            val replacementTruthId = "global-fixture-replacement"
            val id = "missing-global-" + OracleArtifacts.sha256(OracleJson.canonicalBytes(JsonObject(mapOf(
                "dimension" to original.getValue("dimension"),
                "kind" to original.getValue("kind"),
                "truthId" to JsonPrimitive(replacementTruthId),
            )))).take(32)
            val replacement = JsonObject(original + mapOf("id" to JsonPrimitive(id), "truthId" to JsonPrimitive(replacementTruthId)))
            val swapped = JsonObject(report + ("mismatches" to JsonArray(
                (mismatches.drop(1) + replacement).sortedBy { it.controlString("id") },
            )))
            val shardList = report.controlArray("shards").controlObjects("fixture shards")
            val firstShard = shardList.first()
            fun incrementExcluded(container: JsonObject): JsonObject {
                val globals = container.controlObject("globals")
                return JsonObject(container + ("globals" to JsonObject(globals +
                    ("excluded" to JsonPrimitive(globals.controlLong("excluded") + 1L)))))
            }
            val excluded = JsonObject(report + mapOf(
                "aggregate" to incrementExcluded(report.controlObject("aggregate")),
                "shards" to JsonArray(listOf(incrementExcluded(firstShard)) + shardList.drop(1)),
            ))

            for ((candidate, expected) in listOf(swapped to "mismatch identity", excluded to "excluded population drifted")) {
                val unsigned = JsonObject(candidate - "reportSha256")
                val rebound = JsonObject(unsigned + ("reportSha256" to JsonPrimitive(
                    OracleArtifacts.sha256(OracleJson.canonicalBytes(unsigned)),
                )))
                val bytes = OracleJson.canonicalBytes(rebound)
                val path = Files.write(root.resolve("candidate.json"), bytes)
                val current = JsonObject(mapOf("path" to JsonPrimitive(path.toString()),
                    "artifactSha256" to JsonPrimitive(OracleArtifacts.sha256(bytes))))
                val changed = JsonObject(document + ("data" to JsonObject(pair + ("current" to current))))
                val result = FullTreeBaselineRegressionCli.compare(changed, fixture, scratch)
                assertFalse(result.passed)
                val data = result.comparisons.single { it.subsystem == "data" }
                assertEquals(BaselineGateStatus.FAILED, data.status)
                assertTrue(expected in data.detail, "$expected: $data")
                if (candidate == swapped) {
                    val allowance = JsonObject(mapOf(
                        id to JsonObject(mapOf("reason" to JsonPrimitive("fixture replacement"),
                            "reviewReference" to JsonPrimitive("#831 test"))),
                    ))
                    val explained = JsonObject(changed + ("data" to JsonObject(
                        changed.controlObject("data") + ("allowances" to allowance),
                    )))
                    assertTrue(FullTreeBaselineRegressionCli.compare(explained, fixture, scratch).passed)
                }
            }
        }

    @Test
    fun `allowed new mismatch cannot downgrade a partial global to missing`() =
        inControlTemporaryDirectory { root ->
            val scratch = Files.createDirectory(root.resolve("scratch"))
            val manifest = read("pass")
            val accepted = acceptedReport(manifest, "data")
            val mismatches = accepted.controlArray("mismatches").controlObjects("fixture mismatches")
            val partial = mismatches.single {
                it.controlString("dimension") == "globals" && it.controlString("kind") == "partial"
            }
            val identity = JsonObject(mapOf(
                "dimension" to partial.getValue("dimension"),
                "kind" to JsonPrimitive("missing"),
                "truthId" to partial.getValue("truthId"),
            ))
            val id = "missing-global-" + OracleArtifacts.sha256(OracleJson.canonicalBytes(identity)).take(32)
            val missing = JsonObject(partial + mapOf(
                "id" to JsonPrimitive(id), "kind" to JsonPrimitive("missing"),
                "reasonCode" to JsonPrimitive("dwarf-address-without-elf-object"),
            ))
            fun downgrade(container: JsonObject): JsonObject {
                val metric = container.controlObject("globals")
                return JsonObject(container + ("globals" to JsonObject(metric + mapOf(
                    "partial" to JsonPrimitive(metric.controlLong("partial") - 1),
                    "missing" to JsonPrimitive(metric.controlLong("missing") + 1),
                ))))
            }
            val candidate = JsonObject(accepted + mapOf(
                "aggregate" to downgrade(accepted.controlObject("aggregate")),
                "shards" to JsonArray(accepted.controlArray("shards").controlObjects("shards").map {
                    if (it.controlString("id") == partial.controlString("shardId")) downgrade(it) else it
                }),
                "mismatches" to JsonArray((mismatches.filter { it != partial } + missing).sortedBy { it.controlString("id") }),
            ))
            val changed = bindCandidate(manifest, "data", candidate, root.resolve("candidate.json"))
            val allowance = JsonObject(mapOf(id to JsonObject(mapOf(
                "reason" to JsonPrimitive("reviewed fixture substitution"),
                "reviewReference" to JsonPrimitive("#831 Astra reproduction"),
            ))))
            val explained = JsonObject(changed + ("data" to JsonObject(
                changed.controlObject("data") + ("allowances" to allowance),
            )))
            val result = FullTreeBaselineRegressionCli.compare(explained, fixture, scratch)
            assertFalse(result.passed)
            val data = result.comparisons.single { it.subsystem == "data" }
            assertEquals(BaselineGateStatus.FAILED, data.status)
            assertTrue("globals baseline regressed" in data.detail, data.toString())
        }

    @Test
    fun `truth index drift fails for all three subsystems even with recomputed hashes`() =
        inControlTemporaryDirectory { root ->
            val scratch = Files.createDirectory(root.resolve("scratch"))
            val manifest = read("pass")
            for (subsystem in listOf("function", "data", "call")) {
                val field = if (subsystem == "data") "dataTruthIndexSha256" else "truthIndexSha256"
                val changedTruth = "9".repeat(64)
                val candidate = JsonObject(acceptedReport(manifest, subsystem) + (field to JsonPrimitive(changedTruth)))
                val changed = bindCandidate(manifest, subsystem, candidate, root.resolve("$subsystem.json"))
                val result = FullTreeBaselineRegressionCli.compare(changed, fixture, scratch)
                assertFalse(result.passed, "$subsystem: $result")
                assertEquals(listOf(subsystem), result.comparisons.filter { it.status == BaselineGateStatus.FAILED }.map { it.subsystem })
                if (subsystem != "data") {
                    // Even changing the external current truth binding cannot make it match the accepted population.
                    val pair = changed.controlObject(subsystem)
                    val current = JsonObject(pair.controlObject("current") + ("truthIndexSha256" to JsonPrimitive(changedTruth)))
                    val rebound = JsonObject(changed + (subsystem to JsonObject(pair + ("current" to current))))
                    val reboundResult = FullTreeBaselineRegressionCli.compare(rebound, fixture, scratch)
                    assertFalse(reboundResult.passed)
                    assertTrue("truth population differs" in reboundResult.comparisons.single { it.subsystem == subsystem }.detail)
                } else {
                    assertTrue("truth population differs" in result.comparisons.single { it.subsystem == subsystem }.detail)
                }
            }
            assertEquals(emptyList(), Files.list(scratch).use { it.toList() })
        }

    private fun acceptedReport(manifest: JsonObject, subsystem: String): JsonObject =
        OracleJson.parse(Files.readAllBytes(fixture.resolve(manifest.controlObject(subsystem)
            .controlObject("accepted").controlString("path")))) as JsonObject

    private fun bindCandidate(manifest: JsonObject, subsystem: String, candidate: JsonObject, path: Path): JsonObject {
        val unsigned = JsonObject(candidate - "reportSha256")
        val rebound = JsonObject(unsigned + ("reportSha256" to JsonPrimitive(
            OracleArtifacts.sha256(OracleJson.canonicalBytes(unsigned)),
        )))
        val bytes = OracleJson.canonicalBytes(rebound)
        Files.write(path, bytes)
        val pair = manifest.controlObject(subsystem)
        val current = JsonObject(pair.controlObject("current") + mapOf(
            "path" to JsonPrimitive(path.toString()), "artifactSha256" to JsonPrimitive(OracleArtifacts.sha256(bytes)),
        ))
        return JsonObject(manifest + (subsystem to JsonObject(pair + ("current" to current))))
    }

    private fun read(name: String): JsonObject =
        OracleJson.parse(Files.readAllBytes(fixture.resolve("$name.json"))) as JsonObject
}
