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

    private fun read(name: String): JsonObject =
        OracleJson.parse(Files.readAllBytes(fixture.resolve("$name.json"))) as JsonObject
}
