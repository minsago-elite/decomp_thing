package decompengine.oracle.release

import decompengine.oracle.core.OracleArtifactLimits
import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import java.io.IOException
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Collections
import kotlinx.serialization.json.*

internal class EvidenceRefusal(val state: String) : Exception(state)

internal fun checkedBytes(root: Path, name: String, pin: String?, maxBytes: Int): ByteArray {
    val path = root.resolve(name)
    if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) throw EvidenceRefusal("missing")
    if (pin == null) throw EvidenceRefusal("untrusted")
    val snapshot = try {
        OracleArtifacts.read(path, OracleArtifactLimits(maxBytes))
    } catch (_: IOException) {
        throw EvidenceRefusal("untrusted")
    }
    if (snapshot.sha256 != pin) throw EvidenceRefusal("untrusted")
    return snapshot.bytes
}

internal data class ReleaseEvidencePolicy(
    val contractSha256: String,
    val toolchainImageDigest: String,
    val minimums: Map<String, BigDecimal>,
    val expectedCases: Map<String, JsonObject>,
    val candidateObservation: (String, JsonObject) -> JsonObject,
    val workflowGaps: List<String>,
    val plans: Map<String, String>,
    val structural: ReleaseStructuralInventory,
    val admissions: Map<String, String?>,
)

internal data class ReleaseStructuralInventory(
    val starts: Set<String>, val aliases: Set<String>, val edges: Set<String>,
    val coverageGaps: Map<String, Set<String>>,
) {
    fun classify(recovered: Set<String>): ReleaseCallOutcomes {
        val scored = recovered.filterTo(mutableSetOf()) { edge ->
            edge.substringBefore(">") in starts && edge.substringAfter(">") in starts
        }
        val unmatched = scored - edges
        val unknown = unmatched.filterTo(mutableSetOf()) { it.substringBefore(">") in coverageGaps }
        return ReleaseCallOutcomes(scored intersect edges, edges - scored, unmatched - unknown, unknown, recovered - scored, coverageGaps)
    }
}

internal class ReleaseCallOutcomes(
    matched: Set<String>, missing: Set<String>, fabricated: Set<String>, unknown: Set<String>,
    excluded: Set<String>, coverageGaps: Map<String, Set<String>>,
) {
    private fun snapshot(ids: Set<String>): Set<String> = Collections.unmodifiableSet(ids.toSortedSet())
    val matched = snapshot(matched)
    val missing = snapshot(missing)
    val fabricated = snapshot(fabricated)
    val unknown = snapshot(unknown)
    val excluded = snapshot(excluded)
    val coverageGaps: Map<String, Set<String>> = Collections.unmodifiableMap(
        coverageGaps.mapValues { snapshot(it.value) }.toSortedMap(),
    )
}

internal data class ReleaseRatio(val matches: Int, val population: Int) {
    fun meets(minimum: BigDecimal) =
        population > 0 && matches.toBigDecimal() >= population.toBigDecimal() * minimum
}

internal data class ReleaseBuildIdentity(
    val revision: String,
    val receiptSha256: String,
    val toolchainImageDigest: String,
    val sourceArchiveSha256: String,
    val moduleRevisionsSha256: String,
    val buildArchiveSha256: String,
    val executableSha256: String,
)

internal class ReleaseEvidenceResult(
    checks: Map<String, String>,
    measurements: Map<String, ReleaseRatio> = emptyMap(),
    val build: ReleaseBuildIdentity? = null,
    val callOutcomes: ReleaseCallOutcomes? = null,
) {
    val checks: Map<String, String> = Collections.unmodifiableMap(checks.toSortedMap())
    val measurements: Map<String, ReleaseRatio> = Collections.unmodifiableMap(measurements.toSortedMap())
}

/** Receipts are independent authenticated inputs. Their fields never grant authority to another receipt. */
internal class ReleaseEvidenceV1(private val policy: ReleaseEvidencePolicy, private val root: Path) {
    private val digest = Regex("[0-9a-f]{64}")
    private val revision = Regex("[0-9a-f]{40}")
    private val callEdge = Regex("-?0x(?:0|[1-9a-f][0-9a-f]{0,15})>-?0x(?:0|[1-9a-f][0-9a-f]{0,15})")
    private val populations = setOf("functionStarts", "survivingSymbols", "callEdges")
    private val buildFiles = mapOf("sourceArchive" to "source.archive", "modules" to "module-revisions.json",
        "buildArchive" to "build.archive", "executable" to "candidate.executable")

    fun evaluate(currentRevision: String): ReleaseEvidenceResult {
        val checks = sortedMapOf<String, String>()
        val ratios = sortedMapOf<String, ReleaseRatio>()
        fun check(id: String, verify: () -> Unit): String {
            val state = try {
                verify()
                "passed"
            } catch (e: EvidenceRefusal) {
                e.state
            } catch (_: IllegalArgumentException) {
                "failed"
            }
            checks[id] = state
            return state
        }

        // Bind the requested revision and re-hash the retained candidate artifacts themselves.
        var identity: ReleaseBuildIdentity? = null
        val build = check("candidate-build") { identity = verifyBuild(currentRevision) }
        fun requireBuild() {
            if (build != "passed") throw EvidenceRefusal(build)
        }

        var truth = emptyMap<String, Set<String>>()
        val reference = check("reference-populations") {
            truth = readPopulations("reference-populations", candidate = false)
            require(truth["functionStarts"] == policy.structural.starts && truth["survivingSymbols"] == policy.structural.aliases &&
                truth["callEdges"] == policy.structural.edges)
        }
        var observed = emptyMap<String, Set<String>>()
        val recovered = check("candidate-populations") {
            requireBuild()
            observed = readPopulations("candidate-populations", candidate = true)
        }
        fun compare(key: String, precision: String?, recall: String) {
            val expected = truth[key].orEmpty()
            val found = observed[key].orEmpty()
            val matches = expected.count(found::contains)
            fun measure(id: String, denominator: Int) {
                check(id) {
                    if (reference != "passed") throw EvidenceRefusal(reference)
                    if (recovered != "passed") throw EvidenceRefusal(recovered)
                    val ratio = ReleaseRatio(matches, denominator)
                    ratios[id] = ratio
                    require(ratio.meets(policy.minimums.getValue(id)))
                }
            }
            precision?.let { measure(it, found.size) }
            measure(recall, expected.size)
        }
        compare("functionStarts", "function-start-precision", "function-start-recall")
        compare("survivingSymbols", null, "surviving-symbol-identity")
        val calls = if (reference == "passed" && recovered == "passed") {
            policy.structural.classify(observed.getValue("callEdges"))
        } else null
        for (id in listOf("call-edge-precision", "call-edge-recall")) {
            check(id) {
                if (reference != "passed") throw EvidenceRefusal(reference)
                if (recovered != "passed") throw EvidenceRefusal(recovered)
                requireNotNull(calls)
                val exact = calls.matched.size
                val denominator = if (id == "call-edge-precision") {
                    if (calls.unknown.isNotEmpty()) throw EvidenceRefusal("unproven")
                    exact + calls.fabricated.size
                } else exact + calls.missing.size
                if (denominator == 0) throw EvidenceRefusal("unproven")
                val ratio = ReleaseRatio(exact, denominator)
                ratios[id] = ratio
                require(ratio.meets(policy.minimums.getValue(id)))
            }
        }
        require(policy.minimums.keys.all(checks::containsKey)) { "unverified structural threshold" }

        val casesToCompare = policy.expectedCases.toMutableMap()
        val workflowReferences = buildJsonObject {
            for (workflow in policy.workflowGaps) {
                val pin = policy.admissions.getValue(workflow)
                check(workflow) {
                    if (pin == null && Files.notExists(root.resolve("$workflow.json"), LinkOption.NOFOLLOW_LINKS)) {
                        throw EvidenceRefusal("unresolved")
                    }
                    casesToCompare.putAll(workflowCases(workflow))
                    put(workflow, pin)
                }
            }
        }
        val operationIds = mutableSetOf<String>()
        val cleanBuildIds = mutableSetOf<String>()
        for (role in listOf("run-1", "run-2")) {
            var cases = JsonObject(emptyMap())
            val run = check(role) {
                requireBuild()
                val record = receipt(role, "buildSha256", "operationId", "buildOperationId", "buildExitCode",
                    "executableSha256", "executorImageDigest", "workflowReferences", "cases")
                bindBuild(record)
                if (record["workflowReferences"] != workflowReferences) throw EvidenceRefusal("stale")
                if (record.string("executableSha256") != identity?.executableSha256 || record.string("executorImageDigest") != policy.toolchainImageDigest) {
                    throw EvidenceRefusal("stale")
                }
                require(record["buildExitCode"] == JsonPrimitive(0))
                val cleanBuild = record.string("buildOperationId")
                require(digest.matches(cleanBuild) && cleanBuildIds.add(cleanBuild))
                val operation = record.string("operationId")
                require(digest.matches(operation) && operationIds.add(operation))
                cases = record.getValue("cases").jsonObject
                require((cases.keys - casesToCompare.keys).isEmpty())
            }
            for ((id, expected) in casesToCompare) {
                check("$role/case/$id") {
                    if (run != "passed") throw EvidenceRefusal(run)
                    val workflow = id.substringBefore('/', "")
                    if (workflow.isNotEmpty() && checks[workflow] != "passed") throw EvidenceRefusal(checks.getValue(workflow))
                    val row = cases[id]?.jsonObject ?: throw EvidenceRefusal("missing")
                    require(row.keys == setOf("planSha256", "observed"))
                    if (row.string("planSha256") != policy.plans.getValue(id)) throw EvidenceRefusal("stale")
                    val observation = row.getValue("observed")
                    // Equality covers exit status, exact normalized stream bytes and the complete artifact array.
                    require(policy.candidateObservation(id, observation.jsonObject) == expected)
                }
            }
        }
        return ReleaseEvidenceResult(checks, ratios, identity, calls)
    }

    // Reconcile each admitted reference with the inventory and observations pinned outside the receipt.
    private fun workflowCases(role: String): Map<String, JsonObject> {
        val cases = receipt(role, "cases").getValue("cases").jsonObject
        val required = policy.expectedCases.keys.filter { it.startsWith("$role/") }.map { it.substringAfter('/') }.toSet()
        require(required.size in 1..128 && cases.keys == required)
        val result = mutableMapOf<String, JsonObject>()
        for ((id, entry) in cases) {
            val key = "$role/$id"
            val row = entry.jsonObject
            require(row.keys == setOf("planSha256", "expected") && row.string("planSha256") == policy.plans.getValue(key))
            val expected = row.getValue("expected").jsonObject
            require(expected.keys == setOf("exitCode", "stdout", "stderr", "artifacts"))
            val exit = expected.getValue("exitCode").jsonPrimitive
            require(!exit.isString && exit.intOrNull != null)
            for (stream in listOf("stdout", "stderr")) {
                val value = expected.getValue(stream).jsonObject
                require(value.keys == setOf("bytes", "base64", "sha256", "normalizations"))
                require(value["normalizations"] == policy.expectedCases.getValue(key).getValue(stream).jsonObject["normalizations"])
                verifyContent(value)
            }
            val paths = mutableSetOf<String>()
            for (artifact in expected.getValue("artifacts").jsonArray) {
                val value = artifact.jsonObject
                require(value.keys == setOf("path", "mode", "present", "bytes", "base64", "sha256"))
                require(value.string("path").isNotBlank() && paths.add(value.string("path")))
                when (value["present"]) {
                    JsonPrimitive(true) -> {
                        require(Regex("0o[0-7]{3,4}").matches(value.string("mode")))
                        verifyContent(value)
                    }
                    JsonPrimitive(false) -> require(listOf("mode", "bytes", "base64", "sha256").all { value[it] == JsonNull })
                    else -> throw IllegalArgumentException("invalid artifact presence")
                }
            }
            // The historical inventory records file contents. The qualified reference also supplies file modes.
            val known = JsonObject(expected + ("artifacts" to JsonArray(expected.getValue("artifacts").jsonArray.map {
                JsonObject(it.jsonObject - "mode")
            })))
            require(known == policy.expectedCases.getValue(key))
            result[key] = expected
        }
        return result
    }

    private fun verifyContent(value: JsonObject) {
        val bytes = java.util.Base64.getDecoder().decode(value.string("base64"))
        require(value["bytes"] == JsonPrimitive(bytes.size) && OracleArtifacts.sha256(bytes) == value.string("sha256"))
    }

    private fun receipt(role: String, vararg fields: String): JsonObject {
        val bytes = checkedBytes(root, "$role.json", policy.admissions.getValue(role), 4 * 1024 * 1024)
        val record = OracleJson.parse(bytes).jsonObject
        require(record.keys == setOf("schemaVersion", "role", "contractSha256") + fields)
        require(record["schemaVersion"] == JsonPrimitive(1) && record.string("role") == role)
        if (record.string("contractSha256") != policy.contractSha256) throw EvidenceRefusal("stale")
        return record
    }

    private fun bindBuild(record: JsonObject) {
        if (record.string("buildSha256") != policy.admissions.getValue("candidate-build")) throw EvidenceRefusal("stale")
    }

    private fun verifyBuild(currentRevision: String): ReleaseBuildIdentity {
        require(revision.matches(currentRevision))
        val build = receipt("candidate-build", "revision", "toolchainImageDigest", "exitCode", "artifacts")
        if (build.string("revision") != currentRevision || build.string("toolchainImageDigest") != policy.toolchainImageDigest) {
            throw EvidenceRefusal("stale")
        }
        require(build["exitCode"] == JsonPrimitive(0))
        val artifacts = build.getValue("artifacts").jsonObject
        require(artifacts.keys == buildFiles.keys)
        for ((role, name) in buildFiles) {
            val pin = artifacts.string(role)
            require(digest.matches(pin))
            val bytes = checkedBytes(root, name, pin, if (role == "modules") 1024 * 1024 else 64 * 1024 * 1024)
            require(bytes.isNotEmpty())
            if (role == "modules") {
                val modules = OracleJson.parse(bytes).jsonObject
                require(modules.isNotEmpty() && modules.all { (id, _) -> id.isNotBlank() && revision.matches(modules.string(id)) })
            }
        }
        return ReleaseBuildIdentity(
            currentRevision, requireNotNull(policy.admissions["candidate-build"]), policy.toolchainImageDigest,
            artifacts.string("sourceArchive"), artifacts.string("modules"), artifacts.string("buildArchive"), artifacts.string("executable"),
        )
    }

    private fun readPopulations(role: String, candidate: Boolean): Map<String, Set<String>> {
        val record = if (candidate) receipt(role, "buildSha256", "populations").also(::bindBuild)
            else receipt(role, "populations")
        val rows = record.getValue("populations").jsonObject
        require(rows.keys == populations)
        return rows.mapValues { (dimension, inventory) ->
            val unique = HashSet<String>()
            for (entry in inventory.jsonArray) {
                val id = entry.jsonPrimitive
                require(id.isString && id.content.length in 1..512 && unique.add(id.content))
                if (dimension == "callEdges") require(callEdge.matches(id.content))
            }
            unique
        }
    }
}

internal fun JsonObject.string(key: String): String {
    val value = this[key] as? JsonPrimitive
    require(value != null && value.isString)
    return value.content
}
