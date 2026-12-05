package decompengine.oracle.gcc

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.oracle.release.ReleaseStructuralInventory
import decompengine.oracle.release.string
import kotlinx.serialization.json.*

internal object GccDriverReleaseInventoryV1 {
    private val structuralLimits = StrictJsonLimits(
        maximumInputBytes = 16 * 1024 * 1024, maximumNodes = 1_000_000, maximumTotalStringBytes = 16 * 1024 * 1024,
    )

    fun structural(functionBytes: ByteArray, callBytes: ByteArray): ReleaseStructuralInventory {
        val starts = mutableSetOf<String>()
        val symbols = mutableSetOf<String>()
        val functions = OracleJson.parse(functionBytes, structuralLimits).jsonObject.getValue("functions").jsonArray
        for (function in functions.map { it.jsonObject }) {
            if (function.getValue("exclusion") != JsonNull) continue
            val rva = function.string("rva")
            require(starts.add(rva))
            for (alias in function.getValue("aliases").jsonArray.map { it.jsonObject }) {
                if (alias.getValue("availability").jsonObject.string("stripped") == "surviving") {
                    require(symbols.add("$rva:${alias.string("name")}"))
                }
            }
        }
        // Only the rich-twin oracle edges and caller coverage enter the policy. Discard the historical recovered score.
        val calls = OracleJson.parse(callBytes, structuralLimits).jsonObject
        val edges = calls.getValue("oracleEdges").jsonArray.map { row ->
            val caller = row.jsonObject.string("callerRva")
            val callee = row.jsonObject.string("calleeRva")
            require(caller in starts && callee in starts)
            "$caller>$callee"
        }
        val gaps = mutableMapOf<String, Set<String>>()
        val covered = mutableSetOf<String>()
        for (caller in calls.getValue("callerCoverage").jsonArray.map { it.jsonObject }) {
            val rva = caller.string("callerRva")
            require(covered.add(rva))
            val reasons = buildSet {
                if (!caller.getValue("completeEmittedCallCoverage").jsonPrimitive.boolean) add("complete-emitted-call-coverage-unproven")
                if (caller.getValue("unresolvedSiteKinds").jsonObject.isNotEmpty()) add("unresolved-unlocated-or-unassigned-call-targets")
            }
            require(caller.getValue("negativeEvidenceComplete") == JsonPrimitive(reasons.isEmpty()))
            if (reasons.isNotEmpty()) gaps[rva] = reasons
        }
        require(covered == starts && edges.size == edges.toSet().size)
        return ReleaseStructuralInventory(starts, symbols, edges.toSet(), gaps)
    }

    // The inventory digest binds the environment, inputs and invocation. The selector identifies exactly one operation.
    fun plan(inventorySha256: String, id: String, operation: String): String = OracleArtifacts.sha256(
        OracleJson.canonicalBytes(buildJsonObject {
            put("inventorySha256", inventorySha256)
            put("caseId", id)
            put("operation", operation)
        }),
    )

    fun addCases(workflow: String, pin: String, reference: JsonObject, plans: MutableMap<String, String>,
                 expected: MutableMap<String, JsonObject>) {
        for (row in reference.getValue("cases").jsonArray.map { it.jsonObject }) {
            val id = row.string("id")
            val observed = row.getValue("observed").jsonObject
            fun add(suffix: String, operation: String, observation: JsonObject) {
                val key = "$workflow/$id$suffix"
                require(plans.put(key, plan(pin, id, operation)) == null)
                expected[key] = buildJsonObject {
                    put("exitCode", observation.getValue("exitCode"))
                    for (stream in listOf("stdout", "stderr")) {
                        put(stream, buildJsonObject {
                            val content = observation.getValue(stream).jsonObject
                            for (field in listOf("bytes", "sha256", "base64")) put(field, content.getValue(field))
                            val rules = if (operation == "driver" && "plan" in observed) row.getValue("normalizations")
                                else JsonArray(emptyList())
                            put("normalizations", rules)
                        })
                    }
                    putJsonArray("artifacts") {
                        for (artifact in observation["artifacts"]?.jsonArray.orEmpty()) add(buildJsonObject {
                            for (field in listOf("path", "bytes", "sha256", "base64")) put(field, artifact.jsonObject.getValue(field))
                            put("present", true)
                        })
                    }
                }
            }
            add("", "driver", observed["execution"]?.jsonObject ?: observed)
            observed["programBehavior"]?.let { add("-produced-program", "produced-program", it.jsonObject) }
        }
    }
}
