package decompengine.builtin

import decompengine.builtin.provider.ModelUsage
import kotlinx.serialization.json.*

internal val BUILTIN_USAGE_SUBTOTAL_KEYS = setOf(
    "reportedInputTokens", "reportedOutputTokens", "estimatedInputTokens", "estimatedOutputTokens",
)

internal fun JsonObjectBuilder.putModelUsage(usage: ModelUsage) {
    put("inputTokens", usage.inputTokens); put("outputTokens", usage.outputTokens); put("estimated", usage.estimated)
    put("reportedInputTokens", usage.reportedInputTokens); put("reportedOutputTokens", usage.reportedOutputTokens)
    put("estimatedInputTokens", usage.estimatedInputTokens); put("estimatedOutputTokens", usage.estimatedOutputTokens)
}

/** Decode without inferring provenance from a mixed aggregate or accepting contradictory totals. */
internal fun readModelUsage(value: JsonObject): ModelUsage {
    fun number(key: String) = value.getValue(key).jsonPrimitive.long
    return ModelUsage(number("inputTokens"), number("outputTokens"), value.getValue("estimated").jsonPrimitive.boolean,
        number("estimatedInputTokens"), number("estimatedOutputTokens")).also {
        check(it.reportedInputTokens == number("reportedInputTokens"))
        check(it.reportedOutputTokens == number("reportedOutputTokens"))
    }
}

/** Schema 3 recorded whole-turn usage; only individual responses can identify its provenance. */
internal fun readLegacyResponseUsage(value: JsonObject): ModelUsage {
    check(value.keys.intersect(BUILTIN_USAGE_SUBTOTAL_KEYS).isEmpty())
    return ModelUsage(value.getValue("inputTokens").jsonPrimitive.long,
        value.getValue("outputTokens").jsonPrimitive.long, value.getValue("estimated").jsonPrimitive.boolean)
}

internal fun checkLegacyAggregate(value: JsonObject, rebuilt: ModelUsage) {
    check(value.keys.intersect(BUILTIN_USAGE_SUBTOTAL_KEYS).isEmpty())
    check(value.getValue("inputTokens").jsonPrimitive.long == rebuilt.inputTokens &&
        value.getValue("outputTokens").jsonPrimitive.long == rebuilt.outputTokens &&
        value.getValue("estimated").jsonPrimitive.boolean == rebuilt.estimated)
}

internal class BuiltinCheckpointUsageMismatch : RuntimeException("Checkpoint usage does not match its committed responses")

internal fun rebuildLegacyCheckpointUsage(records: List<JsonObject>, aggregate: JsonObject): ModelUsage {
    try {
        var rebuilt = ModelUsage.ZERO
        for (record in records) {
            val payload = record.getValue("payload").jsonObject
            when (record.getValue("kind").jsonPrimitive.content) {
                "MODEL_RESPONSE" -> rebuilt += readLegacyResponseUsage(payload.getValue("usage").jsonObject)
                "MODEL_FAILURE" -> error("Legacy checkpoint contains unexpected failure accounting")
                "CHECKPOINT" -> {
                    val state = payload.getValue("resumeState").jsonObject
                    check(state["version"] == JsonPrimitive(3))
                    checkLegacyAggregate(state.getValue("usage").jsonObject, rebuilt)
                }
            }
        }
        checkLegacyAggregate(aggregate, rebuilt)
        return rebuilt
    } catch (_: Exception) {
        throw BuiltinCheckpointUsageMismatch()
    }
}
