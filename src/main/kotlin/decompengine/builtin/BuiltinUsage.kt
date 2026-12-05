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
