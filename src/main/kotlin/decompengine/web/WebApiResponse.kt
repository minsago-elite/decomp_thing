package decompengine.web

import com.sun.net.httpserver.HttpExchange
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.UUID

/** Shared versioned response contract for browser controllers. */
internal fun requireNoWebApiQuery(exchange: HttpExchange) {
    if (!exchange.requestURI.rawQuery.isNullOrEmpty()) {
        throw WebAccessDenied(400, "VALIDATION_FAILED", "This endpoint does not accept query parameters.")
    }
}

/**
 * Kinds whose payload is committed job content rather than server-produced text: source bytes and the
 * committed source tree's own names, whose contract requires exact, unique and ordered spellings.
 * Search context/query echoes and diff lines also carry byte/character positions in that content;
 * redacting their text independently would invalidate those commitments and client validation.
 */
private val committedContentKinds = setOf("sourceChunk", "revisionDirectory", "revisionSources", "revisionFile", "sourceCatalog",
    "sourceSearch", "sourceDiff", "sourceFileDiff")

/** The public projection of one response payload under [policy]. */
internal fun publicWebApiData(kind: String, data: JsonElement, policy: WebRedactionPolicy): JsonElement =
    if (kind in committedContentKinds) data else policy.json(data)

internal fun sendWebApiResponse(exchange: HttpExchange, status: Int, kind: String, data: JsonElement) {
    val requestId = UUID.randomUUID().toString()
    val public = publicWebApiData(kind, data, WebRedactionPolicy.of(exchange))
    val body = buildJsonObject {
        put("apiVersion", 1)
        put("kind", kind)
        put("requestId", requestId)
        put("data", public)
    }.compactJson().toByteArray(Charsets.UTF_8)
    check(body.size <= 1024 * 1024) { "The API response exceeds its byte ceiling" }
    webApiHeaders(exchange, requestId)
    exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
    exchange.responseHeaders.set("Content-Length", body.size.toString())
    try {
        if (exchange.requestMethod == "HEAD") exchange.sendResponseHeaders(status, -1)
        else {
            exchange.sendResponseHeaders(status, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
    } finally { exchange.close() }
}

internal fun webApiHeaders(exchange: HttpExchange, requestId: String) {
    exchange.responseHeaders.set("X-Request-ID", requestId)
    exchange.responseHeaders.set("Cache-Control", "no-store")
    exchange.applyWebSecurityHeaders()
}

/** HEAD has no JSON body; retain only the two trusted session-invalidating denial codes. */
internal fun headWebSessionErrorCode(method: String, status: Int, code: String): String? =
    code.takeIf { method == "HEAD" && status == 401 && it in setOf("SESSION_REQUIRED", "SESSION_EXPIRED") }

/**
 * Exactly [JsonElement.toString], written into one builder: the library's own form of each primitive and each
 * quoted key, with its separators, instead of a string per nesting level copied into its parent.
 */
internal fun JsonElement.compactJson(): String = StringBuilder().also { appendCompactJson(it) }.toString()

private fun JsonElement.appendCompactJson(output: StringBuilder) {
    when (this) {
        is JsonObject -> {
            output.append('{')
            var first = true
            for ((key, value) in this) {
                if (!first) output.append(',')
                first = false
                output.append(JsonPrimitive(key).toString()).append(':')
                value.appendCompactJson(output)
            }
            output.append('}')
        }
        is JsonArray -> {
            output.append('[')
            for ((index, value) in withIndex()) {
                if (index > 0) output.append(',')
                value.appendCompactJson(output)
            }
            output.append(']')
        }
        else -> output.append(toString())
    }
}
