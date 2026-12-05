package decompengine.builtin

import decompengine.builtin.provider.ModelToolDefinition
import kotlinx.serialization.json.*

/** The successful result schema is part of the registered tool's versioned contract. */
internal object BuiltinToolSchemas {
    private fun type(name: String) = buildJsonObject { put("type", name) }
    private val string = type("string")
    private val integer = type("integer")
    private val boolean = type("boolean")
    private fun nullable(name: String) = buildJsonObject {
        putJsonArray("type") { add(name); add("null") }
    }
    private fun array(items: JsonObject) = buildJsonObject {
        put("type", "array"); put("items", items)
    }
    private fun objectOf(vararg fields: Pair<String, JsonObject>) = buildJsonObject {
        put("type", "object"); put("additionalProperties", false)
        put("properties", JsonObject(fields.toMap()))
        putJsonArray("required") { fields.forEach { add(it.first) } }
    }

    private val results = mapOf(
        "read_text" to string,
        "write_text" to string,
        "search_text" to objectOf("truncated" to boolean,
            "matches" to array(objectOf("line" to integer, "text" to string))),
        "list_directory" to objectOf("path" to string,
            "entries" to array(objectOf("name" to string, "type" to string)),
            "totalEntries" to integer, "nextOffset" to nullable("integer")),
        "list_evidence" to objectOf("evidence" to array(objectOf(
            "id" to string, "mediaType" to string, "description" to nullable("string"),
            "sha256" to string, "utf8Bytes" to integer)),
            "totalEntries" to integer, "nextOffset" to nullable("integer")),
        "read_evidence" to objectOf("id" to string, "mediaType" to string,
            "description" to nullable("string"), "source" to string, "sha256" to string,
            "offset" to integer, "text" to string, "nextOffset" to nullable("integer")),
        "run_process" to objectOf("operation" to string, "purpose" to string, "passed" to boolean,
            "exitCode" to nullable("integer"), "signal" to nullable("string"),
            "truncated" to boolean, "output" to string),
    )

    fun registeredResult(name: String): JsonObject? = results[name]

    fun definition(name: String, description: String, parameters: JsonObject) =
        ModelToolDefinition(name, description, parameters, schemaVersion = 1, resultSchema = results.getValue(name))
}
