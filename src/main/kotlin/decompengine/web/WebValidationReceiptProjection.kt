package decompengine.web

import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.JsonToken
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import decompengine.repair.MAXIMUM_REPAIR_VALIDATION_ARTIFACT_BYTES
import decompengine.repair.StableFileChangedException
import decompengine.repair.StableFileDigest
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.IOException
import java.io.InputStreamReader

/** Public summary of a schema-2 generated-C receipt. No input, output, command or host strings are copied. */
internal object WebValidationReceiptProjection {
    // The producer and RepairValidationObservedArtifact both enforce this bound before recording a commitment.
    const val MAXIMUM_BYTES = MAXIMUM_REPAIR_VALIDATION_ARTIFACT_BYTES
    private val outcomes = setOf("compile-failed", "compile-valid", "behavior-checked",
        "cancelled", "resource-exhausted", "validation-failed", "cleanup-unverified")
    private val factory = JsonFactory.builder()
        .disable(JsonFactory.Feature.CANONICALIZE_FIELD_NAMES)
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .streamReadConstraints(StreamReadConstraints.builder().maxDocumentLength(MAXIMUM_BYTES)
            .maxNestingDepth(21).maxTokenCount(250_000L).maxNameLength(256).maxNumberLength(32)
            .maxStringLength(256).build()).build()

    fun project(bytes: ByteArray): ByteArray? {
        if (bytes.size.toLong() !in 1..MAXIMUM_BYTES) return null
        return try {
            val reader = InputStreamReader(bytes.inputStream(), Charsets.UTF_8.newDecoder())
            factory.createParser(reader).use { p ->
                if (p.nextToken() != JsonToken.START_OBJECT) return null
                var version: Int? = null
                var provider = false
                var outcome: String? = null
                var count: Int? = null
                var matches: Boolean? = null
                var cleanup: Boolean? = null
                while (p.nextToken() == JsonToken.FIELD_NAME) {
                    val field = p.currentName()
                    val token = p.nextToken()
                    when (field) {
                        "schemaVersion" -> version = if (token == JsonToken.VALUE_NUMBER_INT) p.intValue else return null
                        "provider" -> provider = if (token == JsonToken.VALUE_STRING) {
                            p.text == "generated-c-linux-bubblewrap-cgroup-v1"
                        } else return null
                        "outcome" -> outcome = if (token == JsonToken.VALUE_STRING) p.text.takeIf(outcomes::contains) else return null
                        "caseCount" -> count = if (token == JsonToken.VALUE_NUMBER_INT) p.intValue.takeIf { it >= 0 } else return null
                        "matches" -> matches = if (token?.isBoolean == true) p.booleanValue else return null
                        "cleanupVerified" -> cleanup = if (token?.isBoolean == true) p.booleanValue else return null
                        // Skip opaque strings and nested fields without decoding base64 or building a tree.
                        else -> p.skipChildren()
                    }
                }
                if (p.currentToken() != JsonToken.END_OBJECT || p.nextToken() != null || version != 2 || !provider ||
                    outcome == null || count == null || matches == null || cleanup == null) return null
                buildJsonObject {
                    put("schemaVersion", version); put("outcome", outcome); put("caseCount", count)
                    put("matches", matches); put("cleanupVerified", cleanup)
                }.toString().toByteArray()
            }
        } catch (_: IOException) { null }
    }
}

internal data class WebArtifactRead(val digest: StableFileDigest, val receiptSummary: ByteArray?)

/** Capture the receipt once under the caller's read budget. Only parse bytes that pass the stored commitment. */
internal fun WebArtifactStore.readForProjection(jobId: String, runId: String, path: String, receiptSha256: String?,
    declaredSize: (Long) -> Unit, consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit): WebArtifactRead {
    var receipt: ByteArray? = null
    var offset = 0
    val observed = stream(jobId, runId, path, { size ->
        if (receiptSha256 != null && size !in 1..WebValidationReceiptProjection.MAXIMUM_BYTES)
            throw StableFileChangedException("Receipt length is outside the recorded producer bounds")
        declaredSize(size)
        if (receiptSha256 != null) receipt = ByteArray(size.toInt())
    }, { bytes, length ->
        receipt?.let { bytes.copyInto(it, offset, 0, length); offset += length }
        consume(bytes, length)
    }, cancellationCheck)
    val summary = receipt?.takeIf { observed.sha256 == receiptSha256 && observed.validUtf8 && it.size == offset }
        ?.let(WebValidationReceiptProjection::project)
    cancellationCheck()
    return WebArtifactRead(observed, summary)
}
