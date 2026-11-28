package decompengine.builtin

import decompengine.builtin.provider.boundedProviderJson
import decompengine.builtin.provider.writeProviderValue
import kotlinx.serialization.json.*

internal const val BUILTIN_REDACTION_MARKER = "[REDACTED]"
internal const val BUILTIN_EVIDENCE_MASK = '*'
internal const val MINIMUM_BUILTIN_SECRET_LENGTH = 8
internal const val MAXIMUM_BUILTIN_SECRET_LENGTH = 4096

/** Bounded nested JSON-string escaping depth; deeper or transformed spellings are not classified. */
private const val MAXIMUM_JSON_ESCAPE_DEPTH = 3

/**
 * Stable journal alias for a redacted call ID or tool name, numbered by first appearance. Ordinals are
 * bounded to six digits; a journal holds at most 100,000 records, so no invocation can exceed them.
 */
internal val BUILTIN_REDACTION_ALIAS = Regex("""\[REDACTED-(call|tool)-[1-9][0-9]{0,5}]""")
private const val MAXIMUM_ALIAS_ORDINAL = 999_999
internal fun builtinRedactionAlias(kind: String, ordinal: Int): String {
    check((kind == "call" || kind == "tool") && ordinal in 1..MAXIMUM_ALIAS_ORDINAL)
    return "[REDACTED-$kind-$ordinal]"
}

/** True when the secret is a fragment of some alias spelling, so an alias could contain it. */
private fun aliasFragment(secret: String): Boolean = listOf("call", "tool").any { kind ->
    val prefix = "[REDACTED-$kind-"
    val tail = Regex("[0-9]{1,6}]?")
    prefix.contains(secret) || tail.matches(secret) ||
        (1..prefix.length).any { length -> secret.startsWith(prefix.takeLast(length)) && tail.matches(secret.drop(length)) }
}

/**
 * Declared secrets must be distinguishable from evidence vocabulary and from redaction output.
 * Refused shapes would otherwise rewrite schema-owned values (versions, booleans, counts), or let the
 * marker or evidence mask itself spell a declared secret. Refusal messages never contain the value.
 */
/** A sanitized configuration refusal: never wrapped as a journal failure and never contains the value. */
internal class BuiltinSecretAdmissionException(message: String) : IllegalArgumentException(message)

private inline fun admit(value: Boolean, message: () -> String) { if (!value) throw BuiltinSecretAdmissionException(message()) }

internal fun admitBuiltinSecrets(secrets: Collection<String>): List<String> {
    val admitted = secrets.distinct()
    admitted.forEach { secret ->
        admit(secret.length in MINIMUM_BUILTIN_SECRET_LENGTH..MAXIMUM_BUILTIN_SECRET_LENGTH) {
            "Declared built-in secrets must contain $MINIMUM_BUILTIN_SECRET_LENGTH to $MAXIMUM_BUILTIN_SECRET_LENGTH characters"
        }
        admit(secret !in setOf("true", "false", "null") && !secret.all { it in '0'..'9' }) {
            "Declared built-in secrets must not be a JSON literal or contain only digits"
        }
        admit(!BUILTIN_REDACTION_MARKER.contains(secret) && !secret.contains(BUILTIN_REDACTION_MARKER)) {
            "Declared built-in secrets must not contain or be contained in the redaction marker"
        }
        admit(!secret.all { it == BUILTIN_EVIDENCE_MASK }) { "Declared built-in secrets must not consist only of the evidence mask" }
        admit(!aliasFragment(secret) && !BUILTIN_REDACTION_ALIAS.containsMatchIn(secret)) {
            "Declared built-in secrets must not contain or be contained in a redaction alias"
        }
        admit(secret.indices.all { index ->
            val character = secret[index]
            when {
                character.isHighSurrogate() -> index + 1 < secret.length && secret[index + 1].isLowSurrogate()
                character.isLowSurrogate() -> index > 0 && secret[index - 1].isHighSurrogate()
                else -> true
            }
        }) { "Declared built-in secrets must be valid Unicode text" }
        // Every admitted spelling must stay clear of schema-owned serialized syntax (keys, kinds, fixed values).
        admit(builtinRedactionPatterns(listOf(secret)).none(BuiltinTranscriptSchema::collides)) {
            "Declared built-in secrets must not occur in fixed journal or archive syntax"
        }
    }
    return admitted.sortedByDescending { it.length }
}

/**
 * Raw secrets plus each nested JSON-string spelling produced by either serializer this harness uses:
 * kotlinx (lowercase `\u001b`) and the built-in Jackson writer used for tool pages and provider bodies
 * (uppercase `\u001B`). Every layer applies both encoders, so the pattern set stays bounded.
 */
internal fun builtinRedactionPatterns(secrets: List<String>): List<String> = secrets.flatMap { secret ->
    val spellings = linkedSetOf(secret)
    var layer = setOf(secret)
    repeat(MAXIMUM_JSON_ESCAPE_DEPTH) {
        layer = layer.flatMap { listOf(kotlinxEscaped(it), builtinWriterEscaped(it)) }.toSet()
        spellings += layer
    }
    spellings
}.distinct().sortedByDescending { it.length }

private fun kotlinxEscaped(value: String) = JsonPrimitive(value).toString().drop(1).dropLast(1)
private fun builtinWriterEscaped(value: String) =
    boundedProviderJson(Int.MAX_VALUE) { it.writeProviderValue(JsonPrimitive(value)) }.decodeToString().drop(1).dropLast(1)

/**
 * Journal records are schema-owned: keys, record kinds, envelopes, versions, booleans, counts,
 * enum names and hashes are never rewritten. Only values the harness designates as content
 * (provider, tool and caller text) pass through [redactContent]; everything else is checked by
 * [compliant] and fails closed when a declared spelling remains.
 */
internal class BuiltinRedactor(secrets: Collection<String>) {
    private val patterns = builtinRedactionPatterns(admitBuiltinSecrets(secrets))
    private val longest = patterns.firstOrNull()?.length ?: 0
    /** Characters of already-scanned output that a later write could complete into a match. */
    val carry get() = maxOf(0, longest - 1)

    /**
     * Coverage of [start, end) by any declared spelling. Only occurrences that can intersect the
     * range are searched (a window extended by the longest spelling on each side), and coverage is
     * merged in a difference array, so cost is bounded by the range and no object is kept per match.
     */
    fun coverage(value: String, start: Int = 0, end: Int = value.length, checkpoint: () -> Unit = {}): BooleanArray? {
        if (patterns.isEmpty() || start >= end) return null
        val windowStart = maxOf(0, start - longest + 1)
        val windowEnd = minOf(value.length, end + longest - 1)
        val window = if (windowStart == 0 && windowEnd == value.length) value else value.substring(windowStart, windowEnd)
        var difference: IntArray? = null
        var matches = 0
        patterns.forEach { pattern ->
            checkpoint()
            var index = window.indexOf(pattern)
            while (index >= 0) {
                val first = maxOf(windowStart + index, start)
                val last = minOf(windowStart + index + pattern.length, end)
                if (first < last) {
                    val counts = difference ?: IntArray(end - start + 1).also { difference = it }
                    counts[first - start]++; counts[last - start]--
                }
                if (++matches and 0x3ff == 0) checkpoint()
                index = window.indexOf(pattern, index + 1)
            }
        }
        val counts = difference ?: return null
        var active = 0
        return BooleanArray(end - start) { offset -> active += counts[offset]; active > 0 }
    }

    fun matches(value: String) = coverage(value) != null

    /** Match-only predicate over a reusable buffer; allocates nothing per call. */
    fun matchesIn(text: StringBuilder): Boolean = patterns.any { text.indexOf(it) >= 0 }

    fun redactString(value: String): String {
        val covered = coverage(value) ?: return value
        val result = StringBuilder(value.length)
        covered.forEachIndexed { index, masked ->
            if (!masked) result.append(value[index])
            else if (index == 0 || !covered[index - 1]) result.append(BUILTIN_REDACTION_MARKER)
        }
        return result.toString().also { check(!matches(it)) } // Redaction must never spell a declared secret.
    }

    /** Harness-designated content only: keys, strings and literals are rewritten; collisions fail closed. */
    fun redactContent(value: JsonElement): JsonElement = when (value) {
        is JsonObject -> {
            val pairs = value.entries.map { redactString(it.key) to redactContent(it.value) }
            check(pairs.map { it.first }.distinct().size == pairs.size)
            JsonObject(pairs.toMap())
        }
        is JsonArray -> JsonArray(value.map(::redactContent))
        is JsonPrimitive -> when {
            value.isString -> JsonPrimitive(redactString(value.content))
            value is JsonNull -> value
            // A numeric or boolean literal cannot hold a placeholder, so it becomes the marker string.
            matches(value.content) -> JsonPrimitive(BUILTIN_REDACTION_MARKER)
            else -> value
        }
    }

    /** True when no key, value or literal anywhere in the value contains a declared spelling. */
    fun compliant(value: JsonElement): Boolean = when (value) {
        is JsonObject -> value.all { (key, child) -> !matches(key) && compliant(child) }
        is JsonArray -> value.all(::compliant)
        is JsonPrimitive -> value is JsonNull || !matches(value.content)
    }

    /**
     * Mask every character of [start, end) that a declared spelling in the original text covers.
     * Returns null when the masked page would itself spell a declared secret, so the page fails closed.
     */
    fun maskSlice(value: String, start: Int, end: Int, checkpoint: () -> Unit = {}): String? {
        val covered = coverage(value, start, end, checkpoint) ?: return value.substring(start, end)
        val masked = String(CharArray(end - start) { offset -> if (covered[offset]) BUILTIN_EVIDENCE_MASK else value[start + offset] })
        return masked.takeIf { coverage(it, checkpoint = checkpoint) == null }
    }
}

/**
 * Match-only scan of a UTF-8 byte stream that keeps just a bounded carry of decoded text, so a large
 * committed prefix is never buffered whole. Malformed UTF-8 fails closed.
 */
internal class BuiltinStreamingScan(private val redactor: BuiltinRedactor) {
    private val decoder = Charsets.UTF_8.newDecoder()
        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
    private val input = java.nio.ByteBuffer.allocate(CHUNK + 8)
    private val output = java.nio.CharBuffer.allocate(CHUNK + 8)
    /** Carry plus the latest decoded chunk; trimmed back to the carry after every scan. */
    private val window = StringBuilder(CHUNK + 8 + redactor.carry)
    private var finished = false
    var clean = true
        private set
    /** Last decoded characters that a later chunk could complete into a declared spelling. */
    val carry: String get() = window.toString()

    fun update(bytes: ByteArray, offset: Int, length: Int) {
        check(!finished)
        var position = offset
        while (position < offset + length) {
            val count = minOf(input.remaining(), offset + length - position)
            input.put(bytes, position, count); position += count
            decode(endOfInput = false)
        }
    }

    fun finish(): Boolean {
        check(!finished)
        decode(endOfInput = true)
        output.clear(); check(!decoder.flush(output).isError); output.flip(); scan()
        check(input.position() == 0)
        finished = true
        return clean
    }

    private fun decode(endOfInput: Boolean) {
        input.flip(); output.clear()
        check(!decoder.decode(input, output, endOfInput).isError)
        input.compact(); output.flip()
        scan()
    }

    private fun scan() {
        if (!output.hasRemaining()) return
        window.append(output)
        if (redactor.matchesIn(window)) clean = false
        val keep = redactor.carry
        if (window.length > keep) window.delete(0, window.length - keep)
    }

    private companion object { const val CHUNK = 8192 }
}
