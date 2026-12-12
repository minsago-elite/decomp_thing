package decompengine.web

import com.sun.net.httpserver.HttpContext
import com.sun.net.httpserver.HttpExchange
import decompengine.jobs.ProgressRedactor
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.Json
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * The one web-boundary redaction policy. Every versioned JSON document (success and error),
 * live and replayed event frame, server-generated download and support export passes through
 * the instance installed on the listener's HTTP context; persisted failure prose uses
 * [diagnostic] before it is written. Subsystem redactors (progress journals, CLI diagnostics,
 * MVP artifacts) still run first where they own persistence; this layer is the final check at
 * the point where bytes leave the server.
 *
 * Three classes of value are replaced:
 *  - credential literals: values of credential-named environment variables and long opaque
 *    configured values, never the short generic environment values that would corrupt DTOs;
 *  - credential syntax: authorization headers, bearer tokens, `key=value` credential
 *    assignments, URL user information and well-known token prefixes;
 *  - private host paths: the configured storage/home/temporary/working roots and the generic
 *    per-user and temporary directory families on POSIX and Windows hosts.
 *
 * Opaque protocol values (cursors, CSRF tokens, identities, digests and versions) keep their
 * exact bytes unless they contain a configured literal: a substituted cursor would silently
 * break pagination, and those fields are closed-syntax values that cannot carry a path.
 * Committed job content (source chunks and source downloads) is digest-bound user data, not server
 * configuration, and is served verbatim under job authorization. Recorded validation output previews are
 * program output, not committed source: a prefix that carries a redactable value, or that is not the
 * producer's canonical spelling, is withheld whole ([withholdsBytePreview]), because its hexadecimal and
 * text spellings must keep describing the same bytes.
 */
internal class WebRedactionPolicy private constructor(
    private val literals: List<String>,
    rootNames: List<String>,
    private val diagnosticRedactor: ProgressRedactor?,
) {
    private val privateRoots = rootNames.map { root ->
        val descendants = if (root.endsWith(java.io.File.separator)) PATH_TAIL else PATH_END + "(?:[/\\\\]" + PATH_TAIL + ")?"
        Regex(PATH_START + Regex.escape(root) + descendants)
    }
    // One byte beyond the preview distinguishes a longer literal from a complete 128-byte match.
    // Keep only the portion that can affect this decision, indexed once per listener.
    private val previewLiterals = (literals + rootNames).flatMap { literal ->
        val prefix = literal.take(MAXIMUM_RECORDED_VALIDATION_PREVIEW_BYTES + 1)
        listOf(Charsets.UTF_8, Charsets.UTF_16LE, Charsets.UTF_16BE).map { charset ->
            val encoded = prefix.toByteArray(charset)
            encoded.copyOf(minOf(encoded.size, MAXIMUM_RECORDED_VALIDATION_PREVIEW_BYTES + 1))
        }
    }.groupBy { it.first() }

    /** Replace every redactable span; stable when applied twice. */
    fun text(value: String): String = text(value, paths = true)

    /** Redact before enforcing the public echo bound; oversized replacements become a stable safe marker. */
    fun boundedText(value: String, maximumCharacters: Int): String {
        require(maximumCharacters > 0)
        return text(value).takeIf { it.length <= maximumCharacters } ?: SECRET_MARK
    }

    /** Log adapters may label known roots after credential spans, before generic path masking. */
    fun credentials(value: String): String = text(value, paths = false)

    private fun text(value: String, paths: Boolean): String {
        if (value.isEmpty()) return value
        if (value.length > MAXIMUM_TEXT_CHARACTERS) return OVERSIZED_MARK
        var current = value
        // Replacement can synthesize a literal ("fooX" with literals "foo" and "[redacted]X"); repeat
        // until stable and withhold anything that still contains a configured value.
        repeat(MAXIMUM_PASSES) {
            val next = redactOnce(current, paths)
            if (next == current) return if (leaksLiteral(next)) SECRET_MARK else next
            current = next
        }
        return if (leaksLiteral(current) || redactOnce(current, paths) != current) SECRET_MARK else current
    }

    /** Fixed-contract DTO projection only: protocol vocabulary and routing exemptions apply. */
    fun json(value: JsonElement): JsonElement = json(value, opaque = false)

    /**
     * True when a recorded output prefix must not be served. A span cannot be substituted inside a prefix
     * without contradicting the bytes its other spelling shows, so the decision covers the whole prefix.
     *
     * Only the producer's own spelling is trusted: [canonicalRecordedValidationPreview] is recomputed from
     * the hexadecimal bytes and must equal [preview] exactly, which fixes the separators, the byte count
     * against the observed total, the escaped text and its consumed byte count. Anything else is withheld.
     * A canonical prefix is then withheld when its bytes, or either spelling as written, carry a redactable
     * value, or when it is truncated and stops inside a supported encoding of a configured literal or root,
     * or inside URL user information whose terminating "@" lies beyond the cut.
     */
    fun withholdsBytePreview(preview: RecordedRepairValidationPreview): Boolean {
        val hex = preview.hex
        if (hex.length > MAXIMUM_BYTE_PREVIEW_HEX || !BYTE_PREVIEW_HEX.matches(hex)) return true
        val bytes = ByteArray((hex.length + 1) / 3) { index -> hex.substring(index * 3, index * 3 + 2).toInt(16).toByte() }
        if (preview.totalBytes < 0 || bytes.size.toLong() != minOf(preview.totalBytes, MAXIMUM_RECORDED_VALIDATION_PREVIEW_BYTES.toLong()) ||
            canonicalRecordedValidationPreview(bytes, preview.totalBytes) != preview) return true
        if (leaks(hex) || (preview.text != null && leaks(preview.text))) return true
        if (bytes.isEmpty()) return false
        // A cut can hide the "@" that makes "scheme://user:password" a credential; nothing after the
        // scheme is then known to be a host, so a truncated reading that ends there is treated as one.
        fun leaksOrCuts(reading: String) = leaks(reading) || (preview.truncated && CUT_URL_USER_INFO.containsMatchIn(reading))
        // The single-byte reading preserves ASCII syntax around malformed UTF-8.
        if (leaksOrCuts(String(bytes, Charsets.ISO_8859_1)) || leaksOrCuts(String(bytes, Charsets.UTF_8))) return true
        // UTF-16 credential syntax and path separators contain a zero byte. A binary prefix can
        // place the first code unit at either alignment. Read only complete units from each.
        if (0.toByte() in bytes) {
            for (offset in 0..1) {
                val length = (bytes.size - offset) / 2 * 2
                if (leaksOrCuts(String(bytes, offset, length, Charsets.UTF_16LE)) ||
                    leaksOrCuts(String(bytes, offset, length, Charsets.UTF_16BE))) return true
            }
        }
        // Match configured bytes at any offset, even in mixed binary output or halfway through a code unit.
        for (start in bytes.indices) {
            val candidates = previewLiterals[bytes[start]] ?: continue
            val available = bytes.size - start
            for (literal in candidates) {
                if (literal.size > available && (!preview.truncated || available < MINIMUM_CUT_LITERAL_BYTES)) continue
                val length = minOf(literal.size, available)
                if (java.util.Arrays.equals(bytes, start, start + length, literal, 0, length)) return true
            }
        }
        return false
    }

    /**
     * Downloads keep their exact bytes when nothing needs redaction, so digest bindings computed over
     * this projection stay stable. JSON documents are rewritten structurally; other UTF-8 text by span.
     * Bytes that are not UTF-8 text are returned unchanged only when no literal occurs in them.
     */
    fun document(bytes: ByteArray): ByteArray {
        val text = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            val latin = String(bytes, Charsets.ISO_8859_1)
            return if (leaksLiteral(latin)) SECRET_MARK.toByteArray() else bytes
        }
        // Decide on decoded JSON values: escaping can hide a literal (quotes, backslashes) or a path from the raw text.
        val parsed = try { Json.parseToJsonElement(text) } catch (_: Exception) { null }
        if (parsed != null) {
            val safe = documentJson(parsed)
            if (safe == parsed && !leaksLiteral(text)) return bytes
            val serialized = safe.toString()
            // A configured literal can include JSON punctuation (for example a quoted property name).
            // Never return the same leaking serialization after detecting it in the original bytes.
            return if (leaksLiteral(serialized)) "null".toByteArray() else serialized.toByteArray(Charsets.UTF_8)
        }
        return if (text(text) == text) bytes else text(text).toByteArray(Charsets.UTF_8)
    }

    /** Server-produced JSON reports never use the generic document's binary pass-through branch. */
    internal fun reportDocument(bytes: ByteArray, limits: decompengine.oracle.core.StrictJsonLimits): ByteArray {
        if (bytes.isEmpty()) return bytes
        val parsed = decompengine.oracle.core.OracleJson.parse(bytes, limits)
        val safe = documentJson(parsed)
        // Strict parsing already validated UTF-8. Keep the original representation when it is safe.
        if (safe == parsed && !leaksLiteral(bytes.toString(Charsets.UTF_8))) {
            if (bytes.size > limits.maximumCanonicalBytes)
                throw decompengine.oracle.core.StrictJsonException("report projection exceeds its output byte limit")
            return bytes
        }
        // Reuse JsonElement's leaf escaping and exact numeric tokens, while bounding the
        // assembled compact representation before appending any token to the output buffer.
        val output = java.io.ByteArrayOutputStream()
        fun punctuation(value: Int) {
            if (output.size() >= limits.maximumCanonicalBytes)
                throw decompengine.oracle.core.StrictJsonException("report projection exceeds its output byte limit")
            output.write(value)
        }
        fun token(value: String) {
            val encoded = value.toByteArray(Charsets.UTF_8)
            if (encoded.size > limits.maximumCanonicalBytes - output.size())
                throw decompengine.oracle.core.StrictJsonException("report projection exceeds its output byte limit")
            output.write(encoded)
        }
        fun encode(value: JsonElement) {
            when (value) {
                is JsonObject -> {
                    punctuation('{'.code)
                    value.entries.forEachIndexed { index, (key, child) ->
                        if (index != 0) punctuation(','.code)
                        token(JsonPrimitive(key).toString()); punctuation(':'.code); encode(child)
                    }
                    punctuation('}'.code)
                }
                is JsonArray -> {
                    punctuation('['.code)
                    value.forEachIndexed { index, child ->
                        if (index != 0) punctuation(','.code)
                        encode(child)
                    }
                    punctuation(']'.code)
                }
                is JsonPrimitive -> token(value.toString())
            }
        }
        encode(safe)
        val serialized = output.toByteArray()
        return if (leaksLiteral(serialized.toString(Charsets.UTF_8))) "null".toByteArray() else serialized
    }

    /** Persisted prose: every configured sensitive value (including short ones) plus this policy. */
    fun diagnostic(value: String, maximumCharacters: Int = 480): String {
        require(maximumCharacters >= 0)
        // Preserve complete syntax spans before the progress redactor can mask only a prefix or truncate.
        val safe = text(value)
        val preview = diagnosticRedactor?.text(safe, maximumCharacters) ?: safe.take(maximumCharacters)
        return text(preview)
    }

    /** Arbitrary report JSON has no trusted field names or fixed-DTO exemptions. */
    private fun documentJson(value: JsonElement): JsonElement {
        return when (value) {
            is JsonObject -> {
                val fields = linkedMapOf<String, JsonElement>()
                for ((key, child) in value) {
                    val safeKey = text(key)
                    // Do not silently overwrite distinct properties that collapse to the same public key.
                    if (safeKey in fields) return JsonPrimitive(SECRET_MARK)
                    val safe = if (DOCUMENT_CREDENTIAL_KEY.matches(key)) JsonPrimitive(SECRET_MARK) else documentJson(child)
                    val maximum = PUBLIC_TEXT_BOUNDS[key]
                    fields[safeKey] = if (safe != child && maximum != null && safe is JsonPrimitive && safe.isString && safe.content.length > maximum)
                        JsonPrimitive(SECRET_MARK) else safe
                }
                JsonObject(fields)
            }
            is JsonArray -> JsonArray(value.map(::documentJson))
            is JsonPrimitive -> if (value.isString) JsonPrimitive(text(value.content)) else value
        }
    }

    /** True when any configured literal or redactable span is present; canary and preview checks. */
    fun leaks(value: String): Boolean = value.isNotEmpty() && (leaksLiteral(value) || redactOnce(value) != value)

    private fun leaksLiteral(value: String): Boolean = literals.any { value.contains(it) }

    private fun json(value: JsonElement, opaque: Boolean, routing: Boolean = false): JsonElement = when (value) {
        is JsonObject -> {
            val fields = JsonObject(value.mapValues { (key, child) ->
                val safe = json(child, opaqueKey(key), routingKey(key))
                // Redaction may expand a valid near-limit name/prose field. Withhold the whole
                // field rather than truncate a replacement (or return an undecodable document).
                val maximum = PUBLIC_TEXT_BOUNDS[key]
                if (safe != child && maximum != null && safe is JsonPrimitive && safe.isString && safe.content.length > maximum)
                    JsonPrimitive(SECRET_MARK) else safe
            })
            if (value.keys == BYTE_PREVIEW_KEYS || value.keys == WITHHELD_BYTE_PREVIEW_KEYS) bytePreview(value, fields) else fields
        }
        is JsonArray -> JsonArray(value.map { json(it, opaque, routing) })
        is JsonNull -> value
        is JsonPrimitive -> if (!value.isString) value else {
            val content = value.content
            val safe = if (opaque && OPAQUE_SYNTAX.matches(content)) {
                if (leaksLiteral(content)) SECRET_MARK else content
            } else if (routing && ROUTE_SYNTAX.matches(content)) {
                // Public URL routes (a base path such as "/home/" or an API href) are not host paths.
                text(content, paths = false)
            } else text(content)
            if (safe == content) value else JsonPrimitive(safe)
        }
    }

    /**
     * A recorded output prefix shows the same bytes as hexadecimal and as text. It is served unchanged only
     * when it is a clean preview; otherwise both spellings are withheld together and the size facts remain,
     * so the two representations can never disagree and neither can carry the value the other one hides.
     */
    private fun bytePreview(value: JsonObject, fields: JsonObject): JsonObject {
        // Only this projection adds the marker; a marked object is rebuilt, never trusted to be empty.
        val clean = BYTE_PREVIEW_WITHHELD_KEY !in value && fields == value &&
            recordedBytePreview(value)?.let { !withholdsBytePreview(it) } == true
        if (clean) return value
        return JsonObject(fields + mapOf("hex" to JsonPrimitive(""), "text" to JsonNull, "textBytes" to JsonNull,
            BYTE_PREVIEW_WITHHELD_KEY to JsonPrimitive(true)))
    }

    /** The exact wire types of a preview, or null: a canonical decimal total, JSON integers, strings and a flag. */
    private fun recordedBytePreview(value: JsonObject): RecordedRepairValidationPreview? {
        fun string(name: String) = (value[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
        fun integer(name: String) = (value[name] as? JsonPrimitive)?.takeUnless { it.isString || it is JsonNull }?.content
            ?.takeIf { it == "0" || BYTE_PREVIEW_INTEGER.matches(it) }?.toIntOrNull()
        val total = string("totalBytes")?.takeIf { it == "0" || BYTE_PREVIEW_INTEGER.matches(it) }?.toLongOrNull() ?: return null
        val prefix = integer("prefixBytes") ?: return null
        val hex = string("hex") ?: return null
        val text = value["text"]; val textBytes = value["textBytes"]
        if ((text !is JsonNull && string("text") == null) || (textBytes !is JsonNull && integer("textBytes") == null)) return null
        val truncated = (value["truncated"] as? JsonPrimitive)?.takeUnless { it.isString }?.content?.toBooleanStrictOrNull() ?: return null
        val preview = RecordedRepairValidationPreview(total, prefix, hex, string("text"), integer("textBytes"))
        return preview.takeIf { it.truncated == truncated }
    }

    private enum class RequiredToken { ALWAYS, COOKIE, AUTHORIZATION, BEARER }

    private data class CredentialRule(
        val pattern: Regex,
        val keepPrefix: Boolean,
        val required: RequiredToken = RequiredToken.ALWAYS,
    )

    private class SyntaxPresence(source: String) {
        private val ascii: Boolean
        private val cookie: Boolean
        private val authorization: Boolean
        private val bearer: Boolean
        private val atSign: Boolean

        init {
            var isAscii = true
            for (character in source) {
                if (character.code > 127) {
                    isAscii = false
                    break
                }
            }
            ascii = isAscii
            if (!ascii) {
                cookie = false
                authorization = false
                bearer = false
                atSign = false
            } else {
                cookie = containsAsciiWord(source, "cookie")
                authorization = containsAsciiWord(source, "authorization")
                bearer = containsAsciiWord(source, "bearer")
                atSign = source.indexOf('@') >= 0
            }
        }

        fun permits(required: RequiredToken): Boolean = when {
            !ascii -> true
            required == RequiredToken.ALWAYS -> true
            required == RequiredToken.COOKIE -> cookie
            required == RequiredToken.AUTHORIZATION -> authorization
            required == RequiredToken.BEARER -> bearer
            else -> true
        }

        fun permitsUrl(): Boolean = !ascii || atSign

        private fun containsAsciiWord(source: String, word: String): Boolean {
            if (source.length < word.length) return false
            var start = 0
            while (start <= source.length - word.length) {
                var offset = 0
                while (offset < word.length) {
                    val character = source[start + offset]
                    val folded = if (character in 'A'..'Z') character + ('a' - 'A') else character
                    if (folded != word[offset]) break
                    offset++
                }
                if (offset == word.length) return true
                start++
            }
            return false
        }
    }

    private fun redactOnce(source: String, paths: Boolean = true): String {
        val syntaxPresence = SyntaxPresence(source)
        // Collect complete spans against the same original text. Sequential substitutions can erase
        // the assignment prefix/quote before syntax masking, or split an overlapping configured literal.
        var starts: IntArray? = null
        var ends: IntArray? = null
        fun mark(start: Int, end: Int) {
            if (starts == null) {
                starts = IntArray(source.length + 1)
                ends = IntArray(source.length + 1)
            }
            val startCounts = requireNotNull(starts)
            val endCounts = requireNotNull(ends)
            startCounts[start]++
            endCounts[end]++
        }
        for (literal in literals) {
            var start = source.indexOf(literal)
            while (start >= 0) {
                mark(start, start + literal.length)
                start = source.indexOf(literal, start + 1)
            }
        }
        if (syntaxPresence.permitsUrl()) {
            for (match in URL_USER_INFO.findAll(source)) mark(match.groups[1]!!.range.last + 1, match.range.last)
        }
        for (rule in CREDENTIAL_PATTERNS) {
            if (syntaxPresence.permits(rule.required)) {
                for (match in rule.pattern.findAll(source)) {
                    mark(if (rule.keepPrefix) match.groups[1]!!.range.last + 1 else match.range.first, match.range.last + 1)
                }
            }
        }
        var result = if (starts == null) source else buildString {
            var active = 0
            var masking = false
            for (index in source.indices) {
                active -= ends!![index]
                if (active == 0) masking = false
                active += starts[index]
                if (active > 0) {
                    if (!masking) append(SECRET_MARK)
                    masking = true
                } else append(source[index])
            }
        }
        if (!paths) return result
        for (root in privateRoots) result = root.replace(result, PATH_MARK)
        result = GENERIC_PRIVATE_PATH.replace(result, PATH_MARK)
        return result
    }

    companion object {
        const val VERSION = "web-redaction-v1"
        const val SECRET_MARK = "[redacted]"
        const val PATH_MARK = "[private-path]"
        private const val OVERSIZED_MARK = "[oversized text omitted]"
        private const val MAXIMUM_TEXT_CHARACTERS = 4 * 1024 * 1024
        private const val MAXIMUM_PASSES = 4
        private const val CONTEXT_ATTRIBUTE = "decompengine.web.redaction"

        /** Fixed syntax only: used where no listener policy is installed (unit-level adapters). */
        val BASELINE = WebRedactionPolicy(emptyList(), emptyList(), null)

        private val CREDENTIAL_NAME = Regex(
            "(?i)(?:^|_)(?:API|AUTH|AUTHORIZATION|TOKEN|SECRET|PASS|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|CREDENTIALS|" +
                "COOKIE|PRIVATE|KEY|PAT|DSN|WEBHOOK|SIGNING|BEARER)(?:_|$)|(?i)(?:APIKEY|ACCESSKEY|SECRETKEY)")
        private val OPAQUE_SYNTAX = Regex("[A-Za-z0-9_.:+=-]{1,512}")
        private val BYTE_PREVIEW_KEYS = setOf("totalBytes", "prefixBytes", "hex", "text", "textBytes", "truncated")
        private const val BYTE_PREVIEW_WITHHELD_KEY = "withheld"
        private val WITHHELD_BYTE_PREVIEW_KEYS = BYTE_PREVIEW_KEYS + BYTE_PREVIEW_WITHHELD_KEY
        /** The contract's canonical spelling of at most 128 bytes: two digits per byte, one separator between. */
        private const val MAXIMUM_BYTE_PREVIEW_HEX = 128 * 3 - 1
        private val BYTE_PREVIEW_HEX = Regex("(?:[0-9a-f]{2}(?:[ \\n][0-9a-f]{2})*)?")
        private val BYTE_PREVIEW_INTEGER = Regex("[1-9][0-9]{0,18}")
        /** Shorter overlaps at a truncated boundary are indistinguishable from ordinary output. */
        private const val MINIMUM_CUT_LITERAL_BYTES = 4
        // Conservative common bounds when a name is shared by several public DTOs.
        private val PUBLIC_TEXT_BOUNDS = mapOf("displayFilename" to 255, "filename" to 255,
            "displayName" to 255, "message" to 500, "javaVersion" to 64, "gitVersion" to 64)
        /** A same-origin URL path (optionally with a query): what basePath and *Href fields carry. */
        private val ROUTE_SYNTAX = Regex("/(?:[A-Za-z0-9._~!$&'()*+,;=:@%-]+/?)*(?:\\?[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?")
        private const val CREDENTIAL_KEYS = "api[_-]?key|access[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|" +
            "auth[_-]?token|client[_-]?secret|password|passwd|passphrase|secret|token|(?:proxy-)?authorization"
        private val DOCUMENT_CREDENTIAL_KEY = Regex("(?i)(?:$CREDENTIAL_KEYS|cookie|set-cookie)")
        // Every RFC 3986 scheme ends in one of these characters. Deciding on that last character alone covers
        // one-letter and arbitrarily long schemes in linear time, and a few non-schemes such as "1://" besides.
        private const val URL_SCHEME = "(?i)((?<=[a-z0-9+.-])://)"
        private val URL_USER_INFO = Regex("$URL_SCHEME[^/\\s:@\"<>]*+(?::[^/\\s@\"<>]*+)?@")
        /** The same field running to the end of a truncated prefix, before any "@" or "/" could end it. */
        private val CUT_URL_USER_INFO = Regex("$URL_SCHEME[^/\\s@\"<>]*+\\z")
        private val CREDENTIAL_PATTERNS = listOf(
            // Recorded HTTP cookie headers may carry session secrets unknown to the listener's environment.
            // Keep the header name but withhold the entire value (including cookie attributes).
            CredentialRule(Regex("(?i)(\\b(?:set-cookie|cookie)[\"']?[\\t ]*:[\\t ]*)[^\\r\\n]*"), true, RequiredToken.COOKIE),
            // Authorization schemes are extensible. For quoted values, keep the opening quote and
            // redact through its matching boundary; for raw header text, redact the whole line value.
            CredentialRule(Regex("""(?i)\b((?:proxy-)?authorization["']?\s*[:=]\s*")(?:(?:[^"\\\r\n]|\\[^\r\n]?))*+"""), true, RequiredToken.AUTHORIZATION),
            CredentialRule(Regex("""(?i)\b((?:proxy-)?authorization["']?\s*[:=]\s*')(?:(?:[^'\\\r\n]|\\[^\r\n]?))*+"""), true, RequiredToken.AUTHORIZATION),
            CredentialRule(Regex("(?i)\\b((?:proxy-)?authorization[\"']?\\s*[:=]\\s*+)(?![\"'])[^\\r\\n<>]+"), true, RequiredToken.AUTHORIZATION),
            // Digest is a comma-separated parameter list and quoted values may contain spaces;
            // redact to the line boundary rather than stopping at the first comma or quote.
            CredentialRule(Regex("(?i)\\b((?:proxy-)?authorization[\"']?\\s*[:=]\\s*)digest\\s+[^\\r\\n<>]+"), true, RequiredToken.AUTHORIZATION),
            CredentialRule(Regex("(?i)\\b((?:proxy-)?authorization[\"']?\\s*[:=]\\s*)(?:basic|bearer|token|digest)\\s+[^\\s,;\"'<>]+"), true, RequiredToken.AUTHORIZATION),
            // Digest carries quoted comma-separated parameters, not one opaque token. Withhold
            // the entire unquoted authorization value through the line boundary (also for JSON-like logs
            // and underscore-prefixed names such as HTTP_AUTHORIZATION).
            CredentialRule(Regex("(?i)(?:\\b|(?<=_))((?:proxy-)?authorization[\"']?\\s*[:=][\\t ]*)(?![\"'])[^\\r\\n]+"), true, RequiredToken.AUTHORIZATION),
            CredentialRule(Regex("(?i)\\b(bearer\\s+)[A-Za-z0-9._~+/=-]{8,}"), true, RequiredToken.BEARER),
            // Consume escaped quotes and the full bounded input, including unterminated previews.
            // Possessive repetition avoids recursive backtracking on long/escape-heavy credentials.
            // An underscore is a word character: permit the credential suffix of DATABASE_PASSWORD
            // or CUSTOM_API_KEY without an unbounded environment-name prefix/backtracking pattern.
            CredentialRule(Regex("""(?i)(?:\b|(?<=_))((?:$CREDENTIAL_KEYS)["']?\s*[:=]\s*)(?:"(?:[^"\\\r\n]|\\[^\r\n]?)*+(?:"|(?=[\r\n]|$))|'(?:[^'\\\r\n]|\\[^\r\n]?)*+(?:'|(?=[\r\n]|$)))"""), true),
            CredentialRule(Regex("(?i)(?:\\b|(?<=_))((?:$CREDENTIAL_KEYS)[\"']?\\s*[:=]\\s*)(?!\\[redacted])[^\\s,;\"'&<>]+"), true),
            CredentialRule(Regex("(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|" +
                "github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})"), false),
        )
        // A path starts the value, follows a separator or follows a URL scheme ("file:///home/...");
        // a relative path such as "pkg/home/notes.txt" is public. Path text ends at whitespace or punctuation.
        private const val PATH_START = "(?:(?<=:/{2})|(?<![A-Za-z0-9_.~/\\\\-]))"
        private const val PATH_END = "(?=[/\\\\]|$|[^A-Za-z0-9_.~-])"
        private const val PATH_TAIL = "[^\\s\"'<>;:,)\\]}]*"
        private val GENERIC_PRIVATE_PATH = Regex(
            PATH_START + "(?:/(?:home|Users|root|tmp|private/var|private/tmp|var/folders|var/tmp|run/user)" +
                PATH_END + "(?:/" + PATH_TAIL + ")?" +
                "|[A-Za-z]:[\\\\/](?:Users|Documents and Settings|Windows[\\\\/]Temp|ProgramData)" + PATH_END +
                "(?:[\\\\/]" + PATH_TAIL + ")?)")

        fun create(
            environment: Map<String, String>,
            sensitiveValues: Collection<String>,
            privateRoots: Collection<Path>,
        ): WebRedactionPolicy {
            val named = environment.entries.filter { (name, value) ->
                value.isNotEmpty() && CREDENTIAL_NAME.containsMatchIn(name)
            }.map { it.value }
            // Very short literals can collide with fixed DTO vocabulary and even the redaction
            // markers. Refuse that configuration instead of silently serving a known secret.
            require(named.all { it.length in 8..4096 }) {
                "nonempty credential-named environment values must contain 8 to 4096 characters"
            }
            // Logs and retained event prose are projected one line at a time. Register every
            // nonempty line of multiline credentials too (PEM keys, CRLF or CR configuration),
            // while keeping the full literal for other adapters. Refuse fragments too short to
            // mask safely instead of serving a partially protected credential.
            val fragments = named.flatMap { it.lineSequence().filter(String::isNotEmpty).toList() }
            require(fragments.all { it.length in 8..4096 }) {
                "nonempty credential lines must contain 8 to 4096 characters"
            }
            // Long opaque configured values are secret-shaped regardless of their name. Path lists and
            // prose are left to the path rules; short generic values would corrupt public vocabulary.
            val opaque = sensitiveValues.filter { value ->
                value.length in 20..4096 && value.none(Char::isWhitespace) && '/' !in value && '\\' !in value &&
                    value.any(Char::isLetter) && value.any(Char::isDigit)
            }
            val literals = (named + fragments + opaque).filter { it.length in 8..4096 }.distinct()
                .sortedByDescending(String::length)
            require(literals.size <= 4096 && literals.sumOf { it.length.toLong() } <= 1024 * 1024) {
                "redaction literals exceed the configured limit"
            }
            val roots = privateRoots.flatMap { root ->
                val absolute = root.toAbsolutePath().normalize()
                listOfNotNull(absolute, try {
                    if (Files.exists(absolute, LinkOption.NOFOLLOW_LINKS)) absolute.toRealPath() else null
                } catch (_: Exception) { null })
            }.map { it.toString() }
                .distinct().sortedByDescending(String::length)
            val diagnostic = try { ProgressRedactor(sensitiveValues.take(4096)) } catch (_: Exception) { null }
            return WebRedactionPolicy(literals, roots, diagnostic)
        }

        /** Host roots that must never appear in a public representation. */
        fun defaultPrivateRoots(dataDir: Path): List<Path> = listOfNotNull(
            dataDir,
            System.getProperty("user.home")?.let(Path::of),
            System.getProperty("java.io.tmpdir")?.let(Path::of),
            System.getProperty("user.dir")?.let(Path::of),
            System.getProperty("java.home")?.let(Path::of),
        )

        fun install(context: HttpContext, policy: WebRedactionPolicy) { context.attributes[CONTEXT_ATTRIBUTE] = policy }

        /** The listener policy; adapters exercised without a listener context use [BASELINE]. */
        fun of(exchange: HttpExchange): WebRedactionPolicy = try {
            exchange.httpContext?.attributes?.get(CONTEXT_ATTRIBUTE) as? WebRedactionPolicy
        } catch (_: Exception) { null } ?: BASELINE
    }
}

private val opaqueKeySuffixes = listOf("Id", "Ids", "Sha256", "sha256", "Digest", "digest", "Version", "version",
    "Cursor", "cursor", "Token", "token", "etag", "ETag", "Key")

/** Public same-origin routing fields; their URL paths are server routes, never host filesystem paths. */
private fun routingKey(key: String): Boolean = key == "basePath" || key.endsWith("Href")

/** Closed-syntax protocol fields whose exact bytes are load-bearing. */
private fun opaqueKey(key: String): Boolean = key == "id" || key == "version" ||
    key == "selector" || key == "moduleSelector" || opaqueKeySuffixes.any(key::endsWith)
