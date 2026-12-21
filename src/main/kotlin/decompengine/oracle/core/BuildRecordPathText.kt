package decompengine.oracle.core

/**
 * The single rule for host path text in shipped build records. Both native helper producers
 * neutralize a compiler banner with it, and every verifier of those records refuses a recorded
 * version that still carries path text. `scripts/check-reproducible-jar.py` applies the same rule
 * to the packaged records; `src/test/resources/build-record-path-text-cases.json` is the case
 * table both implementations are tested against, so they cannot drift apart silently.
 *
 * Text carries a path when, as written or after percent-decoding, it contains:
 * - `/` or `\` (POSIX, UNC and URL spellings; bare, quoted or embedded as in `-I/...`), or
 * - a drive designator: one ASCII letter and a colon directly followed by more of the same token
 *   (`C:\x`, `C:/x`, `D:sdk`). The letter must start a word, or be attached to an option such as
 *   `-I`, `-L` or `-isystem` (`-ID:sdk`).
 *
 * A colon followed by whitespace or the end of the text is an ordinary label (`v: 1.0`, `v:`) and
 * is not a path. A label written without a space (`v:1.0`) cannot be told from a drive-relative
 * path and is deliberately treated as one.
 *
 * Percent-decoding is repeated, so `%2F`, `%252F` and deeper encodings are seen. It stops as soon
 * as a round changes nothing and is capped at [MAXIMUM_DECODE_ROUNDS]; text that would still
 * decode after the cap is treated as path-bearing. This is passive text classification only.
 */
internal object BuildRecordPathText {
    /** Replaces each path-bearing run in a neutralized banner. It carries no path text itself. */
    const val REDACTED_PATH = "\${REDACTED_PATH}"
    const val MAXIMUM_DECODE_ROUNDS = 4

    // Unicode White_Space, spelled out so the JVM and the Python scan use the identical class
    // rather than each runtime's own idea of `\s`. U+00A0 therefore ends a token like a space.
    private const val SPACE = """\t\n\x0B\f\r \x85\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000"""
    private val pathText = Regex("""[/\\]|(?<![A-Za-z0-9])(?:-{1,2}[A-Za-z]*)?[A-Za-z]:(?=[^$SPACE])""")
    private val run = Regex("""[^$SPACE]+""")
    private val percentEncoded = Regex("""%([0-9A-Fa-f]{2})""")

    fun carriesPathText(text: String): Boolean {
        var current = text
        repeat(MAXIMUM_DECODE_ROUNDS) {
            if (pathText.containsMatchIn(current)) return true
            val decoded = decodeOnce(current)
            if (decoded == current) return false
            current = decoded
        }
        return pathText.containsMatchIn(current) || decodeOnce(current) != current
    }

    /** Replaces every whitespace-delimited run that carries path text with [REDACTED_PATH]. */
    fun neutralize(text: String): String =
        run.replace(text) { if (carriesPathText(it.value)) REDACTED_PATH else it.value }.also {
            check(!carriesPathText(it)) { "neutralized text still carries path text" }
        }

    // Each escape becomes the character with that code; enough to expose ASCII separators.
    private fun decodeOnce(text: String): String =
        percentEncoded.replace(text) { it.groupValues[1].toInt(16).toChar().toString() }
}
