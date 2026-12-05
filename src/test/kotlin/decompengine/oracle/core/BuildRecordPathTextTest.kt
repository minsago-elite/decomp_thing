package decompengine.oracle.core

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BuildRecordPathTextTest {
    /** The same table drives `scripts/test-reproducible-jar.py`, so the two rules cannot drift. */
    private val table = Json.parseToJsonElement(
        Files.readString(Path.of("src/test/resources/build-record-path-text-cases.json").toAbsolutePath())).jsonObject

    @Test fun `shared case table is neutralized exactly and classified consistently`() {
        assertEquals(BuildRecordPathText.REDACTED_PATH, table.getValue("redactedPath").jsonPrimitive.content)
        assertEquals(BuildRecordPathText.MAXIMUM_DECODE_ROUNDS, table.getValue("maximumDecodeRounds").jsonPrimitive.content.toInt())
        val cases = table.getValue("cases").jsonArray.map { it.jsonObject }
        assertTrue(cases.size >= 60, "case table is unexpectedly small: ${cases.size}")
        val groups = cases.map { it.getValue("group").jsonPrimitive.content }.toSet()
        assertTrue(groups.containsAll(setOf("posix", "windows", "drive", "label-without-space", "percent-encoded",
            "percent-encoded-twice", "percent-encoded-to-the-cap", "still-encoded-after-the-cap", "whitespace-splits-runs", "plain")), groups.toString())
        for (case in cases) {
            val text = case.getValue("text").jsonPrimitive.content
            val neutralized = case.getValue("neutralized").jsonPrimitive.content
            assertEquals(neutralized, BuildRecordPathText.neutralize(text), text)
            assertEquals(text != neutralized, BuildRecordPathText.carriesPathText(text), text)
            assertFalse(BuildRecordPathText.carriesPathText(neutralized), neutralized)
        }
    }

    @Test fun `a label followed by a non-breaking space passes through unchanged`() {
        val banner = "cc v:\u00A01.0"
        assertFalse(BuildRecordPathText.carriesPathText(banner))
        assertEquals(banner, BuildRecordPathText.neutralize(banner))
    }

    @Test fun `text that would still decode after the cap fails closed`() {
        var encoded = "/home"
        repeat(BuildRecordPathText.MAXIMUM_DECODE_ROUNDS) { encoded = encoded.replace("%", "%25").replace("/", "%2F") }
        assertTrue(BuildRecordPathText.carriesPathText(encoded), encoded)
        val beyond = encoded.replace("%", "%25")
        assertTrue(BuildRecordPathText.carriesPathText(beyond), beyond)
        assertEquals(BuildRecordPathText.REDACTED_PATH, BuildRecordPathText.neutralize(beyond))
        // Exactly the cap's worth of harmless encoding settles and is kept.
        var harmless = "100%"
        repeat(BuildRecordPathText.MAXIMUM_DECODE_ROUNDS) { harmless = harmless.replace("%", "%25") }
        assertFalse(BuildRecordPathText.carriesPathText(harmless), harmless)
        assertTrue(BuildRecordPathText.carriesPathText(harmless.replace("%", "%25")), harmless)
    }
}
