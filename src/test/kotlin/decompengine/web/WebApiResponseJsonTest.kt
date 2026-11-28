package decompengine.web

import java.nio.file.Files
import java.nio.file.Path
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** The single-builder response writer must produce exactly the library's own compact form (#536). */
class WebApiResponseJsonTest {
    private val strings = listOf("", "plain", "quote\"back\\slash", "\u0000\u0001\u001f\u007f", "tab\tnew\nline\r", "é中😀",
        "\ud800 lone", "\udc00", "</script>", "  ", "[redacted]")

    private fun random(random: Random, depth: Int): JsonElement = when (if (depth > 4) random.nextInt(5) else random.nextInt(7)) {
        0 -> JsonPrimitive(strings[random.nextInt(strings.size)])
        1 -> JsonPrimitive(random.nextLong())
        2 -> JsonPrimitive(listOf(0.0, -0.0, 1.5, 1e300, -2.5e-7, Double.MAX_VALUE)[random.nextInt(6)])
        3 -> JsonPrimitive(random.nextBoolean())
        4 -> JsonNull
        5 -> JsonObject(List(random.nextInt(5)) { strings[random.nextInt(strings.size)] + it to random(random, depth + 1) }.toMap())
        else -> JsonArray(List(random.nextInt(5)) { random(random, depth + 1) })
    }

    @Test fun `compact response JSON equals toString for generated and contract documents`() {
        val random = Random(536)
        repeat(2000) {
            val element = random(random, 0)
            assertEquals(element.toString(), element.compactJson())
        }
        val fixtures = Files.list(Path.of("contracts/web/v1/fixtures")).use { paths -> paths.filter { it.toString().endsWith(".json") }.toList() }
        assertTrue(fixtures.size > 10)
        for (fixture in fixtures) {
            val element = Json.parseToJsonElement(Files.readString(fixture))
            assertEquals(element.toString(), element.compactJson(), fixture.toString())
        }
    }
}
