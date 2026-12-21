package decompengine.oracle.structural

import decompengine.oracle.core.OracleJson
import decompengine.oracle.structural.SameLinkSourceFixture.Event
import java.time.Instant
import kotlinx.serialization.json.*

/** Test providers enforce the authored order before opening material. */
internal class SameLinkSourceAccess(private val expected: List<Event>, supplied: List<Event>) {
    private val supplied = supplied.map { it.copy(material = it.material.toList()) }
    private val observed = mutableListOf<Event>()
    private val clockStart = Instant.parse("2026-01-01T00:00:00Z")
    private var opening = false

    init {
        require(supplied == expected) { "unauthorized-access" }
    }

    fun <T> access(actor: String, action: String, scope: String, subject: String, material: List<String>,
                   audit: String, open: () -> T): T {
        val ordinal = observed.size + 1
        val event = Event(ordinal, clockStart.plusSeconds(ordinal.toLong()), actor, action, subject, scope, material, audit)
        require(!opening && event == expected.getOrNull(ordinal - 1) && event == supplied.getOrNull(ordinal - 1)) {
            "unauthorized-access"
        }
        opening = true
        try {
            return open().also { observed.add(event) }
        } finally {
            opening = false
        }
    }

    fun verifyCompleted() {
        require(observed == expected && observed == supplied) { "unauthorized-access" }
    }

    companion object {
        fun expectations(case: String, source: String, stripped: String, recovery: String): List<Event> {
            val resource = "/oracle/structural/same-link-source/chronology.json"
            val bytes = checkNotNull(SameLinkSourceAccess::class.java.getResourceAsStream(resource)).use {
                it.readNBytes(2048)
            }
            val bindings = mapOf("source" to source, "stripped" to stripped, "recovery" to recovery)
            return OracleJson.parse(bytes).jsonArray.map { item ->
                val fields = item.jsonArray
                require(fields.size == 7)
                Event(fields[0].jsonPrimitive.int, Instant.parse(fields[1].jsonPrimitive.content),
                    fields[2].jsonPrimitive.content, fields[3].jsonPrimitive.content, case,
                    fields[4].jsonPrimitive.content, fields[5].jsonArray.map { bindings.getValue(it.jsonPrimitive.content) },
                    fields[6].jsonPrimitive.content)
            }
        }
    }
}
