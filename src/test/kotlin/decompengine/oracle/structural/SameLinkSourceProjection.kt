package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.A
import decompengine.oracle.structural.SameLinkSourceFixture.B
import decompengine.oracle.structural.SameLinkSourceFixture.C
import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.coordinate
import decompengine.oracle.structural.SameLinkSourceFixture.obj
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.selectedId
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlinx.serialization.json.*

internal object SameLinkSourceProjection {
    private fun number(value: JsonElement) = value.jsonPrimitive.content.removePrefix("0x").toInt(16)

    private fun typed(row: JsonObject, field: String): Int? =
        row[field]?.takeUnless { it == JsonNull }?.jsonObject?.takeIf { it.text("decodedKind") == "address" }
            ?.getValue("decoded")?.let(::number)

    private fun machine(row: JsonObject, field: String): Int? =
        row[field]?.takeUnless { it == JsonNull }?.jsonObject?.getValue("offset")?.let(::number)

    fun compose(
        source: SameLinkSourceBinding, oracle: StructuralFunctionOracleV1,
        boundary: StructuralSelectedBoundaryProjectionV1, fragment: JsonObject,
    ): JsonObject {
        val roles = listOf("dwarf", "machine")
        val census = roles.associateWith(source::census)
        val records = census.mapValues { (_, value) -> value.rows("records").associateBy { it.text("id") } }
        val sources = roles.associateWith { source.document.getValue(it).jsonObject.text("id") }
        val obligations = roles.associateWith { mutableListOf<String>() }
        val refs = roles.flatMap { role -> records.getValue(role).keys.map { arr(str(role), str(it)) } }
        val dispositions = source.document.rows("dispositions").associateBy { it.getValue("raw").jsonArray }
        require(dispositions.size == source.document.rows("dispositions").size && refs.toSet() == dispositions.keys)
        val consumed = mutableSetOf<JsonArray>()
        val oracleSites = mutableListOf<JsonObject>()
        val exclusions = fragment.rows("exclusions").toMutableList()

        fun dwarfFunction(locator: JsonElement?): Pair<String, Int>? {
            if (locator == null || locator == JsonNull) return null
            val function = oracle.document.rows("functions").singleOrNull { fn ->
                fn.rows("aliases").flatMap { it.rows("evidence") }.any {
                    it.text("kind") == "dwarf-subprogram" && it.text("locator") == locator.toString()
                }
            } ?: return null
            val start = number(function.getValue("rva"))
            require(start in listOf(A, B, C))
            return selectedId(oracle, boundary, locator.toString(), start)?.let { it to start }
        }

        fun symbolFunction(extent: JsonObject?): Pair<String, Int>? {
            if (extent == null) return null
            val symbol = extent.getValue("symbol").jsonObject
            val locator = arr(str("elf-symbol"), symbol.getValue("file"), symbol.getValue("table"),
                symbol.getValue("index")).toString()
            val start = number(extent.getValue("start"))
            return selectedId(oracle, boundary, locator, start, "elf-symbol")?.let { it to start }
        }

        for (group in source.document.rows("groups")) {
            val members = group.getValue("members").jsonArray.map { it.jsonArray }
            val id = group.text("id")
            require(id == "site-" + sha(compact(arr(str("group-v1"), source.subject, JsonArray(members)))))
            val kind = group.text("kind")
            members.forEachIndexed { ordinal, ref ->
                require(consumed.add(ref)) { "duplicate-record" }
                val row = dispositions.getValue(ref)
                val disposition = if (kind == "supported") listOf("normalized", "deduplicated")[ordinal] else kind
                require(row.text("group") == id && row.text("kind") == disposition && row["reasons"] == group["reasons"])
            }
            if (kind == "census-only") continue
            val witnesses = members.associate { ref ->
                val role = ref[0].jsonPrimitive.content
                val record = ref[1].jsonPrimitive.content
                obligations.getValue(role).add(record)
                role to records.getValue(role).getValue(record)
            }
            require(witnesses.size == members.size)
            val d = witnesses["dwarf"]
            val m = witnesses["machine"]
            fun knownOwner(row: JsonObject?): Boolean = row != null && row.getValue("reasonCodes").jsonArray.none {
                it.jsonPrimitive.content in setOf("unowned", "ambiguous-owner", "wrong-parent", "nested-parent")
            }
            val dwarfOwner = if (knownOwner(d)) dwarfFunction(d?.get("parent")) else null
            val machineOwner = if (knownOwner(m)) symbolFunction(m?.rows("linkedOwners")?.singleOrNull()) else null
            val owner: Pair<String, Int>?
            val instruction: Int?
            val following: Int?
            var target: Pair<String, Int>? = null
            if (kind == "supported") {
                requireNotNull(d)
                requireNotNull(m)
                val edge = source.document.rows("associations").single {
                    it.text("dwarf") == d.text("id") && it.text("machine") == m.text("id")
                }
                require(edge.text("status") == "supported" && edge.getValue("reasons").jsonArray.isEmpty())
                instruction = number(edge.getValue("instructionRva"))
                following = number(edge.getValue("returnRva"))
                require(instruction == machine(m, "instruction") && following == machine(m, "return") &&
                    (typed(d, "instruction") ?: instruction) == instruction &&
                    (typed(d, "return") ?: following) == following)
                owner = requireNotNull(machineOwner)
                require(owner == dwarfOwner && edge["owner"] == m.rows("linkedOwners").single()["symbol"])
                target = symbolFunction(m.rows("targetSymbols").single())
                require(target == dwarfFunction(d.getValue("origins").jsonArray.single()) &&
                    number(edge.getValue("targetRva")) == target?.second)
            } else {
                require(members.size == 1)
                owner = dwarfOwner ?: machineOwner
                instruction = d?.let { typed(it, "instruction") } ?: m?.let { machine(it, "instruction") }
                following = d?.let { typed(it, "return") } ?: m?.let { machine(it, "return") }
            }
            val raw = members.map { ref -> obj("sourceId" to str(sources.getValue(ref[0].jsonPrimitive.content)),
                "recordId" to ref[1]) }.sortedWith(compareBy({ it.text("sourceId") }, { it.text("recordId") }))
            if (owner != null && owner.first in boundary.excludedOracleIds) {
                exclusions += obj("id" to str(id), "side" to str("oracle"), "ownerId" to str(owner.first),
                    "observations" to JsonArray(raw))
                continue
            }
            val supported = owner != null && target != null && target.first !in boundary.excludedOracleIds
            fun space(field: String) = when {
                supported -> "image"
                d != null -> "dwarf-elf-va"
                m?.get(field)?.takeUnless { it == JsonNull }?.jsonObject?.text("space") == "elf-section" ->
                    "machine-elf-section"
                else -> "machine-elf-va"
            }
            oracleSites += obj("id" to str(id), "callerId" to (owner?.first?.let(::str) ?: JsonNull),
                "rawOwner" to coordinate(owner?.second), "instruction" to coordinate(instruction, space("instruction")),
                "return" to coordinate(following, space("return")), "category" to str(if (supported) "internal" else "unknown"),
                "state" to str(if (supported) "observable" else "oracle-unobservable"),
                "targets" to if (supported) arr(obj("kind" to str("function"), "id" to str(requireNotNull(target).first)))
                    else JsonNull, "observations" to JsonArray(raw))
        }
        require(consumed == refs.toSet()) { "undisposed-record" }
        val declarations = roles.map { role ->
            val bytes = source.files.getValue("source/$role.json")
            obj("id" to str(sources.getValue(role)), "role" to str("oracle"), "sha256" to str(sha(bytes)),
                "bytes" to JsonPrimitive(bytes.size), "policySha256" to str(SameLinkSourceFixture.policy),
                "recordIds" to JsonArray(obligations.getValue(role).sorted().map(::str)))
        }
        val gaps = census.getValue("machine").rows("gaps").filter { gap ->
            val range = gap.getValue("range").jsonObject
            range.text("axis") == "linked-section" && range["section"] == JsonPrimitive(3) &&
                number(range.getValue("start")) < 0x8b
        }.map { obj("id" to it.getValue("id"), "sourceId" to str(sources.getValue("machine")),
            "callerId" to str("oa"), "reason" to it.getValue("reason")) }
        return obj("schemaVersion" to JsonPrimitive(1), "provider" to str("structural-call-population-input-v1"),
            "binding" to fragment.getValue("binding"), "sources" to JsonArray(
                (declarations + fragment.getValue("source").jsonObject).sortedBy { it.text("id") }),
            "oracleSites" to JsonArray(oracleSites.sortedBy { it.text("id") }),
            "recoveredSites" to fragment.getValue("sites"),
            "exclusions" to JsonArray(exclusions.sortedBy { it.text("id") }), "coverageGaps" to JsonArray(gaps))
    }
}
