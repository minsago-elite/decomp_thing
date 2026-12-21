package decompengine.oracle.structural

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
    data class Function(val id: String?, val start: Int, val space: String, val locators: List<JsonElement>,
                        val exclusion: JsonObject?)
    data class Selection(val owner: Function?, val target: Function?, val reasons: Set<String>)
    data class Composition(val ledger: JsonObject, val selection: Map<String, Selection>)

    private fun number(value: JsonElement) = value.jsonPrimitive.content.removePrefix("0x").toInt(16)

    private fun typed(row: JsonObject, field: String): Int? =
        row[field]?.takeUnless { it == JsonNull }?.jsonObject?.takeIf { it.text("decodedKind") == "address" }
            ?.getValue("decoded")?.let(::number)

    private fun machine(row: JsonObject, field: String): Int? =
        row[field]?.takeUnless { it == JsonNull }?.jsonObject?.getValue("offset")?.let(::number)

    fun verifyFunctionEvidence(source: SameLinkSourceBinding, oracle: StructuralFunctionOracleV1) {
        val verified = source.functionEvidence
        for (function in oracle.document.rows("functions")) {
            val expected = verified[function.text("id")]?.jsonObject
            require(expected != null && expected["rva"] == function["rva"]) { "selected-binding-mismatch" }
            val locators = function.rows("aliases").flatMap { it.rows("evidence") }
                .map { it.text("kind") to it.text("locator") }
            require(locators.size == 2 && locators.toSet() == setOf(
                "dwarf-subprogram" to expected.getValue("die").toString(),
                "elf-symbol" to expected.getValue("symbol").toString(),
            )) { "selected-binding-mismatch" }
        }
    }

    fun compose(
        source: SameLinkSourceBinding, oracle: StructuralFunctionOracleV1,
        boundary: StructuralSelectedBoundaryProjectionV1, fragment: JsonObject,
    ): Composition {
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
        val selection = sortedMapOf<String, Selection>()
        val exclusions = fragment.rows("exclusions").toMutableList()
        val functionEvidence = source.functionEvidence.values.map { it.jsonObject }

        fun function(locator: JsonElement?, key: String, kind: String, space: String): Function? {
            if (locator == null || locator == JsonNull) return null
            val evidence = functionEvidence.singleOrNull { it[key] == locator } ?: return null
            val start = number(evidence.getValue("rva"))
            val id = selectedId(oracle, boundary, locator.toString(), start, kind)
            val exclusion = id?.let(boundary.excludedFunctions::get)
            if (exclusion != null) {
                require(exclusion.evidence in oracle.expectedExcludedFunctions) { "selected-binding-mismatch" }
            }
            return Function(id, start, space, listOf(locator), exclusion?.evidence)
        }

        fun dwarfFunction(locator: JsonElement?) =
            function(locator, "die", "dwarf-subprogram", "dwarf-elf-va")

        fun symbolFunction(extent: JsonObject?): Function? {
            if (extent == null) return null
            val symbol = extent.getValue("symbol").jsonObject
            val locator = arr(str("elf-symbol"), symbol.getValue("file"), symbol.getValue("table"),
                symbol.getValue("index"))
            return function(locator, "symbol", "elf-symbol", "machine-elf-va")?.also {
                require(it.start == number(extent.getValue("start"))) { "selected-binding-mismatch" }
            }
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
            val owner: Function?
            val instruction: Int?
            val following: Int?
            var target: Function? = null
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
                val linkedOwner = requireNotNull(machineOwner)
                require(dwarfOwner != null && linkedOwner.start == dwarfOwner.start && linkedOwner.id == dwarfOwner.id &&
                    edge["owner"] == m.rows("linkedOwners").single()["symbol"]) { "selected-binding-mismatch" }
                owner = linkedOwner.copy(locators = dwarfOwner.locators + linkedOwner.locators)
                val linkedTarget = symbolFunction(m.rows("targetSymbols").single())
                val typedTarget = dwarfFunction(d.getValue("origins").jsonArray.single())
                require(linkedTarget != null && typedTarget != null && linkedTarget.start == typedTarget.start &&
                    linkedTarget.id == typedTarget.id && number(edge.getValue("targetRva")) == linkedTarget.start) {
                    "selected-binding-mismatch"
                }
                target = linkedTarget.copy(locators = typedTarget.locators + linkedTarget.locators)
            } else {
                require(members.size == 1)
                instruction = d?.let { typed(it, "instruction") } ?: m?.let { machine(it, "instruction") }
                following = d?.let { typed(it, "return") } ?: m?.let { machine(it, "return") }
                val objectExtent = m?.rows("objectOwners")?.singleOrNull()?.takeIf {
                    m["linkedBytes"] == JsonNull && instruction != null &&
                        instruction >= number(it.getValue("start")) && instruction < number(it.getValue("end"))
                }
                owner = dwarfOwner ?: machineOwner ?: objectExtent?.let {
                    val symbol = it.getValue("symbol").jsonObject
                    val locator = arr(str("elf-symbol"), symbol.getValue("file"), symbol.getValue("table"),
                        symbol.getValue("index"))
                    Function(null, number(it.getValue("start")), "machine-elf-section", listOf(locator), null)
                }
            }
            val raw = members.map { ref -> obj("sourceId" to str(sources.getValue(ref[0].jsonPrimitive.content)),
                "recordId" to ref[1]) }.sortedWith(compareBy({ it.text("sourceId") }, { it.text("recordId") }))
            val reasons = buildSet {
                if (owner?.id == null) add("unselected-owner")
                if (kind == "supported" && (target?.id == null || target.exclusion != null)) add("unselected-target")
                if (owner?.exclusion != null) add("selected-owner-exclusion")
            }
            require(selection.put(id, Selection(owner, target, reasons)) == null) { "duplicate-record" }
            if (owner?.id in boundary.excludedOracleIds) {
                exclusions += obj("id" to str(id), "side" to str("oracle"), "ownerId" to str(requireNotNull(owner?.id)),
                    "observations" to JsonArray(raw))
                continue
            }
            val supported = owner?.id != null && target?.id != null && target.id !in boundary.excludedOracleIds
            fun space(field: String) = when {
                supported -> "image"
                d != null -> "dwarf-elf-va"
                m?.get(field)?.takeUnless { it == JsonNull }?.jsonObject?.text("space") == "elf-section" ->
                    "machine-elf-section"
                else -> "machine-elf-va"
            }
            val projectedInstruction = if (kind == "supported" && !supported) typed(requireNotNull(d), "instruction")
                else instruction
            val projectedReturn = if (kind == "supported" && !supported) typed(requireNotNull(d), "return") else following
            oracleSites += obj("id" to str(id), "callerId" to (owner?.id?.let(::str) ?: JsonNull),
                "rawOwner" to coordinate(owner?.start, if (owner?.id != null) "image" else owner?.space ?: "image"),
                "instruction" to coordinate(projectedInstruction, space("instruction")),
                "return" to coordinate(projectedReturn, space("return")), "category" to str(if (supported) "internal" else "unknown"),
                "state" to str(if (supported) "observable" else "oracle-unobservable"),
                "targets" to if (supported) arr(obj("kind" to str("function"), "id" to str(requireNotNull(target.id))))
                    else JsonNull, "observations" to JsonArray(raw))
        }
        require(consumed == refs.toSet()) { "undisposed-record" }
        val declarations = roles.map { role ->
            val bytes = source.files.getValue("source/$role.json")
            obj("id" to str(sources.getValue(role)), "role" to str("oracle"), "sha256" to str(sha(bytes)),
                "bytes" to JsonPrimitive(bytes.size), "policySha256" to str(SameLinkSourceFixture.policy),
                "recordIds" to JsonArray(obligations.getValue(role).sorted().map(::str)))
        }
        val image = SameLinkSourceFixture.row(source.files.getValue("source/image.json"))
        fun gapOwner(range: JsonObject): String? {
            if (range["start"] == JsonNull || range["end"] == JsonNull) return null
            val start = number(range.getValue("start"))
            val end = number(range.getValue("end"))
            val origin = when (range.text("axis")) {
                "linked-section" -> image.rows("sections").singleOrNull {
                    it["file"] == range["file"] && it["index"] == range["section"]
                }?.getValue("vaddr")
                "object-section" -> image.rows("placements").singleOrNull {
                    it["object"] == range["file"] && it["inputSection"] == range["section"] &&
                        end <= number(it.getValue("size"))
                }?.getValue("start")
                else -> null
            }?.let(::number) ?: return null
            val claim = functionEvidence.singleOrNull {
                number(it.getValue("rva")) <= origin + start && origin + end <= number(it.getValue("endRva"))
            } ?: return null
            return function(claim.getValue("symbol"), "symbol", "elf-symbol", "machine-elf-va")
                ?.id?.takeIf { it in boundary.oracleFunctions }
        }
        val gaps = roles.flatMap { role ->
            census.getValue(role).rows("gaps").map { gap ->
                val range = gap.getValue("range").jsonObject
                require(gap.text("id") == "gap-" + sha(compact(arr(str("gap-v1"), str(role), range,
                    gap.getValue("reason")))))
                obj("id" to gap.getValue("id"), "sourceId" to str(sources.getValue(role)),
                    "callerId" to (gapOwner(range)?.let(::str) ?: JsonNull), "reason" to gap.getValue("reason"))
            }
        }.sortedBy { it.text("id") }
        val ledger = obj("schemaVersion" to JsonPrimitive(1), "provider" to str("structural-call-population-input-v1"),
            "binding" to fragment.getValue("binding"), "sources" to JsonArray(
                (declarations + fragment.getValue("source").jsonObject).sortedBy { it.text("id") }),
            "oracleSites" to JsonArray(oracleSites.sortedBy { it.text("id") }),
            "recoveredSites" to fragment.getValue("sites"),
            "exclusions" to JsonArray(exclusions.sortedBy { it.text("id") }), "coverageGaps" to JsonArray(gaps))
        return Composition(ledger, selection.toMap())
    }
}
