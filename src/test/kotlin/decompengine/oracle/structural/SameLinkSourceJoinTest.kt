package decompengine.oracle.structural

import decompengine.oracle.core.OracleJson
import decompengine.oracle.structural.SameLinkSourceFixture.A
import decompengine.oracle.structural.SameLinkSourceFixture.B
import decompengine.oracle.structural.SameLinkSourceFixture.BASE
import decompengine.oracle.structural.SameLinkSourceFixture.C
import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.coordinate
import decompengine.oracle.structural.SameLinkSourceFixture.fn
import decompengine.oracle.structural.SameLinkSourceFixture.locator
import decompengine.oracle.structural.SameLinkSourceFixture.obj
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.selectedId
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlin.test.*
import kotlinx.serialization.json.*

class SameLinkSourceJoinTest {
    private val fixture = SameLinkSourceFixture

    private data class Claim(val instruction: Int?, val following: Int?, val observedTarget: Int?,
                             val native: JsonArray)
    private data class Source(val subject: JsonArray, val role: String, val id: String, val bytes: ByteArray,
                              val records: List<String>, val obligations: List<String>)
    private data class Material(val rich: ByteArray, val oracle: ByteArray, val source: List<Source>,
                                val recovery: SameLinkSourceFixture.Recovery, val claims: List<Claim>,
                                val gap: Boolean) {
        fun sourceSeal() = sha(compact(obj(
            "schemaVersion" to JsonPrimitive(1), "provider" to str("call-pair-same-link-fixture-source-v1"),
            "policySha256" to str(SameLinkSourceFixture.policy),
            "rich" to str(sha(rich)), "functionOracle" to str(sha(oracle)),
            "gap" to JsonPrimitive(gap), "censuses" to JsonArray(source.map {
                arr(str(it.role), str(it.id), str(sha(it.bytes)), JsonArray(it.obligations.map(::str)))
            }),
            "groups" to JsonArray(claims.map {
                arr(JsonPrimitive(it.instruction), JsonPrimitive(it.following), JsonPrimitive(it.observedTarget), it.native)
            }),
        )))
    }

    private fun source(role: String, ordinals: List<String>, obligations: List<String>, case: String): Source {
        val subject = arr(str("fixture"), str(case))
        val caller = arr(str("dwarf"), JsonPrimitive(1), str("0x0"), str("0x10"), JsonPrimitive(46))
        fun ref(tuple: JsonArray) = "records/" + sha(compact(arr(str("record-v1"), tuple)))
        fun identity(id: String, kind: String): String {
            val file = "a/fixture/$id"
            val raw = "authored $case $id".encodeToByteArray()
            return sha(compact(arr(str("identity-v1"), obj(
                "id" to str(id), "kind" to str(kind), "name" to str(id), "version" to str("1"),
                "files" to arr(str(file))), arr(arr(str(file), JsonPrimitive(raw.size), str(sha(raw)))))))
        }
        val reader = identity(role, if (role == "dwarf") "dwarf-reader" else "machine-decoder")
        val producer = identity("producer", "producer")
        val native = ordinals.map { offset ->
            if (role == "dwarf") arr(str("dwarf"), JsonPrimitive(1), str("0x0"), str(offset), JsonPrimitive(72))
            else if (offset == "0x80" || offset == "0x85" && case != "no-pair") arr(
                str("object"), str("a/fixture/caller.o"), JsonPrimitive(2), str(offset),
                arr(JsonPrimitive(3), str("0x80"), str("0x8b"), JsonPrimitive(14)))
            else arr(str("linked"), str("a/fixture/rich"), JsonPrimitive(3), str(offset))
        }
        val records = native.map(::ref)
        val rows = native.zip(ordinals).map { (where, offset) ->
            val key = str(ref(where))
            if (role == "dwarf") {
                val following = if (offset == "0x20") 0x105 else 0x10a
                val returnAttribute = obj("ordinal" to JsonPrimitive(0), "code" to JsonPrimitive(125),
                    "encodedForm" to JsonPrimitive(1), "form" to JsonPrimitive(1), "offset" to str("0x21"),
                    "raw" to str(if (following == 0x105) "0501000000000000" else "0a01000000000000"),
                    "decodedKind" to str("address"), "decoded" to str(fixture.hex(following)))
                val origin = arr(str("dwarf"), JsonPrimitive(1), str("0x80"),
                    str(if (following == 0x105) "0x90" else "0xa0"), JsonPrimitive(46))
                val originAttribute = obj("ordinal" to JsonPrimitive(1), "code" to JsonPrimitive(127),
                    "encodedForm" to JsonPrimitive(16), "form" to JsonPrimitive(16), "offset" to str("0x29"),
                    "raw" to str(if (following == 0x105) "90000000" else "a0000000"),
                    "decodedKind" to str("reference"), "decoded" to origin)
                obj("id" to key, "locator" to where, "parent" to caller, "ancestors" to arr(), "children" to arr(),
                    "instruction" to JsonNull, "return" to returnAttribute, "attributes" to arr(returnAttribute, originAttribute),
                    "origins" to arr(origin), "reasonCodes" to arr())
            } else {
                val address = A + offset.drop(2).toInt(16)
                val ordinary = where[0] == str("object")
                val uncertain = case == "no-pair"
                val callee = if (address == 0x100) B else C
                obj("id" to key, "locator" to where, "kind" to str(if (ordinary) "ordinary-direct-call"
                    else if (uncertain) "possible-transfer" else "return"),
                    "objectBytes" to if (ordinary) str("e800000000") else JsonNull,
                    "linkedBytes" to str(if (uncertain) "0fff" else if (!ordinary) "c3"
                        else if (address == 0x100) "e85b000000" else "e876000000"),
                    "listingLine" to if (ordinary) JsonPrimitive(if (address == 0x100) 129 else 130) else JsonNull,
                    "assemblyLine" to if (ordinary) JsonPrimitive(if (address == 0x100) 129 else 130) else JsonNull,
                    "instruction" to coordinate(address, "elf-va"),
                    "return" to if (ordinary) coordinate(address + 5, "elf-va") else JsonNull,
                    "target" to if (ordinary) coordinate(callee, "elf-va") else JsonNull,
                    "objectReturn" to if (ordinary) str(fixture.hex(address + 5 - A)) else JsonNull,
                    "objectOwners" to arr(), "linkedOwners" to arr(), "targetSymbols" to arr(),
                    "relocations" to arr(), "unboundedRelocations" to arr(),
                    "reasonCodes" to if (ordinary) arr() else arr(str(if (uncertain) "unsupported-encoding" else "unsupported-transfer")))
            }
        }
        val bytes = compact(obj("provider" to str("call-pair-same-link-census-v1"), "schemaVersion" to JsonPrimitive(1),
            "role" to str(role), "count" to JsonPrimitive(records.size), "status" to str("complete"),
            "subject" to subject, "policySha256" to str(fixture.policy), "readerSha256" to str(reader),
            "producerSha256" to str(producer), "records" to JsonArray(rows.sortedBy { it.getValue("locator").toString() }),
            "inputs" to arr(str(if (role == "dwarf") "a/fixture/rich" else "a/fixture/caller.o")),
            "coverage" to arr(), "gaps" to arr(), "errors" to arr()))
        val id = "oracle-" + sha(compact(arr(str("source-v1"), subject, str(reader), str(producer),
            str(fixture.policy), str("oracle"), str(role), str(sha(bytes)))))
        return Source(subject, role, id, bytes, records, obligations.map { records[ordinals.indexOf(it)] })
    }

    private fun material(noPair: Boolean = false, gap: Boolean = false, exclude: Boolean = false,
                         swap: Boolean = false): Material {
        val rich = fixture.elf(true, noPair)
        val stripped = fixture.elf(false, noPair)
        val oracle = fixture.oracleBytes(rich, stripped, exclude)
        val model = fixture.modelBytes(stripped)
        val case = if (noPair) "no-pair" else if (exclude) "excluded" else "adjacent"
        val dwarf = if (noPair) source("dwarf", listOf("0x20"), listOf("0x20"), case)
                    else source("dwarf", listOf("0x20", "0x30"), listOf("0x20", "0x30"), case)
        val machine = if (noPair) source("machine", listOf("0x85"), listOf("0x85"), case)
                      else source("machine", listOf("0x80", "0x85", "0x8a", "0xe0", "0x100"), listOf("0x80", "0x85"), case)
        fun ref(role: Source, index: Int) = arr(str(role.role), str(role.records[index]))
        val claims = if (noPair) listOf(Claim(null, 0x105, null, arr(ref(dwarf, 0))),
                                       Claim(0x105, null, null, arr(ref(machine, 0)))) else listOf(
            Claim(0x100, 0x105, B, arr(ref(dwarf, 0), ref(machine, 0))),
            Claim(0x105, 0x10a, C, arr(ref(dwarf, 1), ref(machine, 1))),
        )
        val sites = if (noPair) listOf(0x105 to C)
                    else if (swap) listOf(0x100 to C, 0x105 to B) else listOf(0x100 to B, 0x105 to C)
        return Material(rich, oracle, listOf(dwarf, machine), fixture.recovery(stripped, model, sites), claims, gap)
    }

    private data class Projection(val report: JsonObject, val input: ByteArray, val observation: ByteArray,
                                  val fragment: ByteArray, val reportHash: String)

    private fun join(material: Material, sourceSeal: String, recoverySeal: String,
                     history: List<SameLinkSourceFixture.Event>,
                     transform: (ByteArray) -> ByteArray = { it }): Projection {
        fixture.authorize(history, sourceSeal, recoverySeal)
        val native = material.recovery
        require(material.sourceSeal() == sourceSeal && native.seal() == recoverySeal) { "selected-binding-mismatch" }
        val frozen = NativeRecoveredCallPopulationV1.freeze(native.manifest, native.observations, native.model, native.bindings)
        assertFalse(frozen.productionVerified)
        fixture.checkGeometry(material.rich)
        fixture.checkGeometry(native.stripped)
        fun loads(bytes: ByteArray) = bytes.copyOfRange(0, 0x280).apply { fill(0, 60, 64) }
        assertContentEquals(loads(material.rich), loads(native.stripped))
        return fixture.withOracle(material.oracle) { oracle ->
            require(oracle.scope == "fixture" && oracle.artifactManifestSha256 == null)
            assertEquals(sha(material.oracle), oracle.snapshot.sha256)
            for ((twin, bytes) in listOf("rich" to material.rich, "stripped" to native.stripped)) {
                val artifact = oracle.artifacts.getValue(twin)
                assertEquals(sha(bytes), artifact.inputSha256)
                assertEquals(fixture.ranges, artifact.executableRvaRanges)
                assertEquals(BASE, artifact.elfImageBase)
            }
            assertEquals(decompengine.project.NativeCallAddressV1(1, "0".repeat(16)), native.bindings.imageBase)
            val independentlyObserved = StructuralBoundaryReplayV1.observeSelected(oracle, "stripped", native.model, BASE)
            val verified = StructuralBoundaryReplayV1.verifySelected(
                oracle, "stripped", native.model, BASE, transform(independentlyObserved.canonicalBytes))
            val boundary = StructuralSelectedBoundaryProjectionV1.fromObservation(verified.canonicalBytes)
            assertEquals(sha(native.stripped), boundary.inputSha256)
            assertEquals(sha(native.model), boundary.programModelSha256)
            assertEquals(native.model.size.toLong(), boundary.programModelBytes)
            assertEquals(sha(material.oracle), boundary.functionOracleSha256)
            assertEquals(fixture.ranges, boundary.executableRvaRanges)
            assertFalse(boundary.productionVerified)
            assertEquals("stripped", boundary.twin)
            assertEquals(BASE, boundary.selectedModelImageBase)
            assertEquals(sha(verified.canonicalBytes), boundary.boundaryObservationSha256)
            assertEquals(setOf(fn(A), fn(B), fn(C)), boundary.recoveredFunctions.keys + boundary.ignoredRecoveredIds)
            assertEquals(setOf("oa", "ob", "oc"), boundary.oracleFunctions.keys + boundary.excludedOracleIds)
            val raw = row(frozen.rawObservationBytes).rows("records")
            val expectedSequence = List(3) { "function" } + List(raw.size - 6) { "site" } + List(3) { "function-summary" }
            assertEquals(expectedSequence, raw.map { it.text("recordKind") })
            val fragmentBytes = frozen.project(boundary)
            val fragment = row(fragmentBytes)
            val binding = obj("inputSha256" to str(sha(native.stripped)), "programModelSha256" to str(sha(native.model)),
                "boundaryObservationSha256" to str(sha(verified.canonicalBytes)), "externalNamespaceSha256" to JsonNull)
            assertEquals(binding, fragment["binding"])
            val owner = selectedId(oracle, boundary, locator("oa"), A)
            assertEquals(owner, selectedId(oracle, boundary, fixture.symbolLocator(1), A, "elf-symbol"))
            val siteRows = mutableListOf<JsonObject>()
            val exclusions = fragment.rows("exclusions").toMutableList()
            val subjects = material.source.associateBy { it.role }
            val used = mutableSetOf<Pair<String, String>>()
            for (claim in material.claims) {
                val refs = claim.native.map {
                    val pair = it.jsonArray
                    val source = subjects.getValue(pair[0].jsonPrimitive.content)
                    val record = pair[1].jsonPrimitive.content
                    require(used.add(source.role to record)) { "duplicate-record" }
                    obj("sourceId" to str(source.id), "recordId" to str(record))
                }.sortedWith(compareBy({ it.text("sourceId") }, { it.text("recordId") }))
                val id = "site-" + sha(compact(arr(str("group-v1"), material.source.first().subject, claim.native)))
                if (owner in boundary.excludedOracleIds) {
                    requireNotNull(owner)
                    exclusions += obj("id" to str(id), "side" to str("oracle"), "ownerId" to str(owner),
                        "observations" to JsonArray(refs))
                    continue
                }
                val target = claim.observedTarget?.let {
                    val id = selectedId(oracle, boundary, locator(if (it == B) "ob" else "oc"), it)
                    assertEquals(id, selectedId(oracle, boundary, fixture.symbolLocator(if (it == B) 2 else 3),
                        it, "elf-symbol"))
                    id
                }
                val supported = owner != null && target != null
                val space = if (supported) "image" else if (claim.instruction != null) "machine-elf-va" else "dwarf-elf-va"
                siteRows += obj("id" to str(id), "callerId" to (owner?.let(::str) ?: JsonNull), "rawOwner" to coordinate(A),
                    "instruction" to coordinate(claim.instruction, space), "return" to coordinate(claim.following, space),
                    "category" to str(if (supported) "internal" else "unknown"),
                    "state" to str(if (supported) "observable" else "oracle-unobservable"),
                    "targets" to if (supported) arr(obj("kind" to str("function"), "id" to str(requireNotNull(target)))) else JsonNull,
                    "observations" to JsonArray(refs))
            }
            require(used == material.source.flatMap { s -> s.obligations.map { s.role to it } }.toSet()) { "undisposed-record" }
            val oracleSources = material.source.map { source ->
                obj("id" to str(source.id), "role" to str("oracle"), "sha256" to str(sha(source.bytes)),
                    "bytes" to JsonPrimitive(source.bytes.size), "policySha256" to str(fixture.policy),
                    "recordIds" to JsonArray(source.obligations.sorted().map(::str)))
            }
            val gap = if (material.gap) arr(obj("id" to str("gap-3b91cb7248cd593329ec8b3347da63177be2a3d3703903985ed437c455e84920"),
                "sourceId" to str(subjects.getValue("machine").id), "callerId" to str("oa"),
                "reason" to str("unclaimed-range"))) else arr()
            val input = obj("schemaVersion" to JsonPrimitive(1), "provider" to str("structural-call-population-input-v1"),
                "binding" to binding, "sources" to JsonArray((oracleSources + fragment.getValue("source").jsonObject)
                    .sortedBy { it.text("id") }),
                "oracleSites" to JsonArray(siteRows.sortedBy { it.text("id") }), "recoveredSites" to fragment.getValue("sites"),
                "exclusions" to JsonArray(exclusions.sortedBy { it.text("id") }), "coverageGaps" to gap)
            val limits = StructuralCallPopulationLimitsV1()
            val inputBytes = OracleJson.canonicalBytes(input, limits.json())
            val report = StructuralCallPopulationV1.derive(inputBytes, boundary, limits)
            StructuralCallPopulationV1.validateReport(inputBytes, boundary, report, limits)
            val result = row(report)
            for (flag in listOf("productionVerified", "scored", "complete", "releaseEligible", "negativeCoverageAuthenticated",
                "otherTwinAvailable")) assertEquals(JsonPrimitive(false), result[flag], flag)
            assertEquals("untrusted-population-projection", result.text("authority"))
            Projection(result, inputBytes, verified.canonicalBytes, fragmentBytes, sha(report))
        }
    }

    private fun join(material: Material): Projection {
        val source = material.sourceSeal()
        val recovery = material.recovery.seal()
        return join(material, source, recovery, fixture.events(source, recovery))
    }

    private fun expectCounts(value: Projection, exact: Int, oracle: Int, recovered: Int, raw: Int, unresolved: Int) {
        val metrics = value.report.getValue("metrics").jsonObject
        for ((field, count) in mapOf("exact" to exact, "oracleDenominator" to oracle, "recoveredDenominator" to recovered)) {
            assertEquals(JsonPrimitive(count), metrics[field], field)
        }
        assertEquals(JsonPrimitive(raw), value.report["rawObservationCount"])
        assertEquals(JsonPrimitive(raw), value.report["rawObservationDispositionCount"])
        assertEquals(JsonPrimitive(unresolved), value.report["unresolvedRecoveredCount"])
    }

    @Test
    fun `adjacent source witnesses bind exact selected calls and census references`() {
        val first = join(material())
        expectCounts(first, 2, 2, 2, 6, 0)
        val second = join(material())
        assertContentEquals(first.observation, second.observation)
        assertContentEquals(first.input, second.input)
        assertEquals(first.report, second.report)
        assertEquals(listOf(
            "d962957dd943a0254524fd7a15ca08a9a442239ef5db94542eae9b839a740086",
            "7754927a19e83abc831a968539ed62b7e87cf1164559613a7088948b18ea3bc3",
            "e405c8c4ee763d905869206f960c51a3c86cb811e3aca4e287ff09311e53ef3a",
            "ef60185d95f5e1d44de0c9ad6dffbb2a2d8d47663a12d2c99f54aa0d42106aed",
        ), listOf(sha(first.observation), sha(first.fragment), sha(first.input), first.reportHash))
        val swapped = join(material(swap = true))
        expectCounts(swapped, 0, 2, 2, 6, 0)
        assertEquals(JsonPrimitive(2), swapped.report.getValue("outcomes").jsonObject["contradicted"])
    }

    @Test
    fun `equal values of different kinds remain unobservable even with a gap`() {
        for (gap in listOf(false, true)) {
            val result = join(material(noPair = true, gap = gap))
            expectCounts(result, 0, 2, 1, 3, 1)
            assertEquals(JsonPrimitive(2), result.report.getValue("outcomes").jsonObject["oracle-unobservable"])
            assertTrue(row(result.input).rows("oracleSites").all { it["targets"] == JsonNull })
            assertEquals(if (gap) 1 else 0, row(result.input).rows("coverageGaps").size)
        }
    }

    @Test
    fun `only exact selected owner exclusions remove sites and keep the raw count`() {
        val result = join(material(exclude = true))
        expectCounts(result, 0, 0, 0, 6, 0)
        val exclusions = row(result.input).rows("exclusions")
        assertEquals(4, exclusions.size)
        assertEquals(setOf("oa", fn(A)), exclusions.map { it.text("ownerId") }.toSet())
    }

    @Test
    fun `changed inputs and unauthorized first reads fail binding and replay`() {
        val data = material()
        val source = data.sourceSeal()
        val recovery = data.recovery.seal()
        val history = fixture.events(source, recovery)
        for (events in listOf(history.drop(1), history.reversed(), history.toMutableList().apply {
            this[2] = this[2].copy(actor = "recovery-author")
        }, history.map { it.copy(witness = "") })) {
            assertFailsWith<IllegalArgumentException> { join(data, source, recovery, events) }
        }
        val replaced = data.copy(recovery = data.recovery.copy(model = data.recovery.model + 0x20.toByte()))
        assertFailsWith<IllegalArgumentException> { join(replaced, source, recovery, history) }
        assertFails { replaced.recovery.seal() }
        assertFails { join(data, source, recovery, history) { it + 0x20.toByte() } }
        val relabeled = data.copy(oracle = data.oracle + 0x20.toByte())
        assertFailsWith<IllegalArgumentException> { join(relabeled, source, recovery, history) }
    }
}
