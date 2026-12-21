package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlin.test.*
import kotlinx.serialization.json.*

/** Refusals adapted from candidate A and checked against predeclared fixture commitments. */
class SameLinkSourceRejectionTest {
    private val join = SameLinkSourceJoin

    @Test
    fun missingAndAlteredSealsStopBeforeTheLedger() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        for ((source, recovery) in listOf(null to expected.recovery, expected.source to null,
            expected.recovery to expected.recovery, expected.source to "altered")) {
            val failure = assertFailsWith<IllegalArgumentException> {
                join.run(case, expected, suppliedSourceSeal = source, suppliedRecoverySeal = recovery)
            }
            val stop = row(join.externalStop(case, expected, requireNotNull(failure.message)))
            assertEquals("call-pair-same-link-fixture-stop-v1", stop.text("provider"))
            assertEquals(case.source.subject, stop["subject"])
            val paths = stop.rows("evidence").map { it.text("path") }
            assertEquals(paths.distinct().sorted(), paths)
            assertFalse(stop.containsKey("ledgerInput"))
        }
    }

    @Test
    fun missingHistoryPreSealAccessAndUnauthorizedActorsRefuseCombinedAccess() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        val original = join.events(expected)
        for (history in listOf(original.drop(1), original.reversed(), original.filterNot { it.action == "authorize" },
            original.map { if (it.ordinal == 3) it.copy(scope = "combined") else it },
            original.map { if (it.ordinal == 6) it.copy(actor = "recovery-author") else it },
            original.map { if (it.ordinal == 6) it.copy(time = original[1].time) else it },
            original.map { it.copy(evidence = "") })) {
            val error = assertFailsWith<IllegalArgumentException> { join.run(case, expected, history) }
            assertEquals("unauthorized-access", error.message)
        }
    }

    @Test
    fun prematureCombinedMaterialOpenFailsWithNominalHistoryIntact() {
        val expected = join.expected("adjacent")
        val nominal = join.events(expected)
        var materialOpened = false
        val error = assertFailsWith<IllegalArgumentException> {
            join.run("adjacent", expected, nominal) { gate ->
                gate.access("fixture-joiner", "open", "combined", expected.case,
                    listOf(expected.source, expected.recovery), "first-combined-open-audit") {
                    materialOpened = true
                }
            }
        }
        assertEquals("unauthorized-access", error.message)
        assertFalse(materialOpened)
    }

    @Test
    fun priorResealingCannotRunInsideAnOpenMaterialProvider() {
        val expected = join.expected("adjacent")
        var reopened = false
        val error = assertFailsWith<IllegalArgumentException> {
            join.run("adjacent", expected) { gate ->
                gate.access("source-author", "open", "source", expected.case, listOf(expected.source),
                    "source-material-audit") {
                    gate.access("source-author", "seal", "source", expected.case, listOf(expected.source),
                        "source-seal-audit") {}
                    gate.access("source-author", "open", "source", expected.case, listOf(expected.source),
                        "source-material-audit") { reopened = true }
                }
            }
        }
        assertEquals("unauthorized-access", error.message)
        assertFalse(reopened)
    }

    @Test
    fun changedInputsBindingsCaseAndRehashedOutputAreRejected() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        val native = case.recovery
        for (changed in listOf(native.copy(stripped = native.stripped + 0x20.toByte()),
            native.copy(model = native.model + 0x20.toByte()), native.copy(manifest = native.manifest + 0x20.toByte()),
            native.copy(observations = native.observations + 0x20.toByte()),
            native.copy(bindings = native.bindings.copy(compilerSpecId = "changed")))) {
            assertFails { join.run(case.copy(recovery = changed), expected) }
        }
        assertFails { join.run(case, join.expected("excluded")) }
        assertFails { join.run(case, expected) { it + 0x20.toByte() } }
        val changed = JsonObject(expected.document + ("expectedLedgerReport" to sameLinkFileBinding(
            "replay/ledger-report.json", "{}\n".encodeToByteArray())))
        val mismatch = assertFailsWith<IllegalArgumentException> {
            join.run(case, SameLinkSourceJoin.Expected(expected.case, changed))
        }
        assertEquals("replay-output-mismatch", mismatch.message)
    }

    @Test
    fun changedObservationImagePolicyAndPartitionsFailExactBoundaryReplay() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        val other = str("0".repeat(64))
        val edits = mapOf("twin" to str("rich"), "inputSha256" to other, "selectedModelImageBase" to str("0x80"),
            "programModelSha256" to other, "functionOracleSha256" to other, "executableRvaRanges" to arr(),
            "policy" to JsonObject(emptyMap()), "result" to JsonObject(emptyMap()), "releaseEligible" to JsonPrimitive(true))
        val encoder = StructuralJsonEncoder(StructuralBoundaryReplayV1Limits.HARD_MAXIMUM_REPORT_BYTES,
            pretty = true, ensureAscii = true)
        for ((key, replacement) in edits) {
            assertFails("selected observation allowed changing " + key) {
                join.run(case, expected) { original ->
                    encoder.encode(JsonObject(row(original) + (key to replacement)))
                }
            }
        }
    }

    @Test
    fun wrongOwnerWithOtherwiseResolvedTargetsFailsTheOriginalFunctionEvidence() {
        val source = join.material("adjacent").source
        val verified = source.functionEvidence
        val altered = JsonObject(verified + ("oa" to JsonObject(verified.getValue("oa").jsonObject +
            ("die" to verified.getValue("ob").jsonObject.getValue("die")))))
        val substituted = source.copy(files = source.files + ("fixture/function-evidence.json" to compact(altered)))
        SameLinkSourceFixture.withOracle(source.oracle) { oracle ->
            val failure = assertFailsWith<IllegalArgumentException> {
                SameLinkSourceProjection.verifyFunctionEvidence(substituted, oracle)
            }
            assertEquals("selected-binding-mismatch", failure.message)
        }
    }

    @Test
    fun missingCensusProducesExternalStopWithoutSubstitutingAnEmptyCensus() {
        val case = join.material("no-pair")
        val expected = join.expected("no-pair")
        val missing = case.copy(source = case.source.copy(files = case.source.files - "source/machine.json"))
        val failure = assertFailsWith<IllegalArgumentException> { join.run(missing, expected) }
        assertEquals("dependency-unavailable", failure.message)
        val stop = row(join.externalStop(missing, expected, requireNotNull(failure.message)))
        assertEquals(arr(str("dependency-unavailable")), stop["reasons"])
        assertTrue(stop.rows("evidence").none { it.text("path") == "source/machine.json" })
    }

    @Test
    fun reSealingSwappedWitnessesCannotReplaceTheFrozenSource() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        val source = case.source
        val edges = source.document.rows("associations")
        val swapped = edges.reversed().mapIndexed { index, edge ->
            JsonObject(edge + ("machine" to edges[index].getValue("machine")))
        }
        val former = source.document.rows("groups").filter { it.text("kind") == "supported" }
        val replacements = former.map { group ->
            val members = group.getValue("members").jsonArray
            val other = former.single { it != group }.getValue("members").jsonArray
            val newMembers = arr(other[0], members[1])
            val id = "site-" + sha(compact(arr(str("group-v1"), source.subject, newMembers)))
            JsonObject(group + mapOf("members" to newMembers, "id" to str(id)))
        }
        val groups = (source.document.rows("groups") - former.toSet() + replacements).sortedBy { it.text("id") }
        val mapping = groups.flatMap { group -> group.getValue("members").jsonArray.map { it to group.getValue("id") } }.toMap()
        val dispositions = source.document.rows("dispositions").map { row ->
            JsonObject(row + ("group" to mapping.getValue(row.getValue("raw"))))
        }
        val altered = source.copy(document = JsonObject(source.document + mapOf(
            "associations" to JsonArray(swapped), "groups" to JsonArray(groups), "dispositions" to JsonArray(dispositions))))
        assertNotEquals(expected.source, altered.commitment)
        assertFails { join.run(case.copy(source = altered), expected, suppliedSourceSeal = altered.commitment) }
        assertFails { join.run(case.copy(source = altered), expected) }
    }

    @Test
    fun consistentlyDroppedD1AndItsDispositionCannotReplaceFrozenMembership() {
        val case = join.material("adjacent")
        val expected = join.expected("adjacent")
        val source = case.source
        val typed = source.census("dwarf")
        val removed = typed.rows("records").first().text("id")
        val path = "source/dwarf.json"
        val newCensus = JsonObject(typed + mapOf("count" to JsonPrimitive(1),
            "records" to JsonArray(typed.rows("records").filterNot { it.text("id") == removed })))
        val bytes = compact(newCensus)
        val sourceDecl = source.document.getValue("dwarf").jsonObject
        val newId = "oracle-" + sha(compact(arr(str("source-v1"), source.subject,
            newCensus.getValue("readerSha256"), newCensus.getValue("producerSha256"),
            newCensus.getValue("policySha256"), str("oracle"), str("dwarf"), str(sha(bytes)))))
        val artifacts = source.document.rows("artifacts").map { artifact ->
            if (artifact.text("path") == path) JsonObject(artifact + mapOf(
                "bytes" to JsonPrimitive(bytes.size), "sha256" to str(sha(bytes)))) else artifact
        }
        val edges = source.document.rows("associations").filterNot { it.text("dwarf") == removed }
        val dropped = source.document.rows("groups").single { group -> arr(str("dwarf"), str(removed)) in
            group.getValue("members").jsonArray }
        val singleton = arr(dropped.getValue("members").jsonArray[1])
        val id = "site-" + sha(compact(arr(str("group-v1"), source.subject, singleton)))
        val reasons = arr(str("missing-typed-record"))
        val group = JsonObject(dropped + mapOf("id" to str(id), "kind" to str("unresolved"),
            "members" to singleton, "reasons" to reasons))
        val groups = (source.document.rows("groups") - dropped + group).sortedBy { it.text("id") }
        val dispositions = source.document.rows("dispositions").filterNot { it.getValue("raw") == arr(str("dwarf"), str(removed)) }
            .map { record -> if (record.getValue("raw") == singleton.single()) JsonObject(record + mapOf(
                "group" to str(id), "kind" to str("unresolved"), "reasons" to reasons)) else record }
        val altered = source.copy(files = source.files + (path to bytes), document = JsonObject(source.document + mapOf(
            "dwarf" to JsonObject(sourceDecl + ("id" to str(newId))), "artifacts" to JsonArray(artifacts),
            "associations" to JsonArray(edges), "groups" to JsonArray(groups), "dispositions" to JsonArray(dispositions))))
        assertEquals(1, altered.census("dwarf").rows("records").size)
        assertFails { join.run(case.copy(source = altered), expected, suppliedSourceSeal = altered.commitment) }
        assertFails { join.run(case.copy(source = altered), expected) }
    }

    @Test
    fun bothConflictDirectionsAndFailedPrefixStopWithoutLedgerOutput() {
        for (case in listOf("conflict-instruction", "conflict-return", "failed-after-second", "no-pair-failed")) {
            val source = join.material(case)
            val expected = join.expected(case)
            val reasons = expected.document.getValue("reasons").jsonArray
            assertEquals("stop", expected.status)
            assertEquals(JsonNull, expected.document["expectedLedgerReport"])
            val failure = assertFailsWith<IllegalArgumentException> { join.run(source, expected) }
            assertEquals(reasons.single().jsonPrimitive.content, failure.message)
            assertEquals(reasons, row(join.externalStop(source, expected, requireNotNull(failure.message)))["reasons"])
        }
    }
}
