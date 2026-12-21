package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import java.io.InputStream
import kotlin.test.*
import kotlinx.serialization.json.*

/** Refusals adapted from candidate A and checked against predeclared fixture commitments. */
class SameLinkSourceRejectionTest {
    private val join = SameLinkSourceJoin

    @Test
    fun missingAndAlteredSealsStopBeforeTheLedger() {
        val case = SameLinkSourceSpecimens.prepare("adjacent")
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
        val expected = join.expected("adjacent")
        val original = join.events(expected)
        for (history in listOf(original.drop(1), original.reversed(), original.filterNot { it.action == "authorize" },
            original.map { if (it.ordinal == 3) it.copy(scope = "combined") else it },
            original.map { if (it.ordinal == 6) it.copy(actor = "recovery-author") else it },
            original.map { if (it.ordinal == 6) it.copy(time = original[1].time) else it },
            original.map { it.copy(evidence = "") })) {
            val error = assertFailsWith<IllegalArgumentException> {
                join.run("adjacent", expected, history, backing = { fail("opened $it under invalid history") },
                    onCombined = { fail("opened combined material under invalid history") })
            }
            assertEquals("unauthorized-access", error.message)
        }
    }

    private fun resource(name: String): InputStream =
        checkNotNull(javaClass.getResourceAsStream("/oracle/structural/same-link-source/$name"))

    @Test
    fun prematureCombinedMaterialOpenFailsWithNominalHistoryIntact() {
        val expected = join.expected("adjacent")
        val nominal = join.events(expected)
        val opens = mutableListOf<String>()
        val error = assertFailsWith<IllegalArgumentException> {
            join.run("adjacent", expected, nominal, backing = {
                opens.add(it)
                resource(it)
            }, onCombined = { opens.add("combined/$it") }) { openCombined ->
                openCombined()
            }
        }
        assertEquals("unauthorized-access", error.message)
        assertTrue(opens.isEmpty())
    }

    @Test
    fun sourceBackingCannotReenterProvidersOrOpenCombinedMaterial() {
        val expected = join.expected("adjacent")
        lateinit var openCombined: () -> Unit
        val opens = mutableListOf<String>()
        var checked = false
        val replay = join.run("adjacent", expected, backing = { name ->
            if (name == "source/adjacent.json") {
                assertTrue(opens.isEmpty())
                for (attempt in listOf(openCombined,
                    { SameLinkSourceSpecimens.prepare("adjacent"); Unit },
                    { join.run("adjacent", expected, backing = { error("nested backing opened") }); Unit })) {
                    val failure = assertFailsWith<IllegalArgumentException> { attempt() }
                    assertEquals("unauthorized-access", failure.message)
                }
                assertTrue(opens.isEmpty())
                checked = true
            }
            opens.add(name)
            resource(name)
        }, onCombined = { opens.add("combined/$it") }) { openCombined = it }
        assertTrue(checked)
        assertEquals(listOf("source/adjacent.json", "source/reconstruction-pins.json",
            "source/reconstruction-roles.json", "source/producer-roles.json", "source/material.json",
            "source/adjacent.image.json", "source/adjacent.dwarf.json", "source/adjacent.machine.json",
            "recovery/cases.json", "recovery/stripped.json", "combined/adjacent"), opens)
        join.assertCounts(replay, 2, 2, 2, 6, 0)
    }

    @Test
    fun activeAccessCallbackRejectsReentryForTheSameValidEventAndCompletesNormally() {
        val expected = join.expected("adjacent")
        val events = join.events(expected)
        val access = SameLinkSourceAccess(events, events)
        var opened = 0
        var nestedOpens = 0
        for (event in events) {
            access.access(event.actor, event.action, event.scope, event.subject, event.material,
                event.evidence) {
                opened++
                if (event == events.first()) {
                    val failure = assertFailsWith<IllegalArgumentException> {
                        access.access(event.actor, event.action, event.scope, event.subject, event.material,
                            event.evidence) { nestedOpens++; Unit }
                    }
                    assertEquals("unauthorized-access", failure.message)
                }
            }
        }
        access.verifyCompleted()
        assertEquals(events.size, opened)
        assertEquals(0, nestedOpens)
    }

    @Test
    fun expectationIdentityFieldsAreValidatedByConstructionAndCopyBeforeAnyOpen() {
        val expected = join.expected("adjacent")
        val invalidDocuments = listOf(
            JsonObject(expected.document + ("provider" to str("changed-provider"))),
            JsonObject(expected.document + ("schemaVersion" to JsonPrimitive(2))),
            JsonObject(expected.document + ("subject" to arr(str("fixture"), str("no-pair")))),
        )
        for ((index, document) in invalidDocuments.withIndex()) {
            val opens = mutableListOf<String>()
            val failure = assertFailsWith<IllegalArgumentException> {
                val changed = SameLinkSourceJoin.Expected(expected.case, document)
                join.run("adjacent", changed, backing = {
                    opens.add(it)
                    resource(it)
                }, onCombined = { opens.add("combined/$it") })
            }
            assertEquals("unauthorized-access", failure.message)
            assertTrue(opens.isEmpty(), "constructor field $index opened fixture material")

            val copiedOpens = mutableListOf<String>()
            val copyFailure = assertFailsWith<IllegalArgumentException> {
                expected.copy(document = document).also { copied ->
                    join.run("adjacent", copied, backing = {
                        copiedOpens.add(it)
                        resource(it)
                    }, onCombined = { copiedOpens.add("combined/$it") })
                }
            }
            assertEquals("unauthorized-access", copyFailure.message)
            assertTrue(copiedOpens.isEmpty(), "copy field $index opened fixture material")
        }
    }

    @Test
    fun wrongSubjectOpensNoSourceRecoveryOrCombinedMaterial() {
        val expected = join.expected("adjacent")
        val opens = mutableListOf<String>()
        val failure = assertFailsWith<IllegalArgumentException> {
            join.run("no-pair", expected, backing = {
                opens.add(it)
                resource(it)
            }, onCombined = { opens.add(it) })
        }
        assertEquals("unauthorized-access", failure.message)
        assertTrue(opens.isEmpty())
    }

    @Test
    fun reconstructionEnvelopeAndCatalogMustMatchFrozenExpectationsBeforeRecovery() {
        fun bytes(name: String) = resource("source/$name").use { it.readAllBytes() }
        val adjacent = row(bytes("adjacent.json"))
        val reconstruction = adjacent.getValue("reconstruction").jsonObject
        val copied = row(bytes("no-pair.json")).getValue("reconstruction")
        val producerBinding = JsonObject(adjacent - setOf("files", "functions", "reconstruction"))
        val coherentPrimarySubstitution = JsonObject(mapOf(
            "commitment" to str(sha(compact(producerBinding))),
            "dwarf" to adjacent.getValue("dwarf"),
            "machine" to adjacent.getValue("machine"),
            "typedSha256" to str(sha(compact(row(bytes("adjacent.dwarf.json"))))),
            "machineSha256" to str(sha(compact(row(bytes("adjacent.machine.json"))))),
        ))
        val envelope = "source/adjacent.json"
        val catalog = "source/reconstruction-roles.json"
        val pins = "source/reconstruction-pins.json"
        val controls = listOf(
            mapOf(envelope to compact(JsonObject(adjacent - "reconstruction"))),
            mapOf(envelope to compact(JsonObject(adjacent + ("reconstruction" to
                JsonObject(reconstruction + ("commitment" to str("0".repeat(64)))))))),
            mapOf(envelope to compact(JsonObject(adjacent + ("reconstruction" to copied)))),
            mapOf(catalog to "{}\n".encodeToByteArray()),
            mapOf(envelope to compact(JsonObject(adjacent + ("reconstruction" to coherentPrimarySubstitution))),
                catalog to bytes("producer-roles.json")),
            mapOf(pins to "{}\n".encodeToByteArray()),
        )
        val expected = join.expected("adjacent")
        for (overlays in controls) {
            val opened = mutableListOf<String>()
            val error = assertFailsWith<IllegalArgumentException> {
                join.run("adjacent", expected, backing = {
                    opened.add(it)
                    overlays[it]?.inputStream() ?: resource(it)
                }, onCombined = { fail("opened combined material with invalid reconstruction evidence") })
            }
            assertEquals("artifact-mismatch", error.message)
            assertTrue(opened.containsAll(overlays.keys.take(1)))
            assertTrue(opened.all { it.startsWith("source/") })
        }
    }

    @Test
    fun changedInputsBindingsCaseAndRehashedOutputAreRejected() {
        val case = SameLinkSourceSpecimens.prepare("adjacent")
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
        val case = SameLinkSourceSpecimens.prepare("adjacent")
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
        val source = SameLinkSourceSpecimens.prepare("adjacent").source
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
        val case = SameLinkSourceSpecimens.prepare("no-pair")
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
        val case = SameLinkSourceSpecimens.prepare("adjacent")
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
        val case = SameLinkSourceSpecimens.prepare("adjacent")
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
            val source = SameLinkSourceSpecimens.prepare(case)
            val expected = join.expected(case)
            val reasons = expected.document.getValue("reasons").jsonArray
            assertEquals("stop", expected.status)
            assertEquals(JsonNull, expected.document["expectedLedgerReport"])
            val failure = assertFailsWith<IllegalArgumentException> { join.run(case, expected) }
            assertEquals(reasons.single().jsonPrimitive.content, failure.message)
            assertEquals(reasons, row(join.externalStop(source, expected, requireNotNull(failure.message)))["reasons"])
        }
    }
}
