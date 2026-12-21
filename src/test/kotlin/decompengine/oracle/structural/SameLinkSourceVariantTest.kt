package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.fn
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlin.test.*
import kotlinx.serialization.json.*

/** Cases adapted from candidate A's Kotlin variants and exercised on the sealed raw source. */
class SameLinkSourceVariantTest {
    private fun replay(case: String) = SameLinkSourceJoin.run(case, SameLinkSourceJoin.expected(case))

    @Test
    fun noPairAndGapKeepDifferentKindsUnobservable() {
        for (case in listOf("no-pair", "no-pair-gap")) {
            val result = replay(case)
            SameLinkSourceJoin.assertCounts(result, 0, 2, 1, 3, 1)
            val sites = row(result.input).rows("oracleSites")
            assertTrue(sites.all { it["targets"] == JsonNull && it.text("state") == "oracle-unobservable" })
            val typed = sites.single { it["instruction"] == JsonNull }
            val machine = sites.single { it["return"] == JsonNull }
            assertEquals(SameLinkSourceFixture.coordinate(0x105, "dwarf-elf-va"), typed["return"])
            assertEquals(SameLinkSourceFixture.coordinate(0x105, "machine-elf-va"), machine["instruction"])
            val gaps = row(result.input).rows("coverageGaps")
            assertEquals(if (case == "no-pair") 2 else 3, gaps.size)
            if (case == "no-pair-gap") {
                val hole = gaps.single {
                    it.text("id") == "gap-3b91cb7248cd593329ec8b3347da63177be2a3d3703903985ed437c455e84920"
                }
                assertEquals("oa", hole.text("callerId"))
                assertEquals("unclaimed-range", hole.text("reason"))
            }
        }
    }

    @Test
    fun swappedSourceAndNativeTargetsHaveDifferentDisposition() {
        val source = replay("swapped-targets")
        SameLinkSourceJoin.assertCounts(source, 0, 4, 2, 6, 2)
        assertTrue(row(source.input).rows("oracleSites").all { it["targets"] == JsonNull })
        val native = replay("native-swap")
        SameLinkSourceJoin.assertCounts(native, 0, 2, 2, 6, 0)
        assertEquals(JsonPrimitive(2), native.report.getValue("outcomes").jsonObject["contradicted"])
    }

    @Test
    fun missingEmptyAndUnresolvedCensusesKeepDistinctObligations() {
        val onlySecond = replay("only-second")
        SameLinkSourceJoin.assertCounts(onlySecond, 1, 2, 2, 5, 1)
        val empty = replay("empty-typed")
        SameLinkSourceJoin.assertCounts(empty, 0, 2, 2, 4, 2)
        val unresolved = replay("addrx-unresolved")
        SameLinkSourceJoin.assertCounts(unresolved, 0, 3, 2, 5, 2)
        val unresolvedTyped = row(unresolved.input).rows("oracleSites").single { it["return"] == JsonNull &&
            it["instruction"] == JsonNull }
        assertEquals(JsonNull, unresolvedTyped["targets"])
        assertEquals("oa", unresolvedTyped.text("callerId"))
    }

    @Test
    fun excludedOwnerAndExcludedTargetAffectOnlyTheirOwnSites() {
        val excluded = replay("excluded")
        SameLinkSourceJoin.assertCounts(excluded, 0, 0, 0, 6, 0)
        val exclusions = row(excluded.input).rows("exclusions")
        assertEquals(4, exclusions.size)
        assertEquals(setOf("oa", fn(0x80)), exclusions.map { it.text("ownerId") }.toSet())
        val targetExcluded = replay("target-excluded")
        val input = row(targetExcluded.input)
        assertTrue(input.rows("exclusions").isEmpty())
        assertEquals(setOf("oa"), input.rows("oracleSites").map { it.text("callerId") }.toSet())
        val quarantined = input.rows("oracleSites").single { it["targets"] == JsonNull }
        assertEquals(JsonNull, quarantined["instruction"])
        assertEquals(SameLinkSourceFixture.coordinate(0x105, "dwarf-elf-va"), quarantined["return"])
        assertEquals(SameLinkSourceFixture.coordinate(0x80), quarantined["rawOwner"])
    }

    @Test
    fun missingSelectedOwnerAndTargetPreserveOnlyVerifiedOriginalEvidence() {
        val owner = row(replay("caller-missing").input).rows("oracleSites")
        assertTrue(owner.all { it["callerId"] == JsonNull && it["targets"] == JsonNull &&
            it["rawOwner"] == SameLinkSourceFixture.coordinate(0x80, "machine-elf-va") &&
            it["instruction"] == JsonNull })
        val target = row(replay("target-missing").input).rows("oracleSites").single { it["targets"] == JsonNull }
        assertEquals("oa", target.text("callerId"))
        assertEquals(SameLinkSourceFixture.coordinate(0x105, "dwarf-elf-va"), target["return"])
        assertEquals(JsonNull, target["instruction"])
    }

    @Test
    fun selectionEvidenceIsBoundToEachOriginalGroupAndExactFunction() {
        fun check(case: String, ownerId: String?, ownerExcluded: Boolean,
                  firstTarget: String?, firstExcluded: Boolean, firstReasons: Set<String>, secondReasons: Set<String>) {
            val result = replay(case)
            val source = SameLinkSourceSpecimens.prepare(case).source
            val supported = source.document.rows("associations").filter { it.text("status") == "supported" }
                .associateBy { it.text("targetRva") }
            val groups = source.document.rows("groups").filter { it.text("kind") == "supported" }
            assertEquals(2, groups.size)
            data class Target(val rva: String, val id: String?, val excluded: Boolean, val reasons: Set<String>)
            for ((target, selectionId, excluded, reasons) in listOf(
                Target("0x160", firstTarget, firstExcluded, firstReasons),
                Target("0x180", "oc", false, secondReasons),
            )) {
                val edge = supported.getValue(target)
                val group = groups.single { group ->
                    val members = group.getValue("members").jsonArray.map { it.jsonArray[1].jsonPrimitive.content }
                    members == listOf(edge.text("dwarf"), edge.text("machine"))
                }
                val id = group.text("id")
                val evidence = result.selection.getValue(id)
                assertEquals(reasons, evidence.reasons)
                val owner = assertNotNull(evidence.owner)
                val checkedTarget = assertNotNull(evidence.target)
                assertEquals(ownerId, owner.id)
                assertEquals(0x80, owner.start)
                assertEquals(selectionId, checkedTarget.id)
                assertEquals(target.removePrefix("0x").toInt(16), checkedTarget.start)
                val ownerClaims = source.functionEvidence.getValue("oa").jsonObject
                val targetClaims = source.functionEvidence.getValue(if (target == "0x160") "ob" else "oc").jsonObject
                assertEquals(listOf(ownerClaims.getValue("die"), ownerClaims.getValue("symbol")), owner.locators)
                assertEquals(listOf(targetClaims.getValue("die"), targetClaims.getValue("symbol")), checkedTarget.locators)
                assertEquals(ownerExcluded, owner.exclusion != null)
                assertEquals(excluded, checkedTarget.exclusion != null)
                if (ownerExcluded) assertEquals("oa", owner.exclusion?.text("oracleId"))
                if (excluded == true) assertEquals("ob", checkedTarget.exclusion?.text("oracleId"))
                val input = row(result.input)
                val projection = input.rows(if (ownerExcluded) "exclusions" else "oracleSites").single { it.text("id") == id }
                val key = if (ownerExcluded) "ownerId" else "callerId"
                assertEquals(ownerId, projection[key]?.jsonPrimitive?.contentOrNull)
            }
        }

        check("caller-missing", null, false, "ob", false, setOf("unselected-owner"), setOf("unselected-owner"))
        check("target-missing", "oa", false, null, false, setOf("unselected-target"), emptySet())
        check("target-excluded", "oa", false, "ob", true, setOf("unselected-target"), emptySet())
        check("excluded", "oa", true, "ob", false, setOf("selected-owner-exclusion"), setOf("selected-owner-exclusion"))
    }

    @Test
    fun knownTargetWithUnknownOwnerDoesNotGetAnAnchor() {
        val unknown = replay("unknown-owner")
        assertTrue(row(unknown.input).rows("oracleSites").all { it["callerId"] == JsonNull &&
            it["rawOwner"] == JsonNull && it["targets"] == JsonNull })
        val native = replay("native-ownerless")
        SameLinkSourceJoin.assertCounts(native, 0, 2, 2, 6, 2)
        val input = row(native.input)
        assertTrue(input.rows("recoveredSites").all { it["callerId"] == JsonNull && it["targets"] != JsonNull })
        assertTrue(native.report.toString().contains("unowned-recovered-site"))
    }
}
