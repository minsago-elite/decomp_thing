package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.fn
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.text
import kotlin.test.*
import kotlinx.serialization.json.*

/** Cases adapted from candidate A's Kotlin variants and exercised on the sealed raw source. */
class SameLinkSourceVariantTest {
    private fun replay(case: String) = SameLinkSourceJoin.run(SameLinkSourceJoin.material(case),
        SameLinkSourceJoin.expected(case))

    @Test
    fun noPairAndGapKeepDifferentKindsUnobservable() {
        for (case in listOf("no-pair", "no-pair-gap")) {
            val result = replay(case)
            SameLinkSourceJoin.assertCounts(result, 0, 2, 1, 3, 1)
            val sites = row(result.input).rows("oracleSites")
            assertTrue(sites.all { it["targets"] == JsonNull && it.text("state") == "oracle-unobservable" })
            assertEquals(1, sites.count { it["instruction"] == JsonNull })
            assertEquals(if (case == "no-pair") 0 else 1, row(result.input).rows("coverageGaps").size)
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
        assertEquals(1, input.rows("oracleSites").count { it["targets"] == JsonNull })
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
