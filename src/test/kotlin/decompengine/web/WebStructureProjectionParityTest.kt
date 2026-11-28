package decompengine.web

import decompengine.project.*
import kotlinx.serialization.json.*
import kotlin.test.*

/**
 * #1709's graph, scorecard, comparison, selector-lookup and record-selection reads over a committed structure
 * projection (#536) are identical to the same reads over the canonical records: the same revisions are persisted
 * into two fixtures, one read canonically and one through the decoded sidecar, and every response is compared.
 */
class WebStructureProjectionParityTest {
    private val literal = "Zq8LiteralCredential7xx"
    private val concealedModule = "mod_$literal"
    /** The listener's configured credential appears in one module identity, which this policy never publishes. */
    private val policy = WebRedactionPolicy.create(mapOf("API_TOKEN" to literal), emptyList(), emptyList())
    private val revisions = listOf("run_1" to "revision_1", "run_2" to "revision_2", "run_3" to "revision_3", "run_4" to "revision_4")

    private fun id(index: Int) = stableFunctionId(0x401000uL + index.toULong() * 16uL)
    private val global = "global_0000000000500000"
    private fun function(index: Int, vararg calls: Int, status: RecoveryStatus = RecoveryStatus.RECOVERED, extra: Set<String> = emptySet(),
        globals: Set<String> = emptySet()) =
        RecoveredFunction(id(index), "f$index", 0x401000uL + index.toULong() * 16uL, "void f$index(void)", null,
            calls = calls.map(::id).toSet() + extra, referencedGlobals = globals, status = status)

    /** Cycle 0→1→2→0, a self call on 3, a hub 5, an unrecorded callee from 6, and a global read by 0. */
    private fun model(fixture: WebStructureFixture, partial: Int = 1) = fixture.model(listOf(
        function(0, 1, globals = setOf(global)), function(1, 2, status = if (partial == 1) RecoveryStatus.PARTIAL else RecoveryStatus.RECOVERED),
        function(2, 0, 5), function(3, 3, status = RecoveryStatus.SYNTHETIC), function(4, status = RecoveryStatus.FAILED),
        function(5, 0, 3, 4, status = if (partial == 5) RecoveryStatus.PARTIAL else RecoveryStatus.RECOVERED), function(6, 5, extra = setOf("fn_missing"))),
        listOf(RecoveredGlobal(global, "g", 0x500000u, "int", status = RecoveryStatus.PARTIAL)))

    /** `core` owns 0–2 and the global, `edge` owns 2–4 (2 is shared), the concealed module owns 5–6, `empty` owns nothing. */
    private fun plan(fixture: WebStructureFixture, late: Boolean = false) = ModulePlan(modules = listOfNotNull(
        fixture.planned("core", listOf(id(0), id(1), id(2)), listOf(global)), fixture.planned("edge", listOf(id(2), id(3), id(4))),
        fixture.planned(concealedModule, listOf(id(5), id(6))), fixture.planned("empty", emptyList()),
        if (late) fixture.planned("late", emptyList()) else null))

    /** The same four revisions: a baseline, a compatible change, a replanned scope and one with no confidence record. */
    private fun persisted(projected: Boolean): WebStructureFixture = WebStructureFixture(WebProgramStructureCache(capacity = 2), projected).also {
        it.revision("run_1", "revision_1", model(it), plan(it), accepted = setOf("core"), unresolvedImplementations = listOf(id(4)))
        it.revision("run_2", "revision_2", model(it, partial = 5), plan(it), accepted = setOf("core", "edge"), unresolvedImplementations = listOf(id(4)))
        it.revision("run_3", "revision_3", model(it), plan(it, late = true), accepted = setOf("core"))
        it.revision("run_4", "revision_4", model(it), plan(it), confidence = null)
    }

    /** Page cursors are keyed per pages instance; their presence is compared, and each fixture follows its own. */
    private fun normalized(value: JsonElement): JsonElement = when (value) {
        is JsonObject -> JsonObject(value.mapValues { (key, child) ->
            if (key == "nextCursor" && child is JsonPrimitive && child.isString) JsonPrimitive("<cursor>") else normalized(child)
        })
        is JsonArray -> JsonArray(value.map(::normalized))
        else -> value
    }

    private fun outcome(read: () -> Any): String = try {
        when (val value = read()) { is JsonElement -> normalized(value).toString(); else -> value.toString() }
    } catch (denied: WebAccessDenied) { "denied ${denied.status} ${denied.code}" }

    private fun JsonObject.cursor(): String? = (this["scorecard"] as? JsonObject)?.getValue("modules")?.jsonObject
        ?.getValue("page")?.jsonObject?.get("nextCursor")?.jsonPrimitive?.contentOrNull

    private fun graph(fixture: WebStructureFixture, run: String, revision: String) = buildList {
        val pages = fixture.pages
        for (index in 0..6) for (direction in listOf("both", "outgoing", "incoming")) {
            add(outcome { pages.neighborhood(fixture.jobId, run, revision, "focus=${id(index)}&direction=$direction&depth=2") })
        }
        add(outcome { pages.neighborhood(fixture.jobId, run, revision, "focus=${id(5)}&depth=3&nodeLimit=3&edgeLimit=2") })
        add(outcome { pages.neighborhood(fixture.jobId, run, revision, "focus=${id(6)}&unresolved=omit") })
        for (module in listOf("core", "edge", "empty", concealedModule)) {
            add(outcome { pages.neighborhood(fixture.jobId, run, revision, "view=modules&focus=$module&depth=2") })
            add(outcome { pages.neighborhood(fixture.jobId, run, revision, "view=modules&focus=$module", policy) })
        }
        add(outcome { pages.neighborhood(fixture.jobId, run, revision, "focus=${id(9)}") })
        add(outcome { pages.neighborhood(fixture.jobId, run, revision, "view=modules&focus=unplanned") })
    }

    private fun scorecards(fixture: WebStructureFixture, run: String, revision: String) = buildList {
        for (query in listOf(null, "sort=score&order=desc", "sort=module&order=desc&limit=1")) {
            var page = fixture.pages.scorecard("owner", fixture.jobId, run, revision, query)
            add(outcome { page })
            while (true) {
                val cursor = page.cursor() ?: break
                page = fixture.pages.scorecard("owner", fixture.jobId, run, revision, listOfNotNull(query, "cursor=$cursor").joinToString("&"))
                add(outcome { page })
            }
        }
        add(outcome { fixture.pages.scorecard("owner", fixture.jobId, run, revision, null, policy) })
    }

    private fun comparisons(fixture: WebStructureFixture) = buildList {
        for ((run, revision) in revisions) for ((baseRun, baseRevision) in revisions) {
            add(outcome { fixture.pages.comparison("owner", fixture.jobId, run, revision, "baselineRunId=$baseRun&baselineRevisionId=$baseRevision") })
        }
        // A listener that would rewrite both plan digests refuses the replanned comparison on either read.
        val plans = WebRedactionPolicy.create(emptyMap(), listOf(plan(fixture), plan(fixture, late = true))
            .map { fixture.sha(it.toJson().toByteArray()) }, emptyList())
        add(outcome { fixture.pages.comparison("owner", fixture.jobId, "run_3", "revision_3", "baselineRunId=run_1&baselineRevisionId=revision_1", plans) })
    }

    private fun selectors(fixture: WebStructureFixture, run: String, revision: String) = buildList {
        val pages = fixture.pages
        for (active in listOf(WebRedactionPolicy.BASELINE, policy)) {
            for (module in listOf("core", "edge", "empty", concealedModule, "unplanned")) {
                add(outcome { pages.functions("owner", fixture.jobId, run, revision, "module=$module", active) })
                add(outcome { pages.module("owner", fixture.jobId, run, revision, module, "kind=functions", active) })
            }
            for (index in listOf(0, 2, 5, 6, 9)) add(outcome { pages.entity(WebStructureKind.FUNCTION, fixture.jobId, run, revision, id(index), null, active) })
            add(outcome { pages.entity(WebStructureKind.GLOBAL, fixture.jobId, run, revision, global, null, active) })
            add(outcome { pages.modules("owner", fixture.jobId, run, revision, null, active) })
        }
        // The published-selector maps themselves: the same rows for every recorded and unrecorded selector, and the same charge.
        val index = fixture.index(run, revision)
        for (active in listOf(WebRedactionPolicy.BASELINE, policy)) {
            for (kind in WebStructureKind.entries) {
                val map = index.publishedEntities(kind, active)
                add("${kind.route} ${map.retainedBytes} " + (index.table(kind).ids.toList() + "${kind.wire}_unrecorded").map { it to map.row(it) })
            }
            val modules = index.publishedModules(active)
            add("modules ${modules.retainedBytes} " + (index.modules.map { it.id } + "unplanned").map { it to modules.row(it) })
        }
        add("population ${index.populationDigest()}")
    }

    private fun records(fixture: WebStructureFixture, run: String, revision: String) = buildList {
        val version = fixture.pages.functions("owner", fixture.jobId, run, revision, "limit=1").getValue("structureVersion").jsonPrimitive.content
        for (record in listOf("program-model", "module-plan", "confidence", "build-log")) add(outcome {
            fixture.pages.record(fixture.jobId, run, revision, record, "structureVersion=$version")
                .let { listOf(it.name, it.runId, it.path, it.sha256, it.maximumBytes) }
        })
        add(outcome { fixture.pages.record(fixture.jobId, run, revision, "program-model", "structureVersion=${"0".repeat(64)}").name })
    }

    private fun assertProjected(fixture: WebStructureFixture) {
        assertTrue("decode-projection" in fixture.phases, "${fixture.phases}")
        assertFalse(fixture.phases.any { it == "parse-model" || it == "parse-manifest-json" || it == "projection-refused" }, "${fixture.phases}")
    }

    private fun assertCanonical(fixture: WebStructureFixture) {
        assertTrue("parse-model" in fixture.phases, "${fixture.phases}")
        assertFalse("decode-projection" in fixture.phases, "${fixture.phases}")
    }

    @Test fun `every revision commits a projection that carries the manifest facts the scorecard joins`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        for ((run, revision) in revisions) {
            val expected = canonical.index(run, revision)
            val actual = projected.index(run, revision)
            assertEquals(listOf(expected.profileId, expected.profileSha256, expected.confidenceDeclared, expected.manifestUnresolvedEntities,
                expected.manifestUnresolvedImplementations), listOf(actual.profileId, actual.profileSha256, actual.confidenceDeclared,
                actual.manifestUnresolvedEntities, actual.manifestUnresolvedImplementations), run)
            assertEquals(expected.confidenceFile?.let { listOf(it.path, it.sha256, it.generator, it.promptSha256, it.entityIds,
                it.acceptedImplementation, it.roles, it.contentKind) }, actual.confidenceFile?.let { listOf(it.path, it.sha256, it.generator,
                it.promptSha256, it.entityIds, it.acceptedImplementation, it.roles, it.contentKind) }, run)
            assertEquals(expected.structureVersion, actual.structureVersion)
        }
        // The facts are real, not defaults: a declared profile, a recorded confidence record and nonzero unresolved counts.
        val baseline = projected.index("run_1", "revision_1")
        assertEquals(listOf(projected.profile.id, projected.profile.sha256), listOf(baseline.profileId, baseline.profileSha256))
        assertNotNull(baseline.confidenceFile); assertTrue(baseline.confidenceDeclared)
        assertEquals(1, baseline.manifestUnresolvedImplementations); assertTrue(baseline.manifestUnresolvedEntities > 0)
        assertNull(projected.index("run_4", "revision_4").confidenceFile)
        assertTrue(projected.index("run_4", "revision_4").confidenceDeclared)
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `graphs are identical on canonical and projected reads`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        for ((run, revision) in revisions) assertEquals(graph(canonical, run, revision), graph(projected, run, revision), run)
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `scorecards are identical on canonical and projected reads`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        for ((run, revision) in revisions) {
            val expected = scorecards(canonical, run, revision)
            assertEquals(expected, scorecards(projected, run, revision), run)
            // The joined manifest facts drive real outcomes here, so equality is not two empty scorecards.
            val confidence = Json.parseToJsonElement(expected.first()).jsonObject.getValue("confidence").jsonObject.getValue("state").jsonPrimitive.content
            assertEquals(if (run == "run_4") "not-recorded" else "available", confidence, run)
        }
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `comparisons are identical on canonical and projected reads`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        val expected = comparisons(canonical)
        assertEquals(expected, comparisons(projected))
        val states = expected.dropLast(1).map { Json.parseToJsonElement(it).jsonObject.getValue("compatibility").jsonObject.getValue("state").jsonPrimitive.content }
        assertTrue("compatible" in states && "incompatible" in states && "unavailable" in states, "$states")
        assertEquals("denied 409 COMPARISON_IDENTITY_WITHHELD", expected.last())
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `selector lookups and population digests are identical on canonical and projected reads`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        for ((run, revision) in revisions) {
            val expected = selectors(canonical, run, revision)
            assertEquals(expected, selectors(projected, run, revision), run)
            // The concealed module is denied exactly like an unplanned one under the policy, on both reads.
            assertTrue("denied 404 MODULE_NOT_FOUND" in expected, run)
        }
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `record selection is identical on canonical and projected reads`() {
        val canonical = persisted(projected = false)
        val projected = persisted(projected = true)
        for ((run, revision) in revisions) {
            val expected = records(canonical, run, revision)
            assertEquals(expected, records(projected, run, revision), run)
            assertEquals(if (run == "run_4") "denied 404 RECORD_NOT_RECORDED" else
                listOf("confidence.json", run, "source-tree/reports/confidence.json",
                    canonical.sha(checkNotNull(canonical.files["reports/runs/$run/source-tree/reports/confidence.json"]).bytes),
                    WebConfidenceRecord.MAXIMUM_BYTES.toLong()).toString(), expected[2], run)
        }
        assertProjected(projected); assertCanonical(canonical)
    }

    @Test fun `derived values of a projected index are charged to the cache like a canonical one`() {
        val totals = listOf(false, true).map { projected ->
            val fixture = WebStructureFixture(WebProgramStructureCache(), projected).also {
                it.revision("run_1", "revision_1", model(it), plan(it), accepted = setOf("core"), unresolvedImplementations = listOf(id(4)))
            }
            val entry = { fixture.cache.candidates(WebProgramStructureCache.Prefix(fixture.jobId, "run_1", "revision_1",
                fixture.index("run_1", "revision_1").reference.sourceSha256, fixture.inputSha)).single() }
            val derived = listOf("call-graph", "module-graph", "scorecard", "population-digest", "published-modules:${policy.selectorScope}",
                "published-functions:${WebRedactionPolicy.BASELINE.selectorScope}")
            val built = entry().retainedBytes
            assertTrue(built > entry().index.retainedBytes, "the entry charges its index and captures")
            assertFalse(derived.any(entry().index::retainsDerived), "no value is derived before the first relationship read")
            fixture.pages.neighborhood(fixture.jobId, "run_1", "revision_1", "focus=${id(0)}")
            fixture.pages.neighborhood(fixture.jobId, "run_1", "revision_1", "view=modules&focus=core")
            fixture.pages.scorecard("owner", fixture.jobId, "run_1", "revision_1", null)
            fixture.pages.comparison("owner", fixture.jobId, "run_1", "revision_1", "baselineRunId=run_1&baselineRevisionId=revision_1")
            fixture.pages.functions("owner", fixture.jobId, "run_1", "revision_1", "module=core", policy)
            val index = entry().index
            for (key in derived) assertTrue(index.retainsDerived(key), "$key projected=$projected")
            assertTrue(entry().retainedBytes > built)
            if (projected) assertProjected(fixture) else assertCanonical(fixture)
            listOf(built, entry().retainedBytes, fixture.cache.retainedBytes())
        }
        assertEquals(totals[0], totals[1])
    }
}
