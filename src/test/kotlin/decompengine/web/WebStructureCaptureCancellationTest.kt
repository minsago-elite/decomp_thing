package decompengine.web

import decompengine.acp.LinuxFileIdentity
import decompengine.acp.LinuxFileKey
import decompengine.project.ModulePlan
import decompengine.repair.StableRegularFile
import java.util.concurrent.CancellationException
import kotlin.test.*

/** Synthetic capture callbacks only; no server, store or external analysis is started. */
class WebStructureCaptureCancellationTest {
    /** Reads are sequential (#536): no record is opened before, or without, the manifest that commits it. */
    private fun recording(fixture: WebStructureFixture, reads: MutableList<String>) = WebSourceCatalogEvidence(listOf(fixture.profile),
        { StableRegularFile("input".toByteArray(), fixture.inputSha, LinuxFileIdentity(LinuxFileKey(1, 1), 0x8180, 1000, 1000, 1, 1, true, false, false)) },
    ) { _, path, _ -> reads += path.substringAfter("/source-tree/"); fixture.files.getValue(path) }

    @Test fun `a first read opens committed records only after the manifest and releases admission on return`() {
        val fixture = WebStructureFixture()
        val uncommitted = fixture.revision("run_1", "revision_1", null, null)
        val model = fixture.model(listOf(decompengine.project.RecoveredFunction("fn_0000000000401000", "f", 0x401000uL, "void f(void)")))
        val committed = fixture.revision("run_2", "revision_2", model, ModulePlan(modules = listOf(fixture.planned("core", listOf(model.functions.single().id)))))
        val reads = mutableListOf<String>()
        val evidence = recording(fixture, reads)
        val cache = WebProgramStructureCache()
        // A manifest that commits neither record never opens either one.
        assertEquals("not-recorded", evidence.readStructure(uncommitted, cache) { index, _ -> index.outcome.state })
        assertTrue(reads.none { it.endsWith("program_model.json") || it.endsWith("module_plan.json") }, "$reads")
        reads.clear()
        assertEquals("available", evidence.readStructure(committed, cache) { index, _ -> index.planOutcome.state })
        val manifest = reads.indexOf("source_tree_manifest.json")
        assertTrue(manifest >= 0 && manifest < reads.indexOf("reports/program_model.json") &&
            reads.indexOf("reports/program_model.json") < reads.indexOf("reports/module_plan.json"), "$reads")
        assertEquals(1, reads.count { it == "reports/program_model.json" }); assertEquals(1, reads.count { it == "reports/module_plan.json" })
        // A refused projection releases capture admission on return: the next metadata read is admitted at once.
        assertFailsWith<IllegalArgumentException> {
            evidence.readStructure(committed, WebProgramStructureCache()) { _, _ -> throw IllegalArgumentException("refused") }
        }
        evidence.read(committed.jobId, committed.runId)
        evidence.readStructure(committed, cache) { _, _ -> Unit }
    }

    @Test fun `model and plan parsers propagate cooperative cancellation instead of malformed outcomes`() {
        val fixture = WebStructureFixture()
        val model = fixture.model(emptyList()).toJson().toByteArray()
        val plan = ModulePlan(modules = emptyList(), dependencyCycles = emptyList()).toJson().toByteArray()
        for (parse in listOf<() -> Unit>(
            { WebProgramStructureBuilder.parseModel(model) },
            { WebProgramStructureBuilder.parsePlan(plan) },
        )) {
            try {
                Thread.currentThread().interrupt()
                assertFailsWith<CancellationException> { parse() }
            } finally {
                Thread.interrupted() // Never leak the test's cancellation into another test or the runner.
            }
        }
    }
}
