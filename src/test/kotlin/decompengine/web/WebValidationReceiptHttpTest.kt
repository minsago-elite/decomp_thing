package decompengine.web

import decompengine.jobs.*
import decompengine.repair.RepairPublicationCommitment
import decompengine.repair.RepairPublicationOwner
import decompengine.repair.RepairValidationInvocation
import decompengine.repair.repairValidationReceiptPath
import kotlinx.serialization.json.*
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

class WebValidationReceiptHttpTest {
    private val root = Files.createTempDirectory(Files.createDirectories(Path.of("build/test-tmp")), "receipt-http-")
    private val jobs = JobStore(root)
    private val upload = jobs.createFromUpload("receipt.elf", elfFixture())
    private val job = upload.id
    private val source = "a".repeat(64)
    private val revision = "source_$source"
    private val invocation = RepairValidationInvocation("validation_" + "b".repeat(32), "run_00000001",
        "root_" + "c".repeat(24), source, source, source, source)
    private val stored = """{"result":"passed","apiKey":"receipt-private-value"}""".toByteArray()
    private val digest = WebExplorationArtifact.sha256(stored)
    private val octets = mapOf("Accept" to "application/octet-stream")

    @AfterTest fun cleanup() { root.toFile().deleteRecursively() }

    private fun artifacts(jobId: String) = "/w/api/v1/jobs/$jobId/artifacts"
    private fun file(run: WorkflowAttempt, sha: String) =
        root.resolve(run.jobId).resolve("reports/runs/${run.runId}/source-tree").resolve(repairValidationReceiptPath(invocation.id, sha))

    /** Complete a repair and reopen it through the server's own durable store. */
    private fun complete(jobId: String = job, bytes: ByteArray = stored, legacy: Boolean = false): WorkflowAttempt {
        val sha = WebExplorationArtifact.sha256(bytes)
        return WorkflowAttemptStore.open(root).use { store ->
            val version = (store.inspect(jobId) as WorkflowJobInspection.Available).snapshot.version
            val limits = WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)
            val queued = store.create(jobId, version, NewWorkflowAttempt(WorkflowKind.REPAIR, limits)).attempt
            val run = store.transition(jobId, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val path = file(run, sha)
            Files.createDirectories(path.parent)
            Files.write(path, bytes)
            val owner = RepairPublicationOwner(jobId, run.runId, assertNotNull(run.repairPublicationNonce))
            val graph = "d".repeat(64)
            val binding = if (legacy) null else assertNotNull(WorkflowRepairBinding.from(run,
                RepairPublicationCommitment(owner, graph, invocation, sha)))
            val finished = store.transition(jobId, run.runId, run.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, WorkflowCandidate(revision, source), repairBinding = binding))
            val reference = binding?.let(::webRepairAcceptanceReference) ?: WorkflowAcceptanceReference(jobId, run.runId,
                revision, source, invocation.candidateRevisionId, "repair-graph", graph)
            store.recordAcceptedRevision(jobId, run.runId, finished.snapshot.version, finished.attempt.version, reference).attempt
        }
    }

    private fun withBrowser(block: (WebTestBrowser) -> Unit) {
        val server = UploadServer("127.0.0.1", 0, root, JobAnalyzer { _, _ -> error("unexpected analysis") },
            JobReconstructor { _, _ -> error("unexpected reconstruction") }, uiMode = WebUiMode.SPA, basePath = "/w/")
        server.start()
        try { WebTestBrowser(server).use(block) } finally { server.stop() }
    }

    private fun HttpResponse<ByteArray>.ok(): JsonObject {
        assertEquals(200, statusCode(), text())
        return data()
    }

    private fun WebTestBrowser.assertArtifactError(detail: String, status: Int, code: String) {
        for (response in listOf(get(detail), get("$detail/content", octets))) {
            assertEquals(status, response.statusCode(), response.text())
            assertEquals(code, response.errorCode())
        }
    }

    @Test fun `startup verifier persists the receipt served by catalog detail and content after restart`() {
        val pending = ReleaseAcceptanceFixture.completedRepairFixture(jobs, upload, WebHarnessReadinessProjector.agentHarnessCapabilityId())
        assertTrue(pending.publicationPending)
        val binding = assertNotNull(pending.repairBinding)
        withBrowser { browser ->
            val run = browser.get("/w/api/v1/jobs/$job/runs/${pending.runId}").ok()
            assertEquals("accepted", run.getValue("acceptance").jsonPrimitive.content)
        }
        // Read the actual persisted reference after the publishing server releases the store.
        val accepted = WorkflowAttemptStore.open(root).use { owner ->
            val snapshot = (owner.inspect(job) as WorkflowJobInspection.Available).snapshot
            assertEquals(pending.runId, snapshot.latestRun?.runId)
            assertNotNull(snapshot.latestRun?.acceptedRevision).also { assertEquals(it, snapshot.acceptedRevision) }
        }
        assertEquals(binding.receiptSha256, accepted.artifactSha256)
        assertEquals(webArtifactId(job, pending.runId, WebArtifactFamily.RECEIPT, binding.receiptSha256), accepted.artifactId)
        withBrowser { browser ->
            val catalog = browser.get("${artifacts(job)}?runId=${pending.runId}&revisionId=${accepted.revisionId}").ok()
            val entry = catalog.getValue("items").jsonArray.map { it.jsonObject }.single {
                it.getValue("artifactId").jsonPrimitive.content == accepted.artifactId
            }
            assertEquals("validation-receipt", entry.getValue("family").jsonPrimitive.content)
            assertEquals("attempt-commitment-checked", entry.getValue("verification").jsonPrimitive.content)
            assertEquals(accepted.artifactSha256, entry.getValue("sha256").jsonPrimitive.content)
            assertEquals(buildJsonObject {
                put("jobId", job); put("runId", pending.runId); put("revisionId", accepted.revisionId)
            }, entry["binding"])
            val detail = "${artifacts(job)}/${accepted.artifactId}"
            assertEquals(entry, browser.get(detail).ok())
            val href = entry.getValue("contentHref").jsonPrimitive.content
            assertEquals("$detail/content", href)
            val content = browser.get(href, octets)
            assertEquals(200, content.statusCode(), content.text())
            assertEquals(accepted.artifactId, content.headers().firstValue("X-Decomp-Artifact-ID").orElseThrow())
            assertEquals(accepted.artifactSha256, content.headers().firstValue("X-Decomp-Artifact-SHA256").orElseThrow())
            assertEquals("redacted", content.headers().firstValue("X-Decomp-Content-Projection").orElseThrow())
            assertEquals("behavior-checked", content.json().getValue("outcome").jsonPrimitive.content)
        }
    }

    @Test fun `startup preserves a bound repair already accepted with a historical graph reference`() {
        val run = ReleaseAcceptanceFixture.completedRepairFixture(jobs, upload, WebHarnessReadinessProjector.agentHarnessCapabilityId())
        val binding = assertNotNull(run.repairBinding)
        val historical = WorkflowAcceptanceReference(job, run.runId, assertNotNull(run.candidate).revisionId,
            binding.sourceSha256, binding.graphNodeId, "repair-graph", binding.graphSha256)
        WorkflowAttemptStore.open(root).use { owner ->
            val snapshot = (owner.inspect(job) as WorkflowJobInspection.Available).snapshot
            owner.recordAcceptedRevision(job, run.runId, snapshot.version, run.version, historical)
        }
        withBrowser { browser ->
            val status = browser.get("/w/api/v1/jobs/$job/runs/${run.runId}").ok()
            assertEquals("accepted", status.getValue("acceptance").jsonPrimitive.content)
        }
        WorkflowAttemptStore.open(root).use { owner ->
            val snapshot = (owner.inspect(job) as WorkflowJobInspection.Available).snapshot
            assertEquals(historical, snapshot.acceptedRevision)
            assertEquals(historical, snapshot.latestRun?.acceptedRevision)
        }
    }

    @Test fun `acceptance receipt resolves at its revision and changed bytes invalidate detail and content`() {
        val run = complete()
        val id = webArtifactId(job, run.runId, WebArtifactFamily.RECEIPT, digest)
        assertEquals(WorkflowAcceptanceReference(job, run.runId, revision, source, invocation.candidateRevisionId, id, digest),
            run.acceptedRevision)
        withBrowser { browser ->
            val catalog = "${artifacts(job)}?runId=${run.runId}&revisionId=$revision"
            val entry = browser.get(catalog).ok().getValue("items").jsonArray.single().jsonObject
            assertEquals(id, entry.getValue("artifactId").jsonPrimitive.content)
            assertEquals(buildJsonObject { put("jobId", job); put("runId", run.runId); put("revisionId", revision) }, entry["binding"])
            assertEquals("validation-receipt", entry.getValue("family").jsonPrimitive.content)
            assertEquals("attempt-commitment-checked", entry.getValue("verification").jsonPrimitive.content)
            val detail = "${artifacts(job)}/$id"
            assertEquals(entry, browser.get(detail).ok())
            assertEquals("$detail/content", entry.getValue("contentHref").jsonPrimitive.content)
            val content = browser.get("$detail/content", octets)
            assertEquals(200, content.statusCode(), content.text())
            assertEquals(digest, content.headers().firstValue("X-Decomp-Artifact-SHA256").orElseThrow())
            assertEquals("redacted", content.headers().firstValue("X-Decomp-Content-Projection").orElseThrow())
            assertEquals("passed", content.json().getValue("result").jsonPrimitive.content)
            assertFalse(content.text().contains("receipt-private-value"))

            Files.writeString(file(run, digest), """{"result":"failed"}""")
            browser.assertArtifactError(detail, 409, "ARTIFACT_CHANGED")
            val changed = browser.get(catalog).ok()
            assertTrue(changed.getValue("items").jsonArray.isEmpty())
            assertEquals(1, changed.getValue("unavailableFiles").jsonPrimitive.int)
        }
    }

    @Test fun `foreign jobs runs and revisions and unbound legacy repairs cannot resolve the receipt`() {
        val legacy = complete(legacy = true)
        val run = complete()
        val otherRun = complete(bytes = """{"result":"different"}""".toByteArray())
        val foreign = jobs.createFromUpload("other.elf", elfFixture()).id
        complete(foreign)
        WorkflowAttemptStore.open(root).use { store ->
            val snapshot = (store.inspect(job) as WorkflowJobInspection.Available).snapshot
            assertEquals(legacy.acceptedRevision, snapshot.attempts.single { it.runId == legacy.runId }.acceptedRevision)
        }
        withBrowser { browser ->
            val id = assertNotNull(run.acceptedRevision).artifactId
            browser.assertArtifactError("${artifacts(foreign)}/$id", 404, "NOT_FOUND")
            for (other in listOf(legacy, otherRun)) {
                val wrongId = webArtifactId(job, other.runId, WebArtifactFamily.RECEIPT, digest)
                browser.assertArtifactError("${artifacts(job)}/$wrongId", 404, "NOT_FOUND")
            }
            val legacyApi = "/w/api/v1/jobs/$job/runs/${legacy.runId}"
            assertEquals("accepted", browser.get(legacyApi).ok().getValue("acceptance").jsonPrimitive.content)
            assertTrue(browser.get("${artifacts(job)}?runId=${legacy.runId}&revisionId=$revision").ok().getValue("items").jsonArray.isEmpty())
            val mismatch = browser.get("${artifacts(job)}?runId=${run.runId}&revisionId=other")
            assertEquals(404, mismatch.statusCode())
            assertEquals("REVISION_NOT_FOUND", mismatch.errorCode())
        }
    }
}
