package decompengine.web

import decompengine.jobs.*
import decompengine.repair.*
import io.github.optimumcode.json.schema.JsonSchema
import decompengine.validation.ProcessInput
import kotlinx.serialization.json.*
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.io.RandomAccessFile
import java.util.Base64
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

class WebValidationReceiptHttpTest {
    private val root = Files.createTempDirectory(Files.createDirectories(Path.of("build/test-tmp")), "receipt-http-")
    private val jobs = JobStore(root)
    private val job = jobs.createFromUpload("receipt.elf", elfFixture()).id
    private val source = AuthoredValidationReceiptMetadata.sourceSha256
    private val revision = "source_$source"
    private val processInput = ProcessInput("private-case", listOf("/home/private/argument"), "stdin-private-token".toByteArray())
    private val invocation = RepairValidationInvocation("validation_" + "b".repeat(32), "run_00000001",
        "root_" + "c".repeat(24), source, source, source, repairRegressionCorpusSha256(listOf(processInput)))
    private val stored = receipt()
    private val summary = buildJsonObject {
        put("schemaVersion", 2); put("outcome", "behavior-checked"); put("caseCount", 1)
        put("matches", true); put("cleanupVerified", true)
    }
    private fun receipt(stdout: String = "stdout-private-token"): ByteArray {
        val input = buildJsonObject {
            put("id", processInput.id); put("args", JsonArray(processInput.args.map(::JsonPrimitive)))
            put("stdinBase64", Base64.getEncoder().encodeToString(processInput.stdin))
        }
        return buildJsonObject {
            put("schemaVersion", 2); put("provider", "generated-c-linux-bubblewrap-cgroup-v1")
            put("profileId", AuthoredValidationReceiptMetadata.profileId); put("profileSha256", invocation.profileSha256)
            put("indexSha256", invocation.indexSha256); put("sourceRevisionSha256", source)
            put("regressionCorpusSha256", invocation.regressionCorpusSha256)
            put("runtimeSha256", AuthoredValidationReceiptMetadata.runtimeSha256)
            put("runtimeConfiguration", AuthoredValidationReceiptMetadata.runtime)
            put("sourceSnapshot", AuthoredValidationReceiptMetadata.snapshot)
            put("behaviorBudgetEvidence", decompengine.project.GeneratedCValidationBudgetPolicy.DEFAULT
                .admit(AuthoredValidationReceiptMetadata.context.budget))
            put("buildOutputLink", buildJsonObject {
                put("path", "build"); put("role", "application-owned-output-link"); put("target", "/PRIVATE-output/program")
                put("quota", authoredValidationOutputQuota())
            })
            for ((key, role) in listOf("originalExecutable" to "reference", "rebuiltExecutable" to "candidate")) {
                put(key, buildJsonObject {
                    put("sha256", source); put("runtimeManifestSha256", authoredValidationExecutableManifest(role))
                    put("bytes", 1); put("mode", 320); put("role", role)
                })
            }
            put("inputs", buildJsonArray { add(input) })
            put("scopes", buildJsonArray {
                for (role in listOf("build", "reference", "candidate")) add(authoredValidationScope(role,
                    processInput.id.takeUnless { role == "build" }, stdout = stdout.toByteArray(),
                    stderr = "stderr-private-token".toByteArray()))
            })
            put("outcome", "behavior-checked"); put("caseCount", 1); put("matches", true)
            put("cleanupVerified", true); put("assurance", "strict-contained")
        }.toString().toByteArray()
    }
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

    @Test fun `acceptance receipt resolves at its revision and changed bytes invalidate detail and content`() {
        val run = complete()
        val id = webArtifactId(job, run.runId, WebArtifactFamily.RECEIPT, digest)
        assertEquals(WorkflowAcceptanceReference(job, run.runId, revision, source, invocation.candidateRevisionId, id, digest),
            run.acceptedRevision)
        withBrowser { browser ->
            val catalog = "${artifacts(job)}?include=validation-receipt&runId=${run.runId}&revisionId=$revision"
            val page = browser.get(catalog).ok()
            assertTrue(JsonPrimitive("validation-receipt") in page.getValue("catalogedFamilies").jsonArray)
            assertTrue(JsonPrimitive("validation-receipt") in browser.get("${artifacts(job)}?include=validation-receipt").ok().getValue("catalogedFamilies").jsonArray)
            val entry = page.getValue("items").jsonArray.single().jsonObject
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
            assertEquals(summary, content.json())
            val servedDigest = WebExplorationArtifact.sha256(content.body())
            assertNotEquals(digest, servedDigest)
            assertEquals(servedDigest, content.headers().firstValue("X-Decomp-Content-SHA256").orElseThrow())
            assertEquals(304, browser.get("$detail/content", octets + ("If-None-Match" to "\"$servedDigest\"")).statusCode())
            val range = browser.get("$detail/content", octets + ("Range" to "bytes=0-6"))
            assertEquals(206, range.statusCode())
            assertContentEquals(content.body().copyOfRange(0, 7), range.body())

            Files.writeString(file(run, digest), """{"result":"failed"}""")
            browser.assertArtifactError(detail, 409, "ARTIFACT_CHANGED")
            val changed = browser.get(catalog).ok()
            assertTrue(changed.getValue("items").jsonArray.isEmpty())
            assertEquals(1, changed.getValue("unavailableFiles").jsonPrimitive.int)
        }
    }

    @Test fun `original v1 readers can page the same receipt bearing job run and revision`() {
        val run = complete()
        val project = file(run, digest).parent.parent.parent.parent
        Files.writeString(project.resolve("source_tree_manifest.json"), "{}")
        Files.writeString(project.resolve("reports/build_contract.json"), "{}")
        val original = JsonSchema.fromDefinition(Files.readString(Path.of("src/test/resources/web/pre-receipt-artifacts.schema.json")))
        withBrowser { browser ->
            for (selection in listOf("", "&runId=${run.runId}", "&runId=${run.runId}&revisionId=$revision")) {
                val first = "${artifacts(job)}?limit=1$selection"
                val listed = mutableListOf<String>()
                var route = first
                do {
                    val response = browser.get(route)
                    val page = response.ok()
                    assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow())
                    assertTrue(original.validate(response.json()) { fail(it.toString()) })
                    val binding = page.getValue("binding").jsonObject
                    assertEquals(JsonPrimitive(job), binding["jobId"])
                    assertEquals(if (selection.isEmpty()) JsonNull else JsonPrimitive(run.runId), binding["runId"])
                    assertEquals(if ("revisionId" in selection) JsonPrimitive(revision) else JsonNull, binding["revisionId"])
                    assertEquals(1, page.getValue("page").jsonObject.getValue("limit").jsonPrimitive.int)
                    listed += page.getValue("items").jsonArray.map { it.jsonObject.getValue("family").jsonPrimitive.content }
                    val cursor = page.getValue("page").jsonObject["nextCursor"]?.jsonPrimitive?.contentOrNull ?: break
                    route = "$first&cursor=$cursor"
                    assertEquals("INVALID_CURSOR", browser.get("$route&include=validation-receipt").errorCode())
                } while (true)
                assertEquals(listOf("source-manifest", "build-contract"), listed)
                val modern = browser.get("$first&include=validation-receipt").ok()
                val cursor = modern.getValue("page").jsonObject.getValue("nextCursor").jsonPrimitive.content
                assertEquals("INVALID_CURSOR", browser.get("$first&cursor=$cursor").errorCode())
            }
        }
    }

    @Test fun `receipt projection agrees across descriptors and downloads for large streams and unsupported documents`() {
        val large = complete(bytes = receipt("s".repeat(1024 * 1024)))
        val invalid = complete(bytes = stored + "trailing data".toByteArray())
        val text = stored.decodeToString()
        val utf16 = complete(bytes = text.toByteArray(Charsets.UTF_16LE))
        val nestedOutcome = complete(bytes = text.replace("\"outcome\":\"behavior-checked\"",
            "\"outcome\":{\"outcome\":\"behavior-checked\"}").toByteArray())
        val arrayMatches = complete(bytes = text.replace("\"matches\":true", "\"matches\":[true]").toByteArray())
        val tooDeep = complete(bytes = text.replace("\"inputs\":[", "\"extra\":" +
            "[".repeat(40) + "0" + "]".repeat(40) + ",\"inputs\":[").toByteArray())
        val tooManyTokens = complete(bytes = text.replace("\"inputs\":[",
            "\"extra\":[" + "0,".repeat(250_000) + "0],\"inputs\":[").toByteArray())
        withBrowser { browser ->
            for (run in listOf(large, invalid, utf16, nestedOutcome, arrayMatches, tooDeep, tooManyTokens)) {
                val projection = if (run == large) "redacted" else "unavailable"
                val id = assertNotNull(run.acceptedRevision).artifactId
                val detail = "${artifacts(job)}/$id"
                val entry = browser.get("${artifacts(job)}?include=validation-receipt&runId=${run.runId}").ok().getValue("items").jsonArray.single()
                assertEquals(entry, browser.get(detail).ok())
                assertEquals(projection, entry.jsonObject.getValue("content").jsonObject.getValue("projection").jsonPrimitive.content)
                val response = browser.get("$detail/content", octets)
                if (run == large) {
                    assertEquals(200, response.statusCode(), response.text()); assertEquals(summary, response.json())
                } else {
                    assertEquals(409, response.statusCode()); assertEquals("ARTIFACT_PROJECTION_UNAVAILABLE", response.errorCode())
                }
                for (ceiling in listOf(WebValidationReceiptProjection.MAXIMUM_BYTES, WebArtifactCatalog.MAXIMUM_ARTIFACT_BYTES)) {
                    RandomAccessFile(file(run, run.acceptedRevision.artifactSha256).toFile(), "rw").use { it.setLength(ceiling + 1) }
                    browser.assertArtifactError(detail, 409, "ARTIFACT_CHANGED")
                }
            }
        }
    }

    /** Publish the retained primary through the real graph writer using only authored fixture bytes. */
    private fun publishBaseline(project: Path, alias: Path, failure: Boolean = false): Path {
        Files.writeString(project.resolve("code.c"), "base")
        val profile = DeclarativeRepairIndexProfile("receipt-http-fixture", RepairIndexLayout(listOf("code.c"), listOf("code.c"),
            modules = listOf(RepairModuleEvidence("fixture-module", listOf("code.c")))))
        return ModuleRevisionGraph.open(project, profile).use { graph ->
            graph.enableRunContract()
            graph.retainRegressionInputs(listOf(processInput))
            graph.beginRun(1, 60_000)
            graph.bindOriginalBinary(source)
            graph.bindExpectedObservations(source)
            val selected = graph.validationInvocation(null)
            if (failure) {
                val diagnostic = alias.resolveSibling("failure.validation-failure.json")
                val bytes = "{}".toByteArray()
                Files.write(diagnostic, bytes)
                graph.recordValidationDiagnostic(selected, RepairValidationDiagnosticPublication(
                    selected, source, alias, digest, stored.size.toLong(), diagnostic,
                    WebExplorationArtifact.sha256(bytes), bytes.size, RepairValidationFailureKind.RESOURCE_EXHAUSTED, true))
                return@use project.resolve("reports/${selected.id}.validation.json")
            }
            val proof = RepairValidationProof(selected.sourceRevisionSha256, selected.profileSha256, selected.indexSha256,
                selected.regressionCorpusSha256, source, source, source, digest, true, RepairValidationAssurance.STRICT_CONTAINED)
            graph.recordValidationObservation(selected, proof, RepairValidationObservedOutcome.BEHAVIOR_CHECKED,
                repairValidationPublishedTextArtifact(alias, stored.decodeToString()), null)
            project.resolve(repairValidationReceiptPath(selected.id, digest))
        }
    }

    @Test fun `legacy receipt paths serve the safe summary and historical validation files retain an identity-only download`() {
        val run = complete()
        val orphan = file(run, digest)
        val alias = root.resolve(job).resolve("reports/runs/${run.runId}/source-tree/reports/iteration_1.validation.json")
        Files.write(alias, stored)
        val primary = publishBaseline(alias.parent.parent, alias)
        // This file has a valid content-addressed name and even an attempt binding, but no graph observation.
        Files.write(orphan, stored)
        val other = complete()
        val foreign = file(other, digest).resolveSibling(primary.fileName)
        Files.write(foreign, stored)
        val failureAlias = foreign.parent.parent.parent.resolve("failure.validation.json")
        Files.write(failureAlias, stored)
        val failureReceipt = publishBaseline(failureAlias.parent.parent, failureAlias, failure = true)
        val rootCopy = root.resolve(job).resolve("reports/source-tree").resolve(
            alias.parent.parent.relativize(primary))
        Files.createDirectories(rootCopy.parent)
        Files.write(rootCopy, stored)
        val staged = listOf(primary.resolveSibling(".${primary.fileName}.repair-atomic.tmp"),
            primary.resolveSibling("${primary.fileName}.cleanup"), primary.resolveSibling("unknown.json"),
            alias.resolveSibling(".${alias.fileName}.repair-atomic.tmp"), alias.resolveSibling(".${alias.fileName}.123.tmp"))
        staged.forEach { Files.writeString(it, "synthetic staged receipt") }
        // The same refusal must precede the size check even for a large staged file.
        RandomAccessFile(staged.last().toFile(), "rw").use { it.setLength(WebReportProjection.limit(false) + 1) }
        val old = alias.resolveSibling("older.validation.json")
        Files.writeString(old, """{"stdinBase64":"cHJpdmF0ZQ==","oldFormat":true}""")
        val server = UploadServer("127.0.0.1", 0, root, JobAnalyzer { _, _ -> error("unexpected analysis") },
            JobReconstructor { _, _ -> error("unexpected reconstruction") })
        server.start()
        try {
            val headers = legacySessionHeaders(server)
            HttpClient.newHttpClient().use { http ->
                fun get(path: Path): HttpResponse<ByteArray> {
                    val relative = root.resolve(job).relativize(path)
                    val request = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.serverPort}/jobs/$job/artifacts/$relative"))
                    headers.forEach { (key, value) -> request.header(key, value) }
                    return http.send(request.GET().build(), HttpResponse.BodyHandlers.ofByteArray())
                }
                // Occupy all four shared artifact read slots before issuing the real legacy request.
                fun withOccupiedSlots(slots: Int, check: () -> Unit) {
                    if (slots == 0) check()
                    else server.artifactDownloads.admit("fixture-$slots") { withOccupiedSlots(slots - 1, check) }
                }
                withOccupiedSlots(4) {
                    for (path in listOf(primary, alias, old)) {
                        val refused = get(path)
                        assertEquals(429, refused.statusCode(), path.toString())
                        assertContains(refused.text(), "DOWNLOAD_LIMIT")
                    }
                }
                for (path in staged + listOf(orphan, foreign, rootCopy)) {
                    val response = get(path)
                    assertEquals(404, response.statusCode(), path.toString())
                    assertContains(response.text(), "NOT_FOUND: The requested artifact")
                    assertFalse(response.text().contains("synthetic staged receipt"))
                }
                for (path in listOf(primary, alias, old)) {
                    val response = get(path)
                    assertEquals(200, response.statusCode(), response.text())
                    if (path != old) assertEquals(summary, response.json())
                    else assertEquals(buildJsonObject {
                        put("storedSha256", WebExplorationArtifact.sha256(Files.readAllBytes(old)))
                        put("sizeBytes", Files.size(old).toString())
                    }, response.json())
                }
                val changed = stored.decodeToString().replace("\"caseCount\":1", "\"caseCount\":2").toByteArray()
                assertNotEquals(digest, WebExplorationArtifact.sha256(changed))
                assertEquals(stored.size, changed.size)
                assertEquals(summary, get(failureReceipt).json())
                Files.write(failureReceipt, changed)
                assertEquals(409, get(failureReceipt).statusCode())
                Files.write(primary, changed)
                assertEquals(409, get(primary).statusCode())
                Files.write(primary, stored + 0)
                assertEquals(409, get(primary).statusCode())
            }
        } finally { server.stop() }
    }

    @Test fun `a committed receipt at the inclusive byte ceiling serves only its summary`() {
        val run = complete(bytes = ByteArray(WebValidationReceiptProjection.MAXIMUM_BYTES.toInt()).also {
            it.fill(32)
            stored.copyInto(it)
        })
        withBrowser { browser ->
            val detail = "${artifacts(job)}/${assertNotNull(run.acceptedRevision).artifactId}"
            val content = browser.get("$detail/content", octets)
            assertEquals(200, content.statusCode(), content.text())
            assertEquals(summary, content.json())
        }
    }

    @Test fun `a missing leaf under a detached parent does not prove receipt absence`() {
        val directory = Files.createDirectory(root.resolve("selected"))
        var checks = 0
        assertFailsWith<StableFileChangedException> {
            hashStableRegularFile(root, "selected/receipt", {}, { _, _ -> }, {
                if (++checks == 3) {
                    Files.move(directory, root.resolve("detached"))
                    Files.createDirectory(directory)
                    Files.write(directory.resolve("receipt"), stored)
                }
            })
        }
    }

    @Test fun `receipt admission distinguishes disappearance from type replacement on both routes`() {
        val run = complete()
        val detail = "${artifacts(job)}/${assertNotNull(run.acceptedRevision).artifactId}"
        val target = file(run, digest)
        withBrowser { browser ->
            val catalog = "${artifacts(job)}?include=validation-receipt&runId=${run.runId}"
            fun changed() {
                browser.assertArtifactError(detail, 409, "ARTIFACT_CHANGED")
                assertEquals(1, browser.get(catalog).ok().getValue("unavailableFiles").jsonPrimitive.int)
            }
            val alias = Files.createLink(target.resolveSibling("alias"), target)
            changed()
            Files.delete(alias)
            Files.delete(target)
            browser.assertArtifactError(detail, 404, "NOT_FOUND")
            assertEquals(0, browser.get(catalog).ok().getValue("unavailableFiles").jsonPrimitive.int)
            Files.delete(target.parent)
            browser.assertArtifactError(detail, 404, "NOT_FOUND")
            Files.createDirectories(target)
            changed()
            Files.delete(target)
            Files.createSymbolicLink(target, Path.of("missing"))
            changed()
            Files.delete(target)
            Files.delete(target.parent)
            Files.writeString(target.parent, "replaced")
            changed()
        }
    }

    @Test fun `cancellation while graph or primary descriptors are open unwinds the legacy read`() {
        val run = complete()
        val project = root.resolve(job).resolve("reports/runs/${run.runId}/source-tree")
        val alias = project.resolve("reports/iteration_1.validation.json")
        Files.write(alias, stored)
        val primary = publishBaseline(project, alias)
        val relative = root.resolve(job).relativize(primary).toString()
        val sourcePath = project.relativize(primary).toString()
        fun isOpen(path: Path) = Files.newDirectoryStream(Path.of("/proc/self/fd")).use { descriptors ->
            descriptors.any { runCatching { Files.readSymbolicLink(it) }.getOrNull() == path.toAbsolutePath() }
        }
        WebJobService(jobs, JobAnalyzer { _, _ -> error("unexpected analysis") },
            JobReconstructor { _, _ -> error("unexpected reconstruction") }).use { service ->
            service.initializeExistingStorage()
            for (target in listOf(project.resolve("reports/repair-revisions/graph.json"), primary)) {
                var cancelled = false
                assertFailsWith<java.util.concurrent.CancellationException> {
                    service.readPublishedValidationPrimary(job, relative, sourcePath) {
                        if (isOpen(target)) cancelled = true
                        if (cancelled) throw java.util.concurrent.CancellationException()
                    }
                }
                assertTrue(cancelled)
                assertFalse(isOpen(target))
            }
            val other = jobs.createFromUpload("independent.elf", elfFixture()).id
            val reader = java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                var checked = false
                assertContentEquals(stored, service.readPublishedValidationPrimary(job, relative, sourcePath) {
                    if (!checked && isOpen(primary)) {
                        checked = true
                        val lookup = reader.submit<Boolean> { service.inspectDurableJob(other) is WorkflowJobInspection.Available }
                        assertTrue(lookup.get(5, java.util.concurrent.TimeUnit.SECONDS))
                    }
                })
                assertTrue(checked)
            } finally { reader.shutdownNow() }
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
            val legacyPage = browser.get("${artifacts(job)}?include=validation-receipt&runId=${legacy.runId}&revisionId=$revision").ok()
            assertTrue(legacyPage.getValue("items").jsonArray.isEmpty())
            assertFalse(JsonPrimitive("validation-receipt") in legacyPage.getValue("catalogedFamilies").jsonArray)
            val mismatch = browser.get("${artifacts(job)}?runId=${run.runId}&revisionId=other")
            assertEquals(404, mismatch.statusCode())
            assertEquals("REVISION_NOT_FOUND", mismatch.errorCode())
        }
    }
}
