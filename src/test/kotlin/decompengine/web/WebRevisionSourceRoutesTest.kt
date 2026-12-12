package decompengine.web

import decompengine.jobs.*
import decompengine.project.*
import decompengine.repair.RepairEvidence
import decompengine.repair.RepairPublicationOwner
import kotlinx.serialization.json.*
import java.io.RandomAccessFile
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import kotlin.io.path.createTempDirectory
import kotlin.test.*

/**
 * Actual listener, store, generated trees and built contracts for two retained candidates of one job. The generated
 * project is built once per attempt as fixture setup; no request executes a compiler, workflow or subject program.
 */
class WebRevisionSourceRoutesTest {
    private val client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
    private val limits = WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u)

    private class Attempt(val runId: String, val revisionId: String, val tree: Path)
    private inner class Fixture(val root: Path, val jobId: String, val first: Attempt, val second: Attempt) {
        lateinit var server: UploadServer
        lateinit var cookie: String
        val api = "/w/api/v1/jobs/$jobId"
        fun revision(attempt: Attempt) = "$api/runs/${attempt.runId}/revisions/${attempt.revisionId}"

        fun start() {
            server = UploadServer("127.0.0.1", 0, root, JobAnalyzer { _, _ -> error("unexpected analysis") },
                JobReconstructor { _, _ -> error("unexpected reconstruction") }, uiMode = WebUiMode.SPA, basePath = "/w/")
            server.start()
            val token = server.issueBrowserBootstrap().token
            val origin = "http://127.0.0.1:${server.serverPort}"
            val session = client.send(HttpRequest.newBuilder(URI("$origin/w/api/v1/session")).header("Origin", origin)
                .header("Content-Type", "application/json").header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"$token\"}")).build(), HttpResponse.BodyHandlers.ofString())
            assertEquals(200, session.statusCode())
            cookie = session.headers().firstValue("Set-Cookie").orElseThrow().substringBefore(';')
        }

        /** Stop the listener so the workflow store can be changed by its single owner, then serve again. */
        fun restart(change: (WorkflowAttemptStore) -> Unit) {
            server.stop()
            WorkflowAttemptStore.open(root).use(change)
            start()
        }
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun generate(root: Path, jobId: String, input: ByteArray, revisionId: String,
        functions: List<RecoveredFunction>, extra: (Path) -> Unit = {}): Attempt {
        val created = WorkflowAttemptStore.open(root).use { owner ->
            val snapshot = (owner.inspect(jobId) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(jobId, snapshot.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT, limits))
            owner.transition(jobId, queued.attempt.runId, queued.attempt.version, WorkflowTransition.Start).attempt
        }
        val tree = root.resolve(jobId).resolve("reports/runs/${created.runId}/source-tree")
        SourceTreeGenerator.generate(RecoveredProgramModel(inputSha256 = sha256(input), functions = functions), tree)
        assertEquals(0, MakeProjectBuilder.build(tree).returnCode)
        extra(tree)
        val contract = Json.parseToJsonElement(Files.readString(tree.resolve("reports/build_contract.json"))).jsonObject
        val source = contract.getValue("sourceRevisionSha256").jsonPrimitive.content
        WorkflowAttemptStore.open(root).use { owner ->
            owner.transition(jobId, created.runId, created.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED, WorkflowCandidate(revisionId, source)))
        }
        return Attempt(created.runId, revisionId, tree)
    }

    private fun withFixture(block: (Fixture) -> Unit) {
        val parent = Files.createDirectories(Path.of("build/test-tmp/web-revision-routes").toAbsolutePath())
        val root = createTempDirectory(parent, "routes-")
        val store = JobStore(root)
        val input = elfFixture()
        val job = store.createFromUpload("routes.elf", input)
        val first = generate(root, job.id, input, "revision_first", listOf(
            RecoveredFunction("fn_1000", "core", 0x1000uL, "int core(void)"),
            RecoveredFunction("fn_2000", "helper", 0x2000uL, "int helper(void)")))
        val second = generate(root, job.id, input, "revision_second", listOf(
            RecoveredFunction("fn_1000", "core", 0x1000uL, "int core(void)"),
            RecoveredFunction("fn_3000", "added_entry", 0x3000uL, "int added_entry(void)")))
        val fixture = Fixture(root, job.id, first, second)
        try {
            fixture.start()
            block(fixture)
        } finally { fixture.server.stop(); root.toFile().deleteRecursively() }
    }

    private fun get(fixture: Fixture, path: String, accept: String = "application/json", method: String = "GET", includeManifest: Boolean = false): HttpResponse<ByteArray> =
        client.send(HttpRequest.newBuilder(URI("http://127.0.0.1:${fixture.server.serverPort}$path")).timeout(Duration.ofSeconds(30))
            .header("Accept", accept).header("Cookie", fixture.cookie)
            .apply { if (includeManifest) header("X-Decomp-Source-Inventory", "manifest") }
            .method(method, HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.ofByteArray())

    private fun data(response: HttpResponse<ByteArray>, kind: String): JsonObject {
        assertEquals(200, response.statusCode(), String(response.body()))
        val document = Json.parseToJsonElement(String(response.body())).jsonObject
        assertEquals(kind, document.getValue("kind").jsonPrimitive.content)
        return document.getValue("data").jsonObject
    }

    private fun manifest(attempt: Attempt): Map<String, String> =
        Json.parseToJsonElement(Files.readString(attempt.tree.resolve("source_tree_manifest.json"))).jsonObject
            .getValue("files").jsonArray.associate { it.jsonObject.getValue("path").jsonPrimitive.content to it.jsonObject.getValue("sha256").jsonPrimitive.content }

    private fun flat(fixture: Fixture, attempt: Attempt): List<JsonObject> =
        data(get(fixture, "${fixture.revision(attempt)}/sources?limit=200", includeManifest = true), "revisionSources").getValue("items").jsonArray.map { it.jsonObject }

    @Test fun `diffs of two retained candidates match their manifests and expose bounded hunks and an exact patch`() = withFixture { fixture ->
        val base = manifest(fixture.first); val head = manifest(fixture.second)
        val query = "baseRunId=${fixture.first.runId}&baseRevisionId=${fixture.first.revisionId}"
        val summary = data(get(fixture, "${fixture.revision(fixture.second)}/source-diff?$query&limit=200"), "sourceDiff")
        assertEquals(fixture.first.revisionId, summary.getValue("base").jsonObject.getValue("revisionId").jsonPrimitive.content)
        val expected = (base.keys + head.keys).sorted().mapNotNull { path ->
            when {
                path !in base -> path to "added"
                path !in head -> path to "removed"
                base[path] != head[path] -> path to "modified"
                else -> null
            }
        }
        val actual = summary.getValue("items").jsonArray.map { it.jsonObject }.map { item ->
            ((item["headFile"] as? JsonObject) ?: item.getValue("baseFile").jsonObject).getValue("displayName").jsonPrimitive.content to
                item.getValue("status").jsonPrimitive.content
        }
        // Renames pair only byte-identical moved files; this fixture has none, so status follows path presence.
        assertEquals(expected, actual)
        assertEquals(base.keys.intersect(head.keys).count { base[it] == head[it] },
            summary.getValue("counts").jsonObject.getValue("unchanged").jsonPrimitive.int)
        val modified = summary.getValue("items").jsonArray.map { it.jsonObject }.first { it.getValue("status").jsonPrimitive.content == "modified" &&
            it.getValue("headFile").jsonObject.getValue("declaredViewable").jsonPrimitive.boolean }
        val fileQuery = "$query&baseFileId=${modified.getValue("baseFile").jsonObject.getValue("fileId").jsonPrimitive.content}" +
            "&headFileId=${modified.getValue("headFile").jsonObject.getValue("fileId").jsonPrimitive.content}"
        val detail = data(get(fixture, "${fixture.revision(fixture.second)}/source-diff/file?$fileQuery"), "sourceFileDiff")
        assertEquals("text", detail.getValue("representation").jsonPrimitive.content)
        assertTrue(detail.getValue("hunks").jsonArray.isNotEmpty())
        val path = modified.getValue("headFile").jsonObject.getValue("displayName").jsonPrimitive.content
        val patch = get(fixture, "${fixture.revision(fixture.second)}/source-diff/patch?$fileQuery", "application/octet-stream")
        assertEquals(200, patch.statusCode())
        assertEquals("application/octet-stream", patch.headers().firstValue("Content-Type").orElseThrow())
        assertTrue(patch.headers().firstValue("Content-Disposition").orElseThrow().startsWith("attachment;"))
        assertEquals("nosniff", patch.headers().firstValue("X-Content-Type-Options").orElseThrow())
        // Source attachments share the digest-bound artifact content policy (#491).
        assertEquals(WEB_INERT_CONTENT_SECURITY_POLICY, patch.headers().firstValue("Content-Security-Policy").orElseThrow())
        assertEquals("no-store", patch.headers().firstValue("Cache-Control").orElseThrow())
        assertEquals(summary.getValue("baseSourceSha256").jsonPrimitive.content, patch.headers().firstValue("X-Decomp-Base-Source-SHA256").orElseThrow())
        assertTrue(String(patch.body()).startsWith("--- a/$path\t\n+++ b/$path\t\n@@ "))
        val headOnly = get(fixture, "${fixture.revision(fixture.second)}/source-diff/patch?$fileQuery", "application/octet-stream", "HEAD")
        assertEquals(200, headOnly.statusCode()); assertEquals(0, headOnly.body().size)
        // A cross-job or unknown base revision cannot be compared.
        assertEquals(404, get(fixture, "${fixture.revision(fixture.second)}/source-diff?baseRunId=${fixture.first.runId}&baseRevisionId=other").statusCode())
        assertEquals(404, get(fixture, "/w/api/v1/jobs/${"b".repeat(32)}/runs/${fixture.second.runId}/revisions/${fixture.second.revisionId}/source-diff?$query").statusCode())
    }

    @Test fun `a historical file stays bound to its revision after a later candidate is accepted and removed files stay explicit`() = withFixture { fixture ->
        val oldFiles = flat(fixture, fixture.first)
        val removedPath = manifest(fixture.first).keys.first { it !in manifest(fixture.second) }
        val removed = oldFiles.single { it.getValue("displayName").jsonPrimitive.content == removedPath }
        val removedId = removed.getValue("fileId").jsonPrimitive.content
        val before = get(fixture, "${fixture.revision(fixture.first)}/source-files/$removedId/content", "application/octet-stream")
        assertEquals(200, before.statusCode())
        assertContentEquals(Files.readAllBytes(fixture.first.tree.resolve(removedPath)), before.body())
        assertEquals("application/octet-stream", before.headers().firstValue("Content-Type").orElseThrow())
        assertTrue(before.headers().firstValue("Content-Disposition").orElseThrow().startsWith("attachment; filename=\"source.bin\""))
        assertEquals(WEB_INERT_CONTENT_SECURITY_POLICY, before.headers().firstValue("Content-Security-Policy").orElseThrow())
        assertEquals("no-store", before.headers().firstValue("Cache-Control").orElseThrow())
        assertEquals("nosniff", before.headers().firstValue("X-Content-Type-Options").orElseThrow())
        // Publish the later candidate as the accepted revision of the job; file identities survive the restart.
        fixture.restart { owner ->
            val snapshot = (owner.inspect(fixture.jobId) as WorkflowJobInspection.Available).snapshot
            val attempt = snapshot.attempts.single { it.runId == fixture.second.runId }
            val candidate = requireNotNull(attempt.candidate)
            owner.recordAcceptedRevision(fixture.jobId, attempt.runId, snapshot.version, attempt.version, WorkflowAcceptanceReference(
                fixture.jobId, attempt.runId, candidate.revisionId, candidate.sourceSha256, "graph_node", "acceptance_artifact", candidate.sourceSha256))
        }
        val after = get(fixture, "${fixture.revision(fixture.first)}/source-files/$removedId/content", "application/octet-stream")
        assertEquals(200, after.statusCode())
        assertContentEquals(before.body(), after.body())
        val metadata = data(get(fixture, "${fixture.revision(fixture.first)}/source-files/$removedId"), "revisionFile")
        assertEquals(fixture.first.revisionId, metadata.getValue("binding").jsonObject.getValue("revisionId").jsonPrimitive.content)
        assertEquals(oldFiles, flat(fixture, fixture.first))
        // The same opaque identity never resolves inside the later revision.
        val foreign = get(fixture, "${fixture.revision(fixture.second)}/source-files/$removedId")
        assertEquals(404, foreign.statusCode())
        assertTrue(String(foreign.body()).contains("SOURCE_FILE_NOT_FOUND"))
    }

    /** #502: an earlier attempt's artifacts stay reachable through its own run and revision binding after a later acceptance. */
    @Test fun `an earlier attempt's artifact catalog stays bound to its own run and revision after a later candidate is accepted`() = withFixture { fixture ->
        fun binding(value: JsonObject) = value.getValue("binding").jsonObject.let { listOf("jobId", "runId", "revisionId").map { key -> it.getValue(key).jsonPrimitive.contentOrNull } }
        fun catalog(query: String) = data(get(fixture, "${fixture.api}/artifacts?$query"), "artifacts")
        fun items(page: JsonObject) = page.getValue("items").jsonArray.map { it.jsonObject }
        val earlier = "runId=${fixture.first.runId}&revisionId=${fixture.first.revisionId}"
        fun acceptedRevision() = data(get(fixture, fixture.api), "job").getValue("acceptedRevisionId")
        assertEquals(JsonNull, acceptedRevision())
        val before = catalog(earlier)
        assertEquals(listOf(fixture.jobId, fixture.first.runId, fixture.first.revisionId), binding(before))
        assertEquals(listOf("source-manifest", "build-contract"), items(before).map { it.getValue("family").jsonPrimitive.content })
        assertTrue(items(before).all { binding(it) == listOf(fixture.jobId, fixture.first.runId, fixture.first.revisionId) })
        val manifestBytes = Files.readAllBytes(fixture.first.tree.resolve("source_tree_manifest.json"))
        val manifest = items(before).first()
        assertEquals(sha256(manifestBytes), manifest.getValue("sha256").jsonPrimitive.content)
        assertEquals("source-inventory-checked", manifest.getValue("verification").jsonPrimitive.content)

        fixture.restart { owner ->
            val snapshot = (owner.inspect(fixture.jobId) as WorkflowJobInspection.Available).snapshot
            val attempt = snapshot.attempts.single { it.runId == fixture.second.runId }
            val candidate = requireNotNull(attempt.candidate)
            owner.recordAcceptedRevision(fixture.jobId, attempt.runId, snapshot.version, attempt.version, WorkflowAcceptanceReference(
                fixture.jobId, attempt.runId, candidate.revisionId, candidate.sourceSha256, "graph_node", "acceptance_artifact", candidate.sourceSha256))
        }
        // The later acceptance neither relabels nor replaces the earlier attempt's listing or opaque identities.
        assertEquals(JsonPrimitive(fixture.second.revisionId), acceptedRevision())
        val after = catalog(earlier)
        assertEquals(items(before), items(after))
        assertEquals(listOf(fixture.jobId, fixture.second.runId, fixture.second.revisionId),
            binding(catalog("runId=${fixture.second.runId}&revisionId=${fixture.second.revisionId}")))
        // Another attempt's revision identity never resolves inside the earlier attempt, and unknown attempts are refused.
        val crossRun = get(fixture, "${fixture.api}/artifacts?runId=${fixture.first.runId}&revisionId=${fixture.second.revisionId}")
        assertEquals(404, crossRun.statusCode()); assertTrue(String(crossRun.body()).contains("REVISION_NOT_FOUND"))
        val unknownRun = get(fixture, "${fixture.api}/artifacts?runId=run_unknown")
        assertEquals(404, unknownRun.statusCode()); assertTrue(String(unknownRun.body()).contains("RUN_NOT_FOUND"))
        // Continuation is bounded and signed for this filter: it cannot be replayed against another attempt's filter.
        fun next(page: JsonObject) = page.getValue("page").jsonObject.getValue("nextCursor").jsonPrimitive.contentOrNull
        val first = catalog("$earlier&limit=1")
        val cursor = assertNotNull(next(first))
        assertEquals(items(after).take(1), items(first))
        // Each page advances over the fixed family candidates; an absent family (no archive here) ends with an empty page.
        val continued = mutableListOf<JsonObject>(); var position: String? = cursor; var pages = 0
        while (position != null && pages++ < 4) {
            val page = catalog("$earlier&limit=1&cursor=$position")
            assertTrue(items(page).size <= 1); continued += items(page); position = next(page)
        }
        assertNull(position)
        assertEquals(items(after).drop(1), continued)
        val replayed = get(fixture, "${fixture.api}/artifacts?runId=${fixture.second.runId}&limit=1&cursor=$cursor")
        assertEquals(400, replayed.statusCode()); assertTrue(String(replayed.body()).contains("INVALID_CURSOR"))
        // The content route is session-authorized, job-contained and serves exactly the listed bytes.
        val href = manifest.getValue("contentHref").jsonPrimitive.content
        val anonymous = client.send(HttpRequest.newBuilder(URI("http://127.0.0.1:${fixture.server.serverPort}$href")).timeout(Duration.ofSeconds(30))
            .header("Accept", "application/octet-stream").GET().build(), HttpResponse.BodyHandlers.ofByteArray())
        assertEquals(401, anonymous.statusCode())
        val artifactId = manifest.getValue("artifactId").jsonPrimitive.content
        assertEquals(404, get(fixture, "/w/api/v1/jobs/${"b".repeat(32)}/artifacts/$artifactId/content", "application/octet-stream").statusCode())
        val download = get(fixture, href, "application/octet-stream")
        assertEquals(200, download.statusCode()); assertContentEquals(manifestBytes, download.body())
        // Changed bytes behind an earlier attempt's identity are a conflict, never a silent substitution.
        Files.write(fixture.first.tree.resolve("source_tree_manifest.json"), manifestBytes + "\n".toByteArray())
        val changed = get(fixture, href, "application/octet-stream")
        assertEquals(409, changed.statusCode()); assertTrue(String(changed.body()).contains("ARTIFACT_CHANGED"))
    }

    @Test fun `an accepted repaired source stays readable across restart without overwriting the input build contract`() = withFixture { fixture ->
        val original = fixture.second
        val inheritedContract = Files.readAllBytes(original.tree.resolve("reports/build_contract.json"))
        val originalListing = flat(fixture, original)
        val inputEntries = originalListing.filter { it.getValue("commitment").jsonPrimitive.content == "source-input" }
        val inputs = inputEntries.associate { entry ->
            val path = entry.getValue("displayName").jsonPrimitive.content
            path to Files.readAllBytes(original.tree.resolve(path))
        }
        val editable = inputs.keys.first { it.endsWith(".c") }
        val originalFileId = inputEntries.single { it.getValue("displayName").jsonPrimitive.content == editable }
            .getValue("fileId").jsonPrimitive.content
        val newBytes = inputs.getValue(editable) + "\n/* checked repair fixture */\n".toByteArray()
        lateinit var repair: Attempt
        lateinit var repairReference: WebRevisionSourceReference
        lateinit var originalReference: WebRevisionSourceReference
        fixture.restart { owner ->
            fun snapshot() = (owner.inspect(fixture.jobId) as WorkflowJobInspection.Available).snapshot
            val initial = snapshot()
            val earlier = initial.attempts.single { it.runId == original.runId }
            val expected = assertNotNull(earlier.candidate)
            owner.recordAcceptedRevision(fixture.jobId, earlier.runId, initial.version, earlier.version,
                WorkflowAcceptanceReference(fixture.jobId, earlier.runId, expected.revisionId, expected.sourceSha256,
                    "original_graph", "original_artifact", expected.sourceSha256))
            val queued = owner.create(fixture.jobId, snapshot().version, NewWorkflowAttempt(
                WorkflowKind.REPAIR, WebWorkflowDefaults.REPAIR, original.revisionId, "agent-acp")).attempt
            val started = owner.transition(fixture.jobId, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val store = JobStore(fixture.root)
            val reports = store.runReportsDirectory(fixture.jobId, started.runId, create = true)
            val tree = reports.resolve("source-tree")
            copyWebSourceTree(original.tree, tree)
            // Retained run evidence crosses the manifest ceiling without changing the repaired input set.
            val summary = "x".repeat(4 * 1024 * 1024)
            val committed = ReleaseAcceptanceFixture.commit(tree,
                RepairPublicationOwner(fixture.jobId, started.runId, assertNotNull(started.repairPublicationNonce)),
                acceptedSources = inputs + (editable to newBytes), editablePath = editable,
                previousRunEvidence = List(4) { RepairEvidence("rejected", summary) })
            assertTrue(Files.size(tree.resolve(ATTESTED_GRAPH)) in (16L * 1024 * 1024 + 1)..(17L * 1024 * 1024))
            val binding = assertNotNull(WorkflowRepairBinding.from(started, assertNotNull(committed.publication)))
            val revisionId = webSourceRevisionId(binding.sourceSha256)
            assertNotEquals(expected.sourceSha256, binding.sourceSha256)
            val finished = owner.transition(fixture.jobId, started.runId, started.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                WorkflowCandidate(revisionId, binding.sourceSha256), repairBinding = binding)).attempt
            val accepted = assertNotNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(store.get(fixture.jobId),
                finished, reports)))
            owner.recordAcceptedRevision(fixture.jobId, finished.runId, snapshot().version, finished.version, accepted)
            repair = Attempt(finished.runId, revisionId, tree)
            val published = snapshot()
            repairReference = selectWebRevisionSource(published, fixture.jobId, repair.runId, repair.revisionId)
            originalReference = selectWebRevisionSource(published, fixture.jobId, original.runId, original.revisionId)
        }
        fun acceptedAttempt(): Attempt {
            val job = data(get(fixture, fixture.api), "job")
            val revisionId = job.getValue("acceptedRevisionId").jsonPrimitive.content
            val history = data(get(fixture, "${fixture.api}/runs?limit=10"), "runs")
            assertEquals(JsonPrimitive(fixture.jobId), history.getValue("jobId"))
            val accepted = history.getValue("items").jsonArray.map { it.jsonObject }.single { run ->
                run.getValue("resultRevisionId") == JsonPrimitive(revisionId) &&
                    run.getValue("acceptance") == JsonPrimitive("accepted")
            }
            val runId = accepted.getValue("runId").jsonPrimitive.content
            assertEquals(repair.runId, runId)
            assertEquals(repair.revisionId, revisionId)
            return Attempt(runId, revisionId, repair.tree)
        }
        val selected = acceptedAttempt()
        assertContentEquals(inheritedContract, Files.readAllBytes(repair.tree.resolve("reports/build_contract.json")))
        assertEquals(sha256(newBytes), manifest(repair)[editable])
        val listed = flat(fixture, selected).single { it.getValue("displayName").jsonPrimitive.content == editable }
        assertEquals(sha256(newBytes), listed.getValue("sha256").jsonPrimitive.content)
        val fileId = listed.getValue("fileId").jsonPrimitive.content
        assertNotEquals(originalFileId, fileId)
        val revision = fixture.revision(selected)
        val metadata = data(get(fixture, "$revision/source-files/$fileId"), "revisionFile")
        assertEquals(JsonPrimitive(repair.revisionId), metadata.getValue("binding").jsonObject.getValue("revisionId"))
        val inventory = data(get(fixture, "$revision/sources?limit=200"), "revisionSources")
        val version = inventory.getValue("metadataVersion").jsonPrimitive.content
        val build = data(get(fixture, "$revision/source-archive"), "sourceArchive").getValue("build").jsonObject
        assertEquals(JsonPrimitive("not-recorded"), build.getValue("state"))
        assertEquals(JsonNull, build.getValue("contractSha256"))
        val artifacts = data(get(fixture, "${fixture.api}/artifacts?runId=${repair.runId}&revisionId=${repair.revisionId}"), "artifacts")
        val contract = artifacts.getValue("items").jsonArray.map { it.jsonObject }
            .single { it.getValue("family").jsonPrimitive.content == "build-contract" }
        assertEquals(JsonPrimitive("not-verified"), contract.getValue("verification"))
        val content = get(fixture, "$revision/source-files/$fileId/content?metadataVersion=$version", "application/octet-stream")
        assertEquals(200, content.statusCode())
        assertContentEquals(newBytes, content.body())
        assertEquals(originalListing, flat(fixture, original))
        val historical = get(fixture, "${fixture.revision(original)}/source-files/$originalFileId/content", "application/octet-stream")
        assertEquals(200, historical.statusCode())
        assertContentEquals(inputs.getValue(editable), historical.body())
        assertEquals(404, get(fixture, "$revision/source-files/$originalFileId").statusCode())
        fixture.restart { }
        val restored = acceptedAttempt()
        val restoredRevision = fixture.revision(restored)
        val restoredInventory = data(get(fixture, "$restoredRevision/sources?limit=200"), "revisionSources")
        val restoredFile = restoredInventory.getValue("items").jsonArray.map { it.jsonObject }
            .single { it.getValue("displayName").jsonPrimitive.content == editable }
        assertEquals(listed, restoredFile)
        assertEquals(JsonPrimitive(version), restoredInventory.getValue("metadataVersion"))
        val reopened = get(fixture, "$restoredRevision/source-files/$fileId/content?metadataVersion=$version", "application/octet-stream")
        assertEquals(200, reopened.statusCode())
        assertContentEquals(newBytes, reopened.body())
        fun refuse(path: String, status: Int, code: String, accept: String = "application/json") {
            val response = get(fixture, path, accept)
            assertEquals(status, response.statusCode(), String(response.body()))
            val document = Json.parseToJsonElement(String(response.body())).jsonObject
            assertEquals(JsonPrimitive(code), document.getValue("error").jsonObject.getValue("code"))
        }
        fun refuseOversized(path: Path, attempt: Attempt, reference: WebRevisionSourceReference, ceiling: Long) {
            val saved = path.resolveSibling("${path.fileName}.size-control-original")
            Files.move(path, saved)
            try {
                // Sparse fixture. The admitted read must reject its length before interpreting its body.
                RandomAccessFile(path.toFile(), "rw").use { it.setLength(ceiling + 1) }
                refuse("${fixture.revision(attempt)}/sources", 503, "SOURCE_REVISION_UNAVAILABLE")
                // An HTTP 503 can also come from parsing an invalid descriptor. Check the actual reader argument.
                val reached = IllegalStateException("Reached the selected metadata read.")
                val store = JobStore(fixture.root)
                val reader = WebSourceCatalogEvidence(defaultWebSourceProfiles(), store::readInput) { id, relative, maximum ->
                    if (fixture.root.resolve(id).resolve(relative) == path) {
                        assertEquals(ceiling, maximum, relative)
                        throw reached
                    }
                    store.readArtifact(id, relative, maximum)
                }
                assertSame(reached, assertFailsWith<IllegalStateException> { reader.readRevision(reference) })
            } finally {
                Files.delete(path)
                Files.move(saved, path)
            }
        }

        val recovery = repair.tree.resolve(ATTESTED_RECOVERY_BINDING)
        val retainedRecovery = Files.readString(recovery)
        val indexDigest = Json.parseToJsonElement(retainedRecovery).jsonObject.getValue("indexSha256").jsonPrimitive.content
        val foreignDigest = if (indexDigest.startsWith("0")) "1".repeat(64) else "0".repeat(64)
        val otherRecovery = retainedRecovery.replaceFirst(indexDigest, foreignDigest)
        assertNotEquals(retainedRecovery, otherRecovery)
        Files.writeString(recovery, otherRecovery)
        refuse("$revision/sources", 409, "SOURCE_REVISION_CHANGED")
        Files.writeString(recovery, retainedRecovery)
        val graph = repair.tree.resolve(ATTESTED_GRAPH)
        val graphBytes = Files.readAllBytes(graph)
        Files.write(graph, graphBytes + "\n".toByteArray())
        refuse("$revision/sources", 409, "SOURCE_REVISION_CHANGED")
        Files.write(graph, graphBytes)
        val manifestPath = repair.tree.resolve("source_tree_manifest.json")
        val repairManifest = Files.readAllBytes(manifestPath)
        Files.copy(original.tree.resolve("source_tree_manifest.json"), manifestPath, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        refuse("$revision/sources", 409, "SOURCE_REVISION_CHANGED")
        Files.write(manifestPath, repairManifest)
        val repairCeiling = 64L * 1024 * 1024
        val originalCeiling = 16L * 1024 * 1024
        refuseOversized(graph, selected, repairReference, repairCeiling)
        refuseOversized(recovery, selected, repairReference, repairCeiling)
        refuseOversized(manifestPath, selected, repairReference, originalCeiling)
        refuseOversized(original.tree.resolve("reports/build_contract.json"), original, originalReference, originalCeiling)
        Files.write(repair.tree.resolve(editable), newBytes + " ".toByteArray())
        refuse("$revision/source-files/$fileId/content", 409, "SOURCE_REVISION_CHANGED", "application/octet-stream")
    }

    @Test fun `manifest-only reports and notes are browsable through the real reader with digest checks`() = withFixture { fixture ->
        val files = flat(fixture, fixture.first)
        val recorded = files.filter { it.getValue("commitment").jsonPrimitive.content == "manifest-digest" }
        val paths = recorded.map { it.getValue("displayName").jsonPrimitive.content }
        assertTrue(paths.any { it.endsWith(".json") }, paths.toString())
        assertTrue(recorded.all { it.getValue("sizeBytes") == JsonNull })
        val inputs = files.filter { it.getValue("commitment").jsonPrimitive.content == "source-input" }
        assertTrue(inputs.isNotEmpty() && inputs.all { it.getValue("sizeBytes") is JsonPrimitive && it.getValue("sizeBytes") != JsonNull })
        val report = recorded.first { it.getValue("displayName").jsonPrimitive.content.endsWith(".json") }
        val id = report.getValue("fileId").jsonPrimitive.content
        val revision = fixture.revision(fixture.first)
        val legacy = data(get(fixture, "$revision/sources?limit=200"), "revisionSources")
        assertEquals(inputs, legacy.getValue("items").jsonArray.map { it.jsonObject })
        val legacyRoot = data(get(fixture, "$revision/source-directories/root?limit=200"), "revisionDirectory")
        assertTrue(legacyRoot.getValue("items").jsonArray.filter { it.jsonObject["kind"]?.jsonPrimitive?.content == "file" }
            .all { it.jsonObject.getValue("sizeBytes") != JsonNull })
        assertEquals(404, get(fixture, "$revision/source-files/$id").statusCode())
        val metadata = data(get(fixture, "$revision/source-files/$id", includeManifest = true), "revisionFile")
        assertEquals(JsonNull, metadata.getValue("item").jsonObject.getValue("sizeBytes"))
        val expandedRoot = data(get(fixture, "$revision/source-directories/root?limit=200", includeManifest = true), "revisionDirectory")
        assertTrue(expandedRoot.getValue("sourceFileCount").jsonPrimitive.int > legacyRoot.getValue("sourceFileCount").jsonPrimitive.int)
        val chunk = data(get(fixture, "${fixture.revision(fixture.first)}/source-files/$id/chunk?maxBytes=131072"), "sourceChunk")
        val bytes = Files.readAllBytes(fixture.first.tree.resolve(report.getValue("displayName").jsonPrimitive.content))
        assertEquals(bytes.size.toString(), chunk.getValue("sizeBytes").jsonPrimitive.content)
        assertEquals("utf8", chunk.getValue("representation").jsonPrimitive.content)
        // Substituted bytes no longer match the manifest digest and are refused instead of displayed.
        Files.write(fixture.first.tree.resolve(report.getValue("displayName").jsonPrimitive.content), bytes + "\n".toByteArray())
        val changed = get(fixture, "${fixture.revision(fixture.first)}/source-files/$id/chunk")
        assertEquals(409, changed.statusCode(), String(changed.body()))
    }
}
