package decompengine.web

import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import org.junit.jupiter.api.extension.ExtendWith
import decompengine.jobs.elfFixture
import decompengine.project.ReconstructionProfiles
import decompengine.project.ReconstructionAdapters
import decompengine.project.GeneratedCNinjaReconstructionProfile
import decompengine.project.GeneratedCMakeReconstructionProfile
import decompengine.project.GeneratedFileEvidence
import decompengine.project.ProjectContentKind
import decompengine.project.ProjectFileDeclaration
import decompengine.project.ProjectFileRole
import decompengine.project.ProjectLayoutProfile
import decompengine.project.ReconstructionProfile
import decompengine.project.SourceTreeManifest
import decompengine.project.SourceTreeGenerator
import decompengine.project.RecoveredProgramModel
import decompengine.project.RecoveredFunction
import decompengine.project.MakeProjectBuilder
import decompengine.project.ArchivalPackager
import decompengine.repair.ModuleRevisionAttempt
import decompengine.repair.ModuleRevisionGraphTest
import decompengine.repair.TRACE_REPAIR_ACP_RECEIPT_KIND
import decompengine.repair.ModuleRevisionGraph
import decompengine.repair.open
import decompengine.repair.openForTesting
import decompengine.repair.DeclarativeRepairIndexProfile
import decompengine.repair.RepairIndexLayout
import decompengine.repair.RepairModuleEvidence
import decompengine.repair.RevisionRepairMetadata
import decompengine.repair.RepairEvidence
import decompengine.repair.RepairPublicationMode
import decompengine.repair.RepairRollbackState
import decompengine.repair.ModuleRevisionFaultInjector
import decompengine.repair.ModuleRevisionFaultPoint
import decompengine.repair.readProjectRecordedRepairHistory
import decompengine.presentRecordedRepairHistory
import decompengine.produceRejectedRecordedTraceHistory
import decompengine.producePagedRecordedTraceHistory
import decompengine.repair.RepairRecordedHistorySelection
import decompengine.repair.RepairRunStatus
import decompengine.project.sha256
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.validation.ProcessInput
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.URI
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.concurrent.Executor
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.io.path.writeBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertContentEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

@ExtendWith(RecoveryMatrixEvidence::class)
class UploadServerTest {
    private val sessions = java.util.IdentityHashMap<UploadServer, Map<String, String>>()
    private val followingClient = java.net.http.HttpClient.newBuilder().followRedirects(java.net.http.HttpClient.Redirect.NORMAL).build()
    private val directClient = java.net.http.HttpClient.newHttpClient()

    @Test
    fun `legacy transport rejects foreign origins and forwarded authority before operations`() {
        var executions = 0
        withServer(JobAnalyzer { _, _ -> executions++ }, JobReconstructor { _, _ -> executions++ }) { server, root ->
            val id = uploadedJobId(server)
            val record = root.resolve(id).resolve("job.json")
            val original = record.readBytes()
            val origin = "http://127.0.0.1:${server.serverPort}"
            val client = java.net.http.HttpClient.newHttpClient()
            fun transportRequest(method: String, path: String, headers: Map<String, String> = emptyMap()): java.net.http.HttpResponse<String> {
                val builder = java.net.http.HttpRequest.newBuilder(URI(origin + path))
                    .method(method, java.net.http.HttpRequest.BodyPublishers.noBody())
                headers.forEach { (key, value) -> builder.header(key, value) }
                return client.send(builder.build(), java.net.http.HttpResponse.BodyHandlers.ofString())
            }
            for ((header, value) in listOf("Origin" to "https://unconfigured.invalid", "Sec-Fetch-Site" to "cross-site",
                "X-Forwarded-Host" to "unconfigured.invalid")) {
                for ((method, path) in listOf("GET" to "/", "GET" to "/jobs/$id", "GET" to "/api/jobs/$id",
                    "GET" to "/api/jobs/$id/events", "GET" to "/jobs/$id/artifacts/reports/missing.json",
                    "POST" to "/jobs/$id/explore", "POST" to "/jobs/$id/reconstruct", "POST" to "/jobs")) {
                    val response = transportRequest(method, path, mapOf(header to value))
                    assertEquals(403, response.statusCode(), "$header $method $path")
                    assertTrue(!response.body().contains(value))
                }
            }
            for (path in listOf("/jobs", "/jobs/$id/explore", "/jobs/$id/reconstruct")) {
                val missing = transportRequest("POST", path)
                assertEquals(403, missing.statusCode())
                assertTrue(missing.body().contains("Mutations require the exact application origin."))
            }
            assertEquals(401, transportRequest("GET", "/api/jobs/$id").statusCode())
            val cookie = mapOf("Cookie" to checkNotNull(sessions[server]).getValue("Cookie"))
            assertEquals(200, transportRequest("GET", "/api/jobs/$id", cookie + ("Origin" to origin)).statusCode())
            assertEquals(200, transportRequest("GET", "/api/jobs/$id", cookie).statusCode())
            assertContentEquals(original, record.readBytes())
            assertEquals(0, executions)
        }
    }

    @Test
    fun `legacy nonloopback binding is unavailable without a qualified access profile`() {
        val root = createTempDirectory("web-legacy-binding-").resolve("absent")
        val failure = kotlin.test.assertFailsWith<IllegalArgumentException> {
            UploadServer("0.0.0.0", 0, root)
        }
        assertTrue(failure.message.orEmpty().contains("loopback host"))
        assertTrue(!root.exists())
    }

    @Test
    fun `artifact display uses supplied metadata and service listing stays bounded`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val job = decompengine.jobs.JobStore(root).get(id)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        reports.resolve("stored.txt").writeText("stored")
        reports.resolve("source-tree").createDirectories().resolve("excluded-source.txt").writeText("source")
        reports.resolve("runs").createDirectories().resolve("excluded-run.txt").writeText("run")
        val supplied = renderJob(job, artifacts = listOf(WebArtifactSummary("reports/supplied.txt", "supplied.txt", 3L * 1024 * 1024 * 1024)))
        assertTrue(supplied.contains("supplied.txt"))
        assertTrue(supplied.contains("3072.0 MiB (3221225472 bytes)"))
        assertTrue(!supplied.contains("stored.txt"))
        val unsupplied = renderJob(job)
        assertTrue(unsupplied.contains("Artifact listing is unavailable"))
        assertTrue(!unsupplied.contains("stored.txt"))
        val listing = listLegacyArtifactSummaries(WebReportContext(reports))
        assertEquals(listOf(WebArtifactSummary("reports/stored.txt", "stored.txt", 6)), listing)
        val response = request(server, "GET", "/jobs/$id")
        assertEquals(200, response.status)
        assertTrue(response.body.decodeToString().contains("reports/stored.txt"))
        assertTrue(response.body.decodeToString().contains("6 bytes"))
        assertTrue(!response.body.decodeToString().contains("6 B (6 bytes)"))
        assertTrue(!response.body.decodeToString().contains("excluded-source.txt"))
        assertTrue(!response.body.decodeToString().contains("excluded-run.txt"))
        var nested = reports
        repeat(33) { nested = nested.resolve("nested").createDirectories() }
        val unavailable = request(server, "GET", "/jobs/$id")
        assertEquals(200, unavailable.status)
        assertTrue(unavailable.body.decodeToString().contains("Artifact listing is unavailable"))
        assertEquals("stored", reports.resolve("stored.txt").readBytes().decodeToString())
    }

    @Test
    fun `page read lease refuses a paused publication and captures the next generation`() {
        val root = createTempDirectory("web-page-read-lease-")
        val service = WebJobService(decompengine.jobs.JobStore(root), JobAnalyzer { _, _ -> }, JobReconstructor { _, _ -> },
            executor = Executor { command -> command.run() })
        val writerEntered = java.util.concurrent.CountDownLatch(1)
        val continueWriter = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val job = service.upload("page-lease.elf", elfFixture())
            val reports = root.resolve(job.id).resolve("reports").createDirectories()
            reports.resolve("reconstruction.json").writeText("old-generation")
            reports.resolve("source-tree.zip").writeText("old-generation")
            val old = service.withRunSourceReadLease(job.id, null) {
                reports.resolve("reconstruction.json").toFile().readText() to reports.resolve("source-tree.zip").toFile().readText()
            }
            assertEquals("old-generation" to "old-generation", old)

            val writer = executor.submit {
                decompengine.project.ReconstructionOutputWorkspace.open(reports, job.binaryPath).use { workspace ->
                    workspace.publish(setOf("reconstruction.json", "source-tree.zip"), { stage ->
                        stage.resolve("reconstruction.json").writeText("new-generation")
                        stage.resolve("source-tree.zip").writeText("new-generation")
                        writerEntered.countDown()
                        check(continueWriter.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    })
                }
            }
            assertTrue(writerEntered.await(5, java.util.concurrent.TimeUnit.SECONDS), "writer did not pause inside publication")
            // The writer owns the exclusive publication lease while its stage is incomplete.
            // An HTTP page must stay responsive and omit this snapshot instead of waiting.
            assertFailsWith<decompengine.project.ReconstructionOutputReadUnavailableException> {
                service.withRunSourceReadLease(job.id, null) {
                    reports.resolve("reconstruction.json").toFile().readText() to
                        reports.resolve("source-tree.zip").toFile().readText()
                }
            }
            continueWriter.countDown()
            writer.get(5, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals("new-generation" to "new-generation", service.withRunSourceReadLease(job.id, null) {
                reports.resolve("reconstruction.json").toFile().readText() to reports.resolve("source-tree.zip").toFile().readText()
            })
        } finally {
            continueWriter.countDown()
            executor.shutdownNow()
            service.close()
        }
    }

    @Test
    fun `job page stays responsive and omits report evidence during publication`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val job = decompengine.jobs.JobStore(root).get(id)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        reports.resolve("reconstruction.json").writeText("old-generation")
        reports.resolve("source-tree.zip").writeText("old-generation")
        val writerEntered = java.util.concurrent.CountDownLatch(1)
        val continueWriter = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val writer = executor.submit {
                decompengine.project.ReconstructionOutputWorkspace.open(reports, job.binaryPath).use { workspace ->
                    workspace.publish(setOf("reconstruction.json", "source-tree.zip"), { stage ->
                        stage.resolve("reconstruction.json").writeText("new-generation")
                        stage.resolve("source-tree.zip").writeText("new-generation")
                        writerEntered.countDown()
                        check(continueWriter.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    })
                }
            }
            assertTrue(writerEntered.await(5, java.util.concurrent.TimeUnit.SECONDS), "writer did not pause inside publication")
            val response = executor.submit<Response> { request(server, "GET", "/jobs/$id") }
                .get(3, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(200, response.status)
            assertTrue(response.body.decodeToString().contains("Source-tree evidence is unavailable"))
            continueWriter.countDown()
            writer.get(5, java.util.concurrent.TimeUnit.SECONDS)
            val complete = request(server, "GET", "/jobs/$id")
            assertEquals(200, complete.status)
            assertTrue(reports.resolve("reconstruction.json").readText() == "new-generation")
            assertTrue(reports.resolve("source-tree.zip").readText() == "new-generation")
        } finally {
            continueWriter.countDown()
            executor.shutdownNow()
        }
    }

    @Test
    fun `repair and reconstruction HTML use bounded supplied reports without renderer IO`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val job = decompengine.jobs.JobStore(root).get(id)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val history = """{"regressionInputs":[],"iterations":[{"index":1,"failureKind":"fixture","summary":"supplied_history","prompt":"","succeeded":false,"retainedRegressionIds":[],"before":null,"after":null,"patches":[]}]}"""
        val progress = """{"phase":"supplied_progress","completed":1,"total":2}"""
        val paths = listOf(reports.resolve("repair_history.json"), reports.resolve("reconstruction_progress.json"))
        paths[0].writeText(history.replace("supplied_history", "stored_history"))
        paths[1].writeText(progress.replace("supplied_progress", "stored_progress"))
        val before = paths.map { it.readBytes() }
        val rendered = renderJob(job, repairHistory = Json.parseToJsonElement(history).jsonObject,
            reconstructionProgress = Json.parseToJsonElement(progress).jsonObject)
        assertTrue(!rendered.contains("supplied_history") && rendered.contains("Repair attempt — unverified") &&
            rendered.contains("supplied_progress"))
        assertTrue(!rendered.contains("stored_history") && !rendered.contains("stored_progress"))
        val omitted = renderJob(job)
        assertTrue(omitted.contains("Repair history is unavailable"))
        assertTrue(omitted.contains("Reconstruction progress is unavailable"))
        assertTrue(!omitted.contains("stored_history") && !omitted.contains("stored_progress"))
        val loaded = request(server, "GET", "/jobs/$id")
        assertEquals(200, loaded.status)
        assertTrue(!loaded.body.decodeToString().contains("stored_history"))
        assertTrue(loaded.body.decodeToString().contains("Repair attempt — unverified"))
        assertTrue(loaded.body.decodeToString().contains("stored_progress"))
        paths.forEachIndexed { index, path -> assertContentEquals(before[index], path.readBytes()) }
        for (invalid in listOf("PRIVATE_INVALID {", "x".repeat(1_048_577), "[]", "{\"phase\":1,\"phase\":2}")) {
            paths.forEach { it.writeText(invalid) }
            val response = request(server, "GET", "/jobs/$id")
            assertEquals(200, response.status)
            assertTrue(response.body.decodeToString().contains("Repair history is unavailable"))
            assertTrue(response.body.decodeToString().contains("Reconstruction progress is unavailable"))
            assertTrue(!response.body.decodeToString().contains("PRIVATE_INVALID"))
            paths.forEach { assertEquals(invalid, it.readBytes().decodeToString()) }
        }
        paths.forEach { Files.delete(it) }
        val absent = request(server, "GET", "/jobs/$id").body.decodeToString()
        assertTrue(absent.contains("Repair history is unavailable") && absent.contains("Reconstruction progress is unavailable"))
        paths.forEach { assertTrue(!it.exists()) }
    }

    @Test
    fun `HTML exploration uses supplied data and bounded state-classified report reads`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val job = decompengine.jobs.JobStore(root).get(id)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val report = reports.resolve("exploration.json")
        val source = """{"candidateCount":1,"coverageIncreased":false,"baselineOutputSignatures":0,"expandedOutputSignatures":1,"newOutputSignatures":[],"angr":null,"confidence":{"score":0.63,"inputCount":1,"sourceCount":1,"outputSignatureCount":1,"newOutputSignatureCount":0,"sandboxed":true,"networkIsolated":false},"candidates":[{"id":"supplied_case","source":"SEED","args":[],"stdinHex":""}],"observations":[]}"""
        report.writeText(source.replace("supplied_case", "stored_case"))
        val bytes = report.readBytes()
        val rendered = renderJob(job, explorationReport = Json.parseToJsonElement(source).jsonObject)
        assertTrue(rendered.contains("supplied_case"))
        assertTrue(!rendered.contains("stored_case"))
        // Supplied data passes the same projection, so a valid report is not described as unredactable.
        assertTrue(!rendered.contains("could not be safely redacted"), rendered)
        val unsupplied = renderJob(job)
        assertTrue(unsupplied.contains("Evidence state: unknown."))
        assertTrue(unsupplied.contains("Report bytes are unavailable"))
        assertTrue(!unsupplied.contains("stored_case"))
        val actual = request(server, "GET", "/jobs/$id")
        assertEquals(200, actual.status)
        assertTrue(actual.body.decodeToString().contains("stored_case"))
        assertTrue(actual.body.decodeToString().contains("Exploration heuristic"))
        assertTrue(actual.body.decodeToString().contains("Evidence state: available."))
        assertTrue(actual.body.decodeToString().contains("0.63"))
        assertTrue(!actual.body.decodeToString().contains("0.630"))
        assertTrue(actual.body.decodeToString().contains("network isolated no"))
        assertTrue(actual.body.decodeToString().contains("Uncalibrated"))
        assertContentEquals(bytes, report.readBytes())
        // The download link is offered exactly when the redacted projection behind it can be served.
        for ((invalid, expectedState, downloadable) in listOf(
            Triple("PRIVATE_REPORT {".toByteArray(), "invalid", false),
            Triple("x".repeat(1_048_577).toByteArray(), "unknown", false),
            Triple("""{"schema":"decomp-exploration","schemaVersion":3,"state":"complete"}""".toByteArray(), "unsupported", true),
            Triple("""{"schema":"decomp-exploration","schemaVersion":2,"candidateCount":1}""".toByteArray(), "partial", true),
            Triple("""{"schema":"decomp-exploration","schemaVersion":2,"state":7,"candidateCount":1}""".toByteArray(), "invalid", true),
            Triple("""{"schema":"decomp-exploration","schemaVersion":2,"state":"complete"}""".toByteArray(), "invalid", true),
            Triple("""{"schema":"decomp-exploration","schemaVersion":"2"}""".toByteArray(), "invalid", true),
            Triple("{}".toByteArray(), "partial", true),
            Triple("{\"confidence\":[]}".toByteArray(), "invalid", true),
            Triple("{\"confidence\":{},\"confidence\":{}}".toByteArray(), "invalid", false),
            Triple(byteArrayOf(0xff.toByte()), "invalid", false),
        )) {
            Files.write(report, invalid)
            val response = request(server, "GET", "/jobs/$id")
            assertEquals(200, response.status)
            val html = response.body.decodeToString()
            assertTrue(html.contains("Evidence state: $expectedState."), html)
            val section = html.substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
            assertTrue(!section.contains("metric-grid") && !section.contains("<tbody>"), html)
            val href = "/jobs/$id/artifacts/reports/exploration.json"
            assertEquals(downloadable, html.contains("href=\"$href\">Download JSON"), html)
            if (expectedState != "unknown") {
                assertEquals(!downloadable, section.contains("The JSON download is unavailable because this report could not be safely redacted."), section)
                assertEquals(if (downloadable) 200 else 409, request(server, "GET", href).status)
            }
            if (expectedState == "partial") {
                assertTrue(section.contains("The report is incomplete; summary metrics are withheld."), section)
                assertTrue(section.contains("Required producer fields are absent; no summary is inferred."), section)
                assertTrue(!section.contains("producer reported"), section)
            }
            assertTrue(!html.contains("PRIVATE_REPORT"))
            assertContentEquals(invalid, report.readBytes())
        }
        val failed = """{"schema":"decomp-exploration-failure","schemaVersion":1,"state":"partial","failure":{"phase":"expanded","candidateIndex":0,"kind":"timeout","code":"behavior-deadline-exceeded"},"samples":{"baselineInputs":1,"expandedInputs":1,"baselineObserved":1,"expandedObserved":0},"details":{"baselineInputs":[{"id":"seed","source":"SEED","args":[""],"stdinHex":"00"}],"expandedInputs":[{"id":"generated","source":"MUTATION","args":[],"stdinHex":""}],"baselineObservations":[{"candidateId":"seed","signature":"0::","exitCode":0,"stdoutHex":"","stderrHex":"","networkIsolated":false}],"expandedObservations":[]},"detailsOmitted":null,"coverage":null,"confidence":null}""".toByteArray()
        Files.write(report, failed)
        val failedHtml = request(server, "GET", "/jobs/$id").body.decodeToString()
        assertTrue(failedHtml.contains("Evidence state: partial."))
        assertTrue(failedHtml.contains("The report is incomplete; summary metrics are withheld."))
        assertTrue(failedHtml.contains("timeout"))
        assertTrue(!failedHtml.contains("Required producer fields are absent"))
        val failedSection = failedHtml.substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
        assertTrue(!failedSection.contains("metric-grid") && !failedSection.contains("<tbody>"))
        Files.delete(report)
        val absent = request(server, "GET", "/jobs/$id").body.decodeToString()
        assertTrue(absent.contains("Evidence state: unknown."))
        assertTrue(absent.contains("Report bytes are unavailable"))
        val absentSection = absent.substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
        assertEquals(1, Regex("changed during the bounded read").findAll(absentSection).count(), absentSection)
        assertTrue(!absentSection.contains("Download JSON") && !absentSection.contains("The JSON download is unavailable"))
        assertTrue(!report.exists())
    }

    @Test
    fun `legacy exploration preserves exact available values and withholds ambiguous malformed rows`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val report = reports.resolve("exploration.json")
        val source = """{"candidateCount":2,"coverageIncreased":true,"baselineOutputSignatures":18446744073709551615,"expandedOutputSignatures":18446744073709551615,"newOutputSignatures":["new"],"angr":null,"confidence":{"score":6.25e-1,"inputCount":18446744073709551615,"sourceCount":1,"outputSignatureCount":18446744073709551615,"newOutputSignatureCount":1,"sandboxed":true,"networkIsolated":false},"candidates":[{"id":"candidate-a","source":"SEED","args":[],"stdinHex":"00"},{"id":"candidate-a","source":"SEED","args":[],"stdinHex":""}],"observations":[{"candidateId":"candidate-a","exitCode":0,"stdoutHex":"414243"},{"candidateId":"candidate-a","exitCode":1,"stdoutHex":"444546"}]}"""
        report.writeText(source)
        val before = report.readBytes()
        val html = request(server, "GET", "/jobs/$id").body.decodeToString()
        assertTrue(html.contains("Evidence state: available."))
        assertTrue(html.contains("18446744073709551615"), html)
        assertTrue(html.contains("6.25e-1"))
        assertTrue(html.contains("Isolation is producer-reported: sandboxed yes; network isolated no."))
        assertTrue(html.contains("Not reported (ambiguous candidate id)"))
        assertTrue(!html.contains("ABC") && !html.contains("DEF"))
        assertContentEquals(before, report.readBytes())
    }

    @Test
    fun `legacy exploration does not pair observations with empty or missing candidate ids`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val report = reports.resolve("exploration.json")
        val rows = listOf(
            """{"id":"","source":"SEED","args":[],"stdinHex":""}""" to """{"candidateId":"","exitCode":7,"stdoutHex":"4142"}""",
            """{"source":"SEED","args":[],"stdinHex":""}""" to """{"exitCode":7,"stdoutHex":"4142"}""",
            // Two empty identities are absent identities, not an ambiguous shared one.
            """{"id":"","source":"SEED","args":[],"stdinHex":""},{"id":"","source":"SEED","args":[],"stdinHex":""}""" to
                """{"candidateId":"","exitCode":7,"stdoutHex":"4142"}""",
        )
        for ((candidate, observation) in rows) {
            val count = Regex("\\{\"(?:id|source)\"").findAll(candidate).count()
            report.writeText("""{"candidateCount":$count,"coverageIncreased":false,"baselineOutputSignatures":0,"expandedOutputSignatures":0,"newOutputSignatures":[],"angr":null,"confidence":{"score":0.5,"inputCount":1,"sourceCount":1,"outputSignatureCount":1,"newOutputSignatureCount":0,"sandboxed":true,"networkIsolated":true},"candidates":[$candidate],"observations":[$observation]}""")
            val html = request(server, "GET", "/jobs/$id").body.decodeToString()
            val section = html.substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
            assertTrue(section.contains("<td>Not reported</td><td><code>Not reported</code></td>"), section)
            assertTrue(!section.contains(">AB<") && !section.contains("ambiguous"), section)
        }
    }

    @Test
    fun `legacy exploration rows and download withhold configured values in fields and decoded program output`() {
        val dataDir = createTempDirectory(Path.of("build/test-tmp/web-jobs").toAbsolutePath().createDirectories(), "redaction-")
        val marker = "configured-exploration-credential-7f3a91" // Opaque: letters and digits, no whitespace.
        val server = UploadServer("127.0.0.1", 0, dataDir, JobAnalyzer { _, _ -> }, JobReconstructor { _, _ -> },
            Executor { it.run() }, sensitiveValues = listOf(marker))
        server.start()
        try {
            val id = uploadedJobId(server)
            val report = dataDir.resolve(id).resolve("reports").createDirectories().resolve("exploration.json")
            fun hex(text: String) = text.toByteArray().joinToString("") { "%02x".format(it.toInt() and 255) }
            // The observed program echoes the configured value; the report stores it only as hexadecimal bytes.
            val stdout = hex("token=$marker\n")
            val stderr = hex("error $marker")
            report.writeText("""{"candidateCount":3,"coverageIncreased":false,"baselineOutputSignatures":0,"expandedOutputSignatures":1,"newOutputSignatures":[],"angr":null,"confidence":{"score":0.5,"inputCount":1,"sourceCount":1,"outputSignatureCount":1,"newOutputSignatureCount":0,"sandboxed":true,"networkIsolated":true},"candidates":[{"id":"case_one","source":"SEED","args":["--token","$marker"],"stdinHex":""},{"id":"case_$marker","source":"SEED$marker","args":[],"stdinHex":""},{"id":"case_three","source":"SEED","args":[],"stdinHex":""}],"observations":[{"candidateId":"case_one","exitCode":0,"stdoutHex":"","stderrHex":""},{"candidateId":"case_$marker","exitCode":3,"stdoutHex":"$stdout","stderrHex":"$stderr"},{"candidateId":"case_three","exitCode":4,"stdoutHex":"${hex("ok")}","stderrHex":"$stderr"}]}""")
            val before = report.readBytes()
            val html = request(server, "GET", "/jobs/$id").body.decodeToString()
            assertTrue(html.contains("Evidence state: available."), html)
            assertTrue(html.contains("case_one") && html.contains("--token [redacted]"), html)
            assertTrue(html.contains("<code>case_[redacted]</code>") && html.contains(">SEED[redacted]<"), html)
            // The redacted identity still receives its own observation: exit 3 and the redacted decoded output.
            assertTrue(html.contains("<td>3</td><td><code>token=[redacted]"), html)
            assertTrue(html.contains("<td>4</td><td><code>ok</code></td>"), html)
            assertTrue(!html.contains(marker) && !html.contains(marker.take(16)), html)
            assertTrue(html.contains("<code><span aria-hidden=\"true\">∅</span><span class=\"sr-only\">empty output</span></code>"), html)
            assertTrue(!html.contains("aria-label=\"empty output\""), html)
            assertTrue(html.contains("role=\"region\" aria-labelledby=\"exploration-candidates-caption\" tabindex=\"0\""), html)
            assertTrue(html.contains("<caption id=\"exploration-candidates-caption\">"), html)
            assertTrue(html.contains("<th scope=\"row\"><code>case_one</code></th>"), html)
            val css = request(server, "GET", "/assets/app.css").body.decodeToString()
            assertTrue(css.contains(".sr-only { position: absolute;"), css.take(200))
            val href = "/jobs/$id/artifacts/reports/exploration.json"
            assertTrue(html.contains("href=\"$href\">Download JSON"), html)
            val download = request(server, "GET", href)
            assertEquals(200, download.status)
            assertTrue(!download.body.decodeToString().contains(marker))
            assertTrue(download.body.decodeToString().contains("[redacted]"))
            assertContentEquals(before, report.readBytes())
        } finally {
            server.stop(0)
            dataDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `legacy exploration pairs rows by original identities that redact to the same display text`() {
        val dataDir = createTempDirectory(Path.of("build/test-tmp/web-jobs").toAbsolutePath().createDirectories(), "attribution-")
        val first = "configured-attribution-credential-1a2b3c"
        val second = "configured-attribution-credential-4d5e6f"
        val server = UploadServer("127.0.0.1", 0, dataDir, JobAnalyzer { _, _ -> }, JobReconstructor { _, _ -> },
            Executor { it.run() }, sensitiveValues = listOf(first, second))
        server.start()
        try {
            val id = uploadedJobId(server)
            val report = dataDir.resolve(id).resolve("reports").createDirectories().resolve("exploration.json")
            fun write(candidates: String, count: Int) = report.writeText("""{"candidateCount":$count,"coverageIncreased":false,"baselineOutputSignatures":0,"expandedOutputSignatures":1,"newOutputSignatures":[],"angr":null,"confidence":{"score":0.5,"inputCount":1,"sourceCount":1,"outputSignatureCount":1,"newOutputSignatureCount":0,"sandboxed":true,"networkIsolated":true},"candidates":[$candidates],"observations":[{"candidateId":"case-$second","exitCode":7,"stdoutHex":"77726f6e67"}]}""")
            fun section(): String = request(server, "GET", "/jobs/$id").body.decodeToString()
                .substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
            // One candidate and one unrelated observation whose identity redacts to the same text.
            write("""{"id":"case-$first","source":"SEED","args":[],"stdinHex":""}""", 1)
            val unrelated = section()
            assertTrue(unrelated.contains("<code>case-[redacted]</code>"), unrelated)
            assertTrue(unrelated.contains("<td>Not reported</td><td><code>Not reported</code></td>"), unrelated)
            assertTrue(!unrelated.contains("<td>7</td>") && !unrelated.contains("wrong"), unrelated)
            // Both candidates: the observation belongs to the second row only, and neither row is called ambiguous.
            write("""{"id":"case-$first","source":"SEED","args":[],"stdinHex":""},{"id":"case-$second","source":"SEED","args":[],"stdinHex":""}""", 2)
            val both = section()
            val rows = both.substringAfter("<tbody>").substringBefore("</tbody>").split("</tr>").filter { it.isNotBlank() }
            assertEquals(2, rows.size, both)
            assertTrue(rows[0].contains("<td>Not reported</td><td><code>Not reported</code></td>"), rows[0])
            assertTrue(rows[1].contains("<td>7</td><td><code>wrong</code></td>"), rows[1])
            assertTrue(!both.contains("ambiguous") && !both.contains(first) && !both.contains(second), both)
        } finally {
            server.stop(0)
            dataDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `legacy exploration explains withheld rows for an available report without a redacted projection`() {
        val dataDir = createTempDirectory(Path.of("build/test-tmp/web-jobs").toAbsolutePath().createDirectories(), "withheld-")
        val first = "configured-collision-credential-1a2b3c"
        val second = "configured-collision-credential-4d5e6f"
        val server = UploadServer("127.0.0.1", 0, dataDir, JobAnalyzer { _, _ -> }, JobReconstructor { _, _ -> },
            Executor { it.run() }, sensitiveValues = listOf(first, second))
        server.start()
        try {
            val id = uploadedJobId(server)
            val report = dataDir.resolve(id).resolve("reports").createDirectories().resolve("exploration.json")
            // Two legacy extension keys redact to one public key, so the projection cannot keep the report object.
            report.writeText("""{"x-$first":1,"x-$second":2,"candidateCount":1,"coverageIncreased":false,"baselineOutputSignatures":18446744073709551615,"expandedOutputSignatures":1,"newOutputSignatures":[],"angr":null,"confidence":{"score":0.5,"inputCount":1,"sourceCount":1,"outputSignatureCount":1,"newOutputSignatureCount":0,"sandboxed":true,"networkIsolated":true},"candidates":[{"id":"case_one","source":"SEED","args":[],"stdinHex":""}],"observations":[]}""")
            val html = request(server, "GET", "/jobs/$id").body.decodeToString()
            val section = html.substringAfter("<h2>Exploration report</h2>").substringBefore("</section>")
            assertTrue(section.contains("Evidence state: available."), section)
            assertTrue(section.contains("<p>Baseline output signatures</p><strong>18446744073709551615</strong>"), section)
            assertTrue(section.contains("Candidate rows are withheld because this report could not be safely redacted."), section)
            assertTrue(!section.contains("<table") && !section.contains("case_one") && !section.contains("Showing"), section)
            assertTrue(!html.contains(first) && !html.contains(second), section)
        } finally {
            server.stop(0)
            dataDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `legacy job page shows a high-half entry address as hexadecimal without changing the legacy JSON`() = withServer { server, _ ->
        val elf = elfFixture()
        java.nio.ByteBuffer.wrap(elf, 24, 8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(0xffffffff81000000uL.toLong())
        val uploaded = upload(server, "kernel.elf", elf, acceptJson = true)
        assertEquals(201, uploaded.status, uploaded.body.decodeToString())
        val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject.getValue("id").jsonPrimitive.content
        val html = request(server, "GET", "/jobs/$id").body.decodeToString()
        assertTrue(html.contains("<dt>Entry Point</dt><dd>0xffffffff81000000</dd>"), html)
        assertTrue(!html.contains("-2130706432"), html)
        val api = Json.parseToJsonElement(request(server, "GET", "/api/jobs/$id").body.decodeToString()).jsonObject
        assertEquals("-2130706432", api.getValue("metadata").jsonObject.getValue("entry_point").toString())
    }

    @Test
    fun `available exploration classification tolerates malformed rows and keeps the candidate display bounded`() {
        val root = createTempDirectory("web-exploration-render-")
        try {
            val job = decompengine.jobs.JobStore(root).createFromUpload("fixture.elf", elfFixture())
            val candidates = (0..50).map { index ->
                if (index == 0) Json.parseToJsonElement("{}").jsonObject
                else Json.parseToJsonElement("{\"id\":\"candidate-$index\",\"source\":\"SEED\",\"args\":[],\"stdinHex\":\"\"}").jsonObject
            }
            val report = buildJsonObject {
                put("candidateCount", candidates.size)
                put("coverageIncreased", false)
                put("baselineOutputSignatures", 0)
                put("expandedOutputSignatures", 0)
                put("newOutputSignatures", JsonArray(emptyList()))
                put("angr", JsonNull)
                put("confidence", buildJsonObject {
                    put("score", JsonPrimitive("0.625".toDouble()))
                    put("inputCount", 0); put("sourceCount", 0); put("outputSignatureCount", 0)
                    put("newOutputSignatureCount", 0); put("sandboxed", false); put("networkIsolated", false)
                })
                put("candidates", JsonArray(candidates))
                put("observations", JsonArray(listOf(JsonPrimitive("malformed"))))
            }
            val html = renderJob(job, explorationReport = report)
            assertTrue(html.contains("Evidence state: available."))
            assertTrue(html.contains("Showing 50 of 51 candidates."))
            assertTrue(html.contains("Not reported"))
            assertTrue(!html.contains("candidate-50"))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `legacy byte sizes and malformed reconstruction counts stay exact and explicit`() {
        assertEquals("1.5 MiB (1572864 bytes)", formatBytes(1_572_864L))
        assertEquals("1.5 KiB (1536 bytes)", formatBytes(1536))
        assertEquals("1 byte", formatBytes(1))
        assertEquals("1023 bytes", formatBytes(1023))
        assertEquals("0 bytes", formatBytes(0))
        val root = createTempDirectory("web-progress-counts-")
        try {
            val job = decompengine.jobs.JobStore(root).createFromUpload("fixture.elf", elfFixture())
            val progress = Json.parseToJsonElement("""{"phase":"modules","completed":"2","total":-1,"module":"core"}""").jsonObject
            val html = renderJob(job, reconstructionProgress = progress)
            assertTrue(html.contains("Not reported / Not reported modules"))
            assertTrue(!html.contains("0 / Not reported modules"))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `legacy report presentation treats every retained string as inert text`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val original = decompengine.jobs.JobStore(root).get(id)
        val marker = "\"><img src=x onerror=alert(1)>"
        val exploration = buildJsonObject {
            put("candidateCount", 1)
            put("coverageIncreased", false)
            put("baselineOutputSignatures", 0)
            put("expandedOutputSignatures", 1)
            put("newOutputSignatures", JsonArray(emptyList()))
            put("angr", JsonNull)
            put("confidence", buildJsonObject {
                put("score", 0.5); put("inputCount", 1); put("sourceCount", 1)
                put("outputSignatureCount", 1); put("newOutputSignatureCount", 0)
                put("sandboxed", true); put("networkIsolated", false)
            })
            put("candidates", JsonArray(listOf(buildJsonObject {
                put("id", marker); put("source", marker); put("args", JsonArray(listOf(JsonPrimitive(marker))))
                put("stdinHex", marker)
            })))
            put("observations", JsonArray(emptyList()))
        }
        val repair = buildJsonObject {
            put("iterations", JsonArray(listOf(buildJsonObject {
                put("index", marker); put("failureKind", marker); put("summary", marker); put("succeeded", false)
            })))
        }
        val reconstruction = buildJsonObject {
            put("phase", marker); put("completed", marker); put("total", marker); put("module", marker)
        }
        val html = renderJob(
            original.copy(filename = marker, createdAt = marker, updatedAt = marker),
            diagnostics = listOf(decompengine.jobs.WorkflowStoreDiagnostic(marker, marker)),
            explorationReport = exploration,
            repairHistory = repair,
            reconstructionProgress = reconstruction,
            artifacts = listOf(WebArtifactSummary("reports/$marker.md", marker, 1)),
        )
        val sourceHtml = renderSourceFile(original.copy(filename = marker), marker, marker)

        assertTrue(!html.contains("<img"))
        assertTrue(!html.contains("class=\"source-tag $marker"))
        assertTrue(!html.contains("aria-label=\"Iteration $marker"))
        assertTrue(html.contains("source-tag unknown"))
        assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt;"))
        assertTrue(!sourceHtml.contains("<img"))
        assertTrue(sourceHtml.contains("&lt;img src=x onerror=alert(1)&gt;"))
    }

    @Test
    fun `legacy artifact downloads sandbox active content and sanitize header filenames`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val fixtures = listOf(
            Triple("report name\".svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>", "application/octet-stream"),
            Triple("generated.html", "<script>location.href='https://example.invalid'</script>", "application/octet-stream"),
            Triple("generated.md", "[leave](javascript:alert(1))", "text/plain; charset=utf-8"),
        )
        fixtures.forEach { (filename, body, expectedContentType) ->
            reports.resolve(filename).writeText(body)
            val encoded = java.net.URLEncoder.encode(filename, Charsets.UTF_8).replace("+", "%20")

            val response = request(server, "GET", "/jobs/$id/artifacts/reports/$encoded")

            assertEquals(200, response.status)
            assertEquals(body, response.body.decodeToString())
            assertEquals(expectedContentType, response.contentType)
            assertEquals("no-store", response.cacheControl)
            assertEquals("sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", response.contentSecurityPolicy)
            assertEquals("nosniff", response.contentTypeOptions)
            assertEquals("no-referrer", response.referrerPolicy)
            assertTrue(response.contentDisposition.orEmpty().startsWith("attachment;"))
            assertTrue('\r' !in response.contentDisposition.orEmpty() && '\n' !in response.contentDisposition.orEmpty())
        }
        val disposition = request(server, "GET", "/jobs/$id/artifacts/reports/report%20name%22.svg").contentDisposition.orEmpty()
        assertTrue(disposition.startsWith("attachment; filename=\"report_name_.svg\""))
        assertTrue(disposition.contains("filename*=UTF-8''report%20name%22.svg"))
    }

    @Test
    fun `attachment metadata cannot inject headers and uses RFC 5987 encoding`() {
        val disposition = attachmentDisposition("report\r\nX-Injected: yes*.svg")

        assertTrue('\r' !in disposition && '\n' !in disposition)
        assertTrue(disposition.startsWith("attachment; filename=\"report__X-Injected__yes_.svg\""))
        assertTrue(disposition.contains("filename*=UTF-8''report%0D%0AX-Injected%3A%20yes%2A.svg"))
    }

    @Test
    fun `legacy JSON read routes negotiate methods and Accept before storage access`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val record = root.resolve(id).resolve("job.json")
        val reports = root.resolve(id).resolve("reports")
        decompengine.jobs.AgentProgressJournal(reports, "reconstruct").use { }
        val journal = reports.resolve(decompengine.jobs.AgentProgressJournal.FILE_NAME)
        val jobBefore = record.readBytes()
        val journalBefore = journal.readBytes()
        for (path in listOf("/api/jobs/$id", "/api/jobs/$id/events")) {
            for (accept in listOf("application/json", "application/json; charset=utf-8", "application/*", "*/*", "text/html, application/json;q=0.5", "APPLICATION/JSON")) {
                val response = request(server, "GET", path, headers = mapOf("Accept" to accept))
                assertEquals(200, response.status, accept)
                assertEquals("application/json; charset=utf-8", response.contentType)
            }
            for (accept in listOf("text/html", "application/json;q=0, */*;q=1", "application/*;q=0, */*;q=1", "application/json;q=2")) {
                val response = request(server, "GET", path, headers = mapOf("Accept" to accept))
                assertEquals(406, response.status, accept)
                assertTrue(response.body.decodeToString().contains("NOT_ACCEPTABLE"))
                assertEquals("application/json; charset=utf-8", response.contentType)
            }
            val specificRejection = request(server, "GET", path,
                headers = mapOf("Accept" to "application/json; charset=utf-8;q=0, application/json;q=1"))
            assertEquals(406, specificRejection.status)
            val oversized = request(server, "GET", path, headers = mapOf("Accept" to "x".repeat(513)))
            assertEquals(400, oversized.status)
            assertTrue(oversized.body.decodeToString().contains("INVALID_HEADER"))
            for (method in listOf("POST", "PUT", "DELETE", "OPTIONS")) {
                val response = request(server, method, path, headers = mapOf("Accept" to "text/html"))
                assertEquals(405, response.status, method)
                assertEquals("GET, HEAD", response.allow)
                assertEquals("application/json; charset=utf-8", response.contentType)
                assertEquals("no-store", response.cacheControl)
                assertTrue(response.body.decodeToString().contains("METHOD_NOT_ALLOWED"))
            }
            val get = request(server, "GET", path, headers = mapOf("Accept" to "application/json"))
            val head = request(server, "HEAD", path, headers = mapOf("Accept" to "application/json"))
            assertEquals(200, head.status)
            assertTrue(head.body.isEmpty())
            assertEquals(get.contentLength, head.contentLength)
        }
        assertEquals(404, request(server, "POST", "/api/unknown", headers = mapOf("Accept" to "text/html")).status)
        assertContentEquals(jobBefore, record.readBytes())
        assertContentEquals(journalBefore, journal.readBytes())
        // A damaged record must not turn a negotiation failure into a storage read failure.
        record.writeText("PRIVATE_CORRUPTION {")
        assertEquals(405, request(server, "DELETE", "/api/jobs/$id").status)
        assertEquals(406, request(server, "GET", "/api/jobs/$id", headers = mapOf("Accept" to "text/html")).status)
        assertEquals("PRIVATE_CORRUPTION {", record.readBytes().decodeToString())
    }

    @Test
    fun `legacy JSON errors have fixed public messages and request identities`() {
        withServer { server, root ->
            val id = uploadedJobId(server)
            val record = root.resolve(id).resolve("job.json")
            val before = record.readBytes()
            val cases = listOf(
                Triple(request(server, "GET", "/api/PRIVATE_ROUTE_SENTINEL"), 404, "NOT_FOUND"),
                Triple(request(server, "GET", "/api/jobs/PRIVATE_JOB_SENTINEL"), 404, "JOB_NOT_FOUND"),
                Triple(request(server, "GET", "/api/jobs/$id/events?PRIVATE_QUERY_SENTINEL=x"), 400, "INVALID_REQUEST"),
                Triple(upload(server, "PRIVATE_FILENAME_SENTINEL", byteArrayOf(1, 2, 3), true), 400, "INVALID_UPLOAD"),
            ).toMutableList()
            assertContentEquals(before, record.readBytes())
            record.writeText("PRIVATE_STORAGE_SENTINEL { root=$root")
            val corrupted = record.readBytes()
            cases += Triple(request(server, "GET", "/api/jobs/$id"), 503, "JOB_STORAGE_UNAVAILABLE")
            assertContentEquals(corrupted, record.readBytes())
            val requestIds = mutableSetOf<String>()
            cases.forEach { (response, status, code) ->
                assertEquals(status, response.status)
                assertEquals("application/json; charset=utf-8", response.contentType)
                assertEquals("no-store", response.cacheControl)
                val body = Json.parseToJsonElement(response.body.decodeToString()).jsonObject
                assertEquals(setOf("requestId", "error"), body.keys)
                val requestId = body.getValue("requestId").toString().trim('"')
                assertEquals(requestId, response.requestId)
                assertTrue(requestIds.add(requestId))
                java.util.UUID.fromString(requestId)
                val error = body.getValue("error").jsonObject
                assertEquals(setOf("code", "message"), error.keys)
                assertEquals("\"$code\"", error.getValue("code").toString())
                listOf("PRIVATE_", root.toString(), "Exception", "<html").forEach {
                    assertTrue(!response.body.decodeToString().contains(it), it)
                }
            }
            val html = upload(server, "invalid.elf", byteArrayOf(1, 2, 3), false)
            assertEquals(400, html.status)
            assertEquals("text/html; charset=utf-8", html.contentType)
        }
    }

    @Test
    fun `legacy upload and job JSON omit private storage fields without changing persistence`() {
        withServer { server, root ->
            val uploaded = upload(server, "presentation.elf", elfFixture(), acceptJson = true)
            assertEquals(201, uploaded.status)
            val publicJob = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject
            val id = publicJob.getValue("id").toString().trim('"')
            val record = root.resolve(id).resolve("job.json")
            val initialBytes = record.readBytes()
            val persisted = Json.parseToJsonElement(initialBytes.decodeToString()).jsonObject
            val publicKeys = setOf("id", "filename", "status", "created_at", "updated_at", "size_bytes", "metadata")
            assertEquals(publicKeys, publicJob.keys)
            publicKeys.forEach { assertEquals(persisted[it], publicJob[it], it) }
            assertTrue(persisted.containsKey("binary_path"))
            val read = request(server, "GET", "/api/jobs/$id")
            assertEquals(200, read.status)
            assertEquals(publicJob, Json.parseToJsonElement(read.body.decodeToString()))
            assertContentEquals(initialBytes, record.readBytes())

            // Old persisted diagnostics may contain secrets predating current redaction.
            val diagnostic = "PRIVATE_DIAGNOSTIC_SENTINEL root=$root env=PRIVATE_ENV_VALUE"
            decompengine.jobs.JobStore(root).updateStatus(id, "failed", diagnostic)
            val failedBytes = record.readBytes()
            val failed = request(server, "GET", "/api/jobs/$id")
            assertEquals(200, failed.status)
            val failedJob = Json.parseToJsonElement(failed.body.decodeToString()).jsonObject
            assertEquals(publicKeys, failedJob.keys)
            assertEquals("\"failed\"", failedJob.getValue("status").toString())
            listOf(uploaded, read, failed).forEach { response ->
                listOf(root.toString(), "binary_path", "status_message", "PRIVATE_DIAGNOSTIC_SENTINEL", "PRIVATE_ENV_VALUE").forEach {
                    assertTrue(!response.body.decodeToString().contains(it), it)
                }
            }
            val failedPage = request(server, "GET", "/jobs/$id")
            assertEquals(200, failedPage.status)
            assertTrue(failedPage.body.decodeToString().contains("Stored diagnostic details are withheld"))
            listOf(root.toString(), "PRIVATE_DIAGNOSTIC_SENTINEL", "PRIVATE_ENV_VALUE").forEach {
                assertTrue(!failedPage.body.decodeToString().contains(it))
            }
            assertTrue(failedBytes.decodeToString().contains("PRIVATE_DIAGNOSTIC_SENTINEL"))
            assertContentEquals(failedBytes, record.readBytes())
        }
    }

    @Test
    fun `legacy JSON and HTML reject private persisted ELF categories without rewriting the record`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val record = root.resolve(id).resolve("job.json")
        val original = kotlinx.serialization.json.Json.parseToJsonElement(record.readBytes().decodeToString()).jsonObject
        val originalMetadata = original.getValue("metadata").jsonObject
        val canary = "ENV_SECRET=/PRIVATE_HOST_ROOT IllegalStateException"
        for (field in listOf("format", "endianness", "os_abi", "object_type", "machine")) {
            val metadata = kotlinx.serialization.json.JsonObject(originalMetadata + (field to kotlinx.serialization.json.JsonPrimitive(canary)))
            val injected = kotlinx.serialization.json.JsonObject(original + ("metadata" to metadata)).toString().toByteArray()
            record.writeBytes(injected)
            val json = request(server, "GET", "/api/jobs/$id")
            val html = request(server, "GET", "/jobs/$id")
            val dashboard = request(server, "GET", "/")
            assertEquals(503, json.status, field)
            assertEquals("\"JOB_RECORD_UNAVAILABLE\"", kotlinx.serialization.json.Json.parseToJsonElement(json.body.decodeToString())
                .jsonObject.getValue("error").jsonObject.getValue("code").toString())
            assertEquals(503, html.status, field)
            assertEquals(200, dashboard.status, field)
            for (response in listOf(json, html, dashboard)) {
                assertTrue(!response.body.decodeToString().contains(canary), field)
                assertTrue(!response.body.decodeToString().contains(root.toString()), field)
            }
            assertTrue(html.body.decodeToString().contains("JOB_RECORD_UNAVAILABLE"))
            assertTrue(dashboard.body.decodeToString().contains("JOB_RECORD_UNAVAILABLE"))
            assertContentEquals(injected, record.readBytes())
        }
    }

    @Test
    fun `missing job workflow admissions return typed safe not found responses`() {
        var executions = 0
        withServer(JobAnalyzer { _, _ -> executions++ }, JobReconstructor { _, _ -> executions++ }) { server, root ->
            for (workflow in listOf("explore", "reconstruct")) {
                val response = request(server, "POST", "/jobs/${"a".repeat(32)}/$workflow", followRedirects = false)
                assertEquals(404, response.status)
                assertTrue(response.body.decodeToString().contains("JOB_NOT_FOUND"))
                kotlin.test.assertFalse(response.body.decodeToString().contains(root.toString()))
            }
            assertEquals(0, executions)
        }
    }

    @Test
    fun `dashboard shows retained recovery data without exposing private files`() = withServer { server, root ->
        val stage = Files.createDirectory(root.resolve(".upload-private-secret"))
        val input = stage.resolve("input.elf")
        input.writeText("private-content")
        val page = request(server, "GET", "/")
        assertEquals(200, page.status)
        val html = page.body.decodeToString()
        assertTrue(html.contains("Retained recovery files"))
        assertTrue(html.contains("Observed 1 upload stages and 0 metadata temporary files; 15 observed bytes."))
        assertTrue(html.contains("Files may still belong to active work."))
        assertTrue(html.contains("No files were deleted."))
        assertTrue(html.contains("href=\"/api/recovery\""))
        assertTrue(!html.contains("private-secret"))
        assertTrue(!html.contains("private-content"))
        assertTrue(!html.contains(root.toString()))
        assertEquals("private-content", input.readBytes().decodeToString())
    }

    @Test
    fun `dashboard shows incomplete recovery inspection even with zero counted candidates`() = withServer { server, root ->
        val unknown = root.resolve(".upload-unknown")
        unknown.writeText("unknown-layout")
        val page = request(server, "GET", "/")
        assertEquals(200, page.status)
        val html = page.body.decodeToString()
        assertTrue(html.contains("At least 0 upload stages and 0 metadata temporary files"))
        assertTrue(html.contains("Inspection is incomplete."))
        assertTrue(html.contains("More files or bytes may remain"))
        assertTrue(!html.contains("The scoped scan finished."))
        assertEquals("unknown-layout", unknown.readBytes().decodeToString())
    }

    @Test
    fun `recovery endpoint returns a read-only summary without private names or contents`() = withServer { server, root ->
        val stage = Files.createDirectory(root.resolve(".upload-private-secret-name"))
        val input = stage.resolve("input.elf")
        input.writeText("private-content")
        val response = request(server, "GET", "/api/recovery")
        assertEquals(200, response.status)
        val text = response.body.decodeToString()
        val json = Json.parseToJsonElement(text).jsonObject
        assertEquals("true", json["displayOnly"].toString())
        assertEquals("true", json["inventoryComplete"].toString())
        assertEquals("1", json["retainedUploadStages"].toString())
        assertEquals("\"15\"", json["observedBytes"].toString())
        assertTrue(!text.contains("private"))
        assertTrue(!text.contains(root.toString()))
        assertEquals("private-content", input.readBytes().decodeToString())
    }

    @Test
    fun `legacy recovery reads pause during an admitted streamed upload and resume after publication`() = withServer { server, root ->
        val priorResponse = upload(server, "prior-recovery.elf", elfFixture(), acceptJson = true)
        assertEquals(201, priorResponse.status)
        val priorId = Json.parseToJsonElement(priorResponse.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
        val metadata = root.resolve(priorId).resolve("job.json")
        val before = Files.readAllBytes(metadata)
        val service = UploadServer::class.java.getDeclaredField("jobs").apply { isAccessible = true }.get(server) as WebJobService
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val caller = java.util.concurrent.Executors.newSingleThreadExecutor()
        val boundary = "legacy-recovery-overlap"
        val body = "--$boundary\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"active-recovery.elf\"\r\n\r\n".toByteArray() +
            elfFixture() + "\r\n--$boundary--\r\n".toByteArray()
        val input = object : java.io.FilterInputStream(body.inputStream()) {
            private fun waitForRelease() {
                entered.countDown()
                check(release.await(15, java.util.concurrent.TimeUnit.SECONDS))
            }
            override fun read(): Int { waitForRelease(); return super.read() }
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                waitForRelease()
                return super.read(bytes, offset, length)
            }
        }
        try {
            val publication = caller.submit<decompengine.jobs.Job> {
                var uploaded: decompengine.jobs.Job? = null
                assertTrue(server.withActiveRequest {
                    uploaded = input.use { service.uploadMultipart(it, "multipart/form-data; boundary=$boundary") }
                })
                checkNotNull(uploaded)
            }
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val stage = Files.newDirectoryStream(root, ".upload-stream-v1-*").use { it.toList().single() }
            val stagedInput = Files.readAllBytes(stage.resolve("input.elf"))
            val busy = request(server, "GET", "/api/recovery", headers = mapOf("Accept" to "application/json"))
            assertEquals(503, busy.status)
            assertTrue(busy.body.decodeToString().contains("RECOVERY_INSPECTION_BUSY"))
            assertTrue(!busy.body.decodeToString().contains("retainedUploadStages"))
            val page = request(server, "GET", "/")
            assertEquals(200, page.status)
            val html = page.body.decodeToString()
            assertTrue(html.contains("Recovery inspection paused"))
            assertTrue(html.contains("prior-recovery.elf"))
            assertTrue(!html.contains("Retained recovery files"))
            assertTrue(!html.contains("Observed 1 upload stages"))
            kotlin.test.assertContentEquals(stagedInput, Files.readAllBytes(stage.resolve("input.elf")))
            kotlin.test.assertContentEquals(before, Files.readAllBytes(metadata))
            release.countDown()
            val uploaded = publication.get(10, java.util.concurrent.TimeUnit.SECONDS)
            assertTrue(!Files.exists(stage))
            val settled = request(server, "GET", "/api/recovery")
            assertEquals(200, settled.status)
            assertEquals("0", Json.parseToJsonElement(settled.body.decodeToString()).jsonObject.getValue("retainedUploadStages").toString())
            val refreshed = request(server, "GET", "/").body.decodeToString()
            assertTrue(!refreshed.contains("Recovery inspection paused"))
            assertTrue(refreshed.contains("active-recovery.elf"))
            assertEquals(setOf(priorId, uploaded.id), server.internalStore().list().map { it.id }.toSet())
            kotlin.test.assertContentEquals(before, Files.readAllBytes(metadata))
        } finally {
            release.countDown()
            caller.shutdownNow()
            assertTrue(caller.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS))
        }
    }

    @Test
    fun `dashboard HTTP listing remains responsive under upload and listing admission pressure`() = withServer(uiMode = WebUiMode.SPA) { server, root ->
        fun uploadViaApi(filename: String): Response {
            val boundary = "dashboard-admission-boundary"
            val body = "--$boundary\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"$filename\"\r\n".toByteArray() +
                "Content-Type: application/x-elf\r\n\r\n".toByteArray() + elfFixture() + "\r\n--$boundary--\r\n".toByteArray()
            return request(server, "POST", "/api/v1/jobs", body, mapOf(
                "Content-Type" to "multipart/form-data; boundary=$boundary",
                "Accept" to "application/json",
                "Idempotency-Key" to "dashboard-${filename.substringBefore('.')}",
            ))
        }
        val existingJobs = (1..5).associate { index ->
            val filename = "slow-listing-$index.elf"
            val response = uploadViaApi(filename)
            assertEquals(201, response.status)
            val id = Json.parseToJsonElement(response.body.decodeToString()).jsonObject.getValue("data").jsonObject
                .getValue("jobId").toString().trim('"')
            id to filename
        }
        val jobIds = existingJobs.keys.toList()
        val statusJobId = jobIds.last()
        val slowedJobIds = jobIds.dropLast(1).toSet()
        val service = UploadServer::class.java.getDeclaredField("jobs").apply { isAccessible = true }
            .get(server) as WebJobService
        val firstPhysicalRead = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val enteredReads = java.util.concurrent.LinkedBlockingQueue<String>()
        val readPermits = java.util.concurrent.Semaphore(0)
        service.listingReadObserver = { relative ->
            val jobId = relative.substringBefore('/')
            if (jobId in slowedJobIds && firstPhysicalRead.add(jobId)) {
                enteredReads.put(jobId)
                check(readPermits.tryAcquire(10, java.util.concurrent.TimeUnit.SECONDS)) {
                    "Timed out waiting to release the dashboard read for $jobId"
                }
            }
        }

        data class HeldUpload(val socket: java.net.Socket, val suffix: ByteArray)
        val heldUploads = mutableListOf<HeldUpload>()
        val callers = java.util.concurrent.Executors.newFixedThreadPool(4)
        try {
            // Prime the shared legacy session before concurrent requests touch the fixture map.
            val baseline = request(server, "GET", "/api/v1/jobs/$statusJobId", headers = mapOf("Accept" to "application/json"))
            assertEquals(200, baseline.status)

            val uploadHeaders = sessions.getOrPut(server) { legacySessionHeaders(server) }
            val quotaFile = Files.createDirectories(root.resolve(statusJobId).resolve("reports")).resolve("quota-probe")
            FileChannel.open(quotaFile, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
                channel.position(WebUploadStorage.DEFAULT_MAXIMUM_BYTES)
                channel.write(ByteBuffer.wrap(byteArrayOf(1)))
            }
            val origin = "http://127.0.0.1:${server.serverPort}"
            val storageProbe = java.net.Socket("127.0.0.1", server.serverPort).apply { soTimeout = 10_000 }
            val storageResponse = storageProbe.use { socket ->
                val headers = buildString {
                    append("POST /api/v1/jobs HTTP/1.1\r\nHost: 127.0.0.1:${server.serverPort}\r\n")
                    append("Origin: $origin\r\nAccept: application/json\r\n")
                    append("Content-Type: multipart/form-data; boundary=storage-quota-probe\r\n")
                    append("Idempotency-Key: storage-quota-probe\r\nContent-Length: 1024\r\nConnection: close\r\n")
                    uploadHeaders.forEach { (name, value) -> append("$name: $value\r\n") }
                    append("\r\n")
                }
                socket.getOutputStream().apply { write(headers.toByteArray()); flush() }
                val input = socket.getInputStream()
                fun readLine(): String {
                    val line = java.io.ByteArrayOutputStream()
                    var previous = -1
                    while (true) {
                        val value = input.read()
                        check(value >= 0) { "HTTP storage-refusal response ended before its headers" }
                        if (previous == '\r'.code && value == '\n'.code) break
                        if (previous >= 0) line.write(previous)
                        previous = value
                    }
                    return line.toByteArray().decodeToString()
                }
                val statusLine = readLine()
                var contentLength = 0
                while (true) {
                    val header = readLine()
                    if (header.isEmpty()) break
                    if (header.startsWith("Content-Length:", ignoreCase = true)) {
                        contentLength = header.substringAfter(':').trim().toInt()
                    }
                }
                check(contentLength in 1..16_384) { "HTTP storage-refusal response has no bounded body" }
                statusLine + "\r\n" + input.readNBytes(contentLength).decodeToString()
            }
            assertTrue(storageResponse.startsWith("HTTP/1.1 503"), "disk quota must refuse the HTTP upload: $storageResponse")
            assertTrue(storageResponse.contains("UPLOAD_STORAGE"), "disk quota refusal must be typed")
            assertEquals(WebUploadStorage.DEFAULT_MAXIMUM_BYTES + 1, Files.size(quotaFile))
            val statusDuringStorageRefusal = request(server, "GET", "/api/v1/jobs/$statusJobId", headers = mapOf("Accept" to "application/json"))
            assertEquals(200, statusDuringStorageRefusal.status)
            Files.delete(quotaFile)

            fun holdMultipartUpload(index: Int): HeldUpload {
                val boundary = "held-upload-$index"
                val prefix = "--$boundary\r\n".toByteArray() +
                    "Content-Disposition: form-data; name=\"binary\"; filename=\"held-$index.elf\"\r\n".toByteArray() +
                    "Content-Type: application/x-elf\r\n\r\n".toByteArray()
                val content = elfFixture()
                val suffix = "\r\n--$boundary--\r\n".toByteArray()
                val socket = java.net.Socket("127.0.0.1", server.serverPort).apply { soTimeout = 10_000 }
                val requestHeaders = buildString {
                    append("POST /api/v1/jobs HTTP/1.1\r\nHost: 127.0.0.1:${server.serverPort}\r\n")
                    append("Origin: $origin\r\nAccept: application/json\r\n")
                    append("Content-Type: multipart/form-data; boundary=$boundary\r\n")
                    append("Idempotency-Key: held-dashboard-upload-$index\r\n")
                    append("Content-Length: ${prefix.size + content.size + suffix.size}\r\nConnection: close\r\n")
                    uploadHeaders.forEach { (name, value) -> append("$name: $value\r\n") }
                    append("\r\n")
                }.toByteArray()
                socket.getOutputStream().apply {
                    write(requestHeaders)
                    write(prefix)
                    write(content)
                    flush()
                }
                return HeldUpload(socket, suffix)
            }
            fun awaitStageCount(expected: Int) {
                val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
                var observed = 0
                while (System.nanoTime() < deadline) {
                    observed = Files.newDirectoryStream(root, ".upload-stream-v1-*").use { it.count() }
                    if (observed == expected) return
                    Thread.sleep(10)
                }
                assertEquals(expected, observed, "expected $expected HTTP uploads to hold active staging reservations")
            }
            fun finishHeldUpload(upload: HeldUpload) {
                upload.socket.getOutputStream().apply { write(upload.suffix); flush() }
                val response = upload.socket.getInputStream().readBytes().decodeToString()
                upload.socket.close()
                assertTrue(response.startsWith("HTTP/1.1 201"), "held upload should complete after dashboard collection")
            }

            // Keep both HTTP upload reservations active while dashboard and status requests run.
            for (index in 1..2) {
                heldUploads += holdMultipartUpload(index)
                awaitStageCount(index)
            }
            val excessUpload = uploadViaApi("over-capacity.elf")
            assertEquals(503, excessUpload.status)
            assertTrue(excessUpload.body.decodeToString().contains("UPLOAD_CAPACITY"))

            val dashboard = callers.submit<Response> {
                request(server, "GET", "/api/v1/jobs", headers = mapOf("Accept" to "application/json"))
            }
            val observedSlowRecords = mutableSetOf<String>()
            repeat(slowedJobIds.size) {
                val listedJob = enteredReads.poll(5, java.util.concurrent.TimeUnit.SECONDS)
                assertNotNull(listedJob, "The dashboard did not reach each controlled legacy record read")
                observedSlowRecords += listedJob
                awaitStageCount(2)

                val startedAt = System.nanoTime()
                val status = callers.submit<Response> {
                    request(server, "GET", "/api/v1/jobs/$statusJobId", headers = mapOf("Accept" to "application/json"))
                }
                    .get(2, java.util.concurrent.TimeUnit.SECONDS)
                val elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
                assertEquals(200, status.status, "status request during dashboard read for $listedJob")
                val statusData = Json.parseToJsonElement(status.body.decodeToString()).jsonObject.getValue("data").jsonObject
                assertEquals(statusJobId, statusData.getValue("jobId").toString().trim('"'))
                assertTrue(elapsedMs <= 2_000, "status HTTP request took ${elapsedMs}ms during a stalled listing record")
                assertTrue(!dashboard.isDone, "the dashboard must still be collecting records while status remains responsive")

                val competingListing = request(server, "GET", "/api/v1/jobs", headers = mapOf("Accept" to "application/json"))
                assertEquals(503, competingListing.status)
                assertTrue(competingListing.body.decodeToString().contains("LISTING_BUSY"))
                readPermits.release()
            }

            assertEquals(slowedJobIds, observedSlowRecords, "the dashboard should remain active across distinct records")
            val completedDashboard = dashboard.get(5, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(200, completedDashboard.status)
            val dashboardData = Json.parseToJsonElement(completedDashboard.body.decodeToString()).jsonObject
                .getValue("data").jsonObject
            val listedRows = dashboardData.getValue("items").jsonArray.map { it.jsonObject }
                .associateBy { it.getValue("jobId").toString().trim('"') }
            assertEquals(existingJobs.keys, listedRows.keys, "completed listing should contain every retained job")
            for ((jobId, filename) in existingJobs) {
                val row = assertNotNull(listedRows[jobId], "listing should contain a successful row for $jobId")
                assertEquals(filename, row.getValue("displayFilename").toString().trim('"'))
                assertEquals("uploaded", row.getValue("status").toString().trim('"'))
            }
            heldUploads.forEach(::finishHeldUpload)
            awaitStageCount(0)
        } finally {
            // Unpark any physical read even when an assertion fails, then let the server drain.
            readPermits.release(slowedJobIds.size + 1)
            service.listingReadObserver = {}
            heldUploads.forEach { it.socket.close() }
            callers.shutdownNow()
            assertTrue(callers.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
        }
    }

    @Test
    fun `shutdown discards caller-queued work and late delivery cannot alter a new owner state`() {
        val dataDir = createTempDirectory("web-caller-queue-")
        val queued = java.util.concurrent.CopyOnWriteArrayList<Runnable>()
        val invocations = java.util.concurrent.atomic.AtomicInteger()
        val executor = Executor { queued.add(it) }
        val server = UploadServer("127.0.0.1", 0, dataDir,
            analyzer = JobAnalyzer { _, _ -> invocations.incrementAndGet() }, executor = executor)
        server.start()
        try {
            val uploaded = upload(server, "pending.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertEquals(1, queued.size)
            server.stop()
            val store = decompengine.jobs.JobStore(dataDir)
            assertEquals("failed", store.get(id).status)
            assertEquals("Server stopped before the operation started", store.get(id).statusMessage)
            val restarted = UploadServer("127.0.0.1", 0, dataDir)
            try {
                restarted.start()
                val replacement = store.updateStatus(id, "complete", "New owner state")
                repeat(2) { queued.single().run() }
                assertEquals(0, invocations.get())
                assertEquals(replacement, store.get(id))
                executor.execute { invocations.incrementAndGet() }
                queued.last().run()
                assertEquals(1, invocations.get())
            } finally {
                restarted.stop()
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun `late caller-owned worker completion releases ownership without a second stop`() {
        val dataDir = createTempDirectory("web-caller-release-")
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val finished = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "caller-owned-worker")
        }
        val server = UploadServer("127.0.0.1", 0, dataDir, analyzer = JobAnalyzer { _, _ ->
            started.countDown()
            while (release.count != 0L) {
                try { release.await() } catch (_: InterruptedException) { }
            }
            finished.countDown()
        }, executor = executor)
        server.start()
        try {
            val uploaded = upload(server, "late-worker.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val stopped = kotlin.test.assertFailsWith<WebJobServiceException> { server.stop() }
            assertEquals("SHUTDOWN_INCOMPLETE", stopped.code)
            val store = decompengine.jobs.JobStore(dataDir)
            assertEquals("analyzing", store.get(id).status)
            val refused = kotlin.test.assertFailsWith<IllegalStateException> { UploadServer("127.0.0.1", 0, dataDir) }
            assertEquals("Job store already has a live web server owner", refused.message)

            release.countDown()
            assertTrue(finished.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
            var replacement: UploadServer? = null
            while (replacement == null) {
                assertTrue(System.nanoTime() < deadline, "store ownership was not released after the worker exited")
                try {
                    replacement = UploadServer("127.0.0.1", 0, dataDir).also { it.start() }
                } catch (_: IllegalStateException) {
                    Thread.sleep(20)
                }
            }
            try {
                assertEquals("Server stopped before the operation reported completion", store.get(id).statusMessage)
            } finally {
                replacement.stop()
            }
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }
    @Test
    fun `dashboard keeps an unreadable published job visible without leaking its contents`() {
        val root = createTempDirectory("web-listing-admission-")
        val server = UploadServer("127.0.0.1", 0, root)
        server.start()
        try {
            val id = uploadedJobId(server)
            val metadata = root.resolve(id).resolve("job.json")
            val original = metadata.readBytes()
            metadata.writeText("private-invalid-record")
            val page = request(server, "GET", "/")
            assertEquals(200, page.status)
            val text = page.body.decodeToString()
            assertTrue(text.contains("Unavailable job"))
            assertTrue(!text.contains("private-invalid-record"))
            assertTrue(!text.contains(root.toString()))
            assertEquals("private-invalid-record", metadata.readBytes().decodeToString())
            metadata.writeBytes(original)
            assertEquals(200, request(server, "GET", "/").status)
        } finally { server.stop() }
    }


    @Test
    fun `early stop signal discards delivered queued work before cleanup takes the lifecycle lock`() {
        val root = createTempDirectory("web-stop-admission-")
        val queued = java.util.concurrent.CopyOnWriteArrayList<Runnable>()
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val server = UploadServer("127.0.0.1", 0, root,
            analyzer = JobAnalyzer { _, _ -> calls.incrementAndGet() }, executor = Executor { queued.add(it) })
        server.start()
        try {
            val id = uploadedJobId(server)
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            server.requestStop()
            assertTrue(!server.withActiveRequest { error("stop-requested server admitted a request") })
            repeat(2) { queued.single().run() }
            assertEquals(0, calls.get())
            val job = decompengine.jobs.JobStore(root).get(id)
            assertEquals("failed", job.status)
            assertEquals("Server stopped before the operation started", job.statusMessage)
        } finally { server.stop() }
    }

    @Test
    fun `early stop signal prevents successful completion publication before cleanup`() {
        val root = createTempDirectory("web-stop-completion-")
        lateinit var server: UploadServer
        server = UploadServer("127.0.0.1", 0, root,
            analyzer = JobAnalyzer { _, _ -> server.requestStop() }, executor = Executor { it.run() })
        server.start()
        try {
            val id = uploadedJobId(server)
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            val job = decompengine.jobs.JobStore(root).get(id)
            assertEquals("failed", job.status)
            assertEquals("Server stopped before the operation reported completion", job.statusMessage)
        } finally { server.stop() }
    }

    @Test
    fun `completion publication racing the stop signal is repaired to failed`() {
        val root = createTempDirectory("web-completion-fence-")
        val analyzing = java.util.concurrent.CountDownLatch(1)
        val completed = java.util.concurrent.CountDownLatch(1)
        lateinit var server: UploadServer
        server = UploadServer("127.0.0.1", 0, root,
            analyzer = JobAnalyzer { _, _ ->
                analyzing.countDown()
                check(server.requestStopSignalled().await(15, java.util.concurrent.TimeUnit.SECONDS))
            }, executor = Executor { task ->
                Thread({
                    try { task.run() } finally { completed.countDown() }
                }, "web-stop-race-worker").apply { isDaemon = true; start() }
            })
        server.start()
        try {
            val id = uploadedJobId(server)
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertTrue(analyzing.await(5, java.util.concurrent.TimeUnit.SECONDS))
            server.requestStop()
            // The stop signal is published while the worker is mid-operation; the completion
            // decision observes it and persists failed instead of a completed publication.
            assertTrue(completed.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val job = decompengine.jobs.JobStore(root).get(id)
            assertEquals("failed", job.status)
            assertEquals("Server stopped before the operation reported completion", job.statusMessage)
        } finally {
            server.stop()
        }
    }

    @Test
    fun `claim that precedes the stop signal cannot invoke the operation`() {
        val root = createTempDirectory("web-claim-fence-")
        val queued = java.util.concurrent.CopyOnWriteArrayList<Runnable>()
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val server = UploadServer("127.0.0.1", 0, root,
            analyzer = JobAnalyzer { _, _ -> calls.incrementAndGet() }, executor = Executor { queued.add(it) })
        server.start()
        try {
            val id = uploadedJobId(server)
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertEquals(1, queued.size)
            server.requestStop()
            val runner = Thread { queued.single().run() }.apply { isDaemon = true; start() }
            runner.join(15000)
            assertEquals(0, calls.get())
            val job = decompengine.jobs.JobStore(root).get(id)
            assertEquals("failed", job.status)
            assertEquals("Server stopped before the operation started", job.statusMessage)
            server.stop()
            val restarted = UploadServer("127.0.0.1", 0, root)
            try {
                restarted.start()
            } finally {
                restarted.stop()
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun `queued publication racing the stop signal is rejected and repaired`() {
        val root = createTempDirectory("web-queued-fence-")
        val queued = java.util.concurrent.CopyOnWriteArrayList<Runnable>()
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val server = UploadServer("127.0.0.1", 0, root,
            analyzer = JobAnalyzer { _, _ -> calls.incrementAndGet() }, executor = Executor { queued.add(it) })
        server.start()
        try {
            val id = uploadedJobId(server)
            server.requestStop()
            val status = try { request(server, "POST", "/jobs/$id/explore", followRedirects = false).status }
                catch (_: java.io.IOException) { 503 }
            assertEquals(503, status)
            assertEquals(0, queued.size)
            assertEquals(0, calls.get())
            val job = decompengine.jobs.JobStore(root).get(id)
            // The submission was never admitted; the pending record is preserved for a later owner.
            assertEquals("uploaded", job.status)
        } finally {
            server.stop()
        }
    }

    @Test
    fun `stop signals the job service before waiting on the lifecycle lock`() {
        val dataDir = createTempDirectory("web-stop-signal-order-")
        val server = UploadServer("127.0.0.1", 0, dataDir)
        server.start()
        val serviceMonitor = UploadServer::class.java.getDeclaredField("jobs").apply { isAccessible = true }.get(server)
        val stopThread = Thread { server.stop() }
        try {
            synchronized(server.lifecycleMonitor()) {
                synchronized(serviceMonitor) {
                    stopThread.start()
                    assertTrue(awaitBlocked(stopThread), "cleanup must wait for the held service monitor")
                    assertTrue(server.jobServiceStopping(),
                        "the stop signal must be visible before service-monitor cleanup")
                }
                assertTrue(awaitBlockedIn("decompengine.web.UploadServer", "stop"),
                    "stop() should wait on the lifecycle lock while it is held")
                // The job service must already be signalled while stop() is still blocked:
                // a queued callback or completing operation must observe shutdown before
                // the lock frees.
                assertTrue(server.jobServiceStopping(),
                    "beginShutdown must be published before waiting on the lifecycle lock")
            }
            stopThread.join(10_000)
            assertTrue(!stopThread.isAlive,
                "stop() must complete once the lock is released; state=${stopThread.state} " +
                    "frames=${stopThread.stackTrace.joinToString(" <- ") { "${it.className.substringAfterLast('.')}.${it.methodName}" }}")
        } finally {
            dataDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `shutdown timeout retains store ownership until the worker exits and cleanup is retried`() {
        val dataDir = createTempDirectory("web-retained-owner-")
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val server = UploadServer("127.0.0.1", 0, dataDir, analyzer = JobAnalyzer { _, _ ->
            started.countDown()
            while (release.count != 0L) {
                try { release.await() } catch (_: InterruptedException) { }
            }
        })
        fun stopAfterRelease() {
            val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
            while (true) {
                try {
                    server.stop()
                    return
                } catch (failure: Exception) {
                    val retryable = failure is IllegalStateException &&
                        failure.message == "HTTP requests remain active after server stop" ||
                        failure is WebJobServiceException && failure.code == "SHUTDOWN_INCOMPLETE"
                    if (!retryable || System.nanoTime() >= deadline) throw failure
                    Thread.sleep(20)
                }
            }
        }
        server.start()
        try {
            val uploaded = upload(server, "waiting.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val timeout = kotlin.test.assertFailsWith<WebJobServiceException> { server.stop() }
            assertEquals("SHUTDOWN_INCOMPLETE", timeout.code)
            val refused = kotlin.test.assertFailsWith<IllegalStateException> { UploadServer("127.0.0.1", 0, dataDir) }
            assertEquals("Job store already has a live web server owner", refused.message)
            val store = decompengine.jobs.JobStore(dataDir)
            assertEquals("analyzing", store.get(id).status)

            release.countDown()
            stopAfterRelease()
            assertEquals("failed", store.get(id).status)
            assertEquals("Server stopped before the operation reported completion", store.get(id).statusMessage)
            val restarted = UploadServer("127.0.0.1", 0, dataDir)
            try {
                restarted.start()
                assertEquals("Server stopped before the operation reported completion", store.get(id).statusMessage)
            } finally {
                restarted.stop()
            }
        } finally {
            release.countDown()
            stopAfterRelease()
        }
    }

    @Test
    fun `background diagnostics are redacted in storage and withheld from public rendering`() {
        val dataDir = createTempDirectory(
            Files.createDirectories(Path.of("build", "progress-basic-authorization-tests")), "web-",
        )
        val configured = "configured-provider-credential"
        val bearer = "synthetic-bearer-value"
        val password = "synthetic-password-value"
        val basicToken = "c3ludGhldGljOnNlbnRpbmVs" // Deliberately absent from sensitiveValues.
        val server = UploadServer("127.0.0.1", 0, dataDir,
            analyzer = JobAnalyzer { _, _ -> error("Provider refused $configured; Bearer $bearer; password=\"$password bravo charlie\"; pRoXy-AuThOrIzAtIoN: bAsIc $basicToken <script>bad</script>") },
            reconstructor = JobReconstructor { _, _ -> error("z".repeat(17000) + configured) },
            executor = Executor { it.run() }, sensitiveValues = listOf(configured))
        server.start()
        try {
            val invalid = request(server, "GET", "/jobs/$configured")
            assertEquals(404, invalid.status)
            assertTrue(!invalid.body.decodeToString().contains(configured))
            assertTrue(invalid.body.decodeToString().contains("JOB_NOT_FOUND"))
            val uploaded = upload(server, "diagnostic.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            val persisted = dataDir.resolve(id).resolve("job.json").readBytes().decodeToString()
            val api = request(server, "GET", "/api/jobs/$id").body.decodeToString()
            val page = request(server, "GET", "/jobs/$id").body.decodeToString()
            listOf(persisted).forEach { text ->
                listOf(configured, bearer, password, "bravo", "charlie", basicToken).forEach { assertTrue(!text.contains(it)) }
                assertTrue(text.contains("[redacted]"))
            }
            listOf(configured, bearer, password, basicToken, "status_message", "binary_path").forEach {
                assertTrue(!api.contains(it))
            }
            assertTrue(page.contains("Stored diagnostic details are withheld"))
            listOf(configured, bearer, password, basicToken, "Provider refused", "[redacted]", "bad</script>").forEach {
                assertTrue(!page.contains(it))
            }
            assertEquals(303, request(server, "POST", "/jobs/$id/reconstruct", followRedirects = false).status)
            val job = decompengine.jobs.JobStore(dataDir).get(id)
            assertEquals("failed", job.status)
            assertEquals("[oversized text omitted]", job.statusMessage)
        } finally {
            server.stop()
        }
    }

    @Test
    fun `configured credential indicators cannot expose background diagnostic values in storage`() {
        val dataDir = createTempDirectory(
            Files.createDirectories(Path.of("build", "progress-credential-indicator-tests")), "web-",
        )
        val credentials = listOf("unknown-bearer-value", "unknown-api-value", "unknown-password-value", "unknown-token-value")
        val diagnostic = "Provider refused; Bearer ${credentials[0]}; api_key=${credentials[1]}; " +
            "password=${credentials[2]}; ghp_${credentials[3]}; end"
        val server = UploadServer("127.0.0.1", 0, dataDir,
            analyzer = JobAnalyzer { _, _ -> error(diagnostic) },
            reconstructor = JobReconstructor { _, _ -> error(diagnostic) },
            executor = Executor { it.run() }, sensitiveValues = listOf("Bearer", "api_key", "password", "ghp_"))
        server.start()
        try {
            val uploaded = upload(server, "diagnostic.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
            for (workflow in listOf("explore", "reconstruct")) {
                assertEquals(303, request(server, "POST", "/jobs/$id/$workflow", followRedirects = false).status)
                val job = decompengine.jobs.JobStore(dataDir).get(id)
                assertEquals("failed", job.status)
                assertTrue(job.statusMessage!!.startsWith("Provider refused; "))
                assertTrue(job.statusMessage!!.endsWith("; end"))
                val persisted = dataDir.resolve(id).resolve("job.json").readBytes().decodeToString()
                val api = request(server, "GET", "/api/jobs/$id").body.decodeToString()
                val page = request(server, "GET", "/jobs/$id").body.decodeToString()
                for (text in listOf(persisted, api, page)) {
                    credentials.forEach { assertFalse(text.contains(it)) }
                    assertFalse(text.contains(diagnostic))
                }
                assertTrue(persisted.contains("[redacted]"))
                assertFalse(api.contains("status_message"))
                assertFalse(api.contains("Provider refused"))
                assertFalse(page.contains("Provider refused"))
                assertFalse(page.contains("[redacted]"))
                assertTrue(page.contains("Stored diagnostic details are withheld"))
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun `background diagnostics cannot persist sensitive omission markers`() {
        val dataDir = createTempDirectory(
            Files.createDirectories(Path.of("build", "progress-redactor-fallback-tests")), "web-",
        )
        val secrets = listOf("[oversized text omitted]", "[redacted]", "[unredactable text omitted]")
        val server = UploadServer("127.0.0.1", 0, dataDir,
            analyzer = JobAnalyzer { _, _ -> error("x".repeat(16_385)) },
            reconstructor = JobReconstructor { _, _ -> error("[redacted]") },
            executor = Executor { it.run() }, sensitiveValues = secrets)
        server.start()
        try {
            val uploaded = upload(server, "diagnostic.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
            for (workflow in listOf("explore", "reconstruct")) {
                assertEquals(303, request(server, "POST", "/jobs/$id/$workflow", followRedirects = false).status)
                val job = decompengine.jobs.JobStore(dataDir).get(id)
                assertEquals("failed", job.status)
                assertEquals("", job.statusMessage)
                val persisted = dataDir.resolve(id).resolve("job.json").readBytes().decodeToString()
                val api = request(server, "GET", "/api/jobs/$id").body.decodeToString()
                val page = request(server, "GET", "/jobs/$id").body.decodeToString()
                for (text in listOf(persisted, api, page)) secrets.forEach { assertFalse(text.contains(it)) }
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun `dashboard keeps malformed jobs visible and detail returns a safe storage diagnostic`() {
        withServer { server, root ->
            val created = upload(server, "damaged.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(created.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
            root.resolve(jobId).resolve("job.json").writeText("PRIVATE_CORRUPTION_SENTINEL {")
            val dashboard = request(server, "GET", "/")
            val detail = request(server, "GET", "/jobs/$jobId")
            assertEquals(200, dashboard.status)
            assertTrue(dashboard.body.decodeToString().contains(jobId))
            assertTrue(dashboard.body.decodeToString().contains("CORRUPT_LEGACY_JOB"))
            assertEquals(503, detail.status)
            assertTrue(detail.body.decodeToString().contains("verified backup"))
            kotlin.test.assertFalse(detail.body.decodeToString().contains("PRIVATE_CORRUPTION_SENTINEL"))
            kotlin.test.assertFalse(detail.body.decodeToString().contains(root.toString()))
        }
    }

    @Test
    fun `HTTP job status remains responsive throughout a slow multi-record dashboard listing`() = withServer { server, _ ->
        val jobIds = (1..8).map { index ->
            val uploaded = upload(server, "listing-$index.elf", elfFixture(), acceptJson = true)
            Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
        }
        // Initialize the test's legacy-session cache before the dashboard request runs on another thread.
        assertEquals(200, request(server, "GET", "/api/jobs/${jobIds.last()}").status)

        val firstRead = java.util.concurrent.CountDownLatch(1)
        val releaseFirstRead = java.util.concurrent.CountDownLatch(1)
        val listingReads = java.util.concurrent.atomic.AtomicInteger()
        val distinctRecordsRead = java.util.concurrent.atomic.AtomicInteger()
        val seenJobRecords = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val firstReadHeld = java.util.concurrent.atomic.AtomicBoolean()
        val checkpointRecords = listOf(3, 6)
        val checkpointReached = checkpointRecords.associateWith { java.util.concurrent.CountDownLatch(1) }
        val releaseCheckpoint = checkpointRecords.associateWith { java.util.concurrent.CountDownLatch(1) }
        val checkpointStatusResponses = checkpointRecords.associateWith { java.util.concurrent.CountDownLatch(4) }
        val heldCheckpoints = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()
        val statusWarmup = java.util.concurrent.CountDownLatch(4)
        val statusWarmupResponses = java.util.concurrent.atomic.AtomicInteger()
        val keepStatusReadersRunning = java.util.concurrent.atomic.AtomicBoolean(true)
        data class StatusSample(
            val elapsedMs: Long,
            val distinctRecordsAtStart: Int,
            val distinctRecordsAtResponse: Int,
            val dashboardStillRunningAtResponse: Boolean,
        )
        val statusSamples = java.util.concurrent.ConcurrentLinkedQueue<StatusSample>()
        val maximumStatusMillis = 2_000L
        server.listingReadObserver = { relative ->
            if (relative.endsWith("/job.json")) {
                listingReads.incrementAndGet()
                val recordNumber = if (seenJobRecords.add(relative)) distinctRecordsRead.incrementAndGet()
                    else distinctRecordsRead.get()
                if (recordNumber == 1 && firstReadHeld.compareAndSet(false, true)) {
                    firstRead.countDown()
                    check(releaseFirstRead.await(15, java.util.concurrent.TimeUnit.SECONDS))
                }
                if (recordNumber in checkpointRecords && heldCheckpoints.add(recordNumber)) {
                    checkpointReached.getValue(recordNumber).countDown()
                    check(releaseCheckpoint.getValue(recordNumber).await(10, java.util.concurrent.TimeUnit.SECONDS))
                }
                // Simulate a sustained slow metadata scan after the first controlled stall.
                Thread.sleep(250)
            }
        }

        val dashboardExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
        val statusExecutor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val dashboard = dashboardExecutor.submit<Response> { request(server, "GET", "/") }
            assertTrue(firstRead.await(5, java.util.concurrent.TimeUnit.SECONDS), "Dashboard did not reach a physical metadata read")
            assertFalse(dashboard.isDone, "Dashboard should remain parked in the selected metadata read")

            // Keep two real HTTP clients requesting the unrelated status route while every
            // physical metadata read is deliberately slow. The warmup proves both clients made
            // progress while the first listing read is still parked; they then run until the
            // entire multi-record dashboard response completes.
            val statusReaders = (1..2).map {
                statusExecutor.submit {
                    while (keepStatusReadersRunning.get()) {
                        val recordsAtStart = distinctRecordsRead.get()
                        val startedAt = System.nanoTime()
                        val status = request(server, "GET", "/api/jobs/${jobIds.last()}")
                        val elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
                        assertEquals(200, status.status, status.body.decodeToString())
                        assertTrue(status.body.decodeToString().contains(jobIds.last()))
                        val recordsAtResponse = distinctRecordsRead.get()
                        val dashboardStillRunning = !dashboard.isDone
                        statusSamples.add(StatusSample(elapsedMs, recordsAtStart, recordsAtResponse, dashboardStillRunning))
                        if (recordsAtStart == 1 && statusWarmupResponses.incrementAndGet() <= 4) statusWarmup.countDown()
                        if (recordsAtStart == recordsAtResponse && dashboardStillRunning) {
                            checkpointStatusResponses[recordsAtStart]?.countDown()
                        }
                        Thread.sleep(10)
                    }
                }
            }
            assertTrue(statusWarmup.await(5, java.util.concurrent.TimeUnit.SECONDS),
                "Concurrent HTTP status reads did not complete while the dashboard metadata read was held")
            assertEquals(1, distinctRecordsRead.get(), "Warmup must run during the first held record read")

            releaseFirstRead.countDown()
            checkpointRecords.forEach { checkpoint ->
                assertTrue(checkpointReached.getValue(checkpoint).await(10, java.util.concurrent.TimeUnit.SECONDS),
                    "Dashboard did not reach listing record $checkpoint")
                assertFalse(dashboard.isDone, "Dashboard should remain active at listing record $checkpoint")
                assertTrue(checkpointStatusResponses.getValue(checkpoint).await(2, java.util.concurrent.TimeUnit.SECONDS),
                    "No HTTP status progress completed while listing record $checkpoint was held")
                releaseCheckpoint.getValue(checkpoint).countDown()
            }
            val completedDashboard = dashboard.get(10, java.util.concurrent.TimeUnit.SECONDS)
            keepStatusReadersRunning.set(false)
            statusReaders.forEach { it.get(5, java.util.concurrent.TimeUnit.SECONDS) }
            val body = completedDashboard.body.decodeToString()
            assertEquals(200, completedDashboard.status)
            jobIds.forEach { assertTrue(body.contains(it), "Completed dashboard omitted $it") }
            assertTrue(distinctRecordsRead.get() >= jobIds.size,
                "Expected physical reads across every listed record; observed ${distinctRecordsRead.get()}")

            val samples = statusSamples.toList()
            assertTrue(samples.size >= 16, "Expected sustained status traffic during listing; observed ${samples.size} responses")
            samples.forEach { sample ->
                assertTrue(sample.elapsedMs < maximumStatusMillis,
                    "HTTP status request took ${sample.elapsedMs}ms after ${sample.distinctRecordsAtStart} distinct records")
            }
            val sortedLatencies = samples.map(StatusSample::elapsedMs).sorted()
            val p95Index = ((sortedLatencies.size * 95 + 99) / 100 - 1).coerceAtLeast(0)
            assertTrue(sortedLatencies[p95Index] < maximumStatusMillis,
                "HTTP status p95 was ${sortedLatencies[p95Index]}ms across ${samples.size} responses")
            val overlapping = samples.filter { it.dashboardStillRunningAtResponse }
            checkpointRecords.forEach { checkpoint ->
                assertTrue(samples.count {
                    it.distinctRecordsAtStart == checkpoint && it.distinctRecordsAtResponse == checkpoint &&
                        it.dashboardStillRunningAtResponse
                } >= 4, "Expected four completed status responses while listing record $checkpoint was held")
            }
            println("issue-162-status-responsiveness-v1 responses=${samples.size} " +
                "overlapping=${overlapping.size} p95_ms=${sortedLatencies[p95Index]} " +
                "max_ms=${sortedLatencies.last()} distinct_records=${distinctRecordsRead.get()} " +
                "physical_reads=${listingReads.get()} " +
                "samples=${samples.joinToString(",") { "${it.elapsedMs}:${it.distinctRecordsAtStart}:${it.distinctRecordsAtResponse}:${it.dashboardStillRunningAtResponse}" }}")
        } finally {
            keepStatusReadersRunning.set(false)
            releaseFirstRead.countDown()
            checkpointRecords.forEach { releaseCheckpoint.getValue(it).countDown() }
            server.listingReadObserver = {}
            dashboardExecutor.shutdownNow()
            statusExecutor.shutdownNow()
            assertTrue(dashboardExecutor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue(statusExecutor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
        }
    }

    @Test
    fun `retained-byte upload refusal preserves concurrent listing and status traffic`() {
        val reservation = WebUploadStorage.RESERVATION_BYTES
        val maximumRetainedBytes = reservation + 1024L * 1024
        withServer(maximumRetainedStorageBytesForTests = maximumRetainedBytes) { server, root ->
            val jobIds = (1..8).map { index ->
                val response = upload(server, "retained-quota-$index.elf", elfFixture(), acceptJson = true)
                assertEquals(201, response.status, response.body.decodeToString())
                Json.parseToJsonElement(response.body.decodeToString()).jsonObject.getValue("id").toString().trim('"')
            }
            val retainedReport = root.resolve(jobIds.last()).resolve("reports").createDirectories()
                .resolve("retained-quota-fixture.bin")
            Files.write(retainedReport, ByteArray(2 * 1024 * 1024) { (it % 251).toByte() })
            val retainedBefore = decompengine.jobs.RetainedStorageUsage.measure(root, maximumRetainedBytes).logicalBytes
            assertTrue(retainedBefore > maximumRetainedBytes - reservation,
                "Fixture must exceed the retained-byte admission headroom: used=$retainedBefore max=$maximumRetainedBytes")
            assertTrue(Files.getFileStore(root).usableSpace >= WebUploadStorage.FREE_HEADROOM_BYTES + reservation,
                "Fixture should reach the retained-byte limit, not the separate free-space limit")
            // The listener appends its audit entry after sending each HTTP response.
            fun awaitUploadAudit(count: Int): List<WebAuditEntry> {
                val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3)
                while (true) {
                    val entries = server.audit.read().entries.filter { it.action == WebAuditAction.JOB_UPLOAD }
                    if (entries.size >= count) return entries
                    check(System.nanoTime() < deadline) { "Expected $count upload audit entries, found ${entries.size}" }
                    Thread.sleep(10)
                }
            }
            assertEquals(jobIds.size, awaitUploadAudit(jobIds.size).size)
            val auditSegment = ".web-audit/current.jsonl"
            val beforeAudit = Files.readString(root.resolve(auditSegment))
            val beforeBytes = (recordedProjectBytes(root) - auditSegment).mapValues { (_, bytes) -> sha256(bytes) }
            val beforeEntries = Files.walk(root).use { paths -> paths.map { root.relativize(it).toString() }.toList().toSet() }

            val firstReadReached = java.util.concurrent.CountDownLatch(1)
            val releaseFirstRead = java.util.concurrent.CountDownLatch(1)
            val storageMeasureEntered = java.util.concurrent.CountDownLatch(1)
            val releaseStorageMeasure = java.util.concurrent.CountDownLatch(1)
            val distinctRecords = java.util.concurrent.atomic.AtomicInteger()
            val seenRecords = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
            server.listingReadObserver = { relative ->
                if (relative.endsWith("/job.json")) {
                    val number = if (seenRecords.add(relative)) distinctRecords.incrementAndGet() else distinctRecords.get()
                    if (number == 1) {
                        firstReadReached.countDown()
                        check(releaseFirstRead.await(10, java.util.concurrent.TimeUnit.SECONDS))
                    }
                    Thread.sleep(100)
                }
            }
            server.uploadStorageMeasureObserver = {
                storageMeasureEntered.countDown()
                check(releaseStorageMeasure.await(10, java.util.concurrent.TimeUnit.SECONDS))
            }

            val dashboardExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
            val requestExecutor = java.util.concurrent.Executors.newFixedThreadPool(5)
            try {
                val dashboard = dashboardExecutor.submit<Response> { request(server, "GET", "/") }
                assertTrue(firstReadReached.await(5, java.util.concurrent.TimeUnit.SECONDS),
                    "Dashboard did not reach the physical job metadata read")
                assertFalse(dashboard.isDone, "Dashboard must remain inside the held metadata read")

                val rejectedUpload = requestExecutor.submit<String> { rejectUploadBeforeBody(server) }
                assertTrue(storageMeasureEntered.await(5, java.util.concurrent.TimeUnit.SECONDS),
                    "Upload did not enter retained-storage measurement")
                assertFalse(rejectedUpload.isDone, "Upload refusal should wait for its bounded storage measurement")
                val statusFutures = (1..4).map {
                    requestExecutor.submit<Long> {
                        val startedAt = System.nanoTime()
                        val response = request(server, "GET", "/api/jobs/${jobIds.last()}")
                        val elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
                        assertEquals(200, response.status, response.body.decodeToString())
                        assertTrue(response.body.decodeToString().contains(jobIds.last()))
                        assertFalse(dashboard.isDone, "Status response completed after the dashboard ended")
                        assertFalse(rejectedUpload.isDone, "Status response must finish before upload admission is released")
                        assertEquals(1, releaseStorageMeasure.count,
                            "Status response must complete while retained-storage measurement remains held")
                        elapsedMs
                    }
                }
                val statusLatencies = statusFutures.map { it.get(3, java.util.concurrent.TimeUnit.SECONDS) }
                assertEquals(0, storageMeasureEntered.count, "Upload must have entered storage admission before status requests")
                assertFalse(rejectedUpload.isDone, "Status responses must finish while upload storage measurement is held")
                assertEquals(1, releaseStorageMeasure.count, "Storage measurement must not be released before all status responses")
                releaseStorageMeasure.countDown()
                val uploadResponse = rejectedUpload.get(3, java.util.concurrent.TimeUnit.SECONDS)
                assertTrue(uploadResponse.startsWith("HTTP/1.1 503 "), "Expected storage refusal, got: $uploadResponse")
                assertTrue(uploadResponse.contains("UPLOAD_STORAGE"), uploadResponse)
                assertTrue(statusLatencies.all { it < 2_000 }, "HTTP status reads blocked behind listing or quota admission: $statusLatencies")
                assertEquals(1, distinctRecords.get(), "Status and quota work must complete while listing remains held on record one")
                assertFalse(dashboard.isDone)
                assertEquals(beforeEntries, Files.walk(root).use { paths -> paths.map { root.relativize(it).toString() }.toList().toSet() },
                    "Denied storage admission must not leave an upload stage")
                val refusal = awaitUploadAudit(jobIds.size + 1).single { it.status == 503 }
                assertEquals("UPLOAD_STORAGE", refusal.reasonCode)
                assertEquals(WebAuditTarget(), refusal.target)
                val afterAudit = Files.readString(root.resolve(auditSegment))
                assertTrue(afterAudit.startsWith(beforeAudit), "Refusal rewrote existing audit history")
                val appendedLine = afterAudit.substring(beforeAudit.length).lines().filter { it.isNotEmpty() }.single()
                assertEquals(refusal, WebAuditEntry.parse(appendedLine))
                assertEquals(beforeBytes, (recordedProjectBytes(root) - auditSegment).mapValues { (_, bytes) -> sha256(bytes) },
                    "Denied storage admission changed retained bytes outside its single audit entry")
                println("issue-162-retained-quota-http-v1 refusal=503/UPLOAD_STORAGE request_body_bytes_sent=0 " +
                    "status_responses=${statusLatencies.size} status_max_ms=${statusLatencies.maxOrNull()} " +
                    "dashboard_read_held=true storage_measure_held_through_status=true " +
                    "distinct_records=${distinctRecords.get()} retained_bytes=$retainedBefore")

                releaseFirstRead.countDown()
                val completedDashboard = dashboard.get(10, java.util.concurrent.TimeUnit.SECONDS)
                assertEquals(200, completedDashboard.status)
                val dashboardBody = completedDashboard.body.decodeToString()
                jobIds.forEach { id -> assertTrue(dashboardBody.contains(id), "Completed dashboard omitted $id") }
                assertTrue(distinctRecords.get() >= jobIds.size,
                    "Expected metadata reads across every job; observed ${distinctRecords.get()}")

                Files.delete(retainedReport)
                val restoredBytes = decompengine.jobs.RetainedStorageUsage.measure(root, maximumRetainedBytes).logicalBytes
                assertTrue(restoredBytes <= maximumRetainedBytes - reservation,
                    "Removing the retained fixture must restore reservation capacity: used=$restoredBytes max=$maximumRetainedBytes")
                val retry = upload(server, "after-retained-quota.elf", elfFixture(), acceptJson = true)
                assertEquals(201, retry.status, retry.body.decodeToString())
                assertEquals(jobIds.size + 1, decompengine.jobs.JobStore(root).jobIds().size)
                val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
                while (server.admissionSnapshot().workers != 0 && System.nanoTime() < deadline) Thread.sleep(10)
                assertEquals(0, server.admissionSnapshot().workers)
                assertEquals(0, server.admissionSnapshot().queued)
                assertEquals(0, server.admissionSnapshot().responders)
                println("issue-162-retained-quota-http-v1 listing=complete retained_capacity_restored=true retry=201 admission=empty")
            } finally {
                releaseFirstRead.countDown()
                releaseStorageMeasure.countDown()
                server.listingReadObserver = {}
                server.uploadStorageMeasureObserver = {}
                dashboardExecutor.shutdownNow()
                requestExecutor.shutdownNow()
                assertTrue(dashboardExecutor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
                assertTrue(requestExecutor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
            }
        }
    }

    @Test
    fun `rejected admission can be retried without a stale job reservation`() {
        val reject = java.util.concurrent.atomic.AtomicBoolean(true)
        var calls = 0
        val server = UploadServer("127.0.0.1", 0, createTempDirectory("web-admission-retry-"),
            analyzer = JobAnalyzer { _, _ -> calls++ },
            executor = Executor { task ->
                if (reject.getAndSet(false)) throw java.util.concurrent.RejectedExecutionException("private worker detail")
                task.run()
            })
        server.start()
        try {
            val uploaded = upload(server, "retry.elf", elfFixture(), acceptJson = true)
            val id = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val rejected = request(server, "POST", "/jobs/$id/explore", followRedirects = false)
            assertEquals(503, rejected.status)
            assertTrue(!rejected.body.decodeToString().contains("private worker detail"))
            assertEquals(0, calls)
            assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            assertEquals(1, calls)
            val job = Json.parseToJsonElement(request(server, "GET", "/api/jobs/$id").body.decodeToString()).jsonObject
            assertEquals("complete", job["status"].toString().trim('"'))
        } finally {
            server.stop()
        }
    }

    @Test
    fun `owned workers bound pending jobs reject overflow and discard queued work at shutdown`() {
        val dataDir = createTempDirectory("web-bounded-jobs-")
        val started = java.util.concurrent.CountDownLatch(2)
        val stopped = java.util.concurrent.CountDownLatch(2)
        val release = java.util.concurrent.CountDownLatch(1)
        val invocations = java.util.concurrent.atomic.AtomicInteger()
        val server = UploadServer("127.0.0.1", 0, dataDir, analyzer = JobAnalyzer { _, _ ->
            invocations.incrementAndGet()
            started.countDown()
            try {
                release.await()
            } finally {
                stopped.countDown()
            }
        })
        server.start()
        val ids = mutableListOf<String>()
        var closed = false
        try {
            repeat(35) { index ->
                val uploaded = upload(server, "queued-$index.elf", elfFixture(), acceptJson = true)
                ids += Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            }
            ids.take(2).forEach { id ->
                assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            }
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
            ids.subList(2, 34).forEach { id ->
                assertEquals(303, request(server, "POST", "/jobs/$id/explore", followRedirects = false).status)
            }
            assertEquals(409, request(server, "POST", "/jobs/${ids[2]}/reconstruct", followRedirects = false).status)
            repeat(2) {
                val overflow = request(server, "POST", "/jobs/${ids.last()}/explore", followRedirects = false)
                assertEquals(503, overflow.status)
                assertEquals("1", overflow.retryAfter)
            }
            assertEquals(200, request(server, "GET", "/api/jobs/${ids[0]}").status)
            assertEquals(2, invocations.get())
            server.stop()
            closed = true
            assertTrue(stopped.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val store = decompengine.jobs.JobStore(dataDir)
            ids.subList(2, 34).forEach { id ->
                val job = store.get(id)
                assertEquals("failed", job.status)
                assertEquals("Server stopped before the operation started", job.statusMessage)
            }
            assertEquals("failed", store.get(ids.last()).status)
            assertEquals(2, invocations.get())
        } finally {
            release.countDown()
            if (!closed) server.stop()
        }
    }

    @Test
    fun `progress refresh distinguishes hidden rows lost history and unreadable snapshots`() {
        withServer { server, dataDir ->
            val uploaded = upload(server, "progress-view.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val reports = dataDir.resolve(jobId).resolve("reports")
            decompengine.jobs.AgentProgressJournal(reports, "reconstruction", maximumEvents = 40,
                maximumQueuedEvents = 128).use { journal ->
                repeat(50) { journal.phase(decompengine.agent.AgentWorkflowPhase.BUILD_VALIDATING, "module-$it") }
            }
            val page = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(page.contains("Some progress events were not retained."))
            assertTrue(page.contains("Showing the latest 30 of 40 retained events."))
            val rows = page.substringAfter("<ol id=\"agent-event-list\"").substringBefore("</ol>")
            assertEquals(30, Regex("<li>").findAll(rows).count())
            reports.resolve(decompengine.jobs.AgentProgressJournal.FILE_NAME).writeText("private broken journal")
            val unavailable = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(unavailable.contains("Retained progress is unavailable. Missing data does not establish an empty history."))
            assertTrue(!unavailable.contains("private broken journal"))
        }
    }

    @Test
    fun `job event endpoint and refresh render the persisted bounded stream`() {
        withServer { server, dataDir ->
            val uploaded = upload(server, "progress.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(uploaded.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val reports = dataDir.resolve(jobId).resolve("reports")
            decompengine.jobs.AgentProgressJournal(reports, "reconstruction").use { journal ->
                journal.phase(decompengine.agent.AgentWorkflowPhase.BUILD_VALIDATING, "module-1")
                journal.runState(decompengine.agent.AgentWorkflowRunObservation("run_00000001",
                    decompengine.agent.AgentWorkflowPhase.PROVISIONAL, "revision-one"))
                journal.runState(decompengine.agent.AgentWorkflowRunObservation("run_00000001",
                    decompengine.agent.AgentWorkflowPhase.EXHAUSTED, "revision-one"))
                val task = journal.beginTask("thought-task", decompengine.agent.AgentExecutionRequest(
                    "fixture", listOf(decompengine.agent.AgentWorkspaceRoot("project", reports)),
                    accessPolicy = decompengine.agent.AgentAccessPolicy(emptyList())))
                task.event(decompengine.agent.AgentMessageEvent(0, "thought", decompengine.agent.AgentMessageRole.THOUGHT,
                    "checking fixture", completed = true))
                task.event(decompengine.agent.AgentContextUsageEvent(1, Long.MAX_VALUE, Long.MAX_VALUE, 0.125, "USD"))
                task.complete(decompengine.agent.AgentExecutionReceipt(
                    decompengine.agent.AgentExecutionRequestBinding.capture(decompengine.agent.AgentExecutionRequest(
                        "fixture", listOf(decompengine.agent.AgentWorkspaceRoot("project", reports)),
                        accessPolicy = decompengine.agent.AgentAccessPolicy(emptyList()))),
                    decompengine.agent.AgentExecutionOutcome.Returned(decompengine.agent.AgentExecutionResult(
                        decompengine.agent.AgentStopReason.COMPLETED,
                        usage = decompengine.agent.AgentUsage(cachedInputTokens = 0, wallClock = java.time.Duration.ofMillis(125))))))
            }
            val response = request(server, "GET", "/api/jobs/$jobId/events")
            assertEquals(200, response.status)
            assertTrue(response.body.decodeToString().contains("build_validating"))
            assertTrue(response.body.decodeToString().contains("\"displayOnly\":true"))
            assertTrue(!response.body.decodeToString().contains("\"workflowRunId\":\"run_00000001\""))
            val page = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(page.contains("Agent progress"))
            assertTrue(page.contains("build_validating"))
            assertTrue(page.contains("Accepted revisions are recorded separately"))
            val rows = page.substringAfter("<ol id=\"agent-event-list\"").substringBefore("</ol>")
            assertTrue(rows.contains("message · thought"))
            assertTrue(rows.contains("cached input tokens: 0"))
            assertTrue(rows.contains("elapsed: PT0.125S"))
            assertTrue(rows.contains("context used: 9223372036854775807"))
            assertTrue(rows.contains("reported cost: 0.125"))
            assertTrue(!rows.contains("run_00000001"))
            assertTrue(!rows.contains("revision-one"))
            assertTrue(rows.contains("provisional") && rows.contains("exhausted"))
            assertTrue(!rows.contains("accepted source"))
        }
    }

    @Test
    fun `legacy progress withholds uncertified prose and unknown fields in JSON and HTML`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val journal = reports.resolve(decompengine.jobs.AgentProgressJournal.FILE_NAME)
        val roles = listOf("thought", "system", "assistant", "unknown")
        val events = roles.mapIndexed { index, role ->
            """{"sequence":$index,"kind":"message","role":"$role","text":"PRIVATE_MESSAGE_$role","textOmitted":false,"contentSha256":"${"a".repeat(64)}","futureField":{"nested":"PRIVATE_UNKNOWN"}}"""
        } + """{"sequence":4,"kind":"plan","entryCount":1,"entries":[{"idSha256":"${"b".repeat(64)}","status":"pending","text":"PRIVATE_PLAN"}]}""" +
            """{"sequence":5,"kind":"tool","text":"PRIVATE_TOOL","path":"/PRIVATE_HOST_ROOT/input","inputTokens":9223372036854775807,"taskId":{"nested":"PRIVATE_NESTED_LABEL"}}"""
        journal.writeText("""{"schemaVersion":1,"displayOnly":true,"nextSequence":6,"queueDropped":0,"historyDropped":0,"truncated":false,"futureRoot":"PRIVATE_ROOT","events":[${events.joinToString(",") }]}""")
        val original = journal.readBytes()
        val response = request(server, "GET", "/api/jobs/$id/events")
        assertEquals(200, response.status)
        val projected = Json.parseToJsonElement(response.body.decodeToString()).jsonObject
        assertEquals("1", projected.getValue("presentationOmittedFields").toString())
        val rows = projected.getValue("events") as kotlinx.serialization.json.JsonArray
        assertEquals(6, rows.size)
        rows.take(4).forEachIndexed { index, item ->
            val event = item.jsonObject
            assertEquals(index.toString(), event.getValue("sequence").toString())
            assertEquals("true", event.getValue("textOmitted").toString())
            // Provider reasoning also withholds its content commitment (#517).
            assertEquals(if (index == 0 || index == 3) "3" else "2", event.getValue("presentationOmittedFields").toString())
            if (index == 0) assertFalse("contentSha256" in event)
            else assertEquals("\"${"a".repeat(64)}\"", event.getValue("contentSha256").toString())
        }
        assertEquals("1", rows[4].jsonObject.getValue("entryCount").toString())
        assertEquals("9223372036854775807", rows[5].jsonObject.getValue("inputTokens").toString())
        val page = request(server, "GET", "/jobs/$id")
        assertEquals(200, page.status)
        assertTrue(page.body.decodeToString().contains("does not certify public visibility"))
        assertTrue(page.body.decodeToString().contains("Some event fields withheld"))
        listOf(response, page).forEach { assertTrue(!it.body.decodeToString().contains("PRIVATE_")) }
        assertContentEquals(original, journal.readBytes())
    }

    @Test
    fun `HTML progress renders only the supplied snapshot rather than reopening the journal`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val reports = root.resolve(id).resolve("reports").createDirectories()
        val snapshot = Json.parseToJsonElement("""{"schemaVersion":1,"displayOnly":true,"nextSequence":1,"queueDropped":0,"historyDropped":0,"truncated":false,"events":[{"sequence":0,"kind":"workflow_phase","phase":"planning"}]}""").jsonObject
        val path = reports.resolve(decompengine.jobs.AgentProgressJournal.FILE_NAME)
        path.writeText(snapshot.toString().replace("planning", "behavior_validating"))
        val before = path.readBytes()
        val job = decompengine.jobs.JobStore(root).get(id)
        val supplied = renderJob(job, progressSnapshot = snapshot)
        assertTrue(supplied.contains("planning"))
        assertTrue(!supplied.contains("behavior_validating"))
        val absent = renderJob(job)
        assertTrue(absent.contains("Retained progress is unavailable"))
        assertTrue(!absent.contains("behavior_validating"))
        assertContentEquals(before, path.readBytes())
    }

    @Test
    fun `legacy progress distinguishes unavailable journals from a persisted empty journal`() = withServer { server, root ->
        val id = uploadedJobId(server)
        val record = root.resolve(id).resolve("job.json")
        val original = record.readBytes()
        val reports = root.resolve(id).resolve("reports")
        val journal = reports.resolve(decompengine.jobs.AgentProgressJournal.FILE_NAME)
        fun unavailable() {
            val response = request(server, "GET", "/api/jobs/$id/events")
            assertEquals(503, response.status)
            assertEquals("application/json; charset=utf-8", response.contentType)
            val body = Json.parseToJsonElement(response.body.decodeToString()).jsonObject
            assertEquals("\"PROGRESS_UNAVAILABLE\"", body.getValue("error").jsonObject.getValue("code").toString())
            listOf("PRIVATE_", root.toString(), "nextSequence", "events").forEach {
                assertTrue(!response.body.decodeToString().contains(it), it)
            }
            val page = request(server, "GET", "/jobs/$id")
            assertEquals(200, page.status)
            assertTrue(page.body.decodeToString().contains("Retained progress is unavailable"))
            assertTrue(!page.body.decodeToString().contains("PRIVATE_"))
            assertContentEquals(original, record.readBytes())
        }
        unavailable()
        assertTrue(!journal.exists())
        reports.createDirectories()
        for (contents in listOf("PRIVATE_DAMAGED_JOURNAL {", "x".repeat(2 * 1024 * 1024 + 1))) {
            journal.writeText(contents)
            val bytes = journal.readBytes()
            unavailable()
            assertContentEquals(bytes, journal.readBytes())
        }
        val empty = """{"schemaVersion":1,"displayOnly":true,"nextSequence":0,"queueDropped":0,"historyDropped":0,"truncated":false,"events":[]}"""
        journal.writeText(empty)
        val response = request(server, "GET", "/api/jobs/$id/events")
        assertEquals(200, response.status)
        assertEquals(Json.parseToJsonElement(empty), Json.parseToJsonElement(response.body.decodeToString()))
        val emptyPage = request(server, "GET", "/jobs/$id")
        assertTrue(emptyPage.body.decodeToString().contains("The retained journal currently contains no events."))
        assertTrue(!emptyPage.body.decodeToString().contains("Retained progress is unavailable"))
        assertEquals(empty, journal.readBytes().decodeToString())
        assertContentEquals(original, record.readBytes())
    }

    @Test
    fun `legacy event reads reject unknown attempt identities and extra query parameters`() = withServer { server, _ ->
        val id = uploadedJobId(server)
        assertEquals(404, request(server, "GET", "/api/jobs/$id/events?runId=run_missing").status)
        assertEquals(400, request(server, "GET", "/api/jobs/$id/events?runId=run_missing&other=value").status)
    }

    @Test
    fun `upload page has ELF form`() {
        withServer { server, _ ->
            val response = request(server, "GET", "/")

            assertEquals(200, response.status)
            assertTrue(response.body.decodeToString().contains("multipart/form-data"))
            assertTrue(response.body.decodeToString().contains("name=\"binary\""))
            assertTrue(response.body.decodeToString().contains("Binary reconstruction workbench"))
            assertTrue(response.body.decodeToString().contains("/assets/app.css"))
            assertTrue(!response.body.decodeToString().contains("Retained recovery files"))
        }
    }

    @Test
    fun `dashboard lists uploaded jobs`() {
        withServer { server, _ ->
            upload(server, "dashboard.elf", elfFixture(), acceptJson = true)

            val page = request(server, "GET", "/")

            assertEquals(200, page.status)
            assertTrue(page.body.decodeToString().contains("Recent jobs"))
            assertTrue(page.body.decodeToString().contains("dashboard.elf"))
            assertTrue(page.body.decodeToString().contains("Uploaded"))
        }
    }

    @Test
    fun `web UI uploads ELF and returns job JSON`() {
        withServer { server, dataDir ->
            val response = upload(server, "fixture.elf", elfFixture(), acceptJson = true)

            assertEquals(201, response.status)
            val job = Json.parseToJsonElement(response.body.decodeToString()).jsonObject
            val jobId = job["id"].toString().trim('"')
            assertEquals("fixture.elf", job["filename"].toString().trim('"'))
            assertEquals("uploaded", job["status"].toString().trim('"'))
            assertEquals("ELF64", job["metadata"]!!.jsonObject["format"].toString().trim('"'))
            assertEquals("x86-64", job["metadata"]!!.jsonObject["machine"].toString().trim('"'))
            assertTrue(dataDir.resolve(jobId).resolve("input.elf").readBytes().startsWith(byteArrayOf(0x7f, 0x45, 0x4c, 0x46)))
            assertTrue(dataDir.resolve(jobId).resolve("job.json").exists())
        }
    }

    @Test
    fun `canonical empty and run only HTTP histories expose every cancelled run without another workflow`() {
        withServer(JobAnalyzer { _, _ -> error("history read must not analyze") },
            JobReconstructor { _, _ -> error("history read must not reconstruct") }) { server, dataDir ->
            val id = uploadedJobId(server)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            project.resolve("code.c").writeText("PRIVATE-source")
            val profile = recordedRepairProfile()
            ModuleRevisionGraph.open(project, profile).use { graph ->
                graph.enableRunContract()
                graph.synchronizeRepairHistory()
            }
            val emptySnapshot = requireNotNull(readProjectRecordedRepairHistory(project).snapshot)
            val emptyBefore = recordedProjectBytes(project)
            val empty = request(server, "GET", "/jobs/$id")
            assertEquals(200, empty.status)
            val emptyBody = empty.body.decodeToString()
            assertTrue("History page 1 of 1" in emptyBody && "No repair attempts are recorded." in emptyBody, emptyBody)
            assertEquals(400, request(server, "GET", "/jobs/$id?historyPage=2&historyGraph=${emptySnapshot.graphSha256}").status)
            val emptyAfter = recordedProjectBytes(project)
            assertEquals(emptyBefore.keys, emptyAfter.keys)
            emptyBefore.forEach { (name, bytes) -> assertContentEquals(bytes, emptyAfter.getValue(name), name) }
            ModuleRevisionGraph.open(project, profile).use { graph ->
                repeat(101) {
                    graph.beginRun(1, 60_000)
                    graph.finishRun(RepairRunStatus.CANCELLED, RepairEvidence("cancelled", "PRIVATE-before-any-attempt"))
                }
                graph.synchronizeRepairHistory()
            }
            val snapshot = requireNotNull(readProjectRecordedRepairHistory(project).snapshot)
            assertTrue(snapshot.attempts.isEmpty() && snapshot.pending == null)
            val before = recordedProjectBytes(project)
            assertEquals(409, request(server, "GET", "/jobs/$id?historyGraph=${emptySnapshot.graphSha256}").status)
            val runRows = Regex("Repair run: cancelled · 0/1 attempts · <code>(run_[0-9]{8})</code>")
            val pages = (1..2).map { number ->
                val path = if (number == 1) "/jobs/$id" else "/jobs/$id?historyPage=2&historyGraph=${snapshot.graphSha256}"
                val response = request(server, "GET", path)
                assertEquals(200, response.status)
                val body = response.body.decodeToString()
                assertTrue("History page $number of 2" in body && "No repair attempts are recorded." in body, body)
                assertFalse("PRIVATE" in body || "code.c" in body, body)
                val rows = runRows.findAll(body).map { it.groupValues[1] }.toList()
                assertEquals(if (number == 1) 100 else 1, rows.size, body)
                assertTrue((if (number == 1) "Older history" else "Newer history") in body, body)
                rows
            }
            assertEquals(snapshot.runs.map { it.identity.value }, pages.reversed().flatten())
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
        }
    }

    @Test
    fun `older trace history and case pages retain authorized evidence across restart and reject stale or corrupt captures`() {
        val parent = Path.of("build/test-tmp/recorded-paged-http").toAbsolutePath().createDirectories()
        val dataDir = createTempDirectory(parent, "case-")
        fun server() = UploadServer("127.0.0.1", 0, dataDir,
            JobAnalyzer { _, _ -> error("history read must not analyze") },
            JobReconstructor { _, _ -> error("history read must not reconstruct") }, Executor(Runnable::run))
        var active: UploadServer? = server()
        try {
            val initial = requireNotNull(active)
            initial.start()
            val id = uploadedJobId(initial)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            val fixture = producePagedRecordedTraceHistory(project)
            val recorded = readProjectRecordedRepairHistory(project)
            val snapshot = requireNotNull(recorded.snapshot)
            val first = snapshot.attempts.first()
            val before = recordedProjectBytes(project)
            val evidencePath = "reports/source-tree/reports/iteration_1.validation.json"
            repeat(2) { index ->
                if (index == 1) {
                    requireNotNull(active).stop(0)
                    active = null
                    active = server().also { it.start() }
                }
                val current = requireNotNull(active)
                val latest = request(current, "GET", "/jobs/$id").body.decodeToString()
                assertFalse("aria-label=\"Attempt 1\"" in latest, latest)
                assertFalse(evidencePath in latest, latest)
                assertTrue("historyPage=2" in latest && "historyGraph=${snapshot.graphSha256}" in latest, latest)
                val query = "historyPage=2&historyGraph=${snapshot.graphSha256}"
                val response = request(current, "GET", "/jobs/$id?$query")
                val older = response.body.decodeToString()
                assertEquals(200, response.status)
                assertTrue("aria-label=\"Attempt 1\"" in older && "Compile repair — rejected" in older, older)
                assertTrue("$evidencePath\">Open retained evidence" in older, older)
                assertTrue("Recorded reference: <code>${first.after?.artifact?.value}</code>" in older, older)
                assertTrue("Recorded run: <code>${first.run?.value}</code>" in older, older)
                assertTrue(first.retainedCases.first().value in older, older)
                assertFalse(first.retainedCases.last().value in older, older)
                assertTrue("Retained case corpus: <code>${first.corpusSha256}</code>" in older, older)
                assertTrue("Test-only evidence; release completeness is not established." in older, older)
                val cases = request(current, "GET", "/jobs/$id?$query&historyCasesPage=2").body.decodeToString()
                assertTrue(first.retainedCases.last().value in cases, cases)
                assertFalse(first.retainedCases.first().value in cases, cases)
                assertFalse("PRIVATE" in cases || "code.c" in cases, cases)
                assertEquals(200, request(current, "GET", "/jobs/$id/artifacts/$evidencePath").status)
                val cli = presentRecordedRepairHistory(recorded,
                    RepairRecordedHistorySelection(6, 1, snapshot.graphSha256)).lines.joinToString("\n")
                assertTrue("Compile repair — rejected" in cli && first.retainedCases.first().value in cli, cli)
                fixture.assertSingleInvocation()
                for (bad in listOf("historyPage=2", "$query&historyPage=2", "historyPage=0",
                    "$query&historyCasesPage=999", "historyPage=999&historyGraph=${snapshot.graphSha256}",
                    "$query&other=value", "historyPage=2147483648", "historyGraph=PRIVATE")) {
                    assertEquals(400, request(current, "GET", "/jobs/$id?$bad").status, bad)
                }
                assertEquals(404, request(current, "GET", "/jobs/$id?runId=run_missing&$query").status)
            }
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
            val profile = DeclarativeRepairIndexProfile("PRIVATE-trace-profile", RepairIndexLayout(
                listOf("code.c"), listOf("code.c"),
                modules = listOf(RepairModuleEvidence("PRIVATE-module", listOf("code.c")))))
            ModuleRevisionGraph.open(project, profile).use { graph ->
                graph.retainRegressionInputs(listOf(ProcessInput("PRIVATE-later-case")))
                graph.synchronizeRepairHistory()
            }
            val grown = readProjectRecordedRepairHistory(project)
            val grownSnapshot = requireNotNull(grown.snapshot)
            assertNotEquals(snapshot.graphSha256, grownSnapshot.graphSha256)
            val afterGrowth = recordedProjectBytes(project)
            val current = requireNotNull(active)
            assertEquals(409, request(current, "GET", "/jobs/$id?historyPage=2&historyGraph=${snapshot.graphSha256}").status)
            assertEquals(2, presentRecordedRepairHistory(grown,
                RepairRecordedHistorySelection(6, 1, snapshot.graphSha256)).exitCode)
            val fresh = request(current, "GET", "/jobs/$id?historyPage=2&historyGraph=${grownSnapshot.graphSha256}").body.decodeToString()
            assertTrue(first.retainedCases.first().value in fresh, fresh)
            val afterStale = recordedProjectBytes(project)
            assertEquals(afterGrowth.keys, afterStale.keys)
            afterGrowth.forEach { (name, bytes) -> assertContentEquals(bytes, afterStale.getValue(name), name) }
            val history = project.resolve("reports/repair_history.json")
            history.writeText(Files.readString(history).take(32))
            val truncatedProjection = request(current, "GET", "/jobs/$id?historyPage=2&historyGraph=${grownSnapshot.graphSha256}")
            assertEquals(200, truncatedProjection.status)
            assertTrue("Compile repair — rejected" in truncatedProjection.body.decodeToString())
            val graphFile = project.resolve("reports/repair-revisions/graph.json")
            graphFile.writeText(Files.readString(graphFile).take(32))
            val invalidBefore = recordedProjectBytes(project)
            assertEquals(409, request(current, "GET", "/jobs/$id?historyPage=2&historyGraph=${grownSnapshot.graphSha256}").status)
            val invalid = request(current, "GET", "/jobs/$id").body.decodeToString()
            assertTrue("Repair history is unavailable or corrupt." in invalid, invalid)
            assertFalse("Compile repair — rejected" in invalid, invalid)
            assertEquals(1, presentRecordedRepairHistory(readProjectRecordedRepairHistory(project)).exitCode)
            val invalidAfter = recordedProjectBytes(project)
            assertEquals(invalidBefore.keys, invalidAfter.keys)
            invalidBefore.forEach { (name, bytes) -> assertContentEquals(bytes, invalidAfter.getValue(name), name) }
            fixture.assertSingleInvocation()
        } finally { active?.stop(0) }
    }

    @Test
    fun `actual trace guided rejection survives server restart with matching CLI and private safe HTTP history`() {
        val parent = Path.of("build/test-tmp/recorded-trace-http").toAbsolutePath().createDirectories()
        val dataDir = createTempDirectory(parent, "case-")
        fun server() = UploadServer("127.0.0.1", 0, dataDir,
            JobAnalyzer { _, _ -> error("history read must not analyze") },
            JobReconstructor { _, _ -> error("history read must not reconstruct") }, Executor(Runnable::run))
        var active: UploadServer? = server()
        try {
            val initial = requireNotNull(active)
            initial.start()
            val id = uploadedJobId(initial)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            val fixture = produceRejectedRecordedTraceHistory(project)
            val before = recordedProjectBytes(project)
            repeat(2) { index ->
                if (index == 1) {
                    requireNotNull(active).stop(0)
                    active = null
                    active = server().also { it.start() }
                }
                val response = request(requireNotNull(active), "GET", "/jobs/$id")
                val body = response.body.decodeToString()
                assertEquals(200, response.status)
                assertTrue("Compile repair — rejected" in body, body)
                assertTrue("Repair run: rejected" in body, body)
                assertTrue("Recorded restoration was not required; candidate source installation did not begin." in body, body)
                assertTrue("Fully accepted revision: <code>none</code>" in body, body)
                assertTrue("Test-only evidence; release completeness is not established." in body, body)
                assertTrue("Retained regression cases:</b> 1" in body, body)
                assertFalse("PRIVATE" in body || "code.c" in body || "Recorded restoration completed and was verified." in body, body)
                val cli = presentRecordedRepairHistory(readProjectRecordedRepairHistory(project)).lines.joinToString("\n")
                assertTrue("repair iteration 1: rejected" in cli, cli)
                assertTrue("repair run run_00000001: rejected" in cli, cli)
                assertTrue("Recorded restoration was not required; candidate source installation did not begin." in cli, cli)
                assertFalse("PRIVATE" in cli, cli)
                fixture.assertSingleInvocation()
            }
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
        } finally { active?.stop(0) }
    }

    @Test
    fun `actual canonical rejected history survives reconnect and empty H without private payload or writes`() {
        withServer { server, dataDir ->
                val id = uploadedJobId(server)
                val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
                produceRecordedRepairHistory(project)
                val before = recordedProjectBytes(project)
                val expectedRollback = "Recorded restoration was not required; candidate source installation did not begin."
                repeat(2) {
                    val response = request(server, "GET", "/jobs/$id")
                    val body = response.body.decodeToString()
                    assertEquals(200, response.status)
                    assertTrue("Compile repair — rejected" in body, body)
                    assertTrue(expectedRollback in body, body)
                    assertFalse("Recorded restoration completed and was verified." in body, body)
                    assertTrue("Fully accepted revision: <code>none</code>" in body, body)
                    assertTrue("Test-only evidence; release completeness is not established." in body, body)
                    assertTrue("Before:</b> Build validation evidence · Retained evidence is corrupt." in body, body)
                    assertTrue("/jobs/$id/artifacts/reports/source-tree/reports/after.json\">Open retained evidence" in body, body)
                    for (private in listOf("PRIVATE-", "code.c", "<script>private", "bounded failure")) assertFalse(private in body, body)
                }
                val after = recordedProjectBytes(project)
                assertEquals(before.keys, after.keys)
                before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
                val cli = presentRecordedRepairHistory(readProjectRecordedRepairHistory(project)).lines.joinToString("\n")
                assertTrue("repair iteration 1: rejected" in cli, cli)
                assertTrue(expectedRollback in cli, cli)

                project.resolve("reports/repair_history.json").writeText("")
                val emptyH = request(server, "GET", "/jobs/$id").body.decodeToString()
                assertTrue("Compile repair — rejected" in emptyH, emptyH)
                assertTrue("History projection: empty" in emptyH, emptyH)
                project.resolve("reports/repair-revisions/graph.json").writeText("")
                val invalidGraph = request(server, "GET", "/jobs/$id").body.decodeToString()
                assertTrue("Repair history is unavailable or corrupt." in invalidGraph, invalidGraph)
                assertFalse("Recorded restoration completed" in invalidGraph, invalidGraph)
                assertFalse(expectedRollback in invalidGraph, invalidGraph)
        }
    }

    @Test
    fun `interrupted detached candidate stays unavailable until startup recovery and HTTP restart`() {
        val parent = Path.of("build/test-tmp/recorded-history-http").toAbsolutePath().createDirectories()
        val dataDir = createTempDirectory(parent, "restart-")
        val initial = UploadServer("127.0.0.1", 0, dataDir, JobAnalyzer { _, _ -> error("read only") },
            JobReconstructor { _, _ -> error("read only") }, Executor(Runnable::run))
        var active: UploadServer? = initial
        try {
            initial.start()
            val id = uploadedJobId(initial)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            project.resolve("code.c").writeText("PRIVATE-original")
            val profile = recordedRepairProfile()
            var armed = false
            ModuleRevisionGraph.openForTesting(project, profile, faultInjector = ModuleRevisionFaultInjector { point ->
                if (armed && point == ModuleRevisionFaultPoint.AfterCandidateStatePersist)
                    throw RecordedRestoreFailure()
            }).use { graph ->
                val attempt = graph.beginAttempt(listOf("code.c"))
                armed = true
                assertFailsWith<RecordedRestoreFailure> {
                    graph.installCandidate(attempt, mapOf("code.c" to "PRIVATE-candidate".toByteArray()))
                }
            }
            val failed = request(initial, "GET", "/jobs/$id").body.decodeToString()
            assertTrue("Revision attempt — pending" in failed, failed)
            assertEquals("PRIVATE-original", readSourceWithoutAtime(project, "code.c").decodeToString())
            ModuleRevisionGraph.open(project, profile).close() // Authored recovery, never performed by the HTTP reader.
            assertEquals("PRIVATE-original", readSourceWithoutAtime(project, "code.c").decodeToString())
            initial.stop(0)
            active = null
            val restarted = UploadServer("127.0.0.1", 0, dataDir, JobAnalyzer { _, _ -> error("read only") },
                JobReconstructor { _, _ -> error("read only") }, Executor(Runnable::run))
            active = restarted
            restarted.start()
            val recovered = request(restarted, "GET", "/jobs/$id").body.decodeToString()
            assertTrue("Revision attempt — rejected" in recovered, recovered)
            assertTrue("Recorded restoration was not required; candidate source installation did not begin." in recovered, recovered)
            assertFalse("PRIVATE-" in recovered, recovered)
            val cli = presentRecordedRepairHistory(readProjectRecordedRepairHistory(project)).lines.joinToString("\n")
            assertTrue("repair iteration 1: rejected" in cli, cli)
        } finally { active?.stop(0) }
    }

    @Test
    fun `older canonical receipt is verified only on its selected page and corruption preserves rejection`() {
        withServer { server, dataDir ->
            val id = uploadedJobId(server)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            produceRecordedRepairHistory(project, receipt = true, padding = 100)
            val snapshot = requireNotNull(readProjectRecordedRepairHistory(project).snapshot)
            val first = snapshot.attempts.first()
            val query = "historyPage=2&historyGraph=${snapshot.graphSha256}"
            val receiptPath = "reports/source-tree/reports/repair-revisions/${first.identity.value}.acp-receipt.json"
            val before = recordedProjectBytes(project)
            val latest = request(server, "GET", "/jobs/$id").body.decodeToString()
            assertFalse("ACP receipt is complete; repair acceptance was not established." in latest, latest)
            assertFalse(receiptPath in latest, latest)
            val selected = request(server, "GET", "/jobs/$id?$query").body.decodeToString()
            assertTrue("ACP receipt is complete; repair acceptance was not established." in selected, selected)
            assertTrue(receiptPath in selected, selected)
            assertTrue("Compile repair — rejected" in selected, selected)
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
            val receipt = Files.list(project.resolve("reports/repair-revisions")).use { files ->
                files.filter { it.fileName.toString().endsWith(".acp-receipt.json") }.toList().single()
            }
            receipt.writeText("{\"PRIVATE-corrupt-receipt\":true}")
            val corrupt = request(server, "GET", "/jobs/$id?$query").body.decodeToString()
            assertTrue("ACP receipt is corrupt; release completeness is not established." in corrupt, corrupt)
            assertTrue("Compile repair — rejected" in corrupt, corrupt)
            assertFalse("Release-complete ACP receipt was verified" in corrupt || "PRIVATE-" in corrupt, corrupt)
        }
    }

    @Test
    fun `canonical authored receipt is checked separately and later corruption cannot become release acceptance`() {
        withServer { server, dataDir ->
            val id = uploadedJobId(server)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            produceRecordedRepairHistory(project, receipt = true)
            val valid = request(server, "GET", "/jobs/$id").body.decodeToString()
            assertTrue("Compile repair — rejected" in valid, valid)
            assertTrue("ACP receipt is complete; repair acceptance was not established." in valid, valid)
            assertFalse("Release-complete ACP receipt was verified" in valid, valid)
            val captured = assertNotNull(readProjectRecordedRepairHistory(project).snapshot)
            val focus = "historyGraph=${captured.graphSha256}&historyEvidence=${captured.attempts.single().identity.value}"
            val focused = request(server, "GET", "/jobs/$id?$focus").body.decodeToString()
            assertTrue("ACP receipt is complete; repair acceptance was not established." in focused, focused)
            val receipt = Files.list(project.resolve("reports/repair-revisions")).use { files ->
                files.filter { it.fileName.toString().endsWith(".acp-receipt.json") }.toList().single()
            }
            receipt.writeText("{\"PRIVATE-corrupt-receipt\":true}")
            val corrupt = request(server, "GET", "/jobs/$id").body.decodeToString()
            assertTrue("Compile repair — rejected" in corrupt, corrupt)
            assertTrue("ACP receipt is corrupt; release completeness is not established." in corrupt, corrupt)
            val focusedCorrupt = request(server, "GET", "/jobs/$id?$focus").body.decodeToString()
            assertTrue("ACP receipt is corrupt; release completeness is not established." in focusedCorrupt, focusedCorrupt)
            assertFalse("PRIVATE" in focusedCorrupt || "ACP receipt is complete;" in focusedCorrupt, focusedCorrupt)
            assertFalse("PRIVATE-" in corrupt, corrupt)
        }
    }

    @Test
    fun `job state page shows status metadata and repair iteration history`() {
        withServer { server, dataDir ->
            val upload = upload(server, "fixture.elf", elfFixture(), acceptJson = true)
            val job = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject
            val jobId = job["id"].toString().trim('"')
            val reportsDir = dataDir.resolve(jobId).resolve("reports").createDirectories()
            reportsDir.resolve("before.diff.json").writeText("not valid JSON")
            reportsDir.resolve("after.behavior.json").writeText("{\"schemaVersion\":1}")
            reportsDir.resolve("repair_history.json").writeText(
                """
                {
                  "schemaVersion": 3,
                  "runs": [],
                  "regressionInputs": [],
                  "iterations": [
                    {
                      "index": 1,
                      "failureKind": "behavior",
                      "summary": "PRIVATE repair summary",
                      "prompt": "PRIVATE prompt and source text",
                      "succeeded": true,
                      "disposition": "rejected",
                      "publicationMode": "test_only_non_release",
                      "agentInvocation": null,
                      "patches": [],
                      "before": {"kind":"behavior","summary":"PRIVATE before detail","artifactPath":"reports/before.diff.json"},
                      "after": {"kind":"valid","summary":"PRIVATE after detail","artifactPath":"reports/after.behavior.json"},
                      "retainedRegressionIds": ["PRIVATE case identity"]
                    }
                  ]
                }
                """.trimIndent(),
            )

            val page = request(server, "GET", "/jobs/$jobId")
            val body = page.body.decodeToString()

            assertEquals(200, page.status)
            assertTrue(body.contains("uploaded"))
            assertTrue(body.contains("fixture.elf"))
            assertTrue(body.contains("ELF64"))
            assertTrue(body.contains("x86-64"))
            assertTrue(body.contains("Repair History"))
            assertTrue(body.contains("Attempt 1"))
            assertTrue(body.contains("Behavior repair — rejected"))
            assertTrue(body.contains("Rollback: Unverified; this history does not record restoration completion or failure."))
            assertTrue(body.contains("Test-only evidence; release completeness is not established."))
            assertTrue(body.contains("<b>Before:</b> Behavior validation evidence · Retained evidence is corrupt."))
            assertTrue(body.contains("<b>After:</b> Behavior validation evidence · <a href=\"/jobs/$jobId/artifacts/reports/after.behavior.json\">Open retained evidence</a>"))
            assertTrue(body.contains("Retained regression cases:</b> 1"))
            listOf("PRIVATE repair summary", "PRIVATE prompt", "PRIVATE before detail", "PRIVATE after detail",
                "PRIVATE case identity", "hello_default", "one mismatch", "all cases match")
                .forEach { assertFalse(body.contains(it), body) }
        }
    }

    @Test
    fun `repair history distinguishes empty projections from missing and malformed structure`() {
        withServer { server, dataDir ->
            val upload = upload(server, "history-shape.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val history = dataDir.resolve(jobId).resolve("reports").createDirectories().resolve("repair_history.json")
            val empty = """{"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":[]}"""
            history.writeText(empty)
            val emptyBody = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(emptyBody.contains("No repair attempts are recorded."), emptyBody)
            assertFalse(emptyBody.contains("Repair history is unavailable or corrupt."), emptyBody)

            val corrupt = listOf(
                """{"schemaVersion":3,"runs":[],"regressionInputs":[]}""",
                """{"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":{}}""",
                """{"schemaVersion":3,"runs":"wrong-type","regressionInputs":[],"iterations":[]}""",
                """{"schemaVersion":3,"runs":[],"regressionInputs":null,"iterations":[]}""",
                """{"schemaVersion":3,"runs":[],"regressionInputs":[null],"iterations":[]}""",
                """{"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":[null]}""",
                """{"schemaVersion":3,"runs":[],"iterations":[]}""",
                """{"schemaVersion":3,"runs":[{}],"regressionInputs":[],"iterations":[]}""",
                """{"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":[{"index":"bad"}]}""",
            )
            corrupt.forEach { payload ->
                history.writeText(payload)
                val body = request(server, "GET", "/jobs/$jobId").body.decodeToString()
                assertTrue(body.contains("Repair history is unavailable or corrupt."), payload)
                assertFalse(body.contains("No repair attempts are recorded."), payload)
            }
        }
    }

    @Test
    fun `repair history presentation rejects a linked report and does not expose its target`() {
        withServer { server, dataDir ->
            val upload = upload(server, "history.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val reports = dataDir.resolve(jobId).resolve("reports").createDirectories()
            val outside = dataDir.resolve("foreign-repair-history.json")
            outside.writeText("""{"regressionInputs":[],"iterations":[{"index":1,"failureKind":"behavior","prompt":"","summary":"foreign repair marker","succeeded":true,"retainedRegressionIds":[],"before":null,"after":null,"patches":[]}]}""")
            val history = reports.resolve("repair_history.json")
            Files.createSymbolicLink(history, outside)

            val page = request(server, "GET", "/jobs/$jobId")
            val download = request(server, "GET", "/jobs/$jobId/artifacts/reports/repair_history.json")

            assertEquals(200, page.status)
            assertTrue(page.body.decodeToString().contains("Repair history is unavailable or corrupt"))
            assertTrue(!page.body.decodeToString().contains("foreign repair marker"))
            assertTrue(download.status != 200)
            assertTrue(!download.body.decodeToString().contains("foreign repair marker"))

            Files.delete(history)
            history.writeText("""{"regressionInputs":[],"iterations":[{"index":2,"failureKind":"behavior","prompt":"","summary":"accepted display marker","succeeded":false,"retainedRegressionIds":[],"before":null,"after":null,"patches":[]}]}""")
            val restored = request(server, "GET", "/jobs/$jobId")
            assertEquals(200, restored.status)
            assertTrue(restored.body.decodeToString().contains("Behavior repair — unverified"))
            assertFalse(restored.body.decodeToString().contains("accepted display marker"))
        }
    }

    @Test
    fun `genuine repair receipt is verified only for its complete server binding`() {
        withServer { server, dataDir ->
            val upload = upload(server, "receipt-valid.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val jobDir = dataDir.resolve(jobId)
            val reports = jobDir.resolve("reports").createDirectories()
            val revisions = reports.resolve("repair-revisions").createDirectories()
            val attemptId = "revision_00000001_aaaaaaaaaaaaaaaa"
            val receiptPath = "reports/repair-revisions/$attemptId.acp-receipt.json"
            val document = ModuleRevisionGraphTest().completeAcpReceiptDocument(
                jobDir, ModuleRevisionAttempt(attemptId), "src/modules/alpha.c",
                "original source".toByteArray(), "accepted source".toByteArray(),
            )
            assertTrue(document.releaseComplete)
            val receiptBytes = document.json.toByteArray()
            assertEquals(TRACE_REPAIR_ACP_RECEIPT_KIND,
                Json.parseToJsonElement(document.json).jsonObject["kind"].toString().trim('"'))
            revisions.resolve("$attemptId.acp-receipt.json").writeBytes(receiptBytes)

            fun iteration(index: Int, requestSha256: String, resultChangesSha256: String) = """
                {"index":$index,"failureKind":"behavior","prompt":"","summary":"","succeeded":true,
                "retainedRegressionIds":[],"before":null,"after":null,"patches":[],
                "disposition":"fully_accepted","publicationMode":"acp_release",
                "revisionId":"$attemptId","parentRevisionId":"baseline","runId":null,
                "agentInvocation":{"receiptPath":"$receiptPath","receiptSha256":"${document.sha256}",
                "receiptSchemaVersion":${document.schemaVersion},"requestSha256":"$requestSha256",
                "resultChangesSha256":"$resultChangesSha256","terminalOutcome":"${document.terminalOutcome}",
                "receiptReleaseComplete":true,"assessmentStatus":"accepted"}}
            """.trimIndent()
            val history = reports.resolve("repair_history.json")
            history.writeText("""
                {"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":[
                ${iteration(1, "${"d".repeat(64)}", "${"e".repeat(64)}")},
                ${iteration(2, document.requestSha256, document.resultChangesSha256)} ]}
            """.trimIndent())

            val page = request(server, "GET", "/jobs/$jobId")
            val body = page.body.decodeToString()
            assertEquals(200, page.status)
            assertTrue(body.contains("Release-complete ACP evidence; the retained receipt was verified."), body)
            assertTrue(body.contains("ACP receipt is corrupt; release completeness is not established."), body)
            assertEquals(1, Regex("Release-complete ACP evidence; the retained receipt was verified\\.")
                .findAll(body).count(), body)
            assertFalse(body.contains(document.json), body)
            assertFalse(body.contains("peer completion summary"), body)
        }
    }

    @Test
    fun `corrupt bound ACP receipt is labelled without overriding canonical acceptance or exposing bytes`() {
        withServer { server, dataDir ->
            val upload = upload(server, "receipt.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject["id"].toString().trim('"')
            val reports = dataDir.resolve(jobId).resolve("reports").createDirectories()
            val revisions = reports.resolve("repair-revisions").createDirectories()
            val attemptId = "revision_00000001_aaaaaaaaaaaaaaaa"
            val receiptPath = "reports/repair-revisions/$attemptId.acp-receipt.json"
            val receiptBytes = """{"schemaVersion":2,"kind":"repair","attemptId":"$attemptId","private":"PRIVATE receipt body"}""".toByteArray()
            revisions.resolve("$attemptId.acp-receipt.json").writeBytes(receiptBytes)
            val receiptDigest = MessageDigest.getInstance("SHA-256").digest(receiptBytes)
                .joinToString("") { "%02x".format(it) }
            reports.resolve("repair_history.json").writeText(
                """{"schemaVersion":3,"runs":[],"regressionInputs":[],"iterations":[{"index":1,"failureKind":"behavior","prompt":"","summary":"","succeeded":true,
                  "disposition":"fully_accepted","publicationMode":"acp_release","revisionId":"$attemptId",
                  "parentRevisionId":"baseline","runId":null,"retainedRegressionIds":[],"patches":[],
                  "before":{"kind":"behavior","summary":"","artifactPath":null},"after":null,
                  "agentInvocation":{"receiptPath":"$receiptPath","receiptSha256":"$receiptDigest",
                    "receiptSchemaVersion":2,"requestSha256":"${"b".repeat(64)}",
                    "resultChangesSha256":"${"c".repeat(64)}","terminalOutcome":"returned-completed",
                    "receiptReleaseComplete":true,"assessmentStatus":"accepted"}}]}"""
            )

            val page = request(server, "GET", "/jobs/$jobId")
            val body = page.body.decodeToString()
            assertEquals(200, page.status)
            assertTrue(body.contains("Behavior repair — accepted"), body)
            assertTrue(body.contains("ACP receipt is corrupt; release completeness is not established."), body)
            assertTrue(body.contains("Evidence artifact was not retained."), body)
            assertFalse(body.contains("PRIVATE receipt body"), body)
            assertFalse(body.contains("PRIVATE path"), body)
        }
    }

    @Test
    fun `upload rejects non-ELF content`() {
        withServer { server, _ ->
            val response = upload(server, "not-elf.bin", "not an elf".toByteArray(), acceptJson = false)

            assertEquals(400, response.status)
            assertTrue(response.body.decodeToString().contains("ELF"))
        }
    }

    @Test
    fun `GUI launches analysis renders evidence and downloads artifacts`() {
        val analyzer = JobAnalyzer { job, reportsDir ->
            assertEquals("analyzing", job.status)
            reportsDir.resolve("exploration.json").writeText(
                """
                {
                  "candidateCount": 2,
                  "coverageIncreased": true,
                  "baselineOutputSignatures": 1,
                  "expandedOutputSignatures": 2,
                  "newOutputSignatures": ["2:4152475f5345435245540a:"],
                  "angr": {"argvStates":2,"stdinStates":2,"argvSteps":10,"stdinSteps":12},
                  "confidence": {
                    "score": 0.625,
                    "inputCount": 2,
                    "sourceCount": 2,
                    "outputSignatureCount": 2,
                    "newOutputSignatureCount": 1,
                    "sandboxed": true,
                    "networkIsolated": true
                  },
                  "candidates": [
                    {"id":"seed_default","source":"SEED","args":[],"stdinHex":""},
                    {"id":"angr_secret","source":"ANGR","args":["secret"],"stdinHex":""}
                  ],
                  "observations": [
                    {"candidateId":"seed_default","signature":"0:44454641554c540a:","exitCode":0,"stdoutHex":"44454641554c540a","stderrHex":"","networkIsolated":true},
                    {"candidateId":"angr_secret","signature":"2:4152475f5345435245540a:","exitCode":2,"stdoutHex":"4152475f5345435245540a","stderrHex":"","networkIsolated":true}
                  ]
                }
                """.trimIndent(),
            )
        }
        withServer(analyzer) { server, _ ->
            val upload = upload(server, "branching.elf", elfFixture(), acceptJson = true)
            val job = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject
            val jobId = job["id"].toString().trim('"')

            val launch = request(server, "POST", "/jobs/$jobId/explore", followRedirects = false)
            val page = request(server, "GET", "/jobs/$jobId")
            val api = request(server, "GET", "/api/jobs/$jobId")
            val artifact = request(server, "GET", "/jobs/$jobId/artifacts/reports/exploration.json")

            assertEquals(303, launch.status)
            assertEquals("complete", Json.parseToJsonElement(api.body.decodeToString()).jsonObject["status"].toString().trim('"'))
            val html = page.body.decodeToString()
            assertTrue(html.contains("Exploration report"))
            assertTrue(html.contains("Exploration heuristic"))
            assertTrue(html.contains("0.625"))
            assertTrue(html.contains("Uncalibrated"))
            assertTrue(html.contains("angr_secret"))
            assertTrue(html.contains("ARG_SECRET↵"))
            assertTrue(html.contains("Artifacts"))
            assertEquals(200, artifact.status)
            assertTrue(artifact.body.decodeToString().contains("\"candidateCount\": 2"))
        }
    }

    @Test
    fun `GUI launches reconstruction browses escaped source and rejects an unverified archive`() {
        val reconstructor = JobReconstructor { job, reportsDir ->
            assertEquals("analyzing", job.status)
            val tree = reportsDir.resolve("source-tree")
            tree.resolve("src/modules").createDirectories()
            tree.resolve("reports").createDirectories()
            tree.resolve("src/modules/core.c").writeText("int core(void) { /* <script>alert(1)</script> */ return 0; }\n")
            tree.resolve("Makefile").writeText("all:\n\t@true\n")
            tree.resolve("reports/confidence.json").writeText("{\"projectScore\":0.75,\"modules\":[{\"id\":\"core\",\"score\":0.8}]}")
            writeManifest(tree, listOf("src/modules/core.c", "Makefile", "reports/confidence.json"))
            reportsDir.resolve("reconstruction_progress.json").writeText("{\"phase\":\"modules\",\"completed\":2,\"total\":4,\"module\":\"core\"}")
            reportsDir.resolve("source-tree.zip").writeText("archive")
        }
        withServer(reconstructor = reconstructor) { server, _ ->
            val upload = upload(server, "archive.elf", elfFixture(), acceptJson = true)
            val jobId = Json.parseToJsonElement(upload.body.decodeToString()).jsonObject["id"].toString().trim('"')

            val launch = request(server, "POST", "/jobs/$jobId/reconstruct", followRedirects = false)
            val page = request(server, "GET", "/jobs/$jobId")
            val source = request(server, "GET", "/jobs/$jobId/source/src/modules/core.c")
            val archive = request(server, "GET", "/jobs/$jobId/artifacts/reports/source-tree.zip")
            val traversal = request(server, "GET", "/jobs/$jobId/source/%2e%2e%2Foutside.c")

            assertEquals(303, launch.status)
            assertEquals("no-store", source.cacheControl)
            assertEquals("no-store", archive.cacheControl)
            assertTrue(page.body.decodeToString().contains("Archival source tree"))
            assertTrue(page.body.decodeToString().contains("src/modules/core.c"))
            assertTrue(page.body.decodeToString().contains("0.750 heuristic"))
            assertTrue(page.body.decodeToString().contains("2 / 4 modules"))
            assertTrue(!page.body.decodeToString().contains("Download verified source archive"))
            assertEquals(200, source.status)
            assertTrue(source.body.decodeToString().contains("&lt;script&gt;"))
            assertTrue(!source.body.decodeToString().contains("<script>alert"))
            assertTrue(source.body.decodeToString().contains("fn_1000"))
            assertTrue(source.body.decodeToString().contains("0.800 · uncalibrated"))
            assertEquals(400, archive.status)
            assertEquals(400, traversal.status)
        }
    }

    @Test
    fun `source view reads confidence from the admitted profile declaration`() {
        val base = GeneratedCMakeReconstructionProfile.descriptor
        val profile = ReconstructionProfile(
            schemaVersion = base.schemaVersion,
            id = "web-confidence-relocated-v1",
            layout = ProjectLayoutProfile(base.layout.schemaVersion, base.layout.declarations.map { declaration ->
                val path = when (declaration.id) {
                    "confidence-evidence" -> "reports/assessment/confidence.json"
                    "module-implementation" -> "src/modules/{module}.c.impl"
                    else -> null
                }
                if (path == null) declaration else ProjectFileDeclaration(
                    declaration.id, path, declaration.roles, declaration.contentKind,
                )
            }),
            budgets = base.budgets,
            adapterConfiguration = base.adapterConfiguration,
        )
        val reconstructor = JobReconstructor { _, reportsDir ->
            val tree = reportsDir.resolve("source-tree")
            tree.resolve("src/modules").createDirectories()
            tree.resolve("reports/assessment").createDirectories()
            tree.resolve("src/modules/core.c.impl").writeText("int core(void) { return 0; }\n")
            tree.resolve("Makefile").writeText("all:\n\t@true\n")
            tree.resolve("reports/assessment/confidence.json").writeText(
                "{\"projectScore\":0.75,\"modules\":[{\"id\":\"core\",\"score\":0.8}]}",
            )
            writeManifest(tree, listOf("src/modules/core.c.impl", "Makefile", "reports/assessment/confidence.json"), profile)
        }
        withServer(reconstructor = reconstructor, profiles = listOf(profile)) { server, _ ->
            val jobId = uploadedJobId(server)
            assertEquals(303, request(server, "POST", "/jobs/$jobId/reconstruct", followRedirects = false).status)
            val page = request(server, "GET", "/jobs/$jobId")
            val source = request(server, "GET", "/jobs/$jobId/source/src/modules/core.c.impl")
            assertEquals(200, page.status)
            assertTrue(page.body.decodeToString().contains("0.750 heuristic"))
            assertEquals(200, source.status)
            assertTrue(source.body.decodeToString().contains("0.800 · uncalibrated"))
        }
    }

    @Test
    fun `artifact and source routes reject final file and parent directory indirection`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val reports = dataDir.resolve("$jobId/reports").createDirectories()
            val external = dataDir.resolve("outside").createDirectories()
            external.resolve("secret.c").writeText("outside-boundary-marker")
            Files.createSymbolicLink(reports.resolve("source-tree.zip"), external.resolve("secret.c"))
            Files.createSymbolicLink(reports.resolve("source-tree"), external)
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId/artifacts/reports/source-tree.zip"))
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId/source/secret.c"))
            Files.delete(reports.resolve("source-tree"))
            val tree = reports.resolve("source-tree").createDirectories()
            Files.createSymbolicLink(tree.resolve("secret.c"), external.resolve("secret.c"))
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId/source/secret.c"))
        }
    }

    @Test
    fun `routes reject a substituted job directory instead of following its reports`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val original = dataDir.resolve(jobId)
            original.resolve("reports/source-tree").createDirectories()
            original.resolve("reports/source-tree/source.c").writeText("outside-boundary-marker")
            val moved = dataDir.resolve("moved-job")
            Files.move(original, moved)
            Files.createSymbolicLink(original, moved)
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId/source/source.c"))
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId/artifacts/reports/source-tree/source.c"))
            assertRejectedWithoutMarker(request(server, "GET", "/jobs/$jobId"))
        }
    }

    @Test
    fun `source and archive response reads reject oversized sparse files`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val reports = dataDir.resolve("$jobId/reports").createDirectories()
            val tree = reports.resolve("source-tree").createDirectories()
            val source = tree.resolve("src/modules").createDirectories().resolve("large.c")
            val archive = reports.resolve("source-tree.zip")
            sparseFile(source, 4L * 1024 * 1024 + 1)
            sparseFile(archive, 64L * 1024 * 1024 + 1)
            writeManifest(tree, listOf("src/modules/large.c"))
            assertEquals(400, request(server, "GET", "/jobs/$jobId/source/src/modules/large.c").status)
            assertEquals(400, request(server, "GET", "/jobs/$jobId/artifacts/reports/source-tree.zip").status)
        }
    }

    @Test
    fun `ordinary report GET and HEAD require a session and enforce the complete download ceiling`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val record = dataDir.resolve("$jobId/job.json")
            val before = record.readBytes()
            val reports = dataDir.resolve("$jobId/reports").createDirectories()
            val report = reports.resolve("ordinary.json")
            val payload = "{\"observation\":\"bounded report\"}".toByteArray()
            report.writeBytes(payload)
            val path = "/jobs/$jobId/artifacts/reports/ordinary.json"
            val get = request(server, "GET", path)
            assertEquals(200, get.status)
            assertContentEquals(payload, get.body)
            val head = request(server, "HEAD", path)
            assertEquals(200, head.status)
            assertTrue(head.body.isEmpty())
            assertEquals(payload.size.toString(), head.contentLength)
            assertEquals(get.contentLength, head.contentLength)
            assertEquals(get.contentDisposition, head.contentDisposition)
            for (method in listOf("GET", "HEAD")) {
                val unauthenticated = directClient.send(java.net.http.HttpRequest.newBuilder(
                    URI("http://127.0.0.1:${server.serverPort}$path"))
                    .timeout(java.time.Duration.ofSeconds(5))
                    .method(method, java.net.http.HttpRequest.BodyPublishers.noBody()).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofByteArray())
                assertEquals(401, unauthenticated.statusCode(), method)
                assertTrue(!unauthenticated.body().decodeToString().contains("bounded report"))
            }
            Files.delete(report)
            sparseFile(report, 64L * 1024 * 1024 + 1)
            for (method in listOf("GET", "HEAD")) {
                val refused = request(server, method, path)
                assertEquals(400, refused.status, method)
                assertTrue(!refused.body.decodeToString().contains(dataDir.toString()))
            }
            Files.delete(report)
            report.writeBytes(payload)
            assertContentEquals(payload, request(server, "GET", path).body)
            assertContentEquals(before, record.readBytes())
        }
    }

    @Test
    fun `ordinary report GET and HEAD reject file parent and nonregular indirection without outside bytes`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val reports = dataDir.resolve("$jobId/reports").createDirectories()
            val report = reports.resolve("ordinary.json")
            val outside = dataDir.resolve("outside-report").createDirectories()
            outside.resolve("ordinary.json").writeText("outside-boundary-marker")
            val path = "/jobs/$jobId/artifacts/reports/ordinary.json"
            fun refuse() {
                for (method in listOf("GET", "HEAD")) {
                    val response = request(server, method, path)
                    assertRejectedWithoutMarker(response)
                    assertTrue(!response.body.decodeToString().contains(dataDir.toString()))
                }
            }
            Files.createSymbolicLink(report, outside.resolve("ordinary.json"))
            refuse()
            Files.delete(report)
            val retained = reports.resolveSibling("retained-reports")
            Files.move(reports, retained)
            Files.createSymbolicLink(reports, outside)
            refuse()
            Files.delete(reports)
            Files.move(retained, reports)
            report.createDirectories()
            refuse()
            Files.delete(report)
            // A contained path must still pass the strict JSON report projection.
            report.writeText("ordinary inside report")
            for (method in listOf("GET", "HEAD")) {
                val malformed = request(server, method, path)
                assertEquals(409, malformed.status, method)
                assertTrue(!malformed.body.decodeToString().contains("ordinary inside report"))
            }
            val payload = "{\"message\":\"ordinary inside report\"}".toByteArray()
            report.writeBytes(payload)
            val contained = request(server, "GET", path)
            assertEquals(200, contained.status)
            assertContentEquals(payload, contained.body)
            val head = request(server, "HEAD", path)
            assertEquals(200, head.status)
            assertEquals(payload.size.toString(), head.contentLength)
            assertTrue(head.body.isEmpty())
            assertEquals("outside-boundary-marker", outside.resolve("ordinary.json").readBytes().decodeToString())
        }
    }

    @Test
    fun `source rendering never reads linked or oversized provenance metadata`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val tree = dataDir.resolve("$jobId/reports/source-tree").createDirectories()
            tree.resolve("source.c").writeText("int source(void) { return 0; }\n")
            val external = dataDir.resolve("outside.json")
            external.writeText("""{"files":[{"path":"source.c","generator":"outside-boundary-marker","entityIds":[]}]}""")
            Files.createSymbolicLink(tree.resolve("source_tree_manifest.json"), external)
            val linked = request(server, "GET", "/jobs/$jobId/source/source.c")
            assertRejectedWithoutMarker(linked)
            Files.delete(tree.resolve("source_tree_manifest.json"))
            sparseFile(tree.resolve("source_tree_manifest.json"), 1024L * 1024 + 1)
            assertEquals(400, request(server, "GET", "/jobs/$jobId/source/source.c").status)
        }
    }

    @Test
    fun `source responses reject malformed UTF8 without replacement decoding`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val tree = dataDir.resolve("$jobId/reports/source-tree").createDirectories()
            tree.resolve("src/modules").createDirectories().resolve("invalid.c").writeBytes(byteArrayOf(0xc3.toByte(), 0x28))
            writeManifest(tree, listOf("src/modules/invalid.c"))
            assertEquals(400, request(server, "GET", "/jobs/$jobId/source/src/modules/invalid.c").status)
        }
    }

    @Test
    fun `artifact routes reject noncanonical paths and nonregular targets`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            dataDir.resolve("$jobId/reports/directory.json").createDirectories()
            for (relative in listOf("reports/directory.json", "reports/%2e%2e%2fjob.json", "reports%5cfile.json", "reports/file%0a.json")) {
                val response = request(server, "GET", "/jobs/$jobId/artifacts/$relative")
                assertTrue(response.status in 400..499, "unsafe artifact path returned ${response.status}: $relative")
            }
        }
    }

    @Test
    fun `source roles and text kinds come from an admitted alternate profile not suffixes`() {
        val profile = ReconstructionProfile(
            schemaVersion = ReconstructionProfile.CURRENT_SCHEMA_VERSION,
            id = "web-alternate-text-v1",
            layout = ProjectLayoutProfile(ProjectLayoutProfile.CURRENT_SCHEMA_VERSION, listOf(
                ProjectFileDeclaration("text", "units/core.rs", setOf(ProjectFileRole.VIEWABLE, ProjectFileRole.EVIDENCE), ProjectContentKind.UTF8_TEXT),
                ProjectFileDeclaration("hidden", "private/hidden.c", setOf(ProjectFileRole.EVIDENCE), ProjectContentKind.UTF8_TEXT),
                ProjectFileDeclaration("binary", "units/binary.c", setOf(ProjectFileRole.VIEWABLE), ProjectContentKind.BINARY),
            )),
            budgets = GeneratedCMakeReconstructionProfile.descriptor.budgets,
        )
        withServer(profiles = listOf(profile)) { server, dataDir ->
            val jobId = uploadedJobId(server)
            val tree = dataDir.resolve("$jobId/reports/source-tree").createDirectories()
            tree.resolve("units").createDirectories()
            tree.resolve("private").createDirectories()
            tree.resolve("units/core.rs").writeText("pub fn core() -> u32 { 7 }\n")
            tree.resolve("private/hidden.c").writeText("not admitted for source viewing")
            tree.resolve("units/binary.c").writeBytes(byteArrayOf(0, 1, 2))
            tree.resolve("unlisted.c").writeText("not declared")
            writeManifest(tree, listOf("units/core.rs", "private/hidden.c", "units/binary.c"), profile)
            val text = request(server, "GET", "/jobs/$jobId/source/units/core.rs")
            assertEquals(200, text.status)
            assertTrue(text.body.decodeToString().contains("pub fn core()"))
            for (relative in listOf("private/hidden.c", "units/binary.c", "unlisted.c")) {
                assertEquals(400, request(server, "GET", "/jobs/$jobId/source/$relative").status)
            }
            val page = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(page.contains("/source/units/core.rs"))
            assertTrue(!page.contains("/source/private/hidden.c"))
            assertTrue(!page.contains("/source/units/binary.c"))
            tree.resolve("source_tree_manifest.json").writeText(
                Files.readString(tree.resolve("source_tree_manifest.json")).replace(profile.sha256, "0".repeat(64)),
            )
            assertEquals(400, request(server, "GET", "/jobs/$jobId/source/units/core.rs").status)
        }
    }

    @Test
    fun `changed source input and same-byte source indirection cannot reuse manifest evidence`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val tree = dataDir.resolve("$jobId/reports/source-tree").createDirectories()
            val source = tree.resolve("src/modules").createDirectories().resolve("core.c")
            val original = "int core(void) { return 7; }\n"
            source.writeText(original)
            writeManifest(tree, listOf("src/modules/core.c"))
            val route = "/jobs/$jobId/source/src/modules/core.c"
            assertEquals(200, request(server, "GET", route).status)
            source.writeText(original.replace("7", "8"))
            assertEquals(400, request(server, "GET", route).status)
            assertTrue(request(server, "GET", "/jobs/$jobId").body.decodeToString().contains("Source-tree evidence is unavailable"))
            source.writeText(original)
            val outside = dataDir.resolve("same-byte-copy.c")
            outside.writeText(original)
            Files.delete(source)
            Files.createSymbolicLink(source, outside)
            assertTrue(request(server, "GET", route).status in 400..499)
            Files.delete(source)
            source.writeText(original)
            dataDir.resolve("$jobId/input.elf").writeBytes(elfFixture() + byteArrayOf(1))
            assertEquals(400, request(server, "GET", route).status)
        }
    }

    @Test
    fun `default web profiles display declared sources and verified archive bytes`() {
        for (profile in listOf(GeneratedCMakeReconstructionProfile.descriptor, GeneratedCNinjaReconstructionProfile.descriptor)) {
            withServer { server, dataDir ->
                val jobId = uploadedJobId(server)
                val reports = dataDir.resolve("$jobId/reports").createDirectories()
                val tree = reports.resolve("source-tree")
                SourceTreeGenerator.generate(RecoveredProgramModel(
                    inputSha256 = digest(elfFixture()),
                    functions = listOf(RecoveredFunction("fn_1000", "core", 0x1000uL, "int core(void)")),
                ), tree, profile = profile)
                assertEquals(0, ReconstructionAdapters.resolve(profile).build(tree, profile).returnCode)
                val archive = ArchivalPackager.create(tree, reports.resolve("source-tree.zip"), profile = profile)
                val buildDefinition = profile.layout.declaration("build-definition").materialize()
                val source = request(server, "GET", "/jobs/$jobId/source/$buildDefinition")
                assertEquals(200, source.status)
                assertTrue(source.body.decodeToString().contains(buildDefinition))
                assertTrue(source.body.decodeToString().contains("Current build identity verified"))
                val pinned = "/jobs/$jobId/artifacts/reports/source-tree.zip?sha256=${archive.archiveSha256}"
                val page = request(server, "GET", "/jobs/$jobId").body.decodeToString()
                assertTrue(page.contains("Download verified source archive"))
                assertTrue(page.contains(pinned))
                val downloaded = request(server, "GET", pinned)
                assertEquals(200, downloaded.status)
                assertContentEquals(archive.archivePath.readBytes(), downloaded.body)
                assertEquals(archive.archiveSha256, digest(downloaded.body))
                assertEquals("\"${archive.archiveSha256}\"", downloaded.etag)
                val incomplete = downloaded.body.copyOf(downloaded.body.size - 1)
                archive.archivePath.writeBytes(incomplete)
                val current = "/jobs/$jobId/artifacts/reports/source-tree.zip?sha256=${digest(incomplete)}"
                assertEquals(400, request(server, "GET", current).status)
            }
        }
    }

    @Test
    fun `verified archive links pin bytes and reject stale source build and archive identities`() {
        withServer { server, dataDir ->
            val jobId = uploadedJobId(server)
            val reports = dataDir.resolve("$jobId/reports").createDirectories()
            val tree = reports.resolve("source-tree")
            val manifest = SourceTreeGenerator.generate(RecoveredProgramModel(
                inputSha256 = digest(elfFixture()),
                functions = listOf(RecoveredFunction("fn_1000", "core", 0x1000uL, "int core(void)")),
            ), tree)
            assertEquals(0, MakeProjectBuilder.build(tree).returnCode)
            val archivePath = reports.resolve("source-tree.zip")
            val first = ArchivalPackager.create(tree, archivePath)
            val firstBytes = archivePath.readBytes()
            val download = "/jobs/$jobId/artifacts/reports/source-tree.zip"
            val pinned = "$download?sha256=${first.archiveSha256}"
            val page = request(server, "GET", "/jobs/$jobId").body.decodeToString()
            assertTrue(page.contains("Download verified source archive"))
            assertTrue(page.contains(pinned))
            val initial = request(server, "GET", pinned)
            assertEquals(200, initial.status)
            assertEquals("no-store", initial.cacheControl)
            assertContentEquals(firstBytes, initial.body)
            assertEquals(first.archiveSha256, digest(initial.body))
            assertEquals("\"${first.archiveSha256}\"", initial.etag)
            val implementation = manifest.files.first { ProjectFileRole.MODULE_IMPLEMENTATION in it.roles }
            val sourceRoute = "/jobs/$jobId/source/${implementation.path}"
            assertTrue(request(server, "GET", sourceRoute).body.decodeToString().contains("Current build identity verified"))

            var deep = tree.resolve("unarchived-depth")
            repeat(31) { deep = Files.createDirectory(deep).resolve("nested") }
            assertEquals(400, request(server, "GET", pinned).status)
            Files.walk(tree.resolve("unarchived-depth")).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach(Files::delete)
            }

            val extra = tree.resolve("src/extra.c")
            extra.writeText("int extra(void) { return 1; }\n")
            assertEquals(400, request(server, "GET", pinned).status)
            assertTrue(!request(server, "GET", "/jobs/$jobId").body.decodeToString().contains("Download verified source archive"))
            Files.delete(extra)

            val executable = tree.resolve("build/reconstructed")
            val executableBytes = executable.readBytes()
            executable.writeBytes(executableBytes + byteArrayOf(1))
            assertEquals(400, request(server, "GET", pinned).status)
            assertTrue(request(server, "GET", sourceRoute).body.decodeToString().contains("Current build verification is unavailable"))
            executable.writeBytes(executableBytes)
            assertEquals(200, request(server, "GET", pinned).status)
            val movedExecutable = reports.resolve("saved-executable")
            Files.move(executable, movedExecutable)
            Files.createSymbolicLink(executable, movedExecutable)
            assertTrue(request(server, "GET", pinned).status in 400..499)
            Files.delete(executable)
            Files.move(movedExecutable, executable)

            val contract = tree.resolve("reports/build_contract.json")
            val contractBytes = contract.readBytes()
            contract.writeBytes(contractBytes + "\n".toByteArray())
            assertEquals(400, request(server, "GET", pinned).status)
            contract.writeBytes(contractBytes)

            tree.resolve("notes.txt").writeText("additional archived context\n")
            val second = ArchivalPackager.create(tree, archivePath)
            assertNotEquals(first.archiveSha256, second.archiveSha256)
            assertEquals(400, request(server, "GET", pinned).status)
            val updated = request(server, "GET", "$download?sha256=${second.archiveSha256}")
            assertEquals(200, updated.status)
            assertEquals(second.archiveSha256, digest(updated.body))

            val marker = "Reconstructed archival source tree".toByteArray()
            val markerOffset = updated.body.indices.first { offset ->
                offset + marker.size <= updated.body.size && marker.indices.all { updated.body[offset + it] == marker[it] }
            }
            val corrupted = updated.body.clone()
            corrupted[markerOffset] = 'X'.code.toByte()
            archivePath.writeBytes(corrupted)
            val invalid = request(server, "GET", download)
            assertEquals(400, invalid.status)
            assertTrue(invalid.body.decodeToString().contains("The request was invalid or the requested source or artifact is unavailable."))
            archivePath.writeBytes(updated.body)

            val copy = reports.resolve("copy.zip")
            Files.move(archivePath, copy)
            Files.createSymbolicLink(archivePath, copy)
            assertTrue(request(server, "GET", download).status in 400..499)
            Files.delete(archivePath)
            archivePath.writeText("not an archive")
            assertEquals(400, request(server, "GET", download).status)
            assertEquals(400, request(server, "GET", "$download?sha256=invalid").status)
            assertEquals(400, request(server, "GET", "$pinned&sha256=${first.archiveSha256}").status)
        }
    }

    private fun uploadedJobId(server: UploadServer): String {
        val response = upload(server, "boundary.elf", elfFixture(), acceptJson = true)
        assertEquals(201, response.status, "Unexpected upload response: ${response.body.decodeToString()}")
        val document = Json.parseToJsonElement(response.body.decodeToString()).jsonObject
        assertTrue("id" in document, "Legacy upload response omitted id: $document")
        return document.getValue("id").toString().trim('"')
    }

    private fun UploadServer.internalStore(): decompengine.jobs.JobStore =
        UploadServer::class.java.getDeclaredField("store").apply { isAccessible = true }
            .get(this) as decompengine.jobs.JobStore

    private fun UploadServer.lifecycleMonitor(): Any =
        UploadServer::class.java.getDeclaredField("lifecycleLock").apply { isAccessible = true }.get(this)

    private fun UploadServer.jobServiceStopping(): Boolean =
        (UploadServer::class.java.getDeclaredField("jobs").apply { isAccessible = true }.get(this) as WebJobService)
            .let { service -> WebJobService::class.java.getDeclaredField("stopping").apply { isAccessible = true }.getBoolean(service) }

    private fun awaitBlocked(thread: Thread?): Boolean {
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
        while (System.nanoTime() < deadline) {
            if (thread?.state == Thread.State.BLOCKED) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun awaitJobStoreFrame(methodName: String): Boolean {
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
        while (System.nanoTime() < deadline) {
            if (Thread.getAllStackTraces().values.any { frames ->
                    frames.any { it.className == "decompengine.jobs.JobStore" && it.methodName == methodName }
                }) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun awaitBlockedIn(className: String, methodName: String): Boolean {
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
        while (System.nanoTime() < deadline) {
            if (Thread.getAllStackTraces().any { (thread, frames) ->
                    thread.state == Thread.State.BLOCKED &&
                        frames.any { it.className == className && it.methodName == methodName }
                }) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun writeManifest(
        tree: Path,
        paths: List<String>,
        profile: ReconstructionProfile = GeneratedCMakeReconstructionProfile.descriptor,
    ) {
        val manifest = SourceTreeManifest(
            profileId = profile.id,
            profileSha256 = profile.sha256,
            inputSha256 = digest(elfFixture()),
            files = paths.map { relative ->
                val declaration = profile.layout.declarationForPath(relative)
                GeneratedFileEvidence(
                    path = relative,
                    sha256 = digest(tree.resolve(relative).readBytes()),
                    generator = "llm",
                    entityIds = listOf("fn_1000"),
                    acceptedImplementation = if (ProjectFileRole.MODULE_IMPLEMENTATION in declaration.roles) true else null,
                    roles = declaration.roles,
                    contentKind = declaration.contentKind,
                )
            },
            unresolvedEntityIds = emptyList(),
        )
        tree.resolve("source_tree_manifest.json").writeText(manifest.toJson())
    }

    private fun digest(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun assertRejectedWithoutMarker(response: Response) {
        assertTrue(response.status in 400..499, "unsafe path returned ${response.status}")
        assertTrue(!response.body.decodeToString().contains("outside-boundary-marker"))
    }

    private fun sparseFile(path: Path, size: Long) {
        FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
            channel.position(size - 1)
            channel.write(ByteBuffer.wrap(byteArrayOf(0)))
        }
    }

    @Test
    fun `selected canonical receipt and ordinary links survive a full unselected receipt directory without extra workflows`() {
        var executions = 0
        withServer(JobAnalyzer { _, _ -> executions++; error("No analyzer expected") },
            JobReconstructor { _, _ -> executions++; error("No reconstruction expected") }) { server, dataDir ->
            val id = uploadedJobId(server)
            val reports = dataDir.resolve("$id/reports")
            val project = reports.resolve("source-tree").createDirectories()
            produceRecordedRepairHistory(project, receipt = true)
            reports.resolve("ordinary-summary.json").writeText("{}")
            val revisions = project.resolve("reports/repair-revisions")
            val receipt = Files.list(revisions).use { files ->
                files.filter { it.fileName.toString().endsWith(".acp-receipt.json") }.toList().single()
            }
            // Explicit unselected namespace entries, not9,999real agent invocations or receipt proofs.
            repeat(9_999) { index ->
                val ordinal = 90_000_000 + index
                Files.createFile(revisions.resolve("revision_${ordinal}_0123456789abcdef.acp-receipt.json"))
                Files.createFile(project.resolve("reports/iteration_$ordinal.validation.json"))
                Files.createFile(project.resolve("reports/iteration_$ordinal.diff.json"))
            }
            val recorded = readProjectRecordedRepairHistory(project)
            assertNotNull(recorded.snapshot)
            val context = WebReportContext(reports)
            val target = "reports/source-tree/reports/repair-revisions/${receipt.fileName}"
            val listed = listLegacyArtifactSummaries(context, recorded)
            assertTrue(listed.any { it.relativePath == target && it.displayName == "Repair evidence" })
            assertTrue(listed.any { it.relativePath == "reports/ordinary-summary.json" })
            assertEquals(1, listed.count { "/repair-revisions/" in it.relativePath })
            val before = recordedProjectBytes(project)
            repeat(2) {
                val response = request(server, "GET", "/jobs/$id")
                val body = response.body.decodeToString()
                assertEquals(200, response.status)
                assertTrue("ACP receipt is complete; repair acceptance was not established." in body, body)
                assertTrue("/jobs/$id/artifacts/reports/ordinary-summary.json" in body, body)
                assertTrue("/jobs/$id/artifacts/reports/source-tree/reports/after.json\">Open retained evidence" in body, body)
                assertFalse("Artifact listing is unavailable" in body || "PRIVATE-" in body || "revision_90000000" in body, body)
            }
            assertEquals(0, executions)
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }

            val displacedReceipt = project.resolve("PRIVATE-displaced-receipt.json")
            Files.move(receipt, displacedReceipt)
            Files.createSymbolicLink(receipt, displacedReceipt)
            assertFalse(listLegacyArtifactSummaries(context, recorded).any { it.relativePath == target })
            Files.delete(receipt)
            Files.move(displacedReceipt, receipt)
            val displacedDirectory = project.resolve("PRIVATE-displaced-revisions")
            Files.move(revisions, displacedDirectory)
            Files.createSymbolicLink(revisions, displacedDirectory)
            val linkedDirectory = listLegacyArtifactSummaries(context, recorded)
            assertFalse(linkedDirectory.any { "/repair-revisions/" in it.relativePath })
            assertTrue(linkedDirectory.any { it.relativePath == "reports/ordinary-summary.json" })
            assertEquals(0, executions)
        }
    }

    @Test
    fun `every iteration can inspect retained evidence after the full page read allowance is consumed`() {
        var executions = 0
        withServer(JobAnalyzer { _, _ -> executions++; error("No analyzer expected") },
            JobReconstructor { _, _ -> executions++; error("No reconstruction expected") }) { server, dataDir ->
            val id = uploadedJobId(server)
            val project = dataDir.resolve("$id/reports/source-tree").createDirectories()
            project.resolve("code.c").writeText("PRIVATE-original")
            val reports = project.resolve("reports").createDirectories()
            var lastAttempt = ""
            ModuleRevisionGraph.open(project, recordedRepairProfile()).use { graph ->
                graph.enableRunContract()
                val corpus = graph.retainedRegressionCorpus()
                // Host graph writes:70iterations/140small reports, not70agent or validator invocations.
                for (index in 1..70) {
                    reports.resolve("before-$index.validation.json").writeText("{}")
                    reports.resolve("after-$index.validation.json").writeText("{}")
                    val metadata = RevisionRepairMetadata(index, "compile", "PRIVATE-prompt", "PRIVATE-summary",
                        corpus.inputs.map { it.id }, RepairEvidence("compile", "PRIVATE-before",
                            "reports/before-$index.validation.json"), corpus.sha256,
                        publicationMode = RepairPublicationMode.TEST_ONLY_NON_RELEASE)
                    val attempt = graph.beginAttempt(listOf("code.c"), metadata)
                    graph.installCandidate(attempt, mapOf("code.c" to "PRIVATE-candidate-$index".toByteArray()))
                    graph.reject(attempt, RepairEvidence("valid", "PRIVATE-after", "reports/after-$index.validation.json"))
                    lastAttempt = attempt.id
                }
            }
            val snapshot = assertNotNull(readProjectRecordedRepairHistory(project).snapshot)
            val before = recordedProjectBytes(project)
            val beforeLink = "/jobs/$id/artifacts/reports/source-tree/reports/before-70.validation.json\">Open retained evidence"
            val afterLink = "/jobs/$id/artifacts/reports/source-tree/reports/after-70.validation.json\">Open retained evidence"
            val overview = request(server, "GET", "/jobs/$id").body.decodeToString()
            assertFalse(afterLink in overview, overview) //140unique files exceed the unchanged128call allowance.
            assertTrue("Inspect evidence for this iteration" in overview, overview)
            val query = "historyGraph=${snapshot.graphSha256}&historyEvidence=$lastAttempt"
            val selected = request(server, "GET", "/jobs/$id?$query")
            val body = selected.body.decodeToString()
            assertEquals(200, selected.status)
            assertTrue(beforeLink in body && afterLink in body, body)
            assertEquals(70, Regex("class=\"history-item\"").findAll(body).count())
            assertTrue("Inspecting this iteration's evidence." in body && "Show page evidence" in body, body)
            assertTrue("Test-only evidence; release completeness is not established." in body, body)
            assertFalse("PRIVATE" in body || "code.c" in body, body)
            assertEquals(400, request(server, "GET", "/jobs/$id?historyEvidence=$lastAttempt").status)
            assertEquals(400, request(server, "GET", "/jobs/$id?$query&historyEvidence=$lastAttempt").status)
            assertEquals(400, request(server, "GET", "/jobs/$id?historyGraph=${snapshot.graphSha256}&historyEvidence=foreign").status)
            assertEquals(409, request(server, "GET", "/jobs/$id?historyGraph=${"0".repeat(64)}&historyEvidence=$lastAttempt").status)
            val after = recordedProjectBytes(project)
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertContentEquals(bytes, after.getValue(name), name) }
            assertEquals(0, executions)
        }
    }

    private class RecordedRestoreFailure : IllegalStateException("authored interruption after candidate persistence")

    private fun recordedRepairProfile() = DeclarativeRepairIndexProfile("PRIVATE-profile", RepairIndexLayout(
        listOf("code.c"), listOf("code.c"), modules = listOf(RepairModuleEvidence("PRIVATE-module", listOf("code.c")))))

    /** Producer and authored receipt data only; no agent process or runtime is qualified here. */
    private fun produceRecordedRepairHistory(project: Path, receipt: Boolean = false,
        padding: Int = 0) {
        require(padding in 0..100)
        val original = "PRIVATE-original-source".toByteArray()
        val candidate = "PRIVATE-candidate-source".toByteArray()
        Files.write(project.resolve("code.c"), original)
        val reports = project.resolve("reports").createDirectories()
        reports.resolve("before.json").writeText("not JSON")
        reports.resolve("after.json").writeText("{\"retained\":true}")
        ModuleRevisionGraph.open(project, recordedRepairProfile()).use { graph ->
            graph.enableRunContract()
            graph.retainRegressionInputs(listOf(ProcessInput("PRIVATE-case", listOf("PRIVATE-argv"), "PRIVATE-stdin".toByteArray())))
            if (receipt) {
                graph.beginRun(2, 60_000)
                graph.bindOriginalBinary(sha256("reference".toByteArray()))
                graph.bindExpectedObservations(sha256("expected".toByteArray()))
            }
            val corpus = graph.retainedRegressionCorpus()
            val metadata = RevisionRepairMetadata(1, "compile", if (receipt) "bounded failure" else "<script>private PRIVATE-prompt</script>",
                "PRIVATE-summary", corpus.inputs.map { it.id }, RepairEvidence("compile", "PRIVATE-before", "reports/before.json"),
                corpus.sha256, publicationMode = if (receipt) RepairPublicationMode.ACP_RELEASE else RepairPublicationMode.TEST_ONLY_NON_RELEASE)
            val attempt = graph.beginAttempt(listOf("code.c"), metadata)
            graph.installCandidate(attempt, mapOf("code.c" to candidate))
            assertContentEquals(original, readSourceWithoutAtime(project, "code.c"))
            if (receipt) graph.persistAndBindAgentInvocation(attempt,
                ModuleRevisionGraphTest().completeAcpReceiptDocument(project, attempt, "code.c", original, candidate))
            val rejected = graph.reject(attempt, RepairEvidence("valid", "PRIVATE-after", "reports/after.json"))
            val rollback = assertNotNull(rejected.rollbackRecord)
            assertEquals(RepairRollbackState.NOT_REQUIRED_VERIFIED, rollback.state)
            assertEquals(false, rollback.candidateSourceInstallStarted)
            assertEquals(rollback.expectedSourceRevisionSha256, rollback.observedSourceRevisionSha256)
            assertContentEquals(original, readSourceWithoutAtime(project, "code.c"))
        }
        if (padding > 0) ModuleRevisionGraph.open(project, recordedRepairProfile()).use { graph ->
            if (graph.snapshot.runs.lastOrNull()?.terminal == false)
                graph.finishRun(RepairRunStatus.REJECTED, RepairEvidence("rejected", "authored padding boundary"))
            val corpus = graph.retainedRegressionCorpus()
            for (index in 2..padding + 1) {
                val metadata = RevisionRepairMetadata(index, "behavior", "PRIVATE-padding", "PRIVATE-padding",
                    corpus.inputs.map { it.id }, RepairEvidence("behavior", "PRIVATE-padding"), corpus.sha256,
                    publicationMode = RepairPublicationMode.TEST_ONLY_NON_RELEASE)
                val attempt = graph.beginAttempt(listOf("code.c"), metadata)
                graph.installCandidate(attempt, mapOf("code.c" to "PRIVATE-padding-$index".toByteArray()))
                graph.reject(attempt, RepairEvidence("rejected", "PRIVATE-padding"))
            }
            graph.synchronizeRepairHistory()
        }
    }

    private fun recordedProjectBytes(root: Path): Map<String, ByteArray> = Files.walk(root).use { paths ->
        paths.filter { Files.isRegularFile(it) }.toList().associate { root.relativize(it).toString() to it.readBytes() }
    }

    private fun readSourceWithoutAtime(root: Path, relative: String): ByteArray =
        LinuxFilesystemSyscalls.openRoot(root).use { rootDescriptor ->
            val pinned = requireNotNull(LinuxFilesystemSyscalls.openRegularFileAtOrNull(rootDescriptor.fd, relative))
            pinned.use {
                LinuxFilesystemSyscalls.openReadableWithoutAtimeFrom(it).use { readable ->
                    LinuxFilesystemSyscalls.readWithoutAtime(readable, 1_048_576)
                }
            }
        }

    private fun withServer(
        analyzer: JobAnalyzer = JobAnalyzer { _, _ -> },
        reconstructor: JobReconstructor = JobReconstructor { _, _ -> },
        profiles: List<ReconstructionProfile> = ReconstructionProfiles.builtIn,
        uiMode: WebUiMode = WebUiMode.LEGACY,
        maximumRetainedStorageBytesForTests: Long? = null,
        block: (UploadServer, java.nio.file.Path) -> Unit,
    ) {
        val parent = Path.of("build/test-tmp/web-jobs").toAbsolutePath().createDirectories()
        val dataDir = createTempDirectory(parent, "case-")
        val directExecutor = Executor { command -> command.run() }
        val server = UploadServer("127.0.0.1", 0, dataDir, analyzer, reconstructor, directExecutor,
            uiMode = uiMode, sourceProfiles = profiles)
        maximumRetainedStorageBytesForTests?.let(server::configureUploadStorageLimitForTests)
        server.start()
        try {
            block(server, dataDir)
        } finally {
            server.stop(0)
        }
    }

    private fun upload(server: UploadServer, filename: String, content: ByteArray, acceptJson: Boolean): Response {
        val boundary = "----decomp-engine-test-boundary"
        val body = buildList<ByteArray> {
            add("--$boundary\r\n".toByteArray())
            add("Content-Disposition: form-data; name=\"binary\"; filename=\"$filename\"\r\n".toByteArray())
            add("Content-Type: application/x-elf\r\n\r\n".toByteArray())
            add(content)
            add("\r\n--$boundary--\r\n".toByteArray())
        }.fold(ByteArray(0)) { acc, bytes -> acc + bytes }
        return request(
            server,
            "POST",
            "/jobs",
            body,
            mapOf(
                "Content-Type" to "multipart/form-data; boundary=$boundary",
                "Accept" to if (acceptJson) "application/json" else "*/*",
            ),
        )
    }

    private fun request(
        server: UploadServer,
        method: String,
        path: String,
        body: ByteArray = ByteArray(0),
        headers: Map<String, String> = emptyMap(),
        followRedirects: Boolean = true,
    ): Response {
        val origin = "http://127.0.0.1:${server.serverPort}"
        val builder = java.net.http.HttpRequest.newBuilder(URI(origin + path)).method(method,
            if (body.isEmpty()) java.net.http.HttpRequest.BodyPublishers.noBody() else java.net.http.HttpRequest.BodyPublishers.ofByteArray(body))
        val effectiveHeaders = sessions.getOrPut(server) { legacySessionHeaders(server) } +
            (if (method == "POST") mapOf("Origin" to origin, "Content-Type" to "application/json") else emptyMap()) + headers
        effectiveHeaders.forEach { (key, value) -> builder.header(key, value) }
        val response = (if (followRedirects) followingClient else directClient).send(builder.build(), java.net.http.HttpResponse.BodyHandlers.ofByteArray())
        assertNoWebCors(response)
        fun header(name: String): String? = response.headers().firstValue(name).orElse(null)
        return Response(response.statusCode(), response.body(), header("Retry-After"), header("ETag"), header("Content-Type"),
            header("Cache-Control"), header("X-Request-ID"), header("Allow"), header("Content-Length"),
            header("Content-Disposition"), header("Content-Security-Policy"), header("X-Content-Type-Options"),
            header("Referrer-Policy"))
    }

    private fun rejectUploadBeforeBody(server: UploadServer): String {
        val origin = "http://127.0.0.1:${server.serverPort}"
        val credentials = sessions.getOrPut(server) { legacySessionHeaders(server) }
        val boundary = "retained-quota-header-only"
        val socket = java.net.Socket("127.0.0.1", server.serverPort).apply { soTimeout = 5_000 }
        return socket.use {
            val requestHeaders = ("POST /jobs HTTP/1.1\r\n" +
                "Host: 127.0.0.1:${server.serverPort}\r\n" +
                "Origin: $origin\r\n" +
                "Cookie: ${credentials.getValue("Cookie")}\r\n" +
                "X-CSRF-Token: ${credentials.getValue("X-CSRF-Token")}\r\n" +
                "Accept: application/json\r\n" +
                "Content-Type: multipart/form-data; boundary=$boundary\r\n" +
                "Content-Length: 1000000\r\n" +
                "Connection: close\r\n\r\n").toByteArray()
            it.getOutputStream().write(requestHeaders)
            it.getOutputStream().flush()
            // Keep the request body absent and the socket open while awaiting the response. A
            // response here proves retained-byte admission rejected from headers alone.
            val input = java.io.BufferedInputStream(it.getInputStream())
            fun readLine(): String {
                val line = java.io.ByteArrayOutputStream()
                var previous = -1
                while (true) {
                    val next = input.read()
                    check(next >= 0) { "HTTP response ended before its headers were complete" }
                    if (previous == '\r'.code && next == '\n'.code) break
                    if (previous >= 0) line.write(previous)
                    previous = next
                }
                return line.toString(Charsets.ISO_8859_1)
            }
            val statusLine = readLine()
            val responseHeaders = buildMap {
                while (true) {
                    val line = readLine()
                    if (line.isEmpty()) break
                    val separator = line.indexOf(':')
                    if (separator > 0) put(line.substring(0, separator).lowercase(), line.substring(separator + 1).trim())
                }
            }
            val contentLength = responseHeaders["content-length"]?.toIntOrNull()
                ?: error("HTTP refusal omitted Content-Length: $statusLine")
            val body = input.readNBytes(contentLength)
            assertEquals(contentLength, body.size, "HTTP refusal body was truncated")
            "$statusLine\r\n${body.decodeToString()}"
        }
    }

    private data class Response(val status: Int, val body: ByteArray, val retryAfter: String? = null, val etag: String? = null, val contentType: String? = null, val cacheControl: String? = null, val requestId: String? = null, val allow: String? = null, val contentLength: String? = null, val contentDisposition: String? = null, val contentSecurityPolicy: String? = null, val contentTypeOptions: String? = null, val referrerPolicy: String? = null)
}

private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
    size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
