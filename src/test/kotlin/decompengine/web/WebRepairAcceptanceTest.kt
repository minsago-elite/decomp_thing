package decompengine.web

import decompengine.jobs.Job
import decompengine.jobs.JobStore
import decompengine.jobs.NewWorkflowAttempt
import decompengine.jobs.WorkflowAcceptanceReference
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowAttemptStore
import decompengine.jobs.WorkflowCandidate
import decompengine.jobs.WorkflowJobInspection
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowRepairBinding
import decompengine.jobs.WorkflowRunState
import decompengine.jobs.WorkflowTerminalReason
import decompengine.jobs.WorkflowTransition
import decompengine.jobs.elfFixture
import decompengine.jobs.recoveryDisposition
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.project.GeneratedCValidationBudgetPolicy
import decompengine.project.sha256
import decompengine.repair.DeclarativeRepairIndexProfile
import decompengine.repair.ModuleRevisionGraph
import decompengine.repair.ModuleRevisionGraphTest
import decompengine.repair.ModuleRevisionStatus
import decompengine.repair.RepairEvidence
import decompengine.repair.RepairIndexLayout
import decompengine.repair.RepairModuleEvidence
import decompengine.repair.RepairPublicationCommitment
import decompengine.repair.RepairPublicationMode
import decompengine.repair.RepairPublicationOwner
import decompengine.repair.RepairResourceBudget
import decompengine.repair.RepairValidationAssurance
import decompengine.repair.RepairValidationInvocation
import decompengine.repair.RepairValidationObservedOutcome
import decompengine.repair.RepairValidationProof
import decompengine.repair.RevisionRepairMetadata
import decompengine.repair.open
import decompengine.repair.repairCandidateSourceSha256
import decompengine.repair.repairValidationPublishedTextArtifact
import decompengine.repair.repairValidationReceiptPath
import decompengine.testing.RecoveryMatrixEvidence
import decompengine.testing.recoveryMatrixTempDirectory as createTempDirectory
import decompengine.validation.ProcessInput
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.jupiter.api.extension.ExtendWith

/**
 * Inert graph and receipt fixtures: no agent, binary, sandbox or validator executes. The receipt
 * body is authored provider-shaped data, so these controls prove the attestation, not the validator.
 */
internal object ReleaseAcceptanceFixture {
    // The receipt checker resolves the graph's profile as a built-in reconstruction profile.
    private fun profile(paths: List<String>) = DeclarativeRepairIndexProfile(AuthoredValidationReceiptMetadata.profileId,
        RepairIndexLayout(paths, listOf("code.c"), modules = listOf(RepairModuleEvidence("fixture-module", paths))))
    val PROFILE = profile(listOf("code.c"))
    val INPUTS = listOf(ProcessInput("fixture-case"))
    val REPAIRED: ByteArray = "repaired release".toByteArray()
    private val ORIGINAL = sha256("reference".toByteArray())
    private val REBUILT = sha256("rebuilt".toByteArray())
    private val RUNTIME = AuthoredValidationReceiptMetadata.runtimeSha256

    /** The run's reference digest for the authored scopes' default outputs. */
    fun expectedObservations(inputs: List<ProcessInput>): String = sha256(buildString {
        append(ORIGINAL).append('\n')
        inputs.forEach { input ->
            append(input.id.length).append(':').append(input.id).append(":0:").append(sha256(byteArrayOf(0, -1)))
                .append(':').append(sha256(byteArrayOf(10))).append('\n')
        }
    }.toByteArray(Charsets.UTF_8))

    /** What one fixture repair committed, for a test that must author a binding the writer would not issue. */
    class Committed(val publication: RepairPublicationCommitment?, val graphSha256: String, val runId: String,
        val headId: String, val invocation: RepairValidationInvocation, val receiptSha256: String)

    /**
     * Complete provider-shaped receipt: a successful build scope and a matching reference/candidate
     * pair for every input, with sandbox, quota, runtime and snapshot records for [sources]. [edit]
     * changes fields before the graph commits the receipt digest.
     */
    fun receipt(invocation: RepairValidationInvocation, inputs: List<ProcessInput>, sources: Map<String, ByteArray>,
        edit: (Map<String, JsonElement>) -> Map<String, JsonElement> = { it }): ByteArray {
        val authored = AuthoredValidationReceiptMetadata
        val scopes = listOf(authored.scope("build", null)) +
            inputs.flatMap { listOf(authored.scope("reference", it.id), authored.scope("candidate", it.id)) }
        val fields = mapOf(
            "schemaVersion" to JsonPrimitive(2), "provider" to JsonPrimitive("generated-c-linux-bubblewrap-cgroup-v1"),
            "profileId" to JsonPrimitive(PROFILE.profileId()), "profileSha256" to JsonPrimitive(invocation.profileSha256),
            "indexSha256" to JsonPrimitive(invocation.indexSha256),
            "sourceRevisionSha256" to JsonPrimitive(invocation.sourceRevisionSha256),
            "regressionCorpusSha256" to JsonPrimitive(invocation.regressionCorpusSha256),
            "runtimeSha256" to JsonPrimitive(RUNTIME), "runtimeConfiguration" to authored.runtime,
            "behaviorBudgetEvidence" to GeneratedCValidationBudgetPolicy.DEFAULT.admit(RepairResourceBudget()),
            "sourceSnapshot" to authored.snapshot(sources), "buildOutputLink" to authored.buildOutputLink(),
            "originalExecutable" to authored.executable(ORIGINAL, "reference"),
            "rebuiltExecutable" to authored.executable(REBUILT, "candidate"),
            "inputs" to JsonArray(inputs.map { input -> JsonObject(mapOf("id" to JsonPrimitive(input.id),
                "args" to JsonArray(input.args.map(::JsonPrimitive)),
                "stdinBase64" to JsonPrimitive(Base64.getEncoder().encodeToString(input.stdin)))) }),
            "scopes" to JsonArray(scopes), "outcome" to JsonPrimitive("behavior-checked"),
            "caseCount" to JsonPrimitive(inputs.size), "matches" to JsonPrimitive(true),
            "cleanupVerified" to JsonPrimitive(true), "assurance" to JsonPrimitive("strict-contained"),
        )
        return OracleJson.canonicalBytes(JsonObject(edit(fields)), StrictJsonLimits(maximumNodes = 1_000_000))
    }

    /**
     * One fully accepted run whose head is a repaired ACP-release revision (or, with [mode], a
     * test-only one), validated by a strict-contained behavior observation. [owner] binds the run
     * to a dispatch; the writer then issues its publication commitment.
     */
    fun commit(project: Path, owner: RepairPublicationOwner?, mode: RepairPublicationMode = RepairPublicationMode.ACP_RELEASE,
        editReceipt: (Map<String, JsonElement>) -> Map<String, JsonElement> = { it },
        expectedObservations: String = expectedObservations(INPUTS),
        acceptedSources: Map<String, ByteArray> = mapOf("code.c" to REPAIRED)): Committed =
        ModuleRevisionGraph.open(project, profile(acceptedSources.keys.sorted())).use { graph ->
            val original = project.resolve("code.c").readBytes()
            graph.enableRunContract()
            graph.retainRegressionInputs(INPUTS)
            val run = graph.beginRun(2, 60_000, owner)
            graph.bindOriginalBinary(ORIGINAL)
            graph.bindExpectedObservations(expectedObservations)
            val corpus = graph.retainedRegressionCorpus()
            val release = mode == RepairPublicationMode.ACP_RELEASE
            val attempt = graph.beginAttempt(listOf("code.c"), RevisionRepairMetadata(1, "compile",
                if (release) "bounded failure" else "inert prompt", null, corpus.inputs.map { it.id },
                RepairEvidence("compile", "inert diagnostic"), corpus.sha256, publicationMode = mode))
            graph.installCandidate(attempt, mapOf("code.c" to REPAIRED))
            if (release) graph.persistAndBindAgentInvocation(attempt,
                ModuleRevisionGraphTest().completeAcpReceiptDocument(project, attempt, "code.c", original, REPAIRED))
            val invocation = graph.validationInvocation(attempt)
            assertEquals(repairCandidateSourceSha256(acceptedSources), invocation.sourceRevisionSha256)
            val receipt = receipt(invocation, corpus.inputs, acceptedSources, editReceipt)
            val path = project.resolve("reports/fixture.validation.json")
            path.writeBytes(receipt)
            val artifact = repairValidationPublishedTextArtifact(path, receipt.toString(Charsets.UTF_8))
            val proof = RepairValidationProof(invocation.sourceRevisionSha256, invocation.profileSha256,
                invocation.indexSha256, invocation.regressionCorpusSha256, ORIGINAL, REBUILT, RUNTIME, artifact.sha256,
                true, RepairValidationAssurance.STRICT_CONTAINED)
            graph.recordValidationObservation(invocation, proof, RepairValidationObservedOutcome.BEHAVIOR_CHECKED, artifact, null)
            val accepted = graph.accept(attempt, RepairEvidence("valid", "inert release summary"), proof)
            assertEquals(ModuleRevisionStatus.ACCEPTED, accepted.status)
            graph.synchronizeRepairHistory()
            val publication = graph.capturePublication(run.id)
            assertEquals(release && owner != null, publication != null)
            Committed(publication, sha256(project.resolve("reports/repair-revisions/graph.json").readBytes()), run.id,
                accepted.id, invocation, artifact.sha256)
        }

    /**
     * The producer's binding when the writer issued a commitment; otherwise (a test-only node, or an
     * [edit]ed field) the same fields authored directly, as a tampered or foreign record would carry them.
     */
    fun binding(attempt: WorkflowAttempt, committed: Committed, edit: ((JsonObject) -> JsonObject)? = null): WorkflowRepairBinding {
        if (edit == null) committed.publication?.let { return requireNotNull(WorkflowRepairBinding.from(attempt, it)) }
        val invocation = committed.invocation
        return WorkflowRepairBinding.decode((edit ?: { value: JsonObject -> value })(buildJsonObject {
            put("schemaVersion", 1); put("jobId", attempt.jobId); put("runId", attempt.runId)
            put("nonce", requireNotNull(attempt.repairPublicationNonce)); put("graphRunId", committed.runId)
            put("graphSha256", committed.graphSha256); put("graphNodeId", committed.headId)
            put("sourceSha256", invocation.sourceRevisionSha256); put("invocationId", invocation.id)
            put("receiptSha256", committed.receiptSha256); put("profileSha256", invocation.profileSha256)
            put("indexSha256", invocation.indexSha256); put("corpusSha256", invocation.regressionCorpusSha256)
        }))
    }

    fun writeSourceTree(tree: Path, content: String) {
        tree.resolve("reports").createDirectories()
        tree.resolve("code.c").writeText(content)
        tree.resolve("reports/build_contract.json").writeText(
            """{"schemaVersion":3,"sourceRevisionSha256":"${sha256(content.toByteArray())}"}""")
    }

    fun completedRepairFixture(store: JobStore, job: Job, harness: String = "agent-acp",
        editReceipt: (Map<String, JsonElement>) -> Map<String, JsonElement> = { it }): WorkflowAttempt =
        WorkflowAttemptStore.open(store.storageRoot).use { owner ->
            val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(job.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
                WebWorkflowDefaults.REPAIR, "source_input", harness)).attempt
            val started = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val project = store.runReportsDirectory(job.id, started.runId, create = true).resolve("source-tree")
            finishReleaseRepair(owner, job.id, started, project, editReceipt)
        }

    /** Commits release evidence through the started attempt's own dispatch and persists its binding with completion. */
    fun finishReleaseRepair(owner: WorkflowAttemptStore, jobId: String, started: WorkflowAttempt, project: Path,
        editReceipt: (Map<String, JsonElement>) -> Map<String, JsonElement> = { it }): WorkflowAttempt {
        writeSourceTree(project, "base")
        val dispatch = RepairPublicationOwner(jobId, started.runId, assertNotNull(started.repairPublicationNonce))
        val binding = assertNotNull(WorkflowRepairBinding.from(started, assertNotNull(commit(project, dispatch, editReceipt = editReceipt).publication)))
        return owner.transition(jobId, started.runId, started.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED,
            WorkflowTerminalReason.COMPLETED, WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256),
            repairBinding = binding)).attempt
    }
}

@ExtendWith(RecoveryMatrixEvidence::class)
class WebRepairAcceptanceTest {
    private class Fixture(val store: JobStore, val job: Job, val attempt: WorkflowAttempt, val committed: ReleaseAcceptanceFixture.Committed) {
        val reports: Path get() = store.runReportsDirectory(job.id, attempt.runId)
        val project: Path get() = reports.resolve("source-tree")
        fun context(attempt: WorkflowAttempt = this.attempt, checkpoint: (() -> Unit)? = null, reserve: (Long) -> Unit = {},
            entry: () -> Unit = {}) =
            if (checkpoint == null) DurableWebWorkflowPublicationContext(job, attempt, reports, reserveCapture = reserve, reserveEntry = entry)
            else DurableWebWorkflowPublicationContext(job, attempt, reports, checkpoint, reserve, entry)
        val receipt: Path get() = attempt.repairBinding!!.let {
            project.resolve("reports/repair-revisions/validation-receipts/${it.invocationId}_${it.receiptSha256}.json")
        }
    }

    /** A completed repair attempt whose binding was persisted with completion, as the live dispatch does. */
    private fun completed(root: Path, mode: RepairPublicationMode = RepairPublicationMode.ACP_RELEASE,
        editReceipt: (Map<String, JsonElement>) -> Map<String, JsonElement> = { it },
        editBinding: ((JsonObject) -> JsonObject)? = null,
        extraSources: Map<String, ByteArray> = emptyMap(),
        expectedObservations: String = ReleaseAcceptanceFixture.expectedObservations(ReleaseAcceptanceFixture.INPUTS)): Fixture {
        val store = JobStore(root)
        val job = store.createFromUpload("release.elf", elfFixture())
        return WorkflowAttemptStore.open(store.storageRoot).use { owner ->
            val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(job.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
                WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")).attempt
            val started = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val project = store.runReportsDirectory(job.id, started.runId, create = true).resolve("source-tree")
            ReleaseAcceptanceFixture.writeSourceTree(project, "base")
            extraSources.forEach { (path, bytes) -> project.resolve(path).writeBytes(bytes) }
            val dispatch = RepairPublicationOwner(job.id, started.runId, assertNotNull(started.repairPublicationNonce))
            val committed = ReleaseAcceptanceFixture.commit(project, dispatch.takeIf { mode == RepairPublicationMode.ACP_RELEASE },
                mode, editReceipt, expectedObservations, extraSources + ("code.c" to ReleaseAcceptanceFixture.REPAIRED))
            val binding = ReleaseAcceptanceFixture.binding(started, committed, editBinding)
            val finished = owner.transition(job.id, started.runId, started.version, WorkflowTransition.Finish(
                WorkflowRunState.COMPLETED, WorkflowTerminalReason.COMPLETED,
                WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256), repairBinding = binding)).attempt
            Fixture(store, job, finished, committed)
        }
    }

    private fun tree(root: Path): Map<String, Pair<ByteArray, Long>> = Files.walk(root).use { paths ->
        paths.toList().associate { path ->
            root.relativize(path).toString() to ((if (Files.isRegularFile(path)) path.readBytes() else ByteArray(0)) to
                Files.getLastModifiedTime(path).toMillis())
        }
    }
    private fun assertSameTree(before: Map<String, Pair<ByteArray, Long>>, after: Map<String, Pair<ByteArray, Long>>) {
        assertEquals(before.keys, after.keys, "verification created or removed a file")
        before.forEach { (path, value) ->
            assertContentEquals(value.first, after.getValue(path).first, path)
            assertEquals(value.second, after.getValue(path).second, path)
        }
    }

    @Test
    fun `an accepted release head is published from one budget covering graph sources and receipt`() = withRoot { root ->
        val f = completed(root)
        var reserved = 0L
        var captures = 0
        var entries = 0
        val reference = assertNotNull(verifyRepairAcceptance(f.context(reserve = { reserved += it; captures++ },
            entry = { assertEquals(captures, entries++, "an entry was reserved after its file was opened") })))
        val binding = assertNotNull(f.attempt.repairBinding)
        assertEquals(f.attempt.candidate, WorkflowCandidate(reference.revisionId, reference.sourceSha256))
        assertEquals(binding.graphNodeId, reference.graphNodeId)
        assertEquals(webArtifactId(f.job.id, f.attempt.runId, WebArtifactFamily.RECEIPT, binding.receiptSha256), reference.artifactId)
        assertEquals(binding.receiptSha256, reference.artifactSha256)
        val graph = "reports/repair-revisions/graph.json"
        val recovery = "reports/repair-revisions/recovery-binding.json"
        val receipt = repairValidationReceiptPath(binding.invocationId, binding.receiptSha256)
        val evidence = listOf(graph, recovery, "code.c", "reports/repair-revisions/blobs/${sha256(ReleaseAcceptanceFixture.REPAIRED)}",
            receipt, "code.c", graph, recovery, receipt)
        assertEquals(evidence.size, captures)
        assertEquals(evidence.size, entries)
        assertEquals(evidence.sumOf { Files.size(f.project.resolve(it)) }, reserved)
        // The positive fixture carries a build scope and one complete reference/candidate pair per input.
        val scopes = Json.parseToJsonElement(Files.readString(f.receipt)).jsonObject.getValue("scopes").jsonArray
        assertEquals(1 + 2 * ReleaseAcceptanceFixture.INPUTS.size, scopes.size)
        assertEquals(listOf("build", "reference", "candidate"), scopes.map { it.jsonObject.getValue("role").jsonPrimitive.content })
        // The same allowance admits exactly those bytes and refuses one fewer.
        assertNotNull(verifyRepairAcceptance(f.context(), RepairAcceptanceReadLimits(reserved, evidence.size)))
        assertNull(verifyRepairAcceptance(f.context(), RepairAcceptanceReadLimits(reserved - 1, evidence.size)))
        assertNull(verifyRepairAcceptance(f.context(), RepairAcceptanceReadLimits(reserved, evidence.size - 1)))
        // The production adapter registers this verifier rather than a test-only seam.
        val adapter = RepairWorkflowAdapter(NoEngines, BoundedWorkflowExecutor(), "agent-acp")
        assertEquals(reference, assertNotNull(adapter.publication).verify(f.context()))
    }

    @Test
    fun `a root baseline is refused as the invalid-root-accepted contract fixture requires`() = withRoot { root ->
        val manifest = Json.parseToJsonElement(Files.readString(Path.of("contracts/web/v1/fixtures.json"))).jsonObject
        fun contract(name: String) = manifest.getValue("fixtures").jsonArray.map { it.jsonObject }
            .single { it.getValue("file").jsonPrimitive.content == "fixtures/$name" }
        assertEquals("false", contract("invalid-root-accepted.json").getValue("valid").jsonPrimitive.content)
        val fixture = Json.parseToJsonElement(Files.readString(Path.of("contracts/web/v1/fixtures/invalid-root-accepted.json")))
            .jsonObject.getValue("data").jsonObject
        assertEquals("accepted", fixture.getValue("acceptance").jsonPrimitive.content)
        assertEquals("release", fixture.getValue("publicationMode").jsonPrimitive.content)
        val rootStatus = ModuleRevisionStatus.valueOf(fixture.getValue("graphStatus").jsonPrimitive.content)
        assertEquals(ModuleRevisionStatus.ROOT, rootStatus)

        // The writer does issue a commitment for an accepted strict-contained root; the verifier refuses it.
        val store = JobStore(root)
        val job = store.createFromUpload("baseline.elf", elfFixture())
        val attempt = WorkflowAttemptStore.open(store.storageRoot).use { owner ->
            val snapshot = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
            val queued = owner.create(job.id, snapshot.version, NewWorkflowAttempt(WorkflowKind.REPAIR,
                WebWorkflowDefaults.REPAIR, "source_input", "agent-acp")).attempt
            val started = owner.transition(job.id, queued.runId, queued.version, WorkflowTransition.Start).attempt
            val project = store.runReportsDirectory(job.id, started.runId, create = true).resolve("source-tree")
            ReleaseAcceptanceFixture.writeSourceTree(project, "base")
            val publication = ModuleRevisionGraph.open(project, ReleaseAcceptanceFixture.PROFILE).use { graph ->
                graph.enableRunContract()
                graph.retainRegressionInputs(ReleaseAcceptanceFixture.INPUTS)
                val run = graph.beginRun(1, 60_000, RepairPublicationOwner(job.id, started.runId, started.repairPublicationNonce!!))
                graph.bindOriginalBinary(sha256("reference".toByteArray()))
                graph.bindExpectedObservations(ReleaseAcceptanceFixture.expectedObservations(ReleaseAcceptanceFixture.INPUTS))
                val invocation = graph.validationInvocation(null)
                val receipt = ReleaseAcceptanceFixture.receipt(invocation, ReleaseAcceptanceFixture.INPUTS,
                    mapOf("code.c" to "base".toByteArray()))
                val path = project.resolve("reports/fixture.validation.json").also { it.writeBytes(receipt) }
                val artifact = repairValidationPublishedTextArtifact(path, receipt.toString(Charsets.UTF_8))
                val proof = RepairValidationProof(invocation.sourceRevisionSha256, invocation.profileSha256,
                    invocation.indexSha256, invocation.regressionCorpusSha256, sha256("reference".toByteArray()),
                    sha256("rebuilt".toByteArray()), AuthoredValidationReceiptMetadata.runtimeSha256, artifact.sha256, true,
                    RepairValidationAssurance.STRICT_CONTAINED)
                graph.recordValidationObservation(invocation, proof, RepairValidationObservedOutcome.BEHAVIOR_CHECKED, artifact, null)
                graph.acceptAssessedBaseline(proof, RepairEvidence("valid", "fixture baseline"))
                assertEquals(rootStatus, graph.snapshot.nodes.single { it.id == invocation.candidateRevisionId }.status)
                assertNotNull(graph.capturePublication(run.id))
            }
            val binding = assertNotNull(WorkflowRepairBinding.from(started, publication))
            owner.transition(job.id, started.runId, started.version, WorkflowTransition.Finish(WorkflowRunState.COMPLETED,
                WorkflowTerminalReason.COMPLETED, WorkflowCandidate(webSourceRevisionId(binding.sourceSha256), binding.sourceSha256),
                repairBinding = binding)).attempt
        }
        assertNull(verifyRepairAcceptance(DurableWebWorkflowPublicationContext(job, attempt,
            store.runReportsDirectory(job.id, attempt.runId))), "a ROOT snapshot was published as an accepted repair")
    }

    @Test
    fun `a test-only node is refused even with a complete binding`() = withRoot { root ->
        assertEquals("false", Json.parseToJsonElement(Files.readString(Path.of("contracts/web/v1/fixtures.json"))).jsonObject
            .getValue("fixtures").jsonArray.map { it.jsonObject }
            .single { it.getValue("file").jsonPrimitive.content == "fixtures/invalid-test-only-accepted.json" }
            .getValue("valid").jsonPrimitive.content)
        val f = completed(root, RepairPublicationMode.TEST_ONLY_NON_RELEASE)
        assertNull(f.committed.publication, "the writer issued a commitment for a test-only node")
        assertNull(verifyRepairAcceptance(f.context()))
    }

    @Test
    fun `acceptance is withheld for a changed source byte`() = withRoot { root ->
        val f = completed(root)
        val source = f.project.resolve("code.c")
        val bytes = source.readBytes().also { it[0] = (it[0] + 1).toByte() }
        source.writeBytes(bytes)
        assertNull(verifyRepairAcceptance(f.context()))
        source.writeBytes(ReleaseAcceptanceFixture.REPAIRED)
        assertNotNull(verifyRepairAcceptance(f.context()), "restored bytes no longer verify")
        Files.delete(source)
        assertNull(verifyRepairAcceptance(f.context()))
    }

    @Test
    fun `acceptance is withheld for a changed retained blob`() = withRoot { root ->
        val f = completed(root)
        val blob = f.project.resolve("reports/repair-revisions/blobs/${sha256(ReleaseAcceptanceFixture.REPAIRED)}")
        // Same size, one changed byte: only the blob digest check can refuse it.
        blob.writeBytes(ReleaseAcceptanceFixture.REPAIRED.copyOf().also { it[0] = (it[0] + 1).toByte() })
        assertNull(verifyRepairAcceptance(f.context()))
        blob.writeBytes(ReleaseAcceptanceFixture.REPAIRED)
        assertNotNull(verifyRepairAcceptance(f.context()), "restored blob no longer verifies")
        Files.delete(blob)
        assertNull(verifyRepairAcceptance(f.context()))
    }

    @Test
    fun `acceptance is withheld for a changed receipt`() = withRoot { root ->
        val f = completed(root)
        val binding = assertNotNull(f.attempt.repairBinding)
        val receipt = f.project.resolve("reports/repair-revisions/validation-receipts/${binding.invocationId}_${binding.receiptSha256}.json")
        val original = receipt.readBytes()
        // Refuse the multiply linked inode before admitting its bytes, even on the first capture.
        val secondName = Files.createLink(root.resolve("receipt-alias"), receipt)
        var captures = 0
        assertNull(verifyRepairAcceptance(f.context(reserve = { captures++ })))
        assertEquals(4, captures, "only graph, recovery binding, installed source and blob may be admitted")
        Files.delete(secondName)
        // Same size and still a well-formed receipt: only the binding's receipt digest can refuse it.
        val parsed = Json.parseToJsonElement(original.toString(Charsets.UTF_8)).jsonObject
        assertContentEquals(original, OracleJson.canonicalBytes(parsed))
        // The output target's name is not otherwise bound, so the edited receipt is still well-formed.
        val link = parsed.getValue("buildOutputLink").jsonObject
        assertEquals("/PRIVATE-output/program", link.getValue("target").jsonPrimitive.content)
        receipt.writeBytes(OracleJson.canonicalBytes(JsonObject(parsed + ("buildOutputLink" to
            JsonObject(link + ("target" to JsonPrimitive("/PRIVATE-output/progrbm")))))))
        assertEquals(original.size.toLong(), Files.size(receipt))
        assertNull(verifyRepairAcceptance(f.context()))
        receipt.writeBytes(original)
        assertNotNull(verifyRepairAcceptance(f.context()))
        Files.delete(receipt)
        assertNull(verifyRepairAcceptance(f.context()))
        receipt.writeBytes(original)
        // A receipt whose body disagrees with the run is refused even when the graph committed its digest.
        for (edit in listOf<(Map<String, JsonElement>) -> Map<String, JsonElement>>(
            { it + ("matches" to JsonPrimitive(false)) },
            { it + ("assurance" to JsonPrimitive("test-only-host-process")) },
            { it + ("profileSha256" to JsonPrimitive("1".repeat(64))) },
            { it + ("indexSha256" to JsonPrimitive("2".repeat(64))) },
            { it + ("sourceRevisionSha256" to JsonPrimitive("3".repeat(64))) },
            { it + ("profileId" to JsonPrimitive("another-profile")) },
        )) {
            val edited = completed(root.resolve("edited-${System.nanoTime()}"), editReceipt = edit)
            assertNull(verifyRepairAcceptance(edited.context()))
        }
    }

    @Test
    fun `a receipt is refused unless its scopes prove a successful build and every matching pair`() = withRoot { root ->
        val authored = AuthoredValidationReceiptMetadata
        val case = ReleaseAcceptanceFixture.INPUTS.single().id
        fun scopes(transform: (List<JsonElement>) -> List<JsonElement>): (Map<String, JsonElement>) -> Map<String, JsonElement> =
            { it + ("scopes" to JsonArray(transform(it.getValue("scopes").jsonArray))) }
        // Each receipt is committed by the graph, so its digest matches the binding; only the scopes disagree.
        val refused = linkedMapOf(
            "empty-scopes" to scopes { emptyList() },
            "failed-build" to scopes { listOf(authored.scope("build", null, exit = 2)) + it.drop(1) },
            "missing-pair" to scopes { it.dropLast(1) },
            "contradictory-stdout" to scopes { it.dropLast(1) + authored.scope("candidate", case, stdout = byteArrayOf(0, 1)) },
            "contradictory-exit" to scopes { it.dropLast(1) + authored.scope("candidate", case, exit = 1) },
            "swapped-roles" to scopes { listOf(it[0], it[2], it[1]) },
        )
        for ((name, edit) in refused) {
            val f = completed(root.resolve(name), editReceipt = edit)
            assertEquals(f.committed.receiptSha256, f.attempt.repairBinding!!.receiptSha256, name)
            assertNull(verifyRepairAcceptance(f.context()), name)
        }
        // The reference outputs must reproduce the run's own expected-observations digest.
        val expected = completed(root.resolve("expected"), expectedObservations = sha256("other observations".toByteArray()))
        assertNull(verifyRepairAcceptance(expected.context()))
        assertNotNull(verifyRepairAcceptance(completed(root.resolve("control")).context()), "the unedited control was refused")
    }

    @Test
    fun `a source changed after its capture but before publication withholds acceptance`() = withRoot { root ->
        val f = completed(root)
        val source = f.project.resolve("code.c")
        // Captures: graph, binding, source, blob, receipt, then the publication-boundary recapture.
        fun duringLaterCapture(capture: Int, change: () -> Unit): WorkflowAcceptanceReference? {
            var captures = 0
            return verifyRepairAcceptance(f.context(reserve = { if (++captures == capture) change() }))
        }
        for (capture in listOf(4, 5)) {
            // A same-size rewrite in place: the recaptured digest differs.
            assertNull(duringLaterCapture(capture) {
                source.writeBytes(ReleaseAcceptanceFixture.REPAIRED.copyOf().also { it[0] = (it[0] + 1).toByte() })
            }, "in-place change during capture $capture")
            source.writeBytes(ReleaseAcceptanceFixture.REPAIRED)
            assertNotNull(verifyRepairAcceptance(f.context()))
            // Republish identical bytes twice, allowing the allocator to reuse the first inode.
            assertNull(duringLaterCapture(capture) {
                repeat(2) {
                    val replacement = f.project.resolve("code.c.replacement")
                    replacement.writeBytes(ReleaseAcceptanceFixture.REPAIRED)
                    Files.move(replacement, source, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE)
                }
            }, "replacement during capture $capture")
            assertNotNull(verifyRepairAcceptance(f.context()), "the replaced but identical tree no longer verifies afresh")
        }
        // Give the receipt another name after its first capture, while recapturing the source.
        val secondName = root.resolve("second-name")
        assertNull(duringLaterCapture(6) { Files.createLink(secondName, f.receipt) })
        Files.delete(secondName)
        assertNotNull(verifyRepairAcceptance(f.context()))
        // A replaced graph with the same bytes is refused by the same continuity check.
        val graph = f.project.resolve("reports/repair-revisions/graph.json")
        assertNull(duringLaterCapture(5) {
            val replacement = f.project.resolve("reports/repair-revisions/graph.replacement")
            replacement.writeBytes(graph.readBytes())
            Files.move(replacement, graph, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                java.nio.file.StandardCopyOption.ATOMIC_MOVE)
        })
    }

    @Test
    fun `attesting more sources than the descriptor allowance releases handles between files`() = withRoot { root ->
        val descriptorBudget = 12
        val extras = (1..18).associate { "extra$it.c" to "fixture".toByteArray() }
        val f = completed(root, extraSources = extras)
        fun projectHandles(): Int = Files.newDirectoryStream(Path.of("/proc/self/fd")).use { descriptors ->
            descriptors.count { descriptor ->
                try { Files.readSymbolicLink(descriptor).startsWith(f.project) }
                catch (_: java.nio.file.NoSuchFileException) { false }
            }
        }
        var peak = 0
        val reference = verifyRepairAcceptance(f.context(checkpoint = {
            peak = maxOf(peak, projectHandles())
            assertTrue(peak <= descriptorBudget, "observed $peak open handles for the release project")
        }, entry = {
            assertEquals(0, projectHandles(), "the prior capture retained a descriptor")
        }))
        assertNotNull(reference)
        assertTrue(peak > 0)
        assertEquals(0, projectHandles())
    }

    @Test
    fun `identical bytes rewritten with restored mtime are detected by ctime`() = withRoot { root ->
        val f = completed(root)
        val source = f.project.resolve("code.c")
        val mtime = Files.getLastModifiedTime(source)
        var captures = 0
        assertNull(verifyRepairAcceptance(f.context(reserve = {
            if (++captures == 5) {
                source.writeBytes(ReleaseAcceptanceFixture.REPAIRED)
                Files.setLastModifiedTime(source, mtime)
            }
        })))
        assertNotNull(verifyRepairAcceptance(f.context()))
    }

    @Test
    fun `acceptance is withheld for a binding from another run`() = withRoot { root ->
        val first = completed(root.resolve("first"))
        val second = completed(root.resolve("second"))
        assertNotNull(verifyRepairAcceptance(second.context()))
        val foreign = assertNotNull(second.attempt.repairBinding)
        // Same graph, source and receipt bytes would not help: the binding names another job, run and nonce.
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding = foreign))))
        fun rebound(field: String, value: String) = ReleaseAcceptanceFixture.binding(first.attempt, first.committed) {
            JsonObject(it + (field to JsonPrimitive(value)))
        }
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding = rebound("nonce", "publication_other")))))
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding = rebound("graphRunId", "run_00000009")))))
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding =
            rebound("invocationId", "validation_" + "9".repeat(32))))))
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding =
            rebound("graphSha256", second.attempt.repairBinding!!.graphSha256)))))
        assertNull(verifyRepairAcceptance(first.context(first.attempt.copy(repairBinding = null))))
        assertNotNull(verifyRepairAcceptance(first.context()))
    }

    @Test
    fun `acceptance is withheld for a different corpus`() = withRoot { root ->
        val other = sha256("another corpus".toByteArray())
        val f = completed(root.resolve("binding"))
        val rebound = ReleaseAcceptanceFixture.binding(f.attempt, f.committed) { JsonObject(it + ("corpusSha256" to JsonPrimitive(other))) }
        assertNull(verifyRepairAcceptance(f.context(f.attempt.copy(repairBinding = rebound))))
        // A receipt validated against another corpus is refused although the graph committed its digest.
        val receipt = completed(root.resolve("receipt"), editReceipt = { it + ("regressionCorpusSha256" to JsonPrimitive(other)) })
        assertNull(verifyRepairAcceptance(receipt.context()))
        val inputs = completed(root.resolve("inputs"), editReceipt = {
            it + ("inputs" to JsonArray(listOf(JsonObject(mapOf("id" to JsonPrimitive("other-case"),
                "args" to JsonArray(emptyList()), "stdinBase64" to JsonPrimitive(""))))))
        })
        assertNull(verifyRepairAcceptance(inputs.context()))
    }

    @Test
    fun `the verifier takes no graph lock and calls no writing recovery path`() = withRoot { root ->
        val f = completed(root)
        // While this thread holds the writer's graph lease, any graph open (or recovery) of the same
        // root would wait for the lease's full lock wait and then fail; verification must not.
        ModuleRevisionGraph.open(f.project, ReleaseAcceptanceFixture.PROFILE).use {
            val before = tree(f.reports)
            val started = System.nanoTime()
            assertNotNull(verifyRepairAcceptance(f.context()), "verification needed the graph lease")
            assertTrue(System.nanoTime() - started < 5_000_000_000L, "verification waited on the graph lease")
            assertSameTree(before, tree(f.reports))
        }
        val before = tree(f.reports)
        assertNotNull(verifyRepairAcceptance(f.context()))
        assertSameTree(before, tree(f.reports))

        // A pending attempt would be rolled back by opening the graph; the verifier refuses it unchanged.
        val pending = completed(root.resolve("pending"))
        ModuleRevisionGraph.open(pending.project, ReleaseAcceptanceFixture.PROFILE).use { graph ->
            graph.beginRun(1, 60_000)
            val corpus = graph.retainedRegressionCorpus()
            val attempt = graph.beginAttempt(listOf("code.c"), RevisionRepairMetadata(2, "compile", "inert prompt", null,
                corpus.inputs.map { it.id }, RepairEvidence("compile", "inert"), corpus.sha256,
                publicationMode = RepairPublicationMode.TEST_ONLY_NON_RELEASE))
            graph.installCandidate(attempt, mapOf("code.c" to "pending candidate".toByteArray()))
        }
        // Bind the pending graph's own bytes so refusal comes from the decoded state, not a digest mismatch.
        val pendingGraph = sha256(pending.project.resolve("reports/repair-revisions/graph.json").readBytes())
        val rebound = ReleaseAcceptanceFixture.binding(pending.attempt, pending.committed) {
            JsonObject(it + ("graphSha256" to JsonPrimitive(pendingGraph)))
        }
        val pendingBefore = tree(pending.reports)
        assertNull(verifyRepairAcceptance(pending.context(pending.attempt.copy(repairBinding = rebound))))
        assertSameTree(pendingBefore, tree(pending.reports))
    }

    @Test
    fun `an exhausted budget or an interruption leaves the attempt completed but unpublished`() = withRoot { root ->
        val f = completed(root)
        val state = f.store.storageRoot.resolve(f.job.id).resolve("workflow-state.json")
        val before = state.readBytes()
        val reportsBefore = tree(f.reports)
        val bytes = listOf(0L, 1L, Files.size(f.project.resolve("reports/repair-revisions/graph.json")))
        for (limit in bytes) assertNull(verifyRepairAcceptance(f.context(), RepairAcceptanceReadLimits(limit, 100)))
        for (entries in 0..8) assertNull(verifyRepairAcceptance(f.context(), RepairAcceptanceReadLimits(maximumEntries = entries)))
        // Interrupt at every checkpoint the verifier reaches: it never returns a reference.
        var total = 0
        assertNotNull(verifyRepairAcceptance(f.context(checkpoint = { total++ })))
        assertTrue(total > 4)
        for (stop in 1..total) {
            var seen = 0
            assertFailsWith<InterruptedException> {
                // Cancellation latches, as the request and startup checkpoints do.
                verifyRepairAcceptance(f.context(checkpoint = { if (++seen >= stop) throw InterruptedException("stop $stop") }))
            }
        }
        // A thread interrupt raised inside a capture is not swallowed into a refusal.
        Thread.currentThread().interrupt()
        try { assertFailsWith<InterruptedException> { verifyRepairAcceptance(f.context()) } }
        finally { Thread.interrupted() }
        assertContentEquals(before, state.readBytes())
        assertSameTree(reportsBefore, tree(f.reports))
        WorkflowAttemptStore.open(f.store.storageRoot).use { owner ->
            val attempt = (owner.inspect(f.job.id) as WorkflowJobInspection.Available).snapshot.attempts.single()
            assertTrue(attempt.publicationPending)
            assertEquals(decompengine.jobs.WorkflowRecoveryDisposition.COMPLETED_UNPUBLISHED, attempt.recoveryDisposition)
        }
    }

    @Test
    fun `an attempt without a dispatch binding is never scanned`() = withRoot { root ->
        val f = completed(root)
        var captures = 0
        assertNull(verifyRepairAcceptance(f.context(f.attempt.copy(repairBinding = null), reserve = { captures++ })))
        assertNull(verifyRepairAcceptance(f.context(f.attempt.copy(repairPublicationNonce = null), reserve = { captures++ })))
        assertNull(verifyRepairAcceptance(f.context(f.attempt.copy(candidate = WorkflowCandidate("source_other", "4".repeat(64))),
            reserve = { captures++ })))
        assertEquals(0, captures)
    }

    private object NoEngines : WebWorkflowEngines {
        override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) = throw AssertionError("executed")
        override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode,
            progress: decompengine.agent.AgentWorkflowProgress) = throw AssertionError("executed")
        override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
            owner: RepairPublicationOwner?): WebRepairResult = throw AssertionError("executed")
    }

    private fun withRoot(operation: (Path) -> Unit) {
        val root = createTempDirectory("repair-acceptance-")
        try { operation(root) } finally { root.toFile().deleteRecursively() }
    }
}
