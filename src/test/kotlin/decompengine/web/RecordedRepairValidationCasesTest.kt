package decompengine.web

import decompengine.acp.acpSandboxCanonicalStringDigest
import decompengine.binary.ElfMetadata
import decompengine.jobs.Job
import decompengine.jobs.JobStore
import decompengine.jobs.NewWorkflowAttempt
import decompengine.jobs.WorkflowAttemptStore
import decompengine.jobs.WorkflowExecutionLimits
import decompengine.jobs.WorkflowJobInspection
import decompengine.jobs.WorkflowKind
import decompengine.jobs.elfFixture
import decompengine.oracle.core.OracleJson
import decompengine.project.GeneratedCValidationBudgetPolicy
import decompengine.project.sha256
import decompengine.project.requireRecordedRepairValidationSandbox
import decompengine.project.requireRecordedRepairValidationOutputQuota
import decompengine.repair.*
import decompengine.validation.ProcessInput
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlinx.serialization.json.*
import kotlin.test.*

/** In-memory retained metadata for authored reader controls; never touches a source tree or runtime. */
internal object AuthoredValidationReceiptMetadata {
    const val profileId = "generated-c-make-v1"
    val context = RepairRecordedValidationContext(profileId, RepairResourceBudget())
    private fun digest(text: String) = sha256(text.toByteArray(Charsets.UTF_8))
    private fun quota(id: Int, path: String) = buildJsonObject {
        put("provider", "dedicated-tmpfs-size+nr_inodes"); put("mountId", id); put("maximumBytes", 4096)
        put("maximumEntries", 20); put("mountPathSha256", digest(path))
    }
    val files = JsonArray(listOf("Makefile", "src/main.c").map { path -> buildJsonObject {
        put("path", path); put("role", if (path == "Makefile") "build-file" else "source")
        put("mode", 292); put("bytes", 1); put("sha256", digest(path))
    } })
    val snapshot = buildJsonObject {
        put("manifestSha256", sha256(OracleJson.canonicalBytes(files))); put("files", files)
        put("quota", quota(2, "/PRIVATE-source"))
    }
    fun revisionSha256(files: JsonArray) = digest(files.joinToString("") { element ->
        val file = element.jsonObject; val path = file.getValue("path").jsonPrimitive.content
        "${path.length}:$path:1:${file.getValue("sha256").jsonPrimitive.content}\n"
    })
    val sourceSha256 = revisionSha256(files)
    val runtime = buildJsonObject {
        put("sandboxConfigurationSha256", "9".repeat(64))
        put("runtime", buildJsonObject {
            put("schemaVersion", 1); put("profileId", profileId); put("sandboxConfigurationFile", "/PRIVATE-runtime/config")
            put("sourceTmpfs", "/PRIVATE-source"); put("outputTmpfs", "/PRIVATE-output")
            put("tools", buildJsonObject {
                for ((role, name) in decompengine.project.GeneratedCRepairRuntimeConfiguration.TOOL_NAMES) put(role, buildJsonObject {
                    put("source", "/PRIVATE-runtime/$name"); put("destination", "/decomp-generated-c-tools/$name"); put("sha256", digest(name))
                })
            })
            put("buildRuntimeMounts", JsonArray(emptyList())); put("programRuntimeMounts", JsonArray(emptyList()))
        })
    }
    val runtimeSha256 = sha256(OracleJson.canonicalBytes(runtime))
}

/** Authored receipt controls, including a persisted graph read through authenticated loopback routes. */
class RecordedRepairValidationCasesTest {
    private val graph = "a".repeat(64)
    private val nonce = "validation_" + "b".repeat(32)
    private data class Fixture(val binding: RepairRecordedValidationObservation, val root: JsonObject, val bytes: ByteArray,
        val diffBytes: ByteArray? = null)
    private fun encoded(bytes: ByteArray) = JsonPrimitive(Base64.getEncoder().encodeToString(bytes))
    private fun executableManifest(role: String): String? = when (role) {
        "reference" -> "1".repeat(64)
        "candidate" -> "2".repeat(64)
        else -> null
    }
    private fun sandboxFields(fields: List<Pair<String, String>>) = JsonArray(fields.map { (name, value) ->
        JsonArray(listOf(JsonPrimitive(name), JsonPrimitive(value)))
    })
    private fun sandboxDigest(fields: List<Pair<String, String>>) = sha256(buildString {
        fields.forEach { (name, value) -> append(name.length).append(':').append(name)
            .append(value.length).append(':').append(value).append(';') }
    }.toByteArray(Charsets.UTF_8))
    private fun outputQuota() = buildJsonObject {
        put("provider", "dedicated-tmpfs-size+nr_inodes"); put("mountId", 1); put("maximumBytes", 4096)
        put("maximumEntries", 20); put("mountPathSha256", sha256("/PRIVATE-output".toByteArray(Charsets.UTF_8)))
    }
    private fun scope(role: String, id: String?, exit: Int = 0, stdout: ByteArray = byteArrayOf(0, -1),
        stderr: ByteArray = byteArrayOf(10)): JsonObject = buildJsonObject {
        put("role", role); put("inputId", id?.let(::JsonPrimitive) ?: JsonNull)
        val command = listOf("PRIVATE-command")
        put("output", buildJsonObject {
            put("command", JsonArray(command.map(::JsonPrimitive)))
            put("exitCode", exit); put("stdoutBase64", encoded(stdout)); put("stderrBase64", encoded(stderr)); put("networkIsolated", true)
        })
        val quota = outputQuota()
        put("writableQuota", quota)
        val fields = linkedMapOf("provider" to "bubblewrap+systemd-cgroup-v2",
            "launch[0].purpose" to "CANDIDATE_VALIDATION", "launch[0].mergeError" to "false",
            "launch[0].writableMountClosure" to "9".repeat(64),
            "launch[0].command" to acpSandboxCanonicalStringDigest(command),
            "authority[0].mode" to "READ_WRITE", "PRIVATE-host-field" to "PRIVATE-peer-path")
        for (name in listOf("cgroup.pids", "cgroup.memory", "cgroup.cpu", "network", "nestedUserns", "newSession",
                "dieWithParent", "launch[0].gate.positiveByte")) fields[name] = "true"
        executableManifest(role)?.let {
            fields["launch[0].executable.manifest"] = it; fields["launch[0].executable.configuredManifest"] = it
        }
        for ((field, key) in mapOf("provider" to "provider", "mount" to "mountId", "bytes" to "maximumBytes",
                "entries" to "maximumEntries", "path" to "mountPathSha256"))
            fields["authority[0].quota.$field"] = quota.getValue(key).jsonPrimitive.content
        put("sandboxSha256", sandboxDigest(fields.toList())); put("sandboxFields", sandboxFields(fields.toList()))
        put("cleanupVerified", true)
    }
    private fun fixture(count: Int = 2, outcome: RepairValidationObservedOutcome = RepairValidationObservedOutcome.BEHAVIOR_CHECKED,
        mismatch: Boolean = false, exit: Int = 0): Fixture {
        val ids = (0 until count).map { "PRIVATE-case-" + it.toString().padStart(4, '0') }
        val corpus = repairRegressionCorpusSha256(ids.map { ProcessInput(it) })
        val original = "6".repeat(64).takeUnless { outcome == RepairValidationObservedOutcome.COMPILE_VALID }
        val rebuilt = "7".repeat(64).takeUnless { outcome == RepairValidationObservedOutcome.COMPILE_FAILED }
        val scopes = listOf(scope("build", null, if (outcome == RepairValidationObservedOutcome.COMPILE_FAILED) 2 else 0)) +
            if (outcome == RepairValidationObservedOutcome.BEHAVIOR_CHECKED) ids.flatMapIndexed { index, id ->
                listOf(scope("reference", id, exit), scope("candidate", id, exit,
                    if (mismatch && index == 0) byteArrayOf(0, 1) else byteArrayOf(0, -1)))
            } else emptyList()
        val root = buildJsonObject {
            put("schemaVersion", 2); put("provider", "generated-c-linux-bubblewrap-cgroup-v1"); put("profileId", AuthoredValidationReceiptMetadata.profileId)
            for ((name, digit) in listOf("profileSha256" to '3', "indexSha256" to '4'))
                put(name, digit.toString().repeat(64))
            put("sourceRevisionSha256", AuthoredValidationReceiptMetadata.sourceSha256)
            put("runtimeSha256", AuthoredValidationReceiptMetadata.runtimeSha256)
            put("regressionCorpusSha256", corpus); put("runtimeConfiguration", AuthoredValidationReceiptMetadata.runtime)
            put("behaviorBudgetEvidence", GeneratedCValidationBudgetPolicy.DEFAULT.admit(AuthoredValidationReceiptMetadata.context.budget))
            put("sourceSnapshot", AuthoredValidationReceiptMetadata.snapshot)
            put("buildOutputLink", buildJsonObject {
                put("path", "build"); put("role", "application-owned-output-link"); put("target", "/PRIVATE-output/program")
                put("quota", outputQuota())
            })
            fun executable(hash: String?, role: String) = hash?.let { buildJsonObject {
                put("sha256", it); put("runtimeManifestSha256", requireNotNull(executableManifest(role)))
                put("role", role); put("mode", 320); put("bytes", 1)
            } } ?: JsonNull
            put("originalExecutable", executable(original, "reference")); put("rebuiltExecutable", executable(rebuilt, "candidate"))
            put("inputs", JsonArray(ids.map { buildJsonObject { put("id", it); put("args", JsonArray(emptyList())); put("stdinBase64", "") } }))
            put("scopes", JsonArray(scopes)); put("outcome", outcome.name.lowercase().replace('_', '-'))
            put("caseCount", if (outcome == RepairValidationObservedOutcome.BEHAVIOR_CHECKED) count else 0)
            put("matches", outcome == RepairValidationObservedOutcome.BEHAVIOR_CHECKED && !mismatch && count > 0)
            put("cleanupVerified", true); put("assurance", "strict-contained")
        }
        val bytes = OracleJson.canonicalBytes(root)
        val proof = RepairValidationProof(AuthoredValidationReceiptMetadata.sourceSha256, "3".repeat(64), "4".repeat(64), corpus,
            original, rebuilt, AuthoredValidationReceiptMetadata.runtimeSha256, sha256(bytes), true, RepairValidationAssurance.STRICT_CONTAINED)
        val identity = RepairRecordedIdentity("root_" + "1".repeat(24), false)
        val invocation = RepairValidationInvocation(nonce, "run_00000001", identity.value,
            proof.sourceRevisionSha256, proof.profileSha256, proof.indexSha256, corpus)
        return rebind(Fixture(RepairRecordedValidationObservation(invocation.commitmentSha256(), identity, proof, outcome,
            RepairRecordedValidationObservedArtifact(recordedRepairArtifactReference(corpus, repairValidationReceiptPath(nonce, sha256(bytes))),
                sha256(bytes), bytes.size.toLong()), null, context = AuthoredValidationReceiptMetadata.context), root, bytes), root)
    }
    private fun rebind(f: Fixture, root: JsonObject): Fixture {
        val bytes = OracleJson.canonicalBytes(root)
        val diffBytes = if (root["outcome"]?.jsonPrimitive?.content == "behavior-checked" &&
            root["matches"]?.jsonPrimitive?.booleanOrNull == false) OracleJson.canonicalBytes(buildJsonObject {
            put("id", "PRIVATE-derived-label"); put("matches", false)
            put("cases", JsonArray(root.getValue("inputs").jsonArray.map { input ->
                buildJsonObject { put("id", input.jsonObject.getValue("id")) }
            }))
        }) else null
        val diff = diffBytes?.let { RepairRecordedValidationObservedArtifact(recordedRepairArtifactReference(
            f.binding.proof.regressionCorpusSha256, repairValidationDiffPath(sha256(it))), sha256(it), it.size.toLong()) }
        val expected = runCatching { sha256(buildString {
            append(f.binding.proof.originalBinarySha256).append('\n')
            root.getValue("inputs").jsonArray.forEachIndexed { index, input ->
                val id = input.jsonObject.getValue("id").jsonPrimitive.content
                val observed = root.getValue("scopes").jsonArray[1 + 2 * index].jsonObject.getValue("output").jsonObject
                fun hash(field: String) = sha256(Base64.getDecoder().decode(observed.getValue(field).jsonPrimitive.content))
                append(id.length).append(':').append(id).append(':').append(observed.getValue("exitCode").jsonPrimitive.content)
                    .append(':').append(hash("stdoutBase64")).append(':').append(hash("stderrBase64")).append('\n')
            }
        }.toByteArray(Charsets.UTF_8)) }.getOrNull() ?: f.binding.expectedObservationsSha256
        return f.copy(root = root, bytes = bytes, diffBytes = diffBytes,
            binding = f.binding.copy(expectedObservationsSha256 = expected, proof = f.binding.proof.copy(evidenceSha256 = sha256(bytes)),
                primary = f.binding.primary.copy(artifact = recordedRepairArtifactReference(
                    f.binding.proof.regressionCorpusSha256, repairValidationReceiptPath(nonce, sha256(bytes))),
                    sha256 = sha256(bytes), bytes = bytes.size.toLong()), diff = diff))
    }
    private fun scopes(f: Fixture, values: List<JsonElement>) = rebind(f, JsonObject(f.root + ("scopes" to JsonArray(values))))
    private fun output(f: Fixture, index: Int, fields: Map<String, JsonElement>): Fixture {
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        val scope = rows[index].jsonObject
        rows[index] = JsonObject(scope + ("output" to JsonObject(scope.getValue("output").jsonObject + fields)))
        return scopes(f, rows)
    }
    private fun checked(f: Fixture, page: Int = 1) = checkedRecordedRepairValidationObservation(f.binding, f.bytes, f.diffBytes, page)
    private fun page(f: Fixture, number: Int = 1) = requireNotNull(checked(f, number).casePage)
    private fun corrupt(f: Fixture) {
        assertEquals(RepairEvidenceArtifactState.AVAILABLE, checked(f).primaryState)
        assertEquals(RecordedRepairValidationCaseState.CORRUPT, page(f).state)
        assertTrue(page(f).cases.isEmpty())
    }

    private fun fields(f: Fixture, index: Int = 1): List<Pair<String, String>> =
        f.root.getValue("scopes").jsonArray[index].jsonObject.getValue("sandboxFields").jsonArray.map {
            it.jsonArray[0].jsonPrimitive.content to it.jsonArray[1].jsonPrimitive.content
        }
    private fun sandbox(f: Fixture, values: List<Pair<String, String>>, index: Int = 1,
        digest: String = sandboxDigest(values)): Fixture {
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[index] = JsonObject(rows[index].jsonObject + mapOf("sandboxFields" to sandboxFields(values),
            "sandboxSha256" to JsonPrimitive(digest)))
        return scopes(f, rows)
    }

    @Test fun `authority names require the literal separator before mode and quota bindings`() {
        val f = fixture()
        for (separator in listOf("X", "/", "_", "-", "", ":", "\n")) {
            val values = fields(f).map { (name, value) ->
                (if (name.startsWith("authority[0].")) "authority[0]$separator" + name.removePrefix("authority[0].") else name) to value
            }
            val changed = sandbox(f, values)
            corrupt(changed)
            assertFailsWith<IllegalArgumentException> { requireRecordedRepairValidationSandbox(
                changed.root.getValue("scopes").jsonArray[1].jsonObject, "1".repeat(64)) }
        }
    }
    @Test fun `lookalike writable fields cannot substitute for an actual read only authority`() {
        val f = fixture(); val original = fields(f)
        val readonly = original.map { if (it.first == "authority[0].mode") it.first to "READ_ONLY" else it }
        val lookalikes = original.filter { it.first.startsWith("authority[0].") }.map { (name, value) ->
            "authority[1]X" + name.removePrefix("authority[0].") to value
        }
        val changed = sandbox(f, readonly + lookalikes)
        corrupt(changed)
        assertFailsWith<IllegalArgumentException> { requireRecordedRepairValidationSandbox(
            changed.root.getValue("scopes").jsonArray[1].jsonObject, "1".repeat(64)) }
    }
    @Test fun `exact writable authority names retain valid command executable quota and comparison bindings`() {
        val f = fixture()
        for (index in listOf(0, 1, 19)) {
            val values = fields(f).map { (name, value) ->
                (if (name.startsWith("authority[0].")) "authority[$index]." + name.removePrefix("authority[0].") else name) to value
            }
            val changed = sandbox(f, values)
            requireRecordedRepairValidationSandbox(changed.root.getValue("scopes").jsonArray[1].jsonObject, "1".repeat(64))
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(changed).state)
            assertTrue(page(changed).cases.all { it.outcome == RecordedRepairValidationCaseOutcome.MATCHED })
        }
    }

    private fun withScopeQuota(f: Fixture, index: Int, quota: JsonObject): Fixture {
        val mapping = mapOf("provider" to "provider", "mount" to "mountId", "bytes" to "maximumBytes",
            "entries" to "maximumEntries", "path" to "mountPathSha256")
        val values = fields(f, index).map { (name, value) ->
            val key = if (name.startsWith("authority[0].quota.")) mapping[name.removePrefix("authority[0].quota.")] else null
            name to (key?.let { quota.getValue(it).jsonPrimitive.content } ?: value)
        }
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[index] = JsonObject(rows[index].jsonObject + mapOf("writableQuota" to quota,
            "sandboxFields" to sandboxFields(values), "sandboxSha256" to JsonPrimitive(sandboxDigest(values))))
        return scopes(f, rows)
    }
    @Test fun `recorded comparisons require a typed application owned build output quota link`() {
        val f = fixture(); val link = f.root.getValue("buildOutputLink").jsonObject
        val values = listOf(JsonNull, JsonArray(emptyList()), JsonObject(emptyMap()),
            JsonObject(link + ("path" to JsonPrimitive("PRIVATE-other"))),
            JsonObject(link + ("role" to JsonPrimitive("unrelated-output"))),
            JsonObject(link + ("target" to JsonPrimitive("PRIVATE-relative/program"))),
            JsonObject(link + ("target" to JsonPrimitive("/PRIVATE-output/../PRIVATE-other/program"))),
            JsonObject(link + ("target" to JsonPrimitive("/PRIVATE-other/program"))),
            JsonObject(link + ("quota" to JsonNull)), JsonObject(link + ("extra" to JsonPrimitive("PRIVATE"))))
        values.forEach { value ->
            corrupt(rebind(f, JsonObject(f.root + ("buildOutputLink" to value))))
            assertFails { requireRecordedRepairValidationOutputQuota(value) }
        }
    }
    @Test fun `self consistent scope quotas must equal the application owned output quota across every role`() {
        val f = fixture(); val quota = outputQuota()
        val variants = listOf(quota + ("mountId" to JsonPrimitive(2)), quota + ("maximumBytes" to JsonPrimitive(8192)),
            quota + ("maximumEntries" to JsonPrimitive(40)), quota + ("mountPathSha256" to JsonPrimitive("9".repeat(64))))
        for (index in 0 until f.root.getValue("scopes").jsonArray.size) for (variant in variants) {
            val changed = withScopeQuota(f, index, JsonObject(variant))
            val scope = changed.root.getValue("scopes").jsonArray[index].jsonObject
            requireRecordedRepairValidationSandbox(scope, executableManifest(scope.getValue("role").jsonPrimitive.content))
            corrupt(changed)
        }
    }
    @Test fun `a rebound output link cannot borrow independently consistent scopes from another staging area`() {
        val f = fixture(); val link = f.root.getValue("buildOutputLink").jsonObject
        val quota = JsonObject(outputQuota() + ("mountPathSha256" to JsonPrimitive(sha256("/PRIVATE-other".toByteArray(Charsets.UTF_8)))))
        val changedLink = JsonObject(link + mapOf("target" to JsonPrimitive("/PRIVATE-other/program"), "quota" to quota))
        assertEquals(quota, requireRecordedRepairValidationOutputQuota(changedLink))
        corrupt(rebind(f, JsonObject(f.root + ("buildOutputLink" to changedLink))))
    }
    @Test fun `coherent output link and every scope quota preserve existing normal case comparisons`() {
        val f = fixture(); val quota = JsonObject(outputQuota() + mapOf("mountId" to JsonPrimitive(3),
            "maximumBytes" to JsonPrimitive(8192), "maximumEntries" to JsonPrimitive(40),
            "mountPathSha256" to JsonPrimitive(sha256("/PRIVATE-other".toByteArray(Charsets.UTF_8)))))
        var changed = f
        for (index in 0 until f.root.getValue("scopes").jsonArray.size) changed = withScopeQuota(changed, index, quota)
        for (index in 0 until f.root.getValue("scopes").jsonArray.size) {
            assertEquals("bubblewrap+systemd-cgroup-v2", fields(changed, index).toMap().getValue("provider"))
            requireRecordedRepairValidationSandbox(changed.root.getValue("scopes").jsonArray[index].jsonObject,
                executableManifest(changed.root.getValue("scopes").jsonArray[index].jsonObject.getValue("role").jsonPrimitive.content))
        }
        val link = f.root.getValue("buildOutputLink").jsonObject
        changed = rebind(changed, JsonObject(changed.root + ("buildOutputLink" to JsonObject(link +
            mapOf("target" to JsonPrimitive("/PRIVATE-other/program"), "quota" to quota)))))
        val runtime = changed.root.getValue("runtimeConfiguration").jsonObject
        val configuration = runtime.getValue("runtime").jsonObject
        val movedRuntime = JsonObject(runtime + ("runtime" to JsonObject(configuration +
            ("outputTmpfs" to JsonPrimitive("/PRIVATE-other")))))
        val runtimeSha256 = sha256(OracleJson.canonicalBytes(movedRuntime))
        changed = rebind(changed, JsonObject(changed.root + mapOf("runtimeConfiguration" to movedRuntime,
            "runtimeSha256" to JsonPrimitive(runtimeSha256))))
        changed = changed.copy(binding = changed.binding.copy(proof = changed.binding.proof.copy(runtimeSha256 = runtimeSha256)))
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(changed).state)
        assertTrue(page(changed).cases.all { it.outcome == RecordedRepairValidationCaseOutcome.MATCHED })
        assertFalse("PRIVATE" in page(changed).cases.toString())
    }

    @Test fun `hash bound receipts with stale sandbox digests cannot expose case comparisons`() {
        val f = fixture()
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(f).state)
        for (index in 0 until f.root.getValue("scopes").jsonArray.size)
            corrupt(sandbox(f, fields(f, index), index, "0".repeat(64)))
    }
    @Test fun `empty and duplicate sandbox field inventories fail even after both hashes are rebound`() {
        val f = fixture(); val valid = fields(f)
        corrupt(sandbox(f, emptyList()))
        corrupt(sandbox(f, valid + valid.first()))
    }
    @Test fun `sandbox command bindings and a nonempty command remain required after receipt rebinding`() {
        val f = fixture()
        corrupt(output(f, 1, mapOf("command" to JsonArray(listOf(JsonPrimitive("PRIVATE-forged-command"))))))
        corrupt(sandbox(f, fields(f).map { if (it.first == "launch[0].command") it.first to "0".repeat(64) else it }))
        val empty = output(f, 1, mapOf("command" to JsonArray(emptyList())))
        corrupt(sandbox(empty, fields(empty).map { if (it.first == "launch[0].command")
            it.first to acpSandboxCanonicalStringDigest(emptyList()) else it }))
    }
    @Test fun `case executable manifests must match both contained runtime bindings`() {
        val f = fixture()
        for (index in listOf(1, 2)) for (field in listOf("launch[0].executable.manifest", "launch[0].executable.configuredManifest"))
            corrupt(sandbox(f, fields(f, index).map { if (it.first == field) field to "9".repeat(64) else it }, index))
        for (name in listOf("originalExecutable", "rebuiltExecutable")) {
            val executable = f.root.getValue(name).jsonObject
            for (changed in listOf(executable - "runtimeManifestSha256",
                    executable + ("runtimeManifestSha256" to JsonPrimitive("PRIVATE-not-a-digest")),
                    executable + ("runtimeManifestSha256" to JsonPrimitive("9".repeat(64)))))
                corrupt(rebind(f, JsonObject(f.root + (name to JsonObject(changed)))))
        }
    }
    @Test fun `sandbox writable quota fields must match the scope quota after digest rebinding`() {
        val f = fixture()
        for ((field, changed) in mapOf("provider" to "other", "mount" to "2", "bytes" to "4097", "entries" to "21", "path" to "9".repeat(64)))
            corrupt(sandbox(f, fields(f).map { if (it.first == "authority[0].quota.$field") it.first to changed else it }))
    }
    @Test fun `complete contained launch and exactly one writable authority are required for case evidence`() {
        val f = fixture(); val values = fields(f)
        for ((field, changed) in mapOf("provider" to "other", "launch[0].purpose" to "other", "network" to "false",
                "launch[0].gate.positiveByte" to "false", "launch[0].mergeError" to "true",
                "launch[0].writableMountClosure" to "PRIVATE-not-a-digest", "authority[0].mode" to "READ_ONLY"))
            corrupt(sandbox(f, values.map { if (it.first == field) field to changed else it }))
        corrupt(sandbox(f, values.filterNot { it.first == "cgroup.memory" }))
        corrupt(sandbox(f, values + ("launch[1].purpose" to "CANDIDATE_VALIDATION")))
        corrupt(sandbox(f, values + ("authority[1].mode" to "READ_WRITE")))
    }

    @Test fun `ordered receipt scopes derive exact exit stdout and stderr comparisons`() {
        val result = page(fixture(mismatch = true))
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, result.state)
        assertEquals(1, result.matchedCount)
        assertEquals(listOf(RecordedRepairValidationCaseOutcome.MISMATCH, RecordedRepairValidationCaseOutcome.MATCHED), result.cases.map { it.outcome })
        assertEquals(listOf(1, 2), result.cases.map { it.ordinal })
        assertEquals(false, result.cases.first().stdoutMatches)
        assertEquals(true, result.cases.first().stderrMatches)
        assertEquals(2L, result.cases.first().originalStdoutBytes)
    }
    @Test fun `matching ordinary nonzero exits remain matching byte comparisons`() {
        val result = page(fixture(exit = 7))
        assertEquals(2, result.matchedCount)
        assertTrue(result.cases.all { it.outcome == RecordedRepairValidationCaseOutcome.MATCHED && it.exitCodeMatches == true })
    }
    @Test fun `exit and stderr differences cannot be concealed by equal stdout`() {
        val f = fixture()
        for (fields in listOf(mapOf("exitCode" to JsonPrimitive(3)), mapOf("stderrBase64" to encoded(byteArrayOf(0))))) {
            val changed = output(f, 2, fields)
            val bound = rebind(changed, JsonObject(changed.root + ("matches" to JsonPrimitive(false))))
            assertEquals(RecordedRepairValidationCaseOutcome.MISMATCH, page(bound).cases.first().outcome)
            assertEquals(true, page(bound).cases.first().stdoutMatches)
        }
    }
    @Test fun `global receipt matches must equal all recomputed case comparisons`() {
        val f = fixture(mismatch = true)
        corrupt(rebind(f, JsonObject(f.root + ("matches" to JsonPrimitive(true)))))
        val matched = fixture()
        corrupt(rebind(matched, JsonObject(matched.root + ("matches" to JsonPrimitive(false)))))
    }
    @Test fun `missing duplicate reordered and foreign role scopes produce no case outcomes`() {
        val f = fixture(); val rows = f.root.getValue("scopes").jsonArray
        val bad = listOf(rows.dropLast(1), rows + rows.last(), listOf(rows[0], rows[2], rows[1], rows[3], rows[4]),
            rows.toMutableList().also { it[2] = rows[1] }, rows.toMutableList().also {
                it[1] = JsonObject(rows[1].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-foreign"))) })
        bad.forEach { corrupt(scopes(f, it)) }
    }
    @Test fun `a normal comparison cannot accept a failed or misidentified build scope`() {
        val f = fixture(); corrupt(output(f, 0, mapOf("exitCode" to JsonPrimitive(1))))
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[0] = JsonObject(rows[0].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-case-0000")))
        corrupt(scopes(f, rows))
    }
    @Test fun `compile failure and compile only validation never invent completed case pairs`() {
        for (kind in listOf(RepairValidationObservedOutcome.COMPILE_FAILED, RepairValidationObservedOutcome.COMPILE_VALID)) {
            val result = page(fixture(outcome = kind))
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, result.state)
            assertNull(result.matchedCount)
            assertEquals(2, result.cases.size)
            assertTrue(result.cases.all { it.exitCodeMatches == null && it.stdoutMatches == null && it.originalStdoutBytes == null })
            assertEquals(if (kind == RepairValidationObservedOutcome.COMPILE_FAILED) RecordedRepairValidationCaseOutcome.COMPILE_FAILED
                else RecordedRepairValidationCaseOutcome.COMPILE_ONLY, result.cases.first().outcome)
        }
    }
    @Test fun `missing scope evidence stays unavailable without changing the recorded operation label`() {
        val f = scopes(fixture(), emptyList()); assertEquals(RepairEvidenceArtifactState.AVAILABLE, checked(f).primaryState)
        assertEquals(RecordedRepairValidationCaseState.UNAVAILABLE, page(f).state)
        assertTrue(page(f).cases.isEmpty())
    }
    @Test fun `ambiguous exits bad output types and isolation flags withhold case outcomes`() {
        val f = fixture()
        for (fields in listOf(mapOf("exitCode" to JsonPrimitive(128)), mapOf("exitCode" to JsonPrimitive("0")),
                mapOf("networkIsolated" to JsonPrimitive(false)), mapOf("stdoutBase64" to JsonPrimitive(2)),
                mapOf("extra" to JsonPrimitive("PRIVATE")))) corrupt(output(f, 1, fields))
    }
    @Test fun `scope cleanup and finite quota metadata are required before exposing a comparison`() {
        val f = fixture(); val rows = f.root.getValue("scopes").jsonArray
        val first = rows[1].jsonObject
        val quota = first.getValue("writableQuota").jsonObject
        val edits = listOf(first + ("cleanupVerified" to JsonPrimitive(false)), first - "sandboxFields",
            first + ("extra" to JsonPrimitive("PRIVATE")),
            first + ("writableQuota" to JsonObject(quota + ("maximumBytes" to JsonPrimitive(0)))),
            first + ("writableQuota" to JsonObject(quota + ("mountId" to JsonPrimitive("1")))))
        for (edit in edits) corrupt(scopes(f, rows.toMutableList().also { it[1] = JsonObject(edit) }))
    }
    @Test fun `noncanonical and malformed base64 cannot compare equal after rebinding receipt bytes`() {
        val f = fixture()
        for (bad in listOf("A", "AA", "AA=A", "AB==", "AAB=", "AA-_", "AA\n=", "====", "AA==AAAA"))
            corrupt(output(f, 1, mapOf("stdoutBase64" to JsonPrimitive(bad))))
    }
    @Test fun `canonical binary output length and equality cover empty and padding boundaries`() {
        for (size in listOf(0, 1, 2, 3, 4, 8193)) {
            val bytes = ByteArray(size) { (it * 31).toByte() }; val f = fixture()
            val original = output(f, 1, mapOf("stdoutBase64" to encoded(bytes)))
            val both = output(original, 2, mapOf("stdoutBase64" to encoded(bytes)))
            assertEquals(size.toLong(), page(both).cases.first().originalStdoutBytes)
            assertEquals(true, page(both).cases.first().stdoutMatches)
        }
    }
    @Test fun `case windows preserve ordinals and expose only twenty immutable rows`() {
        val f = fixture(count = 41)
        val pages = (1..3).map { page(f, it) }
        assertEquals(listOf(20, 20, 1), pages.map { it.cases.size })
        assertEquals((1..41).toList(), pages.flatMap { it.cases.map { c -> c.ordinal } })
        assertEquals(41, pages.last().matchedCount)
        assertFailsWith<UnsupportedOperationException> { (pages.first().cases as MutableList<RecordedRepairValidationCase>).clear() }
        assertEquals(RecordedRepairValidationCaseState.OUT_OF_RANGE, page(f, Int.MAX_VALUE).state)
        assertTrue(page(f, Int.MAX_VALUE).cases.isEmpty())
        assertFailsWith<IllegalArgumentException> { checked(f, 0) }
    }
    @Test fun `case identities are corpus bound stable across pages and private text is not projected`() {
        val f = fixture(count = 21); val identities = RepairHistoryIdentityReferences(f.binding.proof.regressionCorpusSha256)
        assertEquals(identities.case("PRIVATE-case-0020"), page(f, 2).cases.single().identity)
        val snapshot = f.root.getValue("sourceSnapshot").jsonObject
        val files = JsonArray(snapshot.getValue("files").jsonArray.map { file ->
            JsonObject(file.jsonObject + ("sha256" to JsonPrimitive("9".repeat(64)))) })
        val sourceSha256 = AuthoredValidationReceiptMetadata.revisionSha256(files)
        val nextSnapshot = JsonObject(snapshot + mapOf("files" to files,
            "manifestSha256" to JsonPrimitive(sha256(OracleJson.canonicalBytes(files)))))
        val nextBytes = rebind(f, JsonObject(f.root + mapOf("sourceRevisionSha256" to JsonPrimitive(sourceSha256),
            "sourceSnapshot" to nextSnapshot)))
        val candidate = RepairRecordedIdentity("revision_00000001_" + "c".repeat(16), false)
        val nextInvocation = RepairValidationInvocation("validation_" + "c".repeat(32), "run_00000002", candidate.value,
            sourceSha256, f.binding.proof.profileSha256, f.binding.proof.indexSha256, f.binding.proof.regressionCorpusSha256)
        val next = nextBytes.copy(binding = nextBytes.binding.copy(candidate = candidate,
            invocationSha256 = nextInvocation.commitmentSha256(),
            primary = nextBytes.binding.primary.copy(artifact = recordedRepairArtifactReference(
                f.binding.proof.regressionCorpusSha256, repairValidationReceiptPath(nextInvocation.id, nextBytes.binding.primary.sha256))),
            proof = nextBytes.binding.proof.copy(sourceRevisionSha256 = sourceSha256)))
        assertEquals(page(f).cases.first().identity, page(next).cases.first().identity)
        assertNotEquals(page(fixture(count = 2)).cases.first().identity, page(f).cases.first().identity)
        val text = page(f).cases.toString(); assertFalse("PRIVATE" in text); assertFalse("AA==" in text)
    }
    @Test fun `changed receipt bindings withhold the entire comparison projection`() {
        val f = fixture(); val bad = f.copy(binding = f.binding.copy(primary = f.binding.primary.copy(sha256 = "0".repeat(64))))
        assertEquals(RepairEvidenceArtifactState.CORRUPT, checked(bad).primaryState); assertNull(checked(bad).casePage)
    }

    private fun stdoutPair(original: ByteArray, rebuilt: ByteArray = original): Fixture {
        val first = output(fixture(), 1, mapOf("stdoutBase64" to encoded(original)))
        val second = output(first, 2, mapOf("stdoutBase64" to encoded(rebuilt)))
        return rebind(second, JsonObject(second.root + ("matches" to JsonPrimitive(original.contentEquals(rebuilt)))))
    }

    @Test fun `UTF8 previews escape controls while hexadecimal retains every original byte`() {
        val bytes = ("line\r\n\t\\" + 0.toChar() + 0x202e.toChar()).toByteArray(Charsets.UTF_8)
        val preview = requireNotNull(page(stdoutPair(bytes)).cases.first().originalStdoutPreview)
        assertEquals(bytes.size.toLong(), preview.totalBytes)
        assertEquals(bytes.size, preview.prefixBytes)
        assertEquals(bytes.size, preview.textBytes)
        assertEquals("line\\r\\n\n\\t\\\\\\u0000\\u202e", preview.text)
        assertEquals("6c 69 6e 65 0d 0a 09 5c 00 e2 80 ae", preview.hex)
        assertFalse(preview.truncated)
        for ((point, escaped) in listOf(0x2028 to "\\u2028", 0x2029 to "\\u2029", 0xe0001 to "\\U000e0001")) {
            val value = String(Character.toChars(point)).toByteArray(Charsets.UTF_8)
            assertEquals(escaped, page(stdoutPair(value)).cases.first().originalStdoutPreview?.text)
        }
    }
    @Test fun `invalid UTF8 stays hexadecimal without replacement characters or invented text`() {
        val preview = requireNotNull(page(stdoutPair(byteArrayOf(0, -1, -61, 40))).cases.first().originalStdoutPreview)
        assertNull(preview.text); assertNull(preview.textBytes)
        assertEquals("00 ff c3 28", preview.hex)
        assertEquals(4, preview.prefixBytes); assertFalse(preview.truncated)
    }
    @Test fun `a truncated multibyte character remains exact hex and is never replaced or falsely decoded`() {
        val bytes = ByteArray(127) { 65 } + "€Z".toByteArray(Charsets.UTF_8)
        val preview = requireNotNull(page(stdoutPair(bytes)).cases.first().originalStdoutPreview)
        assertEquals(131L, preview.totalBytes); assertEquals(128, preview.prefixBytes); assertTrue(preview.truncated)
        assertEquals(127, preview.textBytes); assertEquals("A".repeat(127), preview.text)
        assertTrue(preview.hex.endsWith("e2")); assertFalse(preview.hex.contains("82 ac"))
    }
    @Test fun `truncated UTF8 contract vectors retain exact receipt bytes and only completable text`() {
        val vectors = Json.parseToJsonElement(java.nio.file.Files.readString(
            Path.of("contracts/web/v1/truncated-preview-vectors.json"))).jsonArray
        for (vector in vectors.map { it.jsonObject }) {
            val bytes = Base64.getDecoder().decode(vector.getValue("streamBase64").jsonPrimitive.content)
            val preview = requireNotNull(page(stdoutPair(bytes)).cases.first().originalStdoutPreview)
            val consumed = vector.getValue("textBytes").jsonPrimitive.intOrNull
            assertEquals(consumed, preview.textBytes, vector.toString())
            assertEquals(consumed?.let { "A".repeat(it) }, preview.text)
            assertContentEquals(bytes.copyOf(128), preview.hex.split(Regex("\\s+")).map { it.toInt(16).toByte() }.toByteArray())
            assertTrue(preview.hex.filterNot(Char::isWhitespace).endsWith(vector.getValue("suffixHex").jsonPrimitive.content))
            assertEquals(bytes.size.toLong(), preview.totalBytes)
        }
    }

    @Test fun `identical bounded prefixes cannot hide a mismatch after the preview boundary`() {
        val original = ByteArray(1024) { 65 }; val rebuilt = original.copyOf().also { it[it.lastIndex] = 66 }
        val f = stdoutPair(original, rebuilt); val value = page(f).cases.first()
        assertEquals(false, value.stdoutMatches); assertEquals(RecordedRepairValidationCaseOutcome.MISMATCH, value.outcome)
        val first = requireNotNull(value.originalStdoutPreview); val second = requireNotNull(value.rebuiltStdoutPreview)
        assertEquals(first.hex, second.hex); assertEquals(first.text, second.text)
        assertEquals(128, first.prefixBytes); assertTrue(first.truncated); assertTrue(second.truncated)
        val rendered = html(f)
        assertTrue("Showing first 128 of 1024 bytes; preview truncated." in rendered)
        assertTrue("Previews do not change the full-byte comparison." in rendered)
        assertTrue("Different" in rendered)
    }
    @Test fun `empty observed streams and unobserved compile cases have distinct preview states`() {
        val empty = stdoutPair(byteArrayOf()); val value = requireNotNull(page(empty).cases.first().originalStdoutPreview)
        assertEquals(0L, value.totalBytes); assertEquals(0, value.prefixBytes)
        assertEquals("", value.text); assertEquals("", value.hex); assertFalse(value.truncated)
        assertTrue("Original: empty output (0 bytes)." in html(empty))
        for (kind in listOf(RepairValidationObservedOutcome.COMPILE_FAILED, RepairValidationObservedOutcome.COMPILE_VALID)) {
            val row = page(fixture(outcome = kind)).cases.first()
            assertNull(row.originalStdoutPreview); assertNull(row.rebuiltStdoutPreview)
            assertNull(row.originalStderrPreview); assertNull(row.rebuiltStderrPreview)
        }
    }
    @Test fun `corrupt later scope evidence withholds every output preview from the page`() {
        val f = stdoutPair("PUBLIC-output-canary".toByteArray())
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[4] = JsonObject(rows[4].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-foreign")))
        val changed = scopes(f, rows)
        assertEquals(RecordedRepairValidationCaseState.CORRUPT, page(changed).state)
        assertTrue(page(changed).cases.isEmpty())
        assertFalse("PUBLIC-output-canary" in html(changed))
    }
    @Test fun `only the selected twenty cases retain at most 128 bytes for each of four streams`() {
        val f = fixture(count = 41)
        val payload = encoded(ByteArray(2048) { 65 })
        val rows = f.root.getValue("scopes").jsonArray.map { row ->
            val scope = row.jsonObject
            JsonObject(scope + ("output" to JsonObject(scope.getValue("output").jsonObject +
                mapOf("stdoutBase64" to payload, "stderrBase64" to payload))))
        }
        val bound = scopes(f, rows)
        fun retainedBytes(number: Int) = page(bound, number).cases.sumOf { row ->
            listOfNotNull(row.originalStdoutPreview, row.rebuiltStdoutPreview,
                row.originalStderrPreview, row.rebuiltStderrPreview).sumOf { it.prefixBytes }
        }
        assertEquals(20, page(bound).cases.size); assertEquals(10_240, retainedBytes(1))
        assertEquals(10_240, retainedBytes(2)); assertEquals(512, retainedBytes(3))
    }
    @Test fun `selected HTML escapes output previews and labels byte normalization and truncation`() {
        val f = stdoutPair("<img src=x onerror=PUBLIC()>\r\n".toByteArray())
        val rendered = html(f)
        assertTrue("&lt;img src=x onerror=PUBLIC()&gt;" in rendered)
        assertFalse("<img src=x" in rendered)
        assertTrue("Escaped UTF-8 prefix" in rendered); assertTrue("Exact byte prefix (hexadecimal)." in rendered)
        assertTrue("preview complete." in rendered)
        assertTrue("Comparison uses every retained byte without normalization." in rendered)
        assertFalse("PRIVATE" in rendered); assertFalse("<form" in rendered)
    }
    @Test fun `case page query requires canonical spelling graph identity and an explicit owner`() {
        val suffix = "historyGraph=$graph&historyRunEvidence=run_00000001&historyValidationPage=2"
        assertEquals(2, parseRecordedRepairHistoryQuery(suffix).validationCasePageNumber)
        for (raw in listOf("historyValidationPage=2", "historyGraph=$graph&historyValidationPage=2",
                "historyRunEvidence=run_00000001&historyValidationPage=2", suffix + "&historyValidationPage=3",
                suffix.replace("=2", "=02"), suffix.replace("=2", "=0"), suffix.replace("=2", "=2147483648")))
            assertFailsWith<IllegalArgumentException> { parseRecordedRepairHistoryQuery(raw) }
        assertEquals(1, parseRecordedRepairHistoryQuery(null).validationCasePageNumber)
    }

    private val apiJob = "a".repeat(32)
    private val apiRun = "run_selected"
    private val apiQuery get() = "historyGraph=$graph&historyRunEvidence=run_00000001"
    private fun apiSnapshot(f: Fixture, digest: String = graph, owner: String = "run_00000001", normal: Boolean = true): RepairHistorySnapshot {
        val corpus = f.binding.proof.regressionCorpusSha256
        val run = RepairRecordedRun(4, RepairRecordedIdentity(owner, false), RepairRunStatus.RUNNING,
            f.binding.candidate, null, null, corpus, 2, 0, 1, 100, null, null,
            baselineValidationObservation = f.binding.takeIf { normal })
        return RepairHistorySnapshot(digest, 4, RepairRecordedGraphWire.COMPACT, corpus,
            f.binding.candidate, null, null, listOf(run), emptyList(), null, emptyList())
    }
    private fun apiCapture(f: Fixture, primary: ByteArray? = f.bytes, diff: ByteArray? = f.diffBytes,
        snapshot: RepairHistorySnapshot = apiSnapshot(f), query: String = apiQuery): WebRevisionValidationCapture =
        WebRevisionValidationCapture(RepairRecordedHistoryPage.select(snapshot, WebRevisionValidationQuery.parse(query).selection, 20), primary, diff)
    private fun apiReport(f: Fixture, primary: ByteArray? = f.bytes, diff: ByteArray? = f.diffBytes, casePage: Int = 1): JsonObject =
        WebRevisionValidationReports { _, _, _ -> apiCapture(f, primary, diff) }.read(apiJob, apiRun,
            apiQuery + if (casePage == 1) "" else "&historyValidationPage=$casePage")
    private fun apiArtifacts(f: Fixture): List<WebArtifactSummary> = listOf(
        WebArtifactSummary("reports/runs/$apiRun/source-tree/" + repairValidationReceiptPath(nonce, f.binding.primary.sha256),
            "PRIVATE-receipt-name", f.binding.primary.bytes)) + listOfNotNull(f.binding.diff?.let {
        WebArtifactSummary("reports/runs/$apiRun/source-tree/" + repairValidationDiffPath(it.sha256), "PRIVATE-diff-name", it.bytes)
    })
    private val apiContext get() = WebReportContext(Path.of("authored"), "reports/runs/$apiRun", apiRun)

    @Test fun `versioned validation selection requires one explicit graph and owner before capture`() {
        val invalid = listOf(null, "", "historyGraph=$graph", "historyRunEvidence=run_00000001", apiQuery + "&historyEvidence=revision_other",
            apiQuery + "&historyGraph=$graph", apiQuery + "&runId=run_other", apiQuery + "&historyCasesPage=1",
            apiQuery + "&historyValidationPage=02", apiQuery + "&historyPage=01", apiQuery + "&historyPage=2147483648",
            apiQuery.replace(graph, "9".repeat(63)), apiQuery.replace("run_00000001", "..%2FPRIVATE"))
        invalid.forEach { assertEquals(400, assertFailsWith<WebAccessDenied> { WebRevisionValidationQuery.parse(it) }.status) }
        assertEquals("run_00000001", WebRevisionValidationQuery.parse(apiQuery).selection.evidenceRun)
        assertEquals(2, WebRevisionValidationQuery.parse(apiQuery + "&historyValidationPage=2").casePageNumber)
    }
    @Test fun `actual validation report shape retains source identity counts and observation authority`() {
        val f = fixture(); val report = apiReport(f); val summary = report.getValue("summary").jsonObject
        assertEquals("available", report.getValue("state").jsonPrimitive.content)
        assertEquals("passed", summary.getValue("result").jsonPrimitive.content)
        assertEquals("2", summary.getValue("casesCompared").jsonPrimitive.content)
        assertEquals(f.binding.proof.sourceRevisionSha256, summary.getValue("sourceSha256").jsonPrimitive.content)
        assertEquals(f.binding.candidate.value, report.getValue("binding").jsonObject.getValue("revisionId").jsonPrimitive.content)
        assertEquals("observations", report.getValue("authority").jsonPrimitive.content)
        assertEquals("not-evaluated", report.getValue("acceptance").jsonPrimitive.content)
        assertEquals(JsonNull, report.getValue("sourceArtifact")); assertEquals(JsonNull, report.getValue("acceptanceArtifactId"))
        assertFalse("PRIVATE" in report.toString()); assertFalse("command" in report.toString())
    }
    @Test fun `normal mismatches produce a failed report without granting acceptance`() {
        val report = apiReport(fixture(mismatch = true))
        assertEquals("available", report.getValue("state").jsonPrimitive.content)
        assertEquals("failed", report.getValue("summary").jsonObject.getValue("result").jsonPrimitive.content)
        assertEquals("not-evaluated", report.getValue("acceptance").jsonPrimitive.content)
    }
    @Test fun `compile failure and compile only reports do not invent completed behavior pairs`() {
        for ((kind, expected) in listOf(RepairValidationObservedOutcome.COMPILE_FAILED to "failed",
                RepairValidationObservedOutcome.COMPILE_VALID to "unknown")) {
            val summary = apiReport(fixture(outcome = kind)).getValue("summary").jsonObject
            assertEquals(expected, summary.getValue("result").jsonPrimitive.content)
            assertEquals("0", summary.getValue("casesCompared").jsonPrimitive.content)
        }
    }
    @Test fun `unavailable incomplete and corrupt recorded reports remain distinct`() {
        val f = fixture()
        assertEquals("unknown", apiReport(f, primary = null).getValue("state").jsonPrimitive.content)
        assertEquals("unknown", apiReport(f, primary = byteArrayOf()).getValue("state").jsonPrimitive.content)
        val incomplete = apiReport(scopes(f, emptyList()))
        assertEquals("partial", incomplete.getValue("state").jsonPrimitive.content); assertEquals(JsonNull, incomplete.getValue("summary"))
        val invalid = apiReport(f, primary = byteArrayOf(1))
        assertEquals("invalid", invalid.getValue("state").jsonPrimitive.content); assertEquals(JsonNull, invalid.getValue("summary"))
    }
    @Test fun `digest bound unsupported producer versions are not treated as valid or malformed current reports`() {
        val f = fixture()
        val unsupported = apiReport(rebind(f, JsonObject(f.root + ("schemaVersion" to JsonPrimitive(3)))))
        assertEquals("unsupported", unsupported.getValue("state").jsonPrimitive.content)
        assertEquals(3, unsupported.getValue("producerSchemaVersion").jsonPrimitive.intOrNull)
        assertEquals(JsonNull, unsupported.getValue("summary"))
        val invalid = apiReport(rebind(f, JsonObject(f.root + ("schemaVersion" to JsonPrimitive("3")))))
        assertEquals("invalid", invalid.getValue("state").jsonPrimitive.content)
    }
    @Test fun `required derived diff bytes must be available and checked before a report result is exposed`() {
        val f = fixture(mismatch = true)
        val missing = apiReport(f, diff = null); val corrupt = apiReport(f, diff = byteArrayOf(1))
        assertEquals("partial", missing.getValue("state").jsonPrimitive.content)
        assertEquals("invalid", corrupt.getValue("state").jsonPrimitive.content)
        assertEquals(JsonNull, missing.getValue("summary")); assertEquals(JsonNull, corrupt.getValue("summary"))
    }
    @Test fun `an owner without a normal receipt has no invented normal or fatal result`() {
        val f = fixture(); val report = recordedValidationReport(apiJob, apiRun,
            apiCapture(f, snapshot = apiSnapshot(f, normal = false)))
        assertEquals("unknown", report.getValue("state").jsonPrimitive.content)
        assertEquals(JsonNull, report.getValue("producerSchemaVersion"))
        assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("binding").jsonObject.getValue("revisionId"))
    }
    @Test fun `foreign captured graph owner and malformed job identities are refused before projection`() {
        val f = fixture(); var calls = 0
        val different = apiQuery.replace("run_00000001", "run_00000002")
        val reports = WebRevisionValidationReports { _, _, _ -> calls++; apiCapture(f,
            snapshot = apiSnapshot(f, owner = "run_00000002"), query = different) }
        assertEquals(409, assertFailsWith<WebAccessDenied> { reports.read(apiJob, apiRun, apiQuery) }.status)
        assertEquals(404, assertFailsWith<WebAccessDenied> { reports.read("PRIVATE/..", apiRun, apiQuery) }.status)
        assertEquals(1, calls)
        val changed = apiQuery.replace(graph, "9".repeat(64))
        assertEquals(409, assertFailsWith<WebAccessDenied> {
            WebRevisionValidationReports { _, _, _ -> apiCapture(f, snapshot = apiSnapshot(f, digest = "9".repeat(64)), query = changed) }
                .read(apiJob, apiRun, apiQuery)
        }.status)
    }
    @Test fun `capture admission rejects overlapping reads and releases after a callback failure`() {
        val f = fixture(); var fail = true; var busy = false
        lateinit var reports: WebRevisionValidationReports
        reports = WebRevisionValidationReports { _, _, _ ->
            if (fail) error("PRIVATE-callback-failure")
            busy = assertFailsWith<WebAccessDenied> { reports.read(apiJob, apiRun, apiQuery) }.status == 429
            apiCapture(f)
        }
        assertFailsWith<IllegalStateException> { reports.read(apiJob, apiRun, apiQuery) }
        fail = false; assertEquals("available", reports.read(apiJob, apiRun, apiQuery).getValue("state").jsonPrimitive.content)
        assertTrue(busy)
    }
    @Test fun `stale graph and foreign owner selection precede every report inventory or payload callback`() {
        val f = fixture(); val snapshot = apiSnapshot(f); var payloadCalls = 0
        for (selection in listOf(RepairRecordedHistorySelection(expectedGraphSha256 = "9".repeat(64), evidenceRun = "run_00000001"),
                RepairRecordedHistorySelection(expectedGraphSha256 = graph, evidenceRun = "run_foreign"))) {
            assertFailsWith<WebAccessDenied> { captureRecordedValidationReport(selection, apiContext, { "1" },
                { RepairHistoryReadResult.recorded(snapshot) }, { _, _ -> payloadCalls++; apiArtifacts(f) },
                { _, _ -> payloadCalls++; f.bytes }) }
        }
        assertEquals(0, payloadCalls)
    }
    @Test fun `changed attempt or graph after payload capture refuses a mixed report`() {
        val f = fixture(); val selection = WebRevisionValidationQuery.parse(apiQuery).selection
        for (changeGraph in listOf(false, true)) {
            var captured = false
            val failure = assertFailsWith<WebAccessDenied> { captureRecordedValidationReport(selection, apiContext,
                { if (captured && !changeGraph) "2" else "1" },
                { RepairHistoryReadResult.recorded(apiSnapshot(f, digest = if (captured && changeGraph) "9".repeat(64) else graph)) },
                { _, _ -> apiArtifacts(f) }, { _, _ -> captured = true; f.bytes }) }
            assertTrue(captured); assertEquals(409, failure.status)
        }
    }
    @Test fun `ambiguous artifact inventory and excessive commitments never admit a payload read`() {
        val original = fixture(); val selection = WebRevisionValidationQuery.parse(apiQuery).selection
        val oversized = original.copy(binding = original.binding.copy(primary = original.binding.primary.copy(
            bytes = MAXIMUM_RECORDED_REPAIR_EVIDENCE_REQUEST_BYTES + 1)))
        for (f in listOf(original, oversized)) {
            var reads = 0
            val capture = captureRecordedValidationReport(selection, apiContext, { "1" },
                { RepairHistoryReadResult.recorded(apiSnapshot(f)) },
                { _, _ -> apiArtifacts(f).let { if (f === original) it + it.single() else it } },
                { _, _ -> reads++; f.bytes })
            assertEquals(0, reads); assertNull(capture.primary)
        }
    }
    @Test fun `report identities bind the job run graph owner and exact primary receipt`() {
        val f = fixture(); val capture = apiCapture(f)
        fun identity(job: String = apiJob, run: String = apiRun, value: WebRevisionValidationCapture = capture) =
            recordedValidationReport(job, run, value).getValue("reportId").jsonPrimitive.content
        val base = identity(); assertEquals(base, identity())
        assertNotEquals(base, identity(job = "b".repeat(32))); assertNotEquals(base, identity(run = "run_other"))
        assertNotEquals(base, identity(value = apiCapture(stdoutPair(byteArrayOf(1)))))
        val query = apiQuery.replace(graph, "9".repeat(64))
        assertNotEquals(base, identity(value = apiCapture(f, snapshot = apiSnapshot(f, digest = "9".repeat(64)), query = query)))
        val ownerQuery = apiQuery.replace("run_00000001", "run_00000002")
        assertNotEquals(base, identity(value = apiCapture(f, snapshot = apiSnapshot(f, owner = "run_00000002"), query = ownerQuery)))
    }

    @Test fun `versioned case detail retains graph owner corpus source identity exact flags and byte prefixes`() {
        val f = fixture(); val report = apiReport(f); val detail = report.getValue("validationCases").jsonObject
        assertEquals(graph, detail.getValue("graphSha256").jsonPrimitive.content)
        assertEquals(f.binding.proof.sourceRevisionSha256, detail.getValue("sourceSha256").jsonPrimitive.content)
        assertEquals(f.binding.proof.regressionCorpusSha256, detail.getValue("corpusSha256").jsonPrimitive.content)
        assertEquals("run-baseline", detail.getValue("ownerKind").jsonPrimitive.content)
        assertEquals("run_00000001", detail.getValue("ownerId").jsonPrimitive.content)
        assertEquals("2", detail.getValue("totalInputs").jsonPrimitive.content)
        val rows = detail.getValue("items").jsonArray; assertEquals(2, rows.size)
        val first = rows.first().jsonObject
        assertEquals(page(f).cases.first().identity.value, first.getValue("caseId").jsonPrimitive.content)
        assertEquals("matched", first.getValue("outcome").jsonPrimitive.content)
        assertEquals(true, first.getValue("stdoutMatches").jsonPrimitive.booleanOrNull)
        val preview = first.getValue("originalStdoutPreview").jsonObject
        assertEquals("2", preview.getValue("totalBytes").jsonPrimitive.content)
        assertEquals("00 ff", preview.getValue("hex").jsonPrimitive.content)
        assertEquals(JsonNull, preview.getValue("text")); assertEquals(JsonNull, preview.getValue("textBytes"))
        assertFalse("PRIVATE" in report.toString()); assertEquals("not-evaluated", report.getValue("acceptance").jsonPrimitive.content)
    }
    @Test fun `versioned case pages preserve the same report and full counts across bounded windows`() {
        val f = fixture(count = 41); val reports = (1..3).map { apiReport(f, casePage = it) }
        assertEquals(1, reports.map { it.getValue("reportId") }.distinct().size)
        val details = reports.map { it.getValue("validationCases").jsonObject }
        assertEquals(listOf(20, 20, 1), details.map { it.getValue("items").jsonArray.size })
        assertEquals((1..41).map(Int::toString), details.flatMap { it.getValue("items").jsonArray.map { row -> row.jsonObject.getValue("ordinal").jsonPrimitive.content } })
        assertTrue(details.all { it.getValue("totalInputs").jsonPrimitive.content == "41" && it.getValue("matchedInputs").jsonPrimitive.content == "41" })
        assertEquals(JsonNull, details.first().getValue("previousPage")); assertEquals(JsonPrimitive(2), details.first().getValue("nextPage"))
        assertEquals(JsonPrimitive(2), details.last().getValue("previousPage")); assertEquals(JsonNull, details.last().getValue("nextPage"))
        assertEquals(400, assertFailsWith<WebAccessDenied> { apiReport(f, casePage = Int.MAX_VALUE) }.status)
    }
    @Test fun `versioned compilation cases preserve absent comparisons counts and all four previews`() {
        for (kind in listOf(RepairValidationObservedOutcome.COMPILE_FAILED, RepairValidationObservedOutcome.COMPILE_VALID)) {
            val detail = apiReport(fixture(outcome = kind)).getValue("validationCases").jsonObject
            assertEquals(JsonNull, detail.getValue("matchedInputs"))
            val expected = if (kind == RepairValidationObservedOutcome.COMPILE_FAILED) "compile-failed" else "compile-only"
            for (row in detail.getValue("items").jsonArray) {
                val item = row.jsonObject; assertEquals(expected, item.getValue("outcome").jsonPrimitive.content)
                for (name in listOf("exitCodeMatches", "stdoutMatches", "stderrMatches", "originalStdoutBytes", "rebuiltStdoutBytes",
                        "originalStderrBytes", "rebuiltStderrBytes", "originalStdoutPreview", "rebuiltStdoutPreview", "originalStderrPreview", "rebuiltStderrPreview"))
                    assertEquals(JsonNull, item.getValue(name))
            }
        }
    }
    @Test fun `corrupt later case scopes and missing required diffs withhold every versioned case row`() {
        val f = fixture(); val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[4] = JsonObject(rows[4].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-foreign")))
        val corrupt = apiReport(scopes(f, rows)); val incomplete = apiReport(fixture(mismatch = true), diff = null)
        assertEquals("invalid", corrupt.getValue("state").jsonPrimitive.content)
        assertEquals("partial", incomplete.getValue("state").jsonPrimitive.content)
        for (report in listOf(corrupt, incomplete)) assertEquals(JsonNull, report.getValue("validationCases"))
    }
    @Test fun `versioned identical truncated prefixes retain a mismatch beyond their 128 byte boundary`() {
        val original = ByteArray(129) { 65 }; val rebuilt = original.copyOf().also { it[it.lastIndex] = 66 }
        val report = apiReport(stdoutPair(original, rebuilt))
        val row = report.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        val first = row.getValue("originalStdoutPreview").jsonObject; val second = row.getValue("rebuiltStdoutPreview").jsonObject
        assertEquals(first, second); assertEquals(true, first.getValue("truncated").jsonPrimitive.booleanOrNull)
        assertEquals(128, first.getValue("prefixBytes").jsonPrimitive.intOrNull)
        assertEquals("129", first.getValue("totalBytes").jsonPrimitive.content)
        assertEquals(false, row.getValue("stdoutMatches").jsonPrimitive.booleanOrNull)
        assertEquals("mismatch", row.getValue("outcome").jsonPrimitive.content)
        assertEquals("failed", report.getValue("summary").jsonObject.getValue("result").jsonPrimitive.content)
    }
    @Test fun `served validation reports withhold output prefixes that carry a credential or private path`() {
        val canary = "CANARYtoken0123456789abcdef"
        val policy = WebRedactionPolicy.create(mapOf("DECOMP_TEST_API_TOKEN" to canary), listOf(canary), listOf(Path.of("/srv/decomp-private-store")))
        val original = "cwd=/home/someone/work token=$canary\n".toByteArray(); val rebuilt = "clean rebuilt output\n".toByteArray()
        val f = stdoutPair(original, rebuilt); val report = apiReport(f)
        // The producer still records the exact prefix; only the listener projection decides what is served.
        assertTrue(canary in page(f).cases.first().originalStdoutPreview?.text.orEmpty())
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0)
        val context = server.createContext("/report") { exchange -> sendWebApiResponse(exchange, 200, "report", report) }
        WebRedactionPolicy.install(context, policy)
        server.start()
        val served = try {
            java.net.URI("http://127.0.0.1:${server.address.port}/report").toURL().openStream().use { it.readBytes() }.toString(Charsets.UTF_8)
        } finally { server.stop(0) }
        val hexadecimal = { bytes: ByteArray -> bytes.joinToString(" ") { "%02x".format(it.toInt() and 255) } }
        // Byte runs that share one sixteen-byte row of the canonical hexadecimal spelling.
        for (secret in listOf(canary, "/home/someone", hexadecimal("CAN".toByteArray()), hexadecimal("/home/someon".toByteArray())))
            assertFalse(secret in served, secret)
        val data = Json.parseToJsonElement(served).jsonObject.getValue("data").jsonObject
        assertEquals(publicWebApiData("report", report, policy), data)
        val row = data.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        val withheld = row.getValue("originalStdoutPreview").jsonObject
        assertEquals(JsonPrimitive(true), withheld.getValue("withheld")); assertEquals("", withheld.getValue("hex").jsonPrimitive.content)
        assertEquals(JsonNull, withheld.getValue("text")); assertEquals(JsonNull, withheld.getValue("textBytes"))
        assertEquals(original.size.toString(), withheld.getValue("totalBytes").jsonPrimitive.content)
        assertEquals(original.size, withheld.getValue("prefixBytes").jsonPrimitive.intOrNull)
        assertEquals(false, withheld.getValue("truncated").jsonPrimitive.booleanOrNull)
        // Sizes, the full-byte comparison and every clean stream are unchanged.
        val unredacted = report.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        assertEquals(unredacted.getValue("rebuiltStdoutPreview"), row.getValue("rebuiltStdoutPreview"))
        assertEquals(unredacted.getValue("originalStderrPreview"), row.getValue("originalStderrPreview"))
        assertFalse("withheld" in row.getValue("rebuiltStdoutPreview").jsonObject)
        assertEquals(JsonPrimitive(false), row.getValue("stdoutMatches")); assertEquals(original.size.toString(), row.getValue("originalStdoutBytes").jsonPrimitive.content)
        assertEquals(JsonObject(row - "originalStdoutPreview"), JsonObject(unredacted - "originalStdoutPreview"))
        // The legacy page reaches the same whole-prefix decision from the same listener policy.
        val rendered = html(f, redaction = policy)
        for (secret in listOf(canary, "/home/someone", hexadecimal("CAN".toByteArray()), hexadecimal("/home/someon".toByteArray())))
            assertFalse(secret in rendered, secret)
        assertTrue("<p>Original: Preview withheld by the server’s privacy policy (${original.size} observed bytes, ${original.size} recorded prefix bytes, 0 visible bytes). Recorded prefix complete.</p>" in rendered)
        assertTrue("clean rebuilt output" in rendered)
        // Matching streams are withheld on both sides; a policy without the credential still hides the host path.
        val same = publicWebApiData("report", apiReport(stdoutPair(original)), WebRedactionPolicy.BASELINE).jsonObject
            .getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        assertEquals(same.getValue("originalStdoutPreview"), same.getValue("rebuiltStdoutPreview"))
        assertEquals(JsonPrimitive(true), same.getValue("originalStdoutPreview").jsonObject.getValue("withheld"))
        assertEquals(JsonPrimitive(true), same.getValue("stdoutMatches"))
    }
    @Test fun `UTF-16 private output is withheld from both report representations and the legacy page`() {
        val policy = WebRedactionPolicy.create(emptyMap(), emptyList(), emptyList())
        val original = "token=fixture-value".toByteArray(Charsets.UTF_16LE)
        val rebuilt = "/home/fixture/output".toByteArray(Charsets.UTF_16BE)
        val fixture = stdoutPair(original, rebuilt)
        val report = apiReport(fixture)
        val negotiated = publicRecordedValidationReport(report, policy, withheldAccepted = true)
        val row = negotiated.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        for (field in listOf("originalStdoutPreview", "rebuiltStdoutPreview")) {
            val preview = row.getValue(field).jsonObject
            assertEquals(JsonPrimitive(true), preview.getValue("withheld"))
            assertEquals(JsonPrimitive(""), preview.getValue("hex"))
            assertEquals(JsonNull, preview.getValue("text"))
        }
        assertEquals(JsonPrimitive(false), row.getValue("stdoutMatches"))
        val historical = publicRecordedValidationReport(report, policy, withheldAccepted = false)
        assertEquals(JsonPrimitive("partial"), historical.getValue("state"))
        assertEquals(JsonNull, historical.getValue("validationCases"))
        val rendered = html(fixture, redaction = policy)
        for ((label, bytes) in listOf("Original" to original, "Rebuilt" to rebuilt)) {
            assertTrue("$label: Preview withheld by the server’s privacy policy (${bytes.size} observed bytes, ${bytes.size} recorded prefix bytes, 0 visible bytes)" in rendered)
        }
    }
    @Test fun `a URL password cut before its at sign is withheld from the report its export and the legacy page`() {
        // No credential is configured: only the URL syntax could protect it, and "@" is byte 129.
        val policy = WebRedactionPolicy.create(emptyMap(), emptyList(), emptyList())
        val password = "p4ssw0rd-cut"
        val prefix = ("A".repeat(102) + " https://user:$password").toByteArray()
        val original = prefix + "@host.test/\n".toByteArray()
        assertEquals(128, prefix.size); assertEquals('@'.code.toByte(), original[128])
        val fixture = stdoutPair(original, "clean rebuilt output\n".toByteArray())
        val recorded = requireNotNull(page(fixture).cases.first().originalStdoutPreview)
        assertTrue(recorded.truncated); assertTrue(recorded.text.orEmpty().endsWith(password))
        val hidden = listOf(password, password.toByteArray().joinToString(" ") { "%02x".format(it) })
        assertTrue(hidden.last() in recorded.hex)
        val report = apiReport(fixture)
        // The served document is the only source of the client's JSON export.
        val served = serveValidationReport(policy, report, previews = listOf("withheld"))
        assertEquals(200, served.status); for (value in hidden) assertFalse(value in served.body, value)
        val data = Json.parseToJsonElement(served.body).jsonObject.getValue("data").jsonObject
        assertEquals(publicRecordedValidationReport(report, policy, withheldAccepted = true), data)
        val row = data.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
        assertEquals(buildJsonObject {
            put("totalBytes", original.size.toString()); put("prefixBytes", 128); put("hex", ""); put("text", JsonNull)
            put("textBytes", JsonNull); put("truncated", true); put("withheld", true)
        }, row.getValue("originalStdoutPreview"))
        assertFalse("withheld" in row.getValue("rebuiltStdoutPreview").jsonObject)
        val undeclared = serveValidationReport(policy, report)
        for (value in hidden) assertFalse(value in undeclared.body, value)
        assertEquals(JsonNull, Json.parseToJsonElement(undeclared.body).jsonObject.getValue("data").jsonObject.getValue("validationCases"))
        val rendered = html(fixture, redaction = policy)
        for (value in hidden) assertFalse(value in rendered, value)
        assertTrue("<p>Original: Preview withheld by the server’s privacy policy (${original.size} observed bytes, 128 recorded prefix bytes, 0 visible bytes). Recorded prefix truncated.</p>" in rendered)
        assertTrue("clean rebuilt output" in rendered)
    }
    @Test fun `the reason added for an original v1 client passes through the listener policy`() {
        val worded = "forward the X-Decomp-Validation-Previews"
        assertTrue(worded in VALIDATION_PREVIEWS_UNSUPPORTED_LIMITATION)
        val policy = WebRedactionPolicy.create(mapOf("DECOMP_TEST_TOKEN" to worded), emptyList(), emptyList())
        val served = serveValidationReport(policy, apiReport(stdoutPair("/home/fixture/output".toByteArray())))
        assertEquals(200, served.status); assertFalse(worded in served.body)
        assertEquals(JsonPrimitive("partial"), Json.parseToJsonElement(served.body).jsonObject.getValue("data").jsonObject.getValue("state"))
    }

    /** One request to the versioned route's own response function, with the listener policy installed. */
    private class ServedReport(val status: Int, val body: String)
    private fun serveValidationReport(policy: WebRedactionPolicy, report: JsonObject, method: String = "GET",
        previews: List<String> = emptyList()): ServedReport {
        var reads = 0
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0)
        val context = server.createContext("/report") { exchange ->
            try { sendRecordedValidationReport(exchange) { reads++; report } }
            catch (denied: WebAccessDenied) { exchange.sendResponseHeaders(denied.status, -1); exchange.close() }
        }
        WebRedactionPolicy.install(context, policy)
        server.start()
        try {
            val connection = java.net.URI("http://127.0.0.1:${server.address.port}/report").toURL().openConnection() as java.net.HttpURLConnection
            connection.requestMethod = method
            for (value in previews) connection.addRequestProperty(VALIDATION_PREVIEWS_HEADER, value)
            val status = connection.responseCode
            val body = (if (status < 400) connection.inputStream else connection.errorStream)?.use { it.readBytes() }?.toString(Charsets.UTF_8).orEmpty()
            // A refused header is decided before the receipt is read.
            assertEquals(if (status == 200) 1 else 0, reads)
            return ServedReport(status, body)
        } finally { server.stop(0) }
    }

    /**
     * The served `data` must equal the committed contract fixture that the SPA, export and packaged checks consume.
     * Every differing document is written under build/ before the test fails, so they can be reviewed together.
     */
    private val changedContractFixtures = mutableListOf<String>()
    private fun checkContractFixture(name: String, kind: String, data: JsonElement) {
        val path = Path.of("contracts/web/v1/fixtures/$name.json")
        val document = buildJsonObject { put("apiVersion", 1); put("kind", kind); put("requestId", "request_withheld_previews"); put("data", data) }
        val committed = runCatching { Json.parseToJsonElement(java.nio.file.Files.readString(path)) }.getOrNull()
        if (committed != document) {
            val actual = Path.of("build/contract-fixtures/$name.json")
            java.nio.file.Files.createDirectories(actual.parent)
            java.nio.file.Files.writeString(actual, Json { prettyPrint = true; prettyPrintIndent = "  " }.encodeToString(JsonElement.serializer(), document) + "\n")
            changedContractFixtures += "$path is not what the server serves for this receipt; the served document was written to $actual"
        }
    }

    private fun persistWithheldObservation(project: Path, output: ByteArray): String {
        val paths = listOf("Makefile", "src/main.c")
        Files.createDirectories(project.resolve("src"))
        for (path in paths) Files.write(project.resolve(path), byteArrayOf(65))
        val profile = DeclarativeRepairIndexProfile(AuthoredValidationReceiptMetadata.profileId,
            RepairIndexLayout(paths, paths, modules = listOf(RepairModuleEvidence("fixture", paths))))
        val f = stdoutPair(output)
        ModuleRevisionGraph.open(project, profile).use { revisions ->
            revisions.retainRegressionInputs(f.root.getValue("inputs").jsonArray.map {
                ProcessInput(it.jsonObject.getValue("id").jsonPrimitive.content)
            })
            val run = revisions.beginRun(1, 60_000)
            val state = revisions.snapshot
            val source = repairCandidateSourceSha256(revisions.candidateSources())
            val files = JsonArray(AuthoredValidationReceiptMetadata.files.map { JsonObject(it.jsonObject +
                ("sha256" to JsonPrimitive(sha256(byteArrayOf(65))))) })
            val snapshot = JsonObject(AuthoredValidationReceiptMetadata.snapshot + mapOf("files" to files,
                "manifestSha256" to JsonPrimitive(sha256(OracleJson.canonicalBytes(files)))))
            val bytes = OracleJson.canonicalBytes(JsonObject(f.root + mapOf("sourceRevisionSha256" to JsonPrimitive(source),
                "profileSha256" to JsonPrimitive(state.profileSha256), "indexSha256" to JsonPrimitive(state.indexSha256),
                "sourceSnapshot" to snapshot)))
            val proof = f.binding.proof.copy(sourceRevisionSha256 = source, profileSha256 = state.profileSha256,
                indexSha256 = state.indexSha256, evidenceSha256 = sha256(bytes))
            revisions.bindOriginalBinary(requireNotNull(proof.originalBinarySha256))
            revisions.bindExpectedObservations(requireNotNull(f.binding.expectedObservationsSha256))
            val invocation = RepairValidationInvocation(nonce, run.id, state.headId, source, state.profileSha256,
                state.indexSha256, proof.regressionCorpusSha256)
            val file = Files.write(project.resolve("fixture.validation.json"), bytes)
            revisions.recordValidationObservation(invocation, proof, f.binding.outcome,
                RepairValidationPublishedArtifact(file, sha256(bytes), bytes.size.toLong()), null)
            revisions.finishRun(RepairRunStatus.CANCELLED, RepairEvidence("cancelled", "fixture"))
        }
        return requireNotNull(readProjectRecordedRepairHistory(project).snapshot).graphSha256
    }

    @Test fun `authenticated routes negotiate a persisted validation observation and the legacy page withholds it`() {
        val root = Files.createTempDirectory(Path.of("build"), "withheld-route-")
        try {
            val store = JobStore(root)
            val job = store.createFromUpload("inert.elf", elfFixture())
            val attempt = WorkflowAttemptStore.open(root).use { owner ->
                val initial = (owner.inspect(job.id) as WorkflowJobInspection.Available).snapshot
                owner.create(job.id, initial.version, NewWorkflowAttempt(WorkflowKind.RECONSTRUCT,
                    WorkflowExecutionLimits(60000u, 15000u, 1048576u, 16u))).attempt
            }
            val secret = "日本語-canary-for-validation"
            val digest = persistWithheldObservation(store.runReportsDirectory(job.id, attempt.runId, create = true)
                .resolve("source-tree"), ByteArray(124) { 65 } + secret.toByteArray())
            val query = "historyGraph=$digest&historyRunEvidence=run_00000001"
            for (mode in listOf(WebUiMode.SPA, WebUiMode.LEGACY)) {
                val server = UploadServer("127.0.0.1", 0, root, JobAnalyzer { _, _ -> error("unexpected analysis") },
                    JobReconstructor { _, _ -> error("unexpected reconstruction") }, uiMode = mode,
                    durableAdapters = emptyList(), sensitiveValues = emptyList(), redactionEnvironment = mapOf("TEST_TOKEN" to secret))
                server.start()
                try {
                    val cookie = legacySessionHeaders(server).getValue("Cookie")
                    val path = if (mode == WebUiMode.SPA)
                        "/api/v1/jobs/${job.id}/runs/${attempt.runId}/reports/revision-validation?$query"
                    else "/jobs/${job.id}?runId=${attempt.runId}&$query"
                    HttpClient.newHttpClient().use { client ->
                        fun read(method: String, authenticated: Boolean, capability: String? = null): HttpResponse<String> {
                            val request = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.serverPort}$path"))
                                .method(method, HttpRequest.BodyPublishers.noBody())
                                .header("Accept", if (mode == WebUiMode.SPA) "application/json" else "text/html")
                            if (authenticated) request.header("Cookie", cookie)
                            capability?.let { request.header(VALIDATION_PREVIEWS_HEADER, it) }
                            return client.send(request.build(), HttpResponse.BodyHandlers.ofString())
                        }
                        val denied = read("GET", false)
                        assertEquals(401, denied.statusCode())
                        for (capability in if (mode == WebUiMode.SPA) listOf(null, "withheld") else listOf(null)) {
                            val response = read("GET", true, capability)
                            assertEquals(200, response.statusCode(), response.body())
                            for (hidden in listOf(secret, "AAAA", "e6 97 a5")) assertFalse(hidden in response.body(), hidden)
                            if (mode == WebUiMode.LEGACY) {
                                assertTrue("Original: Preview withheld by the server’s privacy policy" in response.body())
                            } else {
                                val data = Json.parseToJsonElement(response.body()).jsonObject.getValue("data").jsonObject
                                if (capability == null) {
                                    assertEquals(JsonPrimitive("partial"), data["state"])
                                    assertEquals(JsonNull, data["validationCases"])
                                } else {
                                    val item = data.getValue("validationCases").jsonObject.getValue("items").jsonArray.first().jsonObject
                                    assertEquals(JsonPrimitive(true), item.getValue("originalStdoutPreview").jsonObject["withheld"])
                                }
                                val head = read("HEAD", true, capability)
                                assertEquals(200, head.statusCode())
                                assertEquals("", head.body())
                                assertEquals(response.headers().firstValue("Content-Length").orElseThrow(),
                                    head.headers().firstValue("Content-Length").orElseThrow())
                            }
                        }
                    }
                } finally { server.stopWhenIdle() }
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun `a receipt cut inside a UTF-8 credential is withheld for declaring clients and has no case detail for original v1 clients`() {
        val secret = "日本語-canary-for-validation"
        val policy = WebRedactionPolicy.create(mapOf("DECOMP_TEST_TOKEN" to secret), emptyList(), emptyList())
        // The 128-byte prefix ends with the credential's first character and one byte of its second:
        // four bytes, the smallest overlap that is withheld, split inside a UTF-8 character.
        val cut = secret.toByteArray().copyOf(4)
        val original = ByteArray(124) { 65 } + secret.toByteArray() + " tail\n".toByteArray()
        val rebuilt = "clean rebuilt output\n".toByteArray()
        assertContentEquals(original.copyOf(128), ByteArray(124) { 65 } + cut); assertEquals(3, "日".toByteArray().size)
        // Case 1 records equal streams; case 2 records the same original against a different rebuilt stream.
        var f = fixture()
        for ((scope, bytes) in listOf(1 to original, 2 to original, 3 to original, 4 to rebuilt))
            f = output(f, scope, mapOf("stdoutBase64" to encoded(bytes)))
        f = rebind(f, JsonObject(f.root + ("matches" to JsonPrimitive(false))))
        // The retained receipt is the unchanged record: the producer reads the exact prefix from it.
        val recorded = requireNotNull(page(f).cases.first().originalStdoutPreview)
        assertEquals(161L, recorded.totalBytes); assertEquals(128, recorded.prefixBytes); assertEquals(127, recorded.textBytes)
        assertEquals("A".repeat(124) + "日", recorded.text); assertTrue(recorded.hex.endsWith("41 41 41 41 e6 97 a5 e6"))
        assertTrue(policy.withholdsBytePreview(recorded)); assertFalse(WebRedactionPolicy.BASELINE.withholdsBytePreview(recorded))
        val report = apiReport(f)
        val history = WebRevisionValidationReports { _, _, _ -> error("receipt must not be read") }
            .history(apiJob, apiRun, null) { _, _, _ -> discoveryCapture(apiSnapshot(f)) }
        val hidden = listOf(secret, "日", "e6 97 a5", "41 41", "AAAA")

        // A client that declares withheld previews keeps every other fact of the page.
        val declared = serveValidationReport(policy, report, previews = listOf("withheld"))
        assertEquals(200, declared.status); for (value in hidden) assertFalse(value in declared.body, value)
        val data = Json.parseToJsonElement(declared.body).jsonObject.getValue("data").jsonObject
        assertEquals("available", data.getValue("state").jsonPrimitive.content)
        assertEquals(report.getValue("summary"), data.getValue("summary"))
        val rows = data.getValue("validationCases").jsonObject.getValue("items").jsonArray.map { it.jsonObject }
        val unredacted = report.getValue("validationCases").jsonObject.getValue("items").jsonArray.map { it.jsonObject }
        val withheld = buildJsonObject {
            put("totalBytes", "161"); put("prefixBytes", 128); put("hex", ""); put("text", JsonNull); put("textBytes", JsonNull)
            put("truncated", true); put("withheld", true)
        }
        assertEquals(JsonObject(unredacted[0] + mapOf("originalStdoutPreview" to withheld, "rebuiltStdoutPreview" to withheld)), rows[0])
        assertEquals(JsonObject(unredacted[1] + ("originalStdoutPreview" to withheld)), rows[1])
        assertEquals(listOf("matched", "mismatch"), rows.map { it.getValue("outcome").jsonPrimitive.content })
        assertEquals("clean rebuilt output\\n\n", rows[1].getValue("rebuiltStdoutPreview").jsonObject.getValue("text").jsonPrimitive.content)
        assertEquals(JsonObject(report - "validationCases"), JsonObject(data - "validationCases"))

        // A client that does not declare them is an original v1 decoder: no row can omit a prefix there, so
        // the same redacted report is served without case detail rather than as an undecodable page.
        for (method in listOf("GET", "HEAD")) {
            val undeclared = serveValidationReport(policy, report, method)
            assertEquals(200, undeclared.status)
            if (method == "HEAD") { assertEquals("", undeclared.body); continue }
            for (value in hidden + listOf("withheld\":", "clean rebuilt")) assertFalse(value in undeclared.body, value)
            val fallback = Json.parseToJsonElement(undeclared.body).jsonObject.getValue("data").jsonObject
            assertEquals(publicRecordedValidationReport(report, policy, withheldAccepted = false), fallback)
            assertEquals("partial", fallback.getValue("state").jsonPrimitive.content)
            for (name in listOf("summary", "validationCases", "validationFailure")) assertEquals(JsonNull, fallback.getValue(name), name)
            assertEquals(listOf(JsonPrimitive(VALIDATION_PREVIEWS_UNSUPPORTED_LIMITATION)) + report.getValue("limitations").jsonArray,
                fallback.getValue("limitations").jsonArray.toList())
            assertTrue(RECORDED_VALIDATION_PREVIEW_WITHHELD in VALIDATION_PREVIEWS_UNSUPPORTED_LIMITATION)
            assertTrue(VALIDATION_PREVIEWS_UNSUPPORTED_LIMITATION.length <= 500)
            // Identity, binding and every authority field are the declared report's: only the detail is absent.
            val detail = setOf("state", "summary", "validationCases", "limitations")
            assertEquals(JsonObject(data - detail), JsonObject(fallback - detail))
            checkContractFixture("report-validation-withheld-previews-v1-fallback", "report", fallback)
        }
        checkContractFixture("report-validation-withheld-previews", "report", data)
        checkContractFixture("validation-history-withheld-previews", "validationHistory", history)

        // The header is an explicit closed opt-in, refused before any receipt is read.
        for (values in listOf(listOf("Withheld"), listOf("verbatim"), listOf(""), listOf("withheld", "withheld"), listOf("withheld, withheld")))
            assertEquals(422, serveValidationReport(policy, report, previews = values).status, values.toString())
        // A page with nothing to withhold is the same document for both kinds of client, as is the failure report.
        val clean = apiReport(fixture(mismatch = true))
        assertEquals(serveValidationReport(policy, clean).body.substringAfter("\"data\":"),
            serveValidationReport(policy, clean, previews = listOf("withheld")).body.substringAfter("\"data\":"))
        assertEquals(clean, publicRecordedValidationReport(clean, policy, withheldAccepted = false))

        // The legacy page takes the same decision from the same policy and shows neither spelling.
        val rendered = html(f, redaction = policy)
        for (value in hidden) assertFalse(value in rendered, value)
        assertEquals(3, Regex(Regex.escape("Preview withheld by the server’s privacy policy (161 observed bytes, 128 recorded prefix bytes, 0 visible bytes). Recorded prefix truncated.")).findAll(rendered).count())
        assertTrue("<p>Original: Preview withheld by the server’s privacy policy (161 observed bytes, 128 recorded prefix bytes, 0 visible bytes). Recorded prefix truncated.</p>" in rendered)
        assertTrue("<p>Rebuilt: Preview withheld by the server’s privacy policy (161 observed bytes, 128 recorded prefix bytes, 0 visible bytes). Recorded prefix truncated.</p>" in rendered)
        assertTrue("clean rebuilt output" in rendered); assertTrue("Different" in rendered)
        // Without the configured credential nothing here is redactable: the same receipt is shown in full.
        assertTrue("41 41 41 41 e6 97 a5 e6" in html(f))
        assertEquals(emptyList(), changedContractFixtures.distinct())
    }
    @Test fun `unknown and unsupported producer reports do not fabricate versioned case detail`() {
        val f = fixture(); val unknown = apiReport(f, primary = null)
        val unsupported = apiReport(rebind(f, JsonObject(f.root + ("schemaVersion" to JsonPrimitive(3)))))
        for (report in listOf(unknown, unsupported)) {
            assertEquals(JsonNull, report.getValue("validationCases")); assertEquals(JsonNull, report.getValue("summary"))
        }
        val absent = recordedValidationReport(apiJob, apiRun, apiCapture(f, snapshot = apiSnapshot(f, normal = false)))
        assertEquals("unknown", absent.getValue("state").jsonPrimitive.content)
        assertEquals(JsonNull, absent.getValue("validationCases")); assertEquals(JsonNull, absent.getValue("producerSchemaVersion"))
    }
    @Test fun `noncanonical or duplicate versioned case page queries fail before a capture callback`() {
        var captures = 0; val f = fixture()
        val reports = WebRevisionValidationReports { _, _, _ -> captures++; apiCapture(f) }
        for (value in listOf("0", "01", "-1", "2147483648", "%32", "1&historyValidationPage=2")) {
            assertEquals(400, assertFailsWith<WebAccessDenied> {
                reports.read(apiJob, apiRun, apiQuery + "&historyValidationPage=$value")
            }.status)
        }
        assertEquals(0, captures)
    }

    private fun html(f: Fixture, number: Int = 1, diffBytes: ByteArray? = f.diffBytes,
        diffTarget: Boolean = true, ownerWithheld: Boolean = false,
        redaction: WebRedactionPolicy = WebRedactionPolicy.BASELINE): String {
        val corpus = f.binding.proof.regressionCorpusSha256
        val run = RepairRecordedRun(4, RepairRecordedIdentity("run_00000001", ownerWithheld), RepairRunStatus.RUNNING,
            f.binding.candidate, null, null, corpus, 2, 0, 1, 100, null, null, baselineValidationObservation = f.binding)
        val snapshot = RepairHistorySnapshot(graph, 4, RepairRecordedGraphWire.COMPACT, corpus, f.binding.candidate,
            null, null, listOf(run), emptyList(), null, emptyList())
        val selected = RepairRecordedHistoryPage.select(snapshot,
            RepairRecordedHistorySelection(expectedGraphSha256 = graph, evidenceRun = run.identity.value), 20)
        val target = "reports/runs/run_selected/source-tree/" + repairValidationReceiptPath(nonce, f.binding.primary.sha256)
        val job = Job("a".repeat(32), "authored.elf", "complete", "2026-01-01T00:00:00Z", sizeBytes = 0,
            binaryPath = Path.of("authored.elf"), metadata = ElfMetadata("ELF64", "little-endian", 1u, "System V",
                "EXEC", "x86-64", 0uL, 64.toUShort(), 0.toUShort(), 0.toUShort(), 0.toUShort()))
        return renderRecordedRepairHistory(job, RecordedRepairHistoryView(RepairHistoryReadResult.recorded(snapshot),
            targets = mapOf(f.binding.primary.artifact to target) + listOfNotNull(f.binding.diff?.takeIf { diffTarget }?.let {
                it.artifact to "reports/runs/run_selected/source-tree/" + repairValidationDiffPath(it.sha256) }).toMap(),
            page = selected, runId = "run_selected",
            validationObservations = mapOf(run.identity to checkedRecordedRepairValidationObservation(f.binding, f.bytes, diffBytes, number)), validationCasePageNumber = number), redaction)
    }
    @Test fun `accessible comparison table uses opaque case IDs exact flags and finite byte counts`() {
        val rendered = html(fixture(mismatch = true))
        assertTrue("<caption>Recorded exact-byte comparisons</caption>" in rendered)
        assertTrue("class=\"table-wrap\" role=\"region\"" in rendered)
        assertTrue("aria-label=\"Recorded validation case comparisons\" tabindex=\"0\"" in rendered)
        assertTrue("<th scope=\"row\">" in rendered); assertTrue("<th scope=\"col\">" in rendered)
        assertTrue("Original: 2 B; rebuilt: 2 B" in rendered)
        assertTrue("1 matched; 1 mismatched" in rendered); assertTrue("Mismatch" in rendered)
        assertFalse("PRIVATE" in rendered); assertFalse("<form" in rendered)
    }
    @Test fun `case page links retain the selected graph run owner and report context`() {
        val rendered = html(fixture(count = 41), 2)
        assertTrue("Validation case page 2 of 3" in rendered)
        assertTrue("historyGraph=$graph" in rendered); assertTrue("historyRunEvidence=run_00000001" in rendered)
        assertTrue("historyValidationPage=3" in rendered); assertTrue("runId=run_selected" in rendered)
        assertTrue("Previous validation cases" in rendered); assertTrue("More validation cases" in rendered)
        assertEquals(20, Regex("<th scope=\"row\">").findAll(rendered).count())
    }
    @Test fun `corrupt scope evidence has no invented match outcome in HTML`() {
        val f = fixture(); val rendered = html(output(f, 1, mapOf("exitCode" to JsonPrimitive(255))))
        assertTrue("Case comparison evidence is corrupt or inconsistent" in rendered)
        assertFalse("Recorded exact-byte comparisons</caption>" in rendered); assertFalse("PRIVATE" in rendered)
    }
    @Test fun `out of range case pages provide a graph bound return to the first page`() {
        val rendered = html(fixture(), Int.MAX_VALUE)
        assertTrue("Recorded validation case page is out of range" in rendered)
        assertTrue("Show first validation case page" in rendered)
        assertTrue("historyGraph=$graph" in rendered); assertTrue("historyRunEvidence=run_00000001" in rendered)
        assertFalse("historyValidationPage=" in rendered); assertFalse("PRIVATE" in rendered)
    }

    private fun discoverySnapshot(f: Fixture, count: Int = 25, pending: Boolean = true,
        runBinding: RepairRecordedValidationObservation = f.binding): RepairHistorySnapshot {
        val base = apiSnapshot(f)
        fun attempt(index: Int, kind: RepairRecordedAttemptKind = RepairRecordedAttemptKind.FINALIZED) = RepairRecordedAttempt(
            kind = kind, identity = RepairRecordedIdentity("revision_$index", false), parent = null, ordinal = index,
            status = null, sourceRevisionSha256 = f.binding.proof.sourceRevisionSha256, run = null,
            publicationMode = null, rollback = null, invocation = null, retainedCases = emptyList(), iterationIndex = null,
            failureKind = RepairRecordedFailureKind.OTHER, before = null, after = null,
            corpusSha256 = f.binding.proof.regressionCorpusSha256, validationObservation = f.binding)
        return RepairHistorySnapshot(graph, 4, RepairRecordedGraphWire.COMPACT, "d".repeat(64), base.publishedHead,
            null, null, (1..count).map { base.runs.single().copy(identity = RepairRecordedIdentity("run_$it", false),
                baselineValidationObservation = runBinding) }, (1..count).map { attempt(it) },
            if (pending) attempt(count + 1, RepairRecordedAttemptKind.PENDING) else null, emptyList())
    }
    private fun discoveryCapture(snapshot: RepairHistorySnapshot, selection: RepairRecordedHistorySelection = RepairRecordedHistorySelection()) =
        WebValidationHistoryCapture(RepairHistoryReadResult.recorded(snapshot), RepairRecordedHistoryPage.select(snapshot, selection, 20))

    @Test fun `validation discovery rejects noncanonical selection before any capture`() {
        var captures = 0
        val reports = WebRevisionValidationReports { _, _, _ -> error("receipt must not be read") }
        for (query in listOf("", "historyPage=2", "historyPage=01", "historyPage=2147483648", "historyGraph=$graph&historyGraph=$graph",
            "historyGraph=$graph&historyEvidence=revision_1", "historyGraph=$graph&historyValidationPage=1", "PRIVATE=1")) {
            assertEquals(400, assertFailsWith<WebAccessDenied> { reports.history(apiJob, apiRun, query) { _, _, _ ->
                captures++; error("invalid selection was captured") } }.status)
        }
        assertEquals(404, assertFailsWith<WebAccessDenied> { reports.history("PRIVATE/..", apiRun, null) { _, _, _ ->
            captures++; error("invalid identity was captured") } }.status)
        assertEquals(0, captures)
        assertTrue(parseWebValidationHistoryQuery(null).isDefault)
        assertEquals(2, parseWebValidationHistoryQuery("historyGraph=$graph&historyPage=2").pageNumber)
    }
    @Test fun `validation discovery captures metadata twice with durable version bracketing`() {
        val snapshot = discoverySnapshot(fixture()); var histories = 0; var versions = 0
        val result = captureValidationHistory(RepairRecordedHistorySelection(), { versions++; "version_1" },
            { histories++; RepairHistoryReadResult.recorded(snapshot) })
        assertSame(snapshot, result.page!!.snapshot); assertEquals(2, histories); assertEquals(2, versions)
    }
    @Test fun `validation discovery pages both operation families with pending only on latest page`() {
        val snapshot = discoverySnapshot(fixture())
        val first = webValidationHistory(apiJob, apiRun, discoveryCapture(snapshot))
        val selection = parseWebValidationHistoryQuery("historyGraph=$graph&historyPage=2")
        val second = webValidationHistory(apiJob, apiRun, discoveryCapture(snapshot, selection))
        assertEquals(41, first.getValue("items").jsonArray.size); assertEquals(10, second.getValue("items").jsonArray.size)
        assertEquals(2, first.getValue("nextPage").jsonPrimitive.int); assertEquals(JsonNull, first.getValue("previousPage"))
        assertEquals(1, second.getValue("previousPage").jsonPrimitive.int); assertEquals(JsonNull, second.getValue("nextPage"))
        val identities = (first.getValue("items").jsonArray + second.getValue("items").jsonArray).map {
            val row = it.jsonObject; row.getValue("ownerKind") to row.getValue("ownerId") }
        assertEquals(51, identities.toSet().size)
        assertEquals(400, assertFailsWith<WebAccessDenied> { captureValidationHistory(
            RepairRecordedHistorySelection(pageNumber = 3, expectedGraphSha256 = graph), { "v1" },
            { RepairHistoryReadResult.recorded(snapshot) }) }.status)
    }
    @Test fun `validation discovery distinguishes absent and unavailable without invented zero population`() {
        val reports = WebRevisionValidationReports { _, _, _ -> error("no receipt capture") }
        for ((recorded, state) in listOf(RepairHistoryReadResult.absent() to "not-recorded", RepairHistoryReadResult.unavailable() to "unavailable")) {
            val result = reports.history(apiJob, apiRun, null) { _, _, selection -> captureValidationHistory(selection, { "v1" }, { recorded }) }
            assertEquals(state, result.getValue("state").jsonPrimitive.content)
            for (key in listOf("graphSha256", "corpusSha256", "page", "totalPages", "previousPage", "nextPage"))
                assertEquals(JsonNull, result.getValue(key))
            assertTrue(result.getValue("items").jsonArray.isEmpty())
        }
    }
    @Test fun `validation discovery refuses stale graph and mutation during metadata capture`() {
        val f = fixture(); val snapshot = apiSnapshot(f)
        assertEquals(409, assertFailsWith<WebAccessDenied> { captureValidationHistory(
            RepairRecordedHistorySelection(expectedGraphSha256 = "9".repeat(64)), { "v1" }, { RepairHistoryReadResult.recorded(snapshot) }) }.status)
        for (change in listOf("version", "graph", "status")) {
            var reads = 0
            assertEquals(409, assertFailsWith<WebAccessDenied> { captureValidationHistory(RepairRecordedHistorySelection(),
                { if (reads == 2 && change == "version") "v2" else "v1" }, {
                    reads++
                    if (reads == 2 && change == "status") RepairHistoryReadResult.unavailable()
                    else RepairHistoryReadResult.recorded(if (reads == 2 && change == "graph") apiSnapshot(f, digest = "9".repeat(64)) else snapshot)
                }) }.status)
        }
    }
    @Test fun `validation discovery withholds private owner and candidate references and all their commitments`() {
        val f = fixture(); val base = apiSnapshot(f)
        for (privateOwner in listOf(true, false)) {
            val run = base.runs.single().copy(identity = RepairRecordedIdentity(if (privateOwner) "/PRIVATE-owner" else "run_1", privateOwner),
                baselineValidationObservation = f.binding.copy(candidate = RepairRecordedIdentity("/PRIVATE-candidate", true)))
            val snapshot = RepairHistorySnapshot(graph, 4, RepairRecordedGraphWire.COMPACT, base.corpusSha256,
                base.publishedHead, null, null, listOf(run), emptyList(), null, emptyList())
            val result = webValidationHistory(apiJob, apiRun, discoveryCapture(snapshot))
            assertFalse("PRIVATE" in result.toString())
            val row = result.getValue("items").jsonArray.single().jsonObject
            assertTrue(row.getValue("identityWithheld").jsonPrimitive.boolean)
            assertTrue(row.getValue("hasReceipt").jsonPrimitive.boolean); assertFalse(row.getValue("canInspect").jsonPrimitive.boolean)
            for (key in listOf("candidateId", "sourceSha256", "corpusSha256")) assertEquals(JsonNull, row.getValue(key))
        }
    }
    @Test fun `validation discovery retains selected historical corpus separately from current corpus`() {
        val f = fixture(); val result = webValidationHistory(apiJob, apiRun, discoveryCapture(discoverySnapshot(f, count = 1, pending = false)))
        assertEquals("d".repeat(64), result.getValue("corpusSha256").jsonPrimitive.content)
        for (row in result.getValue("items").jsonArray) {
            assertEquals(f.binding.proof.regressionCorpusSha256, row.jsonObject.getValue("corpusSha256").jsonPrimitive.content)
            assertTrue(row.jsonObject.getValue("canInspect").jsonPrimitive.boolean)
        }
        val base = apiSnapshot(f)
        val missing = RepairHistorySnapshot(graph, 4, RepairRecordedGraphWire.COMPACT, base.corpusSha256,
            base.publishedHead, null, null, listOf(base.runs.single().copy(baselineValidationObservation = null)),
            emptyList(), null, emptyList())
        val row = webValidationHistory(apiJob, apiRun, discoveryCapture(missing)).getValue("items").jsonArray.single().jsonObject
        assertFalse(row.getValue("hasReceipt").jsonPrimitive.boolean); assertFalse(row.getValue("canInspect").jsonPrimitive.boolean)
        for (key in listOf("candidateId", "sourceSha256", "corpusSha256", "normalOutcome")) assertEquals(JsonNull, row.getValue(key))
    }
    @Test fun `validation history and receipt reads share admission and release it after failure`() {
        val f = fixture(); lateinit var reports: WebRevisionValidationReports
        reports = WebRevisionValidationReports { _, _, _ ->
            assertEquals(429, assertFailsWith<WebAccessDenied> { reports.history(apiJob, apiRun, null) { _, _, _ -> error("busy") } }.status)
            apiCapture(f)
        }
        assertFailsWith<IllegalStateException> { reports.history(apiJob, apiRun, null) { _, _, _ ->
            assertEquals(429, assertFailsWith<WebAccessDenied> { reports.read(apiJob, apiRun, apiQuery) }.status)
            error("authored failure")
        } }
        assertEquals("available", reports.read(apiJob, apiRun, apiQuery).getValue("state").jsonPrimitive.content)
        val value = reports.history(apiJob, apiRun, null) { _, _, _ -> discoveryCapture(apiSnapshot(f)) }
        assertEquals("recorded", value.getValue("state").jsonPrimitive.content)
    }
    @Test fun `source inventory content manifest ordering roles and graph bounds precede comparison authority`() {
        val f = fixture(); val original = AuthoredValidationReceiptMetadata.snapshot
        val files = original.getValue("files").jsonArray
        fun snapshot(rows: JsonArray, manifest: String = sha256(OracleJson.canonicalBytes(rows))) =
            JsonObject(original + mapOf("files" to rows, "manifestSha256" to JsonPrimitive(manifest)))
        val changed = JsonArray(files.mapIndexed { index, element -> if (index == 0)
            JsonObject(element.jsonObject + ("sha256" to JsonPrimitive("a".repeat(64)))) else element })
        val invalid = listOf(snapshot(changed), snapshot(changed, original.getValue("manifestSha256").jsonPrimitive.content),
            snapshot(JsonArray(files.reversed())), snapshot(JsonArray(files + files.first())),
            snapshot(JsonArray(files.map { JsonObject(it.jsonObject + ("mode" to JsonPrimitive(420))) })),
            snapshot(JsonArray(files.map { JsonObject(it.jsonObject + ("role" to JsonPrimitive("source"))) })))
        for (value in invalid) {
            val bad = rebind(f, JsonObject(f.root + ("sourceSnapshot" to value)))
            corrupt(bad); assertEquals("invalid", apiReport(bad).getValue("state").jsonPrimitive.content)
            assertFalse("Recorded exact-byte comparisons</caption>" in html(bad))
        }
        val small = f.copy(binding = f.binding.copy(context = AuthoredValidationReceiptMetadata.context.copy(
            budget = RepairResourceBudget(maximumSourceFiles = 1, maximumContextFiles = 1,
                maximumStagingDirectories = 1, maximumPatchFiles = 1))))
        corrupt(small)
    }
    @Test fun `runtime digest tools normalized mounts and profile bindings precede comparison authority`() {
        val f = fixture(); val original = AuthoredValidationReceiptMetadata.runtime
        val configuration = original.getValue("runtime").jsonObject
        fun configured(fields: Map<String, JsonElement>) = JsonObject(original +
            ("runtime" to JsonObject(configuration + fields)))
        val variants = listOf(JsonObject(original + ("sandboxConfigurationSha256" to JsonPrimitive("a".repeat(64)))),
            configured(mapOf("tools" to JsonObject(emptyMap()))),
            configured(mapOf("outputTmpfs" to JsonPrimitive("/PRIVATE-source/nested"))),
            configured(mapOf("sandboxConfigurationFile" to JsonPrimitive("relative"))),
            configured(mapOf("profileId" to JsonPrimitive("unrelated"))))
        for (runtime in variants) for (recompute in listOf(false, true)) {
            val digest = if (recompute) sha256(OracleJson.canonicalBytes(runtime)) else f.binding.proof.runtimeSha256
            val bad = rebind(f, JsonObject(f.root + mapOf("runtimeConfiguration" to runtime, "runtimeSha256" to JsonPrimitive(digest))))
                .let { it.copy(binding = it.binding.copy(proof = it.binding.proof.copy(runtimeSha256 = digest))) }
            // A changed but structurally valid configuration with its matching digest is valid metadata.
            if (runtime == variants.first() && recompute) assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(bad).state)
            else corrupt(bad)
        }
    }
    @Test fun `self consistent substituted reference and candidate outputs cannot replace the durable observations`() {
        val f = fixture(count = 21)
        val first = output(f, 41, mapOf("stdoutBase64" to encoded("unrelated".toByteArray())))
        val both = output(first, 42, mapOf("stdoutBase64" to encoded("unrelated".toByteArray())))
        val forged = both.copy(binding = both.binding.copy(expectedObservationsSha256 = f.binding.expectedObservationsSha256))
        for (number in listOf(1, 2)) {
            assertEquals(RecordedRepairValidationCaseState.CORRUPT, page(forged, number).state)
            val report = apiReport(forged, casePage = number)
            assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
        }
        assertFalse("Recorded exact-byte comparisons</caption>" in html(forged))
    }
    @Test fun `missing graph context and durable reference commitments cannot produce a validation result`() {
        val f = fixture()
        for (binding in listOf(f.binding.copy(context = null), f.binding.copy(expectedObservationsSha256 = null))) {
            val report = apiReport(f.copy(binding = binding))
            assertEquals("partial", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
        }
        val compilation = fixture(outcome = RepairValidationObservedOutcome.COMPILE_VALID)
        assertEquals("available", apiReport(compilation.copy(binding = compilation.binding.copy(expectedObservationsSha256 = null)))
            .getValue("state").jsonPrimitive.content)
    }
    private fun withBehaviorBudget(f: Fixture, budget: RepairResourceBudget): Fixture {
        val context = requireNotNull(f.binding.context).copy(budget = budget)
        val changed = rebind(f, JsonObject(f.root +
            ("behaviorBudgetEvidence" to GeneratedCValidationBudgetPolicy.DEFAULT.evidence(budget))))
        return changed.copy(binding = changed.binding.copy(context = context))
    }
    @Test fun `case inspection requires the exact graph and host behavior budget evidence`() {
        val f = fixture()
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(f).state)
        val foreign = GeneratedCValidationBudgetPolicy.DEFAULT.evidence(RepairResourceBudget(maximumBehaviorExecutionMillis = 4999))
        for (evidence in listOf(JsonNull, JsonObject(emptyMap()), foreign)) {
            val bad = rebind(f, JsonObject(f.root + ("behaviorBudgetEvidence" to evidence)))
            corrupt(bad)
            val report = apiReport(bad)
            assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
        }
    }
    @Test fun `per stream graph limits cover build reference and candidate output before case exposure`() {
        val budget = RepairResourceBudget(maximumBehaviorStdoutBytes = 3, maximumBehaviorStderrBytes = 3,
            maximumBehaviorOutputBytes = 64)
        for (index in 0..2) for (field in listOf("stdoutBase64", "stderrBase64")) {
            var changed = output(fixture(count = 1), index, mapOf(field to encoded(byteArrayOf(1, 2, 3))))
            if (index != 0) changed = rebind(changed, JsonObject(changed.root + ("matches" to JsonPrimitive(false))))
            val atLimit = withBehaviorBudget(changed, budget)
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(atLimit).state)
            val exceeded = if (field == "stdoutBase64") budget.copy(maximumBehaviorStdoutBytes = 2)
                else budget.copy(maximumBehaviorStderrBytes = 2)
            val bad = withBehaviorBudget(changed, exceeded)
            corrupt(bad)
            val report = apiReport(bad)
            assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("validationCases"))
        }
    }
    @Test fun `cumulative graph output limits include build and later scopes outside the selected page`() {
        val f = fixture(count = 21)
        val budget = RepairResourceBudget(maximumBehaviorStdoutBytes = 2, maximumBehaviorStderrBytes = 1,
            maximumBehaviorOutputBytes = 129)
        val atLimit = withBehaviorBudget(f, budget)
        val bad = withBehaviorBudget(f, budget.copy(maximumBehaviorOutputBytes = 128))
        for (number in listOf(1, 2)) {
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(atLimit, number).state)
            assertEquals(RecordedRepairValidationCaseState.CORRUPT, page(bad, number).state)
            assertTrue(page(bad, number).cases.isEmpty())
            val report = apiReport(bad, casePage = number)
            assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
        }
        assertFalse("Recorded exact-byte comparisons</caption>" in html(bad))
    }
    @Test fun `graph behavior budgets cannot exceed any independent host ceiling`() {
        val f = fixture()
        val boundary = RepairResourceBudget(maximumBehaviorExecutionMillis = 30000)
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(withBehaviorBudget(f, boundary)).state)
        val over = listOf(boundary.copy(maximumBehaviorStdoutBytes = 8L * 1024 * 1024 + 1),
            boundary.copy(maximumBehaviorStderrBytes = 8L * 1024 * 1024 + 1),
            boundary.copy(maximumBehaviorOutputBytes = 16L * 1024 * 1024 + 1),
            boundary.copy(maximumBehaviorExecutionMillis = 30001))
        for (budget in over) corrupt(withBehaviorBudget(f, budget))
    }
    @Test fun `HTML withholds case rows and previews for missing corrupt unlinked diffs or withheld identities`() {
        val f = fixture(mismatch = true)
        val pages = listOf(html(f, diffBytes = null), html(f, diffBytes = byteArrayOf(1)), html(f, diffTarget = false),
            html(f, ownerWithheld = true), html(f.copy(binding = f.binding.copy(candidate = f.binding.candidate.copy(rawIdentityWithheld = true)))))
        for (rendered in pages) {
            assertTrue("case comparisons are withheld" in rendered)
            assertFalse("Recorded exact-byte comparisons</caption>" in rendered)
            assertFalse("Exact byte prefix (hexadecimal)" in rendered)
            assertFalse("1 matched; 1 mismatched" in rendered)
        }
        assertTrue("Recorded exact-byte comparisons</caption>" in html(f))
    }

    private fun mismatchPagesFixture(count: Int, vararg ordinals: Int): Fixture {
        var value = fixture(count = count)
        for (ordinal in ordinals) {
            require(ordinal in 1..count)
            value = output(value, ordinal * 2, mapOf("stdoutBase64" to encoded(byteArrayOf(0, -2))))
        }
        return rebind(value, JsonObject(value.root + ("matches" to JsonPrimitive(ordinals.isEmpty()))))
    }
    @Test fun `mismatch navigation skips matching pages while retaining the full checked receipt counts`() {
        val f = mismatchPagesFixture(61, 22, 61)
        val expected = listOf(Triple(2, null, 2), Triple(2, null, 4), Triple(2, 2, 4), Triple(2, 2, null))
        for (number in 1..4) {
            val value = page(f, number)
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, value.state)
            assertEquals(expected[number - 1], Triple(value.firstMismatchPage, value.previousMismatchPage, value.nextMismatchPage))
            assertEquals(61, value.inputCount); assertEquals(59, value.matchedCount)
            assertTrue(value.cases.size <= 20)
            assertEquals((1..61).filter { (it - 1) / 20 + 1 == number }, value.cases.map { it.ordinal })
        }
    }
    @Test fun `mismatch page boundaries deduplicate several differences on the same page`() {
        val f = mismatchPagesFixture(41, 1, 20, 21, 40, 41)
        for (number in 1..3) {
            val value = page(f, number)
            assertEquals(1, value.firstMismatchPage)
            assertEquals((number - 1).takeIf { it > 0 }, value.previousMismatchPage)
            assertEquals((number + 1).takeIf { it <= 3 }, value.nextMismatchPage)
            assertEquals(36, value.matchedCount)
        }
        val unavailable = page(f, Int.MAX_VALUE)
        assertEquals(RecordedRepairValidationCaseState.OUT_OF_RANGE, unavailable.state)
        assertNull(unavailable.firstMismatchPage); assertNull(unavailable.previousMismatchPage); assertNull(unavailable.nextMismatchPage)
    }
    @Test fun `matching compile only and compile failed observations never invent mismatch pages`() {
        for (outcome in RepairValidationObservedOutcome.entries) {
            val f = fixture(count = 21, outcome = outcome)
            val value = page(f)
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, value.state)
            assertNull(value.firstMismatchPage); assertNull(value.previousMismatchPage); assertNull(value.nextMismatchPage)
            val detail = apiReport(f).getValue("validationCases").jsonObject
            for (name in listOf("firstMismatchPage", "previousMismatchPage", "nextMismatchPage")) assertEquals(JsonNull, detail.getValue(name))
        }
    }
    @Test fun `corrupt later evidence withholds every mismatch link as well as case comparisons`() {
        val f = mismatchPagesFixture(61, 22, 61)
        val changedScopes = f.root.getValue("scopes").jsonArray.toMutableList()
        changedScopes[122] = JsonObject(changedScopes[122].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-other")))
        val bad = scopes(f, changedScopes)
        val value = page(bad)
        assertEquals(RecordedRepairValidationCaseState.CORRUPT, value.state)
        assertNull(value.firstMismatchPage); assertNull(value.previousMismatchPage); assertNull(value.nextMismatchPage)
        val report = apiReport(bad)
        assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
        assertEquals(JsonNull, report.getValue("validationCases"))
        assertFalse("Validation mismatch pages" in html(bad))
    }
    @Test fun `API and HTML mismatch links retain graph owner source corpus and receipt identity`() {
        val f = mismatchPagesFixture(61, 22, 61)
        val report = apiReport(f, casePage = 3); val detail = report.getValue("validationCases").jsonObject
        assertEquals(2, detail.getValue("firstMismatchPage").jsonPrimitive.int)
        assertEquals(2, detail.getValue("previousMismatchPage").jsonPrimitive.int)
        assertEquals(4, detail.getValue("nextMismatchPage").jsonPrimitive.int)
        assertEquals(graph, detail.getValue("graphSha256").jsonPrimitive.content)
        assertEquals(f.binding.proof.sourceRevisionSha256, detail.getValue("sourceSha256").jsonPrimitive.content)
        assertEquals(f.binding.proof.regressionCorpusSha256, detail.getValue("corpusSha256").jsonPrimitive.content)
        assertEquals(apiReport(f).getValue("reportId"), report.getValue("reportId"))
        val rendered = html(f, 3)
        assertTrue("Validation mismatch pages" in rendered); assertTrue("First page with a mismatch" in rendered)
        assertTrue("Previous page with a mismatch" in rendered); assertTrue("Next page with a mismatch" in rendered)
        assertTrue("historyValidationPage=2" in rendered); assertTrue("historyValidationPage=4" in rendered)
        assertTrue("historyGraph=$graph" in rendered); assertTrue("historyRunEvidence=run_00000001" in rendered)
        assertFalse("PRIVATE" in rendered)
    }

    @Test fun `complete comparison bitmap includes every mismatch beyond the selected page`() {
        val f = mismatchPagesFixture(61, 1, 9, 21, 61)
        for (number in 1..4) {
            val value = page(f, number)
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, value.state)
            val index = requireNotNull(value.comparisonIndex)
            assertEquals("0101100000000010", index.mismatchBitmapHex)
            assertEquals(f.binding.expectedObservationsSha256, index.referenceObservationsSha256)
            assertEquals(57, value.matchedCount)
        }
    }
    @Test fun `uncompared unavailable out of range and corrupt evidence has no complete comparison index`() {
        for (outcome in RepairValidationObservedOutcome.entries) {
            val value = page(fixture(count = 9, outcome = outcome))
            if (outcome == RepairValidationObservedOutcome.BEHAVIOR_CHECKED)
                assertEquals("0000", requireNotNull(value.comparisonIndex).mismatchBitmapHex)
            else assertNull(value.comparisonIndex)
        }
        val f = fixture(count = 21)
        assertNull(page(f.copy(binding = f.binding.copy(context = null))).comparisonIndex)
        assertNull(page(f, 3).comparisonIndex)
        val rows = f.root.getValue("scopes").jsonArray.toMutableList()
        rows[42] = JsonObject(rows[42].jsonObject + ("inputId" to JsonPrimitive("PRIVATE-other")))
        assertNull(page(scopes(f, rows)).comparisonIndex)
    }
    @Test fun `complete comparison reference commitment follows full durable observations outside the page`() {
        val f = fixture(count = 61)
        val changedReference = output(f, 121, mapOf("stdoutBase64" to encoded(byteArrayOf(1, 2))))
        val changedBoth = output(changedReference, 122, mapOf("stdoutBase64" to encoded(byteArrayOf(1, 2))))
        val first = requireNotNull(page(f).comparisonIndex)
        val second = requireNotNull(page(changedBoth).comparisonIndex)
        assertEquals(first.mismatchBitmapHex, second.mismatchBitmapHex)
        assertNotEquals(first.referenceObservationsSha256, second.referenceObservationsSha256)
        assertEquals(changedBoth.binding.expectedObservationsSha256, second.referenceObservationsSha256)
    }
    @Test fun `API exposes only the checked compact comparison index with the selected receipt bindings`() {
        val f = mismatchPagesFixture(21, 21)
        val report = apiReport(f)
        val cases = report.getValue("validationCases").jsonObject
        val index = cases.getValue("comparisonIndex").jsonObject
        assertEquals("000010", index.getValue("mismatchBitmapHex").jsonPrimitive.content)
        assertEquals(f.binding.expectedObservationsSha256, index.getValue("referenceObservationsSha256").jsonPrimitive.content)
        assertEquals(setOf("mismatchBitmapHex", "referenceObservationsSha256"), index.keys)
        assertEquals(f.binding.proof.regressionCorpusSha256, cases.getValue("corpusSha256").jsonPrimitive.content)
        assertFalse("PRIVATE" in index.toString())
    }

    private fun inputBudget(f: Fixture, budget: RepairResourceBudget) = f.copy(binding = f.binding.copy(
        context = requireNotNull(f.binding.context).copy(budget = budget)))

    private fun inputCorpus(f: Fixture, inputs: JsonArray): Fixture {
        require(inputs.size == f.root.getValue("inputs").jsonArray.size)
        val corpus = recordedNormalValidationCorpusSha256(inputs)
        val proof = f.binding.proof.copy(regressionCorpusSha256 = corpus)
        val invocation = RepairValidationInvocation(nonce, "run_00000001", f.binding.candidate.value,
            proof.sourceRevisionSha256, proof.profileSha256, proof.indexSha256, corpus)
        val rows = f.root.getValue("scopes").jsonArray.mapIndexed { index, scope ->
            if (index == 0) scope else JsonObject(scope.jsonObject +
                ("inputId" to inputs[(index - 1) / 2].jsonObject.getValue("id")))
        }
        return rebind(f.copy(binding = f.binding.copy(proof = proof, invocationSha256 = invocation.commitmentSha256())),
            JsonObject(f.root + mapOf("inputs" to inputs, "regressionCorpusSha256" to JsonPrimitive(corpus), "scopes" to JsonArray(rows))))
    }

    @Test fun `selected corpus count and byte limits include inputs outside the visible case page`() {
        val f = fixture(count = 21)
        val budget = RepairResourceBudget(maximumRegressionInputs = 21, maximumRegressionInputBytes = 357)
        for (number in listOf(1, 2)) {
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(inputBudget(f, budget), number).state)
            for (limit in listOf(budget.copy(maximumRegressionInputs = 20), budget.copy(maximumRegressionInputBytes = 356))) {
                val bad = inputBudget(f, limit)
                assertEquals(RecordedRepairValidationCaseState.CORRUPT, page(bad, number).state)
                assertTrue(page(bad, number).cases.isEmpty())
                val report = apiReport(bad, casePage = number)
                assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
                assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
            }
        }
    }

    @Test fun `input budget counts all UTF8 argument and identity bytes plus decoded stdin`() {
        val original = fixture(count = 1)
        val row = JsonObject(original.root.getValue("inputs").jsonArray.single().jsonObject + mapOf(
            "args" to JsonArray(listOf(JsonPrimitive("é"), JsonPrimitive("z"))),
            "stdinBase64" to encoded(byteArrayOf(0, 1))))
        val f = inputCorpus(original, JsonArray(listOf(row)))
        val budget = RepairResourceBudget(maximumRegressionArguments = 2, maximumRegressionInputBytes = 22)
        val atLimit = inputBudget(f, budget)
        assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(atLimit).state)
        assertEquals("available", apiReport(atLimit).getValue("state").jsonPrimitive.content)
        assertNotEquals(original.binding.proof.regressionCorpusSha256, f.binding.proof.regressionCorpusSha256)
        for (limit in listOf(budget.copy(maximumRegressionArguments = 1), budget.copy(maximumRegressionInputBytes = 21))) {
            val bad = inputBudget(f, limit)
            corrupt(bad)
            assertEquals("invalid", apiReport(bad).getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, apiReport(bad).getValue("validationCases"))
        }
    }

    @Test fun `hash rebound input identities and arguments must satisfy the canonical nonblank and NUL policy`() {
        val f = fixture(count = 1)
        val original = f.root.getValue("inputs").jsonArray.single().jsonObject
        val variants = listOf(original + ("id" to JsonPrimitive("")), original + ("id" to JsonPrimitive(" ")),
            original + ("id" to JsonPrimitive("\u0000")),
            original + ("args" to JsonArray(listOf(JsonPrimitive("bad\u0000argument")))))
        for (fields in variants) {
            val bad = inputCorpus(f, JsonArray(listOf(JsonObject(fields))))
            assertEquals(sha256(bad.bytes), bad.binding.primary.sha256)
            assertFalse(checked(bad).casePage?.state == RecordedRepairValidationCaseState.AVAILABLE)
            val report = apiReport(bad)
            assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
            assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
            assertFalse("Recorded exact-byte comparisons</caption>" in html(bad))
        }
    }

    @Test fun `every retained executable requires its exact shape role and immutable mode before case exposure`() {
        for (outcome in RepairValidationObservedOutcome.entries) {
            val f = fixture(outcome = outcome)
            assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(f).state)
            for (name in listOf("originalExecutable", "rebuiltExecutable")) {
                val executable = f.root.getValue(name) as? JsonObject ?: continue
                val variants = listOf(executable - "role", executable - "mode", executable - "bytes",
                    executable + ("extra" to JsonPrimitive(true)),
                    executable + ("role" to JsonPrimitive(if (name == "originalExecutable") "candidate" else "reference")),
                    executable + ("role" to JsonPrimitive(1)), executable + ("mode" to JsonPrimitive(292)),
                    executable + ("mode" to JsonPrimitive("320")))
                for (fields in variants) {
                    val bad = rebind(f, JsonObject(f.root + (name to JsonObject(fields))))
                    corrupt(bad)
                    val report = apiReport(bad)
                    assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
                    assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
                    assertFalse("Recorded exact-byte comparisons</caption>" in html(bad))
                }
            }
        }
    }

    @Test fun `retained executable byte lengths require a positive integer without narrowing valid long metadata`() {
        val f = fixture()
        for (name in listOf("originalExecutable", "rebuiltExecutable")) {
            val executable = f.root.getValue(name).jsonObject
            for (bytes in listOf(JsonPrimitive(0), JsonPrimitive(-1), JsonPrimitive("1"), JsonPrimitive(1.5),
                    JsonPrimitive(true), JsonNull)) {
                val bad = rebind(f, JsonObject(f.root + (name to JsonObject(executable + ("bytes" to bytes)))))
                corrupt(bad)
                val report = apiReport(bad)
                assertEquals("invalid", report.getValue("state").jsonPrimitive.content)
                assertEquals(JsonNull, report.getValue("summary")); assertEquals(JsonNull, report.getValue("validationCases"))
            }
            for (bytes in listOf(1L, Long.MAX_VALUE)) {
                val valid = rebind(f, JsonObject(f.root + (name to JsonObject(executable + ("bytes" to JsonPrimitive(bytes))))))
                assertEquals(RecordedRepairValidationCaseState.AVAILABLE, page(valid).state)
                assertEquals("available", apiReport(valid).getValue("state").jsonPrimitive.content)
            }
        }
    }

}
