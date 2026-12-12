package decompengine.oracle.gcc

import decompengine.oracle.behavior.BehaviorRevisionArchivedInputsV1
import decompengine.oracle.behavior.BehaviorRevisionMismatchLedgerLimitsV1
import decompengine.oracle.behavior.BehaviorRevisionMismatchLedgerV1
import decompengine.oracle.behavior.BehaviorRevisionMismatchLedgerV1Store
import decompengine.oracle.core.DescriptorBoundAtomicStateFile
import decompengine.oracle.core.DescriptorBoundStateFaultInjector
import decompengine.oracle.core.DescriptorBoundStateFaultPoint
import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.OracleSchemas
import decompengine.oracle.core.StrictJsonLimits
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class GccDriverBehaviorMismatchLedgerTest {
    @Test
    fun `mismatch identities stay stable across reruns and candidate source revisions`() = withFixture { fixture ->
        val failing: (String, JsonObject) -> JsonObject = { id, case ->
            when (id) {
                "compile-file" -> case.with("exitCode", JsonPrimitive(1))
                "metadata-version" -> case.with("stdout", blob("gcc (reconstructed) 16.2.0\n".encodeToByteArray()))
                else -> case
            }
        }
        val first = fixture.append("run-1", REVISION_A, null, failing)
        val rerun = fixture.append("run-2", REVISION_A, first, failing)
        val revised = fixture.append("run-3", REVISION_B, rerun) { id, case ->
            when (id) {
                "compile-file" -> case.with("exitCode", JsonPrimitive(1))
                "linking" -> case.with("artifacts", JsonArray(listOf(
                    artifact("linked.bin", "RELINKED\n".encodeToByteArray(), case.array("artifacts").single().string("mode")),
                )))
                else -> case
            }
        }
        val clean = fixture.append("run-4", REVISION_C, revised)

        // The identities are recomputed here from the documented rule, not read back from the ledger.
        val exitCode = independentMismatchId("compile-file", "exit-code")
        val stdout = independentMismatchId("metadata-version", "stdout")
        val artifact = independentMismatchId("linking", "artifact-content:linked.bin")
        assertEquals(listOf(exitCode, stdout).sorted(), first.mismatchIds)
        assertEquals(first.mismatchIds, rerun.mismatchIds)
        assertEquals(first.openMismatchIds, rerun.openMismatchIds)
        assertEquals(listOf(artifact, exitCode, stdout).sorted(), revised.mismatchIds)
        assertEquals(listOf(artifact, exitCode).sorted(), revised.openMismatchIds)
        assertEquals(revised.mismatchIds, clean.mismatchIds)
        assertEquals(emptyList(), clean.openMismatchIds)
        assertEquals(6, clean.mismatchOccurrences)
        assertEquals(4, clean.eventCount)

        val document = document(clean)
        val index = document.array("mismatchIndex").associateBy { it.string("mismatchId") }
        assertEquals(listOf(1, 2, 3), index.getValue(exitCode).ints("sequences"))
        assertEquals(
            listOf(REVISION_A.sourceRevisionSha256, REVISION_B.sourceRevisionSha256).sorted(),
            index.getValue(exitCode).strings("candidateSourceRevisions"),
        )
        assertEquals(listOf(1, 2), index.getValue(stdout).ints("sequences"))
        assertEquals(listOf(REVISION_A.sourceRevisionSha256), index.getValue(stdout).strings("candidateSourceRevisions"))
        assertEquals(listOf(3), index.getValue(artifact).ints("sequences"))
        assertEquals(setOf("absent-at-latest-event"), index.values.map { it.string("state") }.toSet())
        assertEquals("open", document(revised).array("mismatchIndex").single { it.string("mismatchId") == exitCode }.string("state"))

        // A later clean revision retains every earlier failure and still confers no authority.
        val summary = document.obj("summary")
        assertEquals(3, summary.int("distinctMismatchIds"))
        assertEquals(0, summary.int("openMismatchIds"))
        assertEquals(3, summary.int("distinctCandidateSourceRevisions"))
        assertFalse(clean.releaseEligible)
        assertFalse(clean.scoringAuthority)
        assertEquals("integrity-only-replayable-candidate-observations-v1", clean.authority)
        assertEquals(JsonPrimitive(false), document.getValue("releaseEligible"))
        assertEquals("untrusted-caller-supplied", document.string("observationAuthority"))
        OracleSchemas.validate("behavior-revision-mismatch-ledger-v1", document)
    }

    @Test
    fun `every occurrence carries exact source module and revision attribution`() = withFixture { fixture ->
        val failing: (String, JsonObject) -> JsonObject = { id, case ->
            if (id == "preprocess-stdin") case.with("stderr", blob("cc1: fatal error\n".encodeToByteArray())) else case
        }
        val first = fixture.append("run-1", REVISION_A, null, failing)
        val second = fixture.append("run-2", REVISION_B, first, failing)
        val third = fixture.append("run-3", REVISION_C, second, failing)
        val document = document(third)
        val events = document.array("events")

        val scope = document.obj("scope")
        assertEquals("gcc-16-2-0-driver-behavior", scope.string("profileId"))
        assertEquals("driver-release", scope.string("module"))
        assertEquals("gcc-driver-16.2.0", scope.obj("oracle").string("id"))
        assertEquals("78d4ac73dd391005b895a6148cd9831e28e1208b", scope.obj("oracle").string("sourceRevision"))
        assertEquals(
            mapOf(
                "behavior-corpus" to sha256(PROFILE.resolve("behavior-corpus.json")),
                "build-record" to sha256(PROFILE.resolve("build-record.json")),
                "oracle-manifest" to sha256(PROFILE.resolve("oracle-manifest.json")),
                "source-lock" to sha256(PROFILE.resolve("source-lock.json")),
            ),
            scope.array("archivedInputs").associate { it.string("role") to it.string("sha256") },
        )
        assertEquals(sha256(PROFILE.resolve("behavior-corpus-evidence.json")), scope.obj("referenceObservation").string("sha256"))

        listOf(REVISION_A, REVISION_B, REVISION_C).forEachIndexed { index, revision ->
            val candidate = events[index].obj("candidate")
            assertEquals(revision.sourceRevisionSha256, candidate.string("sourceRevisionSha256"))
            assertEquals(OracleArtifacts.sha256(revision.executable), candidate.obj("executable").string("sha256"))
            assertEquals(
                revision.modules.toSortedMap(),
                candidate.array("modules").associate { it.string("moduleId") to it.string("sourceRevisionSha256") },
            )
            val mismatch = events[index].array("mismatches").single()
            assertEquals(independentMismatchId("preprocess-stdin", "stderr"), mismatch.string("mismatchId"))
            assertEquals("driver-release", mismatch.string("module"))
            assertEquals("preprocess-stdin", mismatch.string("caseId"))
            assertEquals(OracleArtifacts.sha256("cc1: fatal error\n".encodeToByteArray()), mismatch.obj("observed").string("sha256"))
        }

        // The persisted occurrence follows the module revisions that changed between events.
        assertEquals(JsonNull, events[0].obj("moduleChanges").getValue("previousSequence"))
        val toB = events[1].obj("moduleChanges")
        assertEquals(1, toB.int("previousSequence"))
        assertEquals(emptyList(), toB.strings("added"))
        assertEquals(emptyList(), toB.strings("removed"))
        assertEquals(2, toB.int("unchanged"))
        val revisedB = toB.array("revised").single()
        assertEquals("opts-common", revisedB.string("moduleId"))
        assertEquals(REVISION_A.modules.getValue("opts-common"), revisedB.string("previousSourceRevisionSha256"))
        assertEquals(REVISION_B.modules.getValue("opts-common"), revisedB.string("sourceRevisionSha256"))
        val toC = events[2].obj("moduleChanges")
        assertEquals(listOf("collect-utils"), toC.strings("added"))
        assertEquals(listOf("spec-eval"), toC.strings("removed"))
        assertEquals(listOf("gcc-main"), toC.array("revised").map { it.string("moduleId") })
        assertEquals(1, toC.int("unchanged"))

        // One source revision cannot be re-attributed to another module revision set.
        val contradictory = REVISION_A.copy(modules = REVISION_A.modules + ("gcc-main" to digest("gcc-main@forged")))
        val failure = assertFailsWith<IllegalArgumentException> { fixture.append("run-4", contradictory, third, failing) }
        assertTrue(failure.message!!.contains("attributed to different module revisions"), failure.message)
    }

    @Test
    fun `one executable digest has a single byte length across the lineage on append and replay`() = withFixture { fixture ->
        val first = fixture.append("run-1", REVISION_A)
        val second = fixture.append("run-2", REVISION_B, first)
        val reused = REVISION_C.copy(executable = REVISION_A.executable)
        val third = fixture.observationDocument("run-3", reused)
        val valid = fixture.appendDocument(third, second)
        val ledger = document(valid)
        assertEquals(2, ledger.obj("summary").int("distinctCandidateExecutables"))

        val candidate = third.obj("candidate")
        val wrongSize = candidate.obj("executable").with("bytes", JsonPrimitive(reused.executable.size + 1))
        val changedCandidate = candidate.with("executable", wrongSize)
        val changed = third.with("candidate", changedCandidate)
        val appendFailure = assertFailsWith<IllegalArgumentException> { fixture.appendDocument(changed, second) }
        assertTrue(appendFailure.message!!.contains("different byte lengths"), appendFailure.message)

        // The last event and its retained observation agree, including the new integrity pin.
        // Only the first event contradicts this executable's length.
        val observationBytes = OracleJson.canonicalBytes(changed, LEDGER_JSON_LIMITS)
        val events = ledger.array("events")
        val last = events.last()
            .with("candidate", changedCandidate)
            .with("observationBytes", JsonPrimitive(observationBytes.size))
            .with("observationSha256", JsonPrimitive(OracleArtifacts.sha256(observationBytes)))
            .with("observationBase64", JsonPrimitive(Base64.getEncoder().encodeToString(observationBytes)))
        val snapshot = OracleJson.canonicalBytes(ledger.with("events", JsonArray(events.dropLast(1) + last)), LEDGER_JSON_LIMITS)
        val path = fixture.writePrivate("contradictory-length.json", snapshot)
        val replayFailure = assertFailsWith<IllegalArgumentException> {
            BehaviorRevisionMismatchLedgerV1Store.replay(
                path, OracleArtifacts.sha256(snapshot), GccDriverBehaviorMismatchLedger.profile, fixture.inputs,
            )
        }
        assertTrue(replayFailure.message!!.contains("different byte lengths"), replayFailure.message)
    }

    @Test
    fun `published snapshots replay byte for byte from separately archived inputs and retained observations`() = withFixture { fixture ->
        val failing: (String, JsonObject) -> JsonObject = { id, case ->
            if (id == "compile-stdin") case.with("exitCode", JsonPrimitive(4)) else case
        }
        val directory = fixture.privateDirectory("lineage")
        val first = fixture.publish(directory, "run-1", REVISION_A, null, failing)
        val second = fixture.publish(directory, "run-2", REVISION_A, first, failing)
        val third = fixture.publish(directory, "run-3", REVISION_B, second)
        assertEquals(setOf("ledger-0001.json", "ledger-0002.json", "ledger-0003.json"), fileNames(directory))

        // Reproduction uses an independent archive copy and none of the original observation files.
        fixture.deleteObservations()
        val archive = fixture.archiveCopy("archive")
        listOf(first, second, third).forEachIndexed { index, published ->
            val path = directory.resolve("ledger-000${index + 1}.json")
            val replayed = BehaviorRevisionMismatchLedgerV1Store.replay(
                path, published.ledgerSha256, GccDriverBehaviorMismatchLedger.profile, archive,
            )
            assertContentEquals(Files.readAllBytes(path), replayed.canonicalBytes)
            assertEquals(OracleArtifacts.sha256(Files.readAllBytes(path)), replayed.ledgerSha256)
            assertEquals(published.mismatchIds, replayed.mismatchIds)
            assertEquals(index + 1, replayed.eventCount)
        }
        // Each snapshot binds the digest of its exact predecessor.
        val events = document(third).array("events")
        assertEquals(JsonNull, events[0].getValue("previousLedgerSha256"))
        assertEquals(first.ledgerSha256, events[1].string("previousLedgerSha256"))
        assertEquals(second.ledgerSha256, events[2].string("previousLedgerSha256"))
        assertEquals(second.ledgerSha256, document(third).string("previousLedgerSha256"))

        // Writing is deterministic: an independent lineage over the same inputs yields the same bytes.
        val again = fixture.privateDirectory("lineage-again")
        val one = fixture.publish(again, "run-1", REVISION_A, null, failing)
        val two = fixture.publish(again, "run-2", REVISION_A, one, failing)
        val three = fixture.publish(again, "run-3", REVISION_B, two)
        assertContentEquals(third.canonicalBytes, three.canonicalBytes)
        assertContentEquals(Files.readAllBytes(directory.resolve("ledger-0003.json")), Files.readAllBytes(again.resolve("ledger-0003.json")))
    }

    @Test
    fun `replay rejects rewritten records and substituted archived inputs`() = withFixture { fixture ->
        val ledger = fixture.append("run-1", REVISION_A) { id, case ->
            if (id == "assembly-file") case.with("exitCode", JsonPrimitive(1)) else case
        }
        val original = document(ledger)
        fun replayRewritten(name: String, change: (JsonObject) -> JsonObject): IllegalArgumentException {
            val bytes = OracleJson.canonicalBytes(change(original), LEDGER_JSON_LIMITS)
            val path = fixture.writePrivate("$name.json", bytes)
            return assertFailsWith<IllegalArgumentException> {
                BehaviorRevisionMismatchLedgerV1Store.replay(
                    path, OracleArtifacts.sha256(bytes), GccDriverBehaviorMismatchLedger.profile, fixture.inputs,
                )
            }
        }
        fun event(change: (JsonObject) -> JsonObject): (JsonObject) -> JsonObject = { root ->
            root.with("events", JsonArray(listOf(change(root.array("events").single()))))
        }

        // A consistently rehashed forgery still fails, because every derived field is recomputed.
        val forgedId = replayRewritten("forged-id", event { it.with("mismatches", JsonArray(listOf(
            it.array("mismatches").single().with("mismatchId", JsonPrimitive("gcc-mismatch-" + digest("forged"))),
        ))) })
        assertTrue(forgedId.message!!.contains("event 1 mismatches differs from the independent replay"), forgedId.message)
        val hidden = replayRewritten("hidden") { root ->
            event { it.with("mismatches", JsonArray(emptyList())) }(root).with("mismatchIndex", JsonArray(emptyList()))
        }
        assertTrue(hidden.message!!.contains("differs from the independent replay"), hidden.message)
        val reattributed = replayRewritten("reattributed", event { stored ->
            val candidate = stored.obj("candidate")
            stored.with("candidate", candidate.with("sourceRevisionSha256", JsonPrimitive(REVISION_B.sourceRevisionSha256)))
        })
        assertTrue(reattributed.message!!.contains("event 1 candidate differs from the independent replay"), reattributed.message)
        val rescoped = replayRewritten("rescoped") { root ->
            root.with("scope", root.obj("scope").with("module", JsonPrimitive("another-release")))
        }
        assertTrue(rescoped.message!!.contains("scope differs from the authenticated archived inputs"), rescoped.message)

        val published = fixture.writePrivate("ledger.json", ledger.canonicalBytes)
        val wrongPin = assertFailsWith<IllegalArgumentException> {
            BehaviorRevisionMismatchLedgerV1Store.replay(
                published, digest("another ledger"), GccDriverBehaviorMismatchLedger.profile, fixture.inputs,
            )
        }
        assertTrue(wrongPin.message!!.contains("external integrity pin"), wrongPin.message)

        // An archive whose expected values were rewritten to agree with the candidate is refused.
        val substituted = fixture.archiveCopy("substituted") { name, bytes ->
            if (name != "behavior-corpus.json") bytes else {
                val corpus = OracleJson.parse(bytes, ARCHIVE_JSON_LIMITS).jsonObject
                OracleJson.canonicalBytes(corpus.with("cases", JsonArray(corpus.array("cases").map { case ->
                    if (case.string("id") != "assembly-file") case
                    else case.with("expected", case.obj("expected").with("exitCode", JsonPrimitive(1)))
                })), ARCHIVE_JSON_LIMITS)
            }
        }
        val substitution = assertFailsWith<IllegalArgumentException> {
            BehaviorRevisionMismatchLedgerV1Store.replay(
                published, ledger.ledgerSha256, GccDriverBehaviorMismatchLedger.profile, substituted,
            )
        }
        assertTrue(substitution.message!!.contains("archived behavior corpus differs from its pinned SHA-256"), substitution.message)
        val staleSupport = fixture.archiveCopy("stale-support") { name, bytes ->
            if (name == "build-record.json") bytes + '\n'.code.toByte() else bytes
        }
        val support = assertFailsWith<IllegalArgumentException> {
            fixture.appendFrom(staleSupport, "run-2", REVISION_B, ledger)
        }
        assertTrue(support.message!!.contains("archived build-record differs from its pinned SHA-256"), support.message)
    }

    @Test
    fun `execution failures keep one identity across failure causes and revisions`() = withFixture { fixture ->
        fun failed(status: String, code: String): (String, JsonObject) -> JsonObject = { id, case ->
            if (id != "linking") case else JsonObject(linkedMapOf(
                "id" to JsonPrimitive(id), "status" to JsonPrimitive(status), "failureCode" to JsonPrimitive(code),
            ))
        }
        val notRun = fixture.append("run-1", REVISION_A, null, failed("not-run", "not-requested"))
        val timedOut = fixture.append("run-2", REVISION_B, notRun, failed("infrastructure-failed", "timeout"))
        val document = document(timedOut)
        val expected = independentMismatchId("linking", "execution")

        assertEquals(listOf(expected), timedOut.mismatchIds)
        val occurrences = document.array("events").map { it.array("mismatches").single() }
        assertEquals(listOf(expected, expected), occurrences.map { it.string("mismatchId") })
        assertEquals(listOf("not-requested", "timeout"), occurrences.map { it.string("failureCode") })
        assertEquals(listOf("not-run", "infrastructure-failed"), occurrences.map { it.obj("observed").string("status") })
        val summaries = document.array("events").map { it.obj("summary") }
        assertEquals(listOf(1, 0), summaries.map { it.int("notRun") })
        assertEquals(listOf(0, 1), summaries.map { it.int("infrastructureFailed") })
        assertEquals(listOf(13, 13), summaries.map { it.int("matchingObserved") })
        assertEquals(listOf(14, 14), summaries.map { it.int("cases") })
    }

    @Test
    fun `artifact presence content and mode are separate stable dimensions`() = withFixture { fixture ->
        val ledger = fixture.append("run-1", REVISION_A) { id, case ->
            when (id) {
                "assembly-file" -> case.with("artifacts", JsonArray(listOf(absent("assembly.o"))))
                "diagnostic-invalid-input" -> case.with("artifacts", JsonArray(listOf(artifact("missing.o", ByteArray(0), "0o644"))))
                "response-file" -> {
                    val stored = case.array("artifacts").single()
                    case.with("artifacts", JsonArray(listOf(stored.with("mode", JsonPrimitive("0o755")))))
                }
                // Large enough to exercise the schema's base64 pattern on a megabyte-scale string.
                "compile-file" -> case.with("artifacts", JsonArray(listOf(artifact("file.o", ByteArray(1_048_576) { (it % 251).toByte() }, "0o644"))))
                else -> case
            }
        }
        assertEquals(
            listOf(
                independentMismatchId("assembly-file", "artifact-presence:assembly.o"),
                independentMismatchId("compile-file", "artifact-content:file.o"),
                independentMismatchId("diagnostic-invalid-input", "artifact-presence:missing.o"),
                independentMismatchId("response-file", "artifact-mode:response.o"),
            ).sorted(),
            ledger.mismatchIds,
        )
        val modes = document(ledger).array("events").single().array("mismatches").single { it.string("kind") == "artifact-mode" }
        assertEquals("response.o", modes.string("artifactPath"))
        assertEquals("0o644", modes.obj("expected").string("mode"))
        assertEquals("0o755", modes.obj("observed").string("mode"))
    }

    @Test
    fun `invalid or unbound candidate observations are refused before any record is derived`() = withFixture { fixture ->
        fun refused(expected: String, change: (JsonObject) -> JsonObject) {
            val failure = assertFailsWith<IllegalArgumentException>(expected) {
                fixture.appendDocument(change(fixture.observationDocument("run-1", REVISION_A)))
            }
            assertTrue(failure.message!!.contains(expected), "${failure.message} lacks '$expected'")
        }
        refused("bound to a different corpus or reference report") { root ->
            root.with("reference", root.obj("reference").with("reportSha256", JsonPrimitive(digest("another report"))))
        }
        refused("do not list exactly the archived corpus cases in order") { root ->
            root.with("cases", JsonArray(root.array("cases").drop(1)))
        }
        refused("do not list exactly the archived corpus cases in order") { root ->
            root.with("cases", JsonArray(root.array("cases").reversed()))
        }
        refused("module revisions are not sorted and unique") { root ->
            val candidate = root.obj("candidate")
            root.with("candidate", candidate.with("modules", JsonArray(candidate.array("modules").reversed())))
        }
        refused("digest differs from its bytes") { root ->
            root.changeCase("help-driver") { it.with("stdout", it.obj("stdout").with("sha256", JsonPrimitive(digest("claimed"))))  }
        }
        refused("does not list exactly the archived artifact paths in order") { root ->
            root.changeCase("linking") { it.with("artifacts", JsonArray(listOf(artifact("other.bin", ByteArray(1), "0o644")))) }
        }
        refused("exceeds the archived corpus byte limit") { root ->
            root.changeCase("help-driver") { it.with("stdout", blob(ByteArray(262_145))) }
        }
        // The schema leaves no field for a caller verdict, identity or disposition.
        assertFailsWith<Exception> {
            fixture.appendDocument(fixture.observationDocument("run-1", REVISION_A).with("releaseEligible", JsonPrimitive(true)))
        }
        assertFailsWith<Exception> {
            fixture.appendDocument(fixture.observationDocument("run-1", REVISION_A).changeCase("linking") {
                it.with("status", JsonPrimitive("passed"))
            })
        }

        val first = fixture.append("run-1", REVISION_A)
        val reused = assertFailsWith<IllegalArgumentException> { fixture.append("run-1", REVISION_B, first) }
        assertTrue(reused.message!!.contains("run identity is reused"), reused.message)
    }

    @Test
    fun `publication is idempotent and refuses stale lineage alien entries and budget overflow`() = withFixture { fixture ->
        val directory = fixture.privateDirectory("lineage")
        val first = fixture.publish(directory, "run-1", REVISION_A)
        // The exact same observation is a retry, not a second run.
        val retried = fixture.publish(directory, "run-1", REVISION_A, first)
        assertContentEquals(first.canonicalBytes, retried.canonicalBytes)
        assertEquals(setOf("ledger-0001.json"), fileNames(directory))

        val second = fixture.publish(directory, "run-2", REVISION_B, first)
        // A competing descendant of an already extended snapshot cannot replace the published head.
        val stale = assertFailsWith<IllegalArgumentException> { fixture.publish(directory, "run-3", REVISION_C, first) }
        assertTrue(stale.message!!.contains("latest published head differs from the supplied lineage"), stale.message)
        val unrooted = assertFailsWith<IllegalArgumentException> { fixture.publish(directory, "run-3", REVISION_C) }
        assertTrue(unrooted.message!!.contains("stale relative to the latest published head"), unrooted.message)

        // A budget that the next event would exceed fails whole and leaves the published history intact.
        val retained = document(second).obj("summary").int("retainedObservationBytes")
        val tight = BehaviorRevisionMismatchLedgerLimitsV1(maximumCumulativeObservationBytes = retained + 16L)
        val overflow = assertFailsWith<IllegalArgumentException> { fixture.publish(directory, "run-3", REVISION_C, second, limits = tight) }
        assertTrue(overflow.message!!.contains("cumulative observation byte limit"), overflow.message)
        val eventLimit = assertFailsWith<IllegalArgumentException> {
            fixture.publish(directory, "run-3", REVISION_C, second, limits = BehaviorRevisionMismatchLedgerLimitsV1(maximumEvents = 2))
        }
        assertTrue(eventLimit.message!!.contains("cumulative event limit"), eventLimit.message)
        assertEquals(setOf("ledger-0001.json", "ledger-0002.json"), fileNames(directory))
        assertContentEquals(second.canonicalBytes, Files.readAllBytes(directory.resolve("ledger-0002.json")))

        fixture.writePrivate(directory.resolve("notes.txt"), "alien".encodeToByteArray())
        val alien = assertFailsWith<IllegalArgumentException> { fixture.publish(directory, "run-3", REVISION_C, second) }
        assertTrue(alien.message!!.contains("alien entries"), alien.message)
    }

    @Test
    fun `interrupted publication recovers only the exact intended snapshot`() {
        listOf(DescriptorBoundStateFaultPoint.AFTER_TEMPORARY_DIRECTORY_SYNC, DescriptorBoundStateFaultPoint.AFTER_PUBLICATION_RENAME)
            .forEach { faultPoint ->
                withFixture { fixture ->
                    val directory = fixture.privateDirectory("lineage")
                    val observation = fixture.observation("run-1", REVISION_A)
                    val expected = BehaviorRevisionMismatchLedgerV1Store.append(
                        GccDriverBehaviorMismatchLedger.profile, fixture.inputs, observation,
                    )
                    assertFailsWith<SimulatedProcessDeath> {
                        BehaviorRevisionMismatchLedgerV1Store.publish(
                            directory, GccDriverBehaviorMismatchLedger.profile, fixture.inputs, observation, null,
                            BehaviorRevisionMismatchLedgerLimitsV1(),
                            DescriptorBoundStateFaultInjector { observed -> if (observed == faultPoint) throw SimulatedProcessDeath() },
                        )
                    }
                    assertFailsWith<Exception> { fixture.publish(directory, "run-other", REVISION_B) }
                    val recovered = BehaviorRevisionMismatchLedgerV1Store.publish(
                        directory, GccDriverBehaviorMismatchLedger.profile, fixture.inputs, observation,
                    )
                    assertContentEquals(expected.canonicalBytes, recovered.canonicalBytes)
                    assertContentEquals(expected.canonicalBytes, Files.readAllBytes(directory.resolve("ledger-0001.json")))
                    assertFalse(Files.exists(directory.resolve(DescriptorBoundAtomicStateFile.temporaryName("ledger-0001.json"))))
                }
            }
    }

    @Test
    fun `gcc pins match the retained profile and the retained pre-candidate record`() {
        val profile = GccDriverBehaviorMismatchLedger.profile
        assertEquals(sha256(PROFILE.resolve("behavior-corpus.json")), profile.corpusSha256)
        assertEquals(sha256(PROFILE.resolve("behavior-corpus-evidence.json")), profile.referenceReportSha256)
        assertEquals(
            mapOf(
                "build-record" to sha256(PROFILE.resolve("build-record.json")),
                "oracle-manifest" to sha256(PROFILE.resolve("oracle-manifest.json")),
                "source-lock" to sha256(PROFILE.resolve("source-lock.json")),
            ),
            profile.supportingInputSha256,
        )

        val contract = readObject(PROFILE.resolve("release-evidence-contract.json"))
        val oracle = contract.obj("provenance").obj("oracle")
        assertEquals(oracle.string("id"), profile.oracleId)
        assertEquals(oracle.string("sourceRevision"), profile.oracleSourceRevision)
        assertEquals(oracle.obj("sourceLock").string("sha256"), profile.supportingInputSha256.getValue("source-lock"))
        assertEquals(oracle.obj("buildRecord").string("sha256"), profile.supportingInputSha256.getValue("build-record"))
        assertEquals(oracle.obj("artifactManifest").string("sha256"), profile.supportingInputSha256.getValue("oracle-manifest"))
        val checked = contract.obj("provenance").array("checkedInputs").associate { it.string("path") to it.string("sha256") }
        assertEquals(checked.getValue("behavior-corpus.json"), profile.corpusSha256)
        assertEquals(checked.getValue("behavior-corpus-evidence.json"), profile.referenceReportSha256)
        assertEquals(
            profile.oracleSourceRevision,
            readObject(PROFILE.resolve("source-lock.json")).obj("revision").string("commit"),
        )

        // The pre-candidate blocker retained for #717 uses the same identity rule and stays reproducible.
        val retained = readObject(REPOSITORY_ROOT.resolve("docs/evidence/gcc-mismatch-persistence-2026-09-08.json"))
        assertEquals(retained.obj("identity").string("id"), GccDriverBehaviorMismatchLedger.missingCandidateEvidenceMismatchId)
        assertEquals(
            independentMismatchId("all-required-cases", "candidate-observation"),
            GccDriverBehaviorMismatchLedger.missingCandidateEvidenceMismatchId,
        )
        assertNotEquals(
            profile.mismatchId("compile-file", "exit-code"),
            profile.mismatchId("compile-file", "stdout"),
        )
    }

    private class SimulatedProcessDeath : RuntimeException()

    private data class Revision(
        val sourceRevisionSha256: String,
        val executable: ByteArray,
        val modules: Map<String, String>,
    )

    private class Fixture(val root: Path) {
        val inputs: BehaviorRevisionArchivedInputsV1 = GccDriverBehaviorMismatchLedger.archivedInputs(PROFILE)
        private val observations = privateDirectory("observations")
        private val reference = readObject(PROFILE.resolve("behavior-corpus-evidence.json"))

        fun privateDirectory(name: String): Path = root.resolve(name).also {
            Files.createDirectory(it, PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY_PERMISSIONS))
        }

        fun writePrivate(name: String, bytes: ByteArray): Path = writePrivate(root.resolve(name), bytes)

        fun writePrivate(path: Path, bytes: ByteArray): Path = path.also {
            Files.write(it, bytes)
            Files.setPosixFilePermissions(it, PRIVATE_FILE_PERMISSIONS)
        }

        /** A separately stored copy of the archived inputs, optionally rewritten by [change]. */
        fun archiveCopy(name: String, change: (String, ByteArray) -> ByteArray = { _, bytes -> bytes }): BehaviorRevisionArchivedInputsV1 {
            val directory = privateDirectory(name)
            ARCHIVED_FILE_NAMES.forEach { file -> writePrivate(directory.resolve(file), change(file, Files.readAllBytes(PROFILE.resolve(file)))) }
            return GccDriverBehaviorMismatchLedger.archivedInputs(directory)
        }

        fun deleteObservations() {
            Files.list(observations).use { paths -> paths.forEach(Files::delete) }
        }

        /** The retained reference observations restated as a candidate run, then changed per case. */
        fun observationDocument(
            runId: String,
            revision: Revision,
            change: (String, JsonObject) -> JsonObject = { _, case -> case },
        ): JsonObject = JsonObject(linkedMapOf(
            "schemaVersion" to JsonPrimitive(1),
            "runId" to JsonPrimitive(runId),
            "reference" to JsonObject(linkedMapOf(
                "corpusId" to JsonPrimitive("gcc-16-2-0-driver-behavior"),
                "corpusSha256" to JsonPrimitive(sha256(PROFILE.resolve("behavior-corpus.json"))),
                "reportSha256" to JsonPrimitive(sha256(PROFILE.resolve("behavior-corpus-evidence.json"))),
            )),
            "candidate" to JsonObject(linkedMapOf(
                "sourceRevisionSha256" to JsonPrimitive(revision.sourceRevisionSha256),
                "executable" to JsonObject(linkedMapOf(
                    "bytes" to JsonPrimitive(revision.executable.size),
                    "sha256" to JsonPrimitive(OracleArtifacts.sha256(revision.executable)),
                )),
                "modules" to JsonArray(revision.modules.toSortedMap().map { (id, sha256) ->
                    JsonObject(linkedMapOf("moduleId" to JsonPrimitive(id), "sourceRevisionSha256" to JsonPrimitive(sha256)))
                }),
            )),
            "cases" to JsonArray(reference.array("cases").map { case ->
                val id = case.string("id")
                change(id, JsonObject(linkedMapOf(
                    "id" to JsonPrimitive(id),
                    "status" to JsonPrimitive("observed"),
                    "exitCode" to case.getValue("exitCode"),
                    "stdout" to JsonObject(case.obj("stdout") - "normalizations"),
                    "stderr" to JsonObject(case.obj("stderr") - "normalizations"),
                    "artifacts" to case.getValue("artifacts"),
                )))
            }),
        ))

        fun observation(
            runId: String,
            revision: Revision,
            change: (String, JsonObject) -> JsonObject = { _, case -> case },
        ): Path = writeObservation(observationDocument(runId, revision, change))

        fun writeObservation(document: JsonObject): Path {
            val bytes = OracleJson.canonicalBytes(document, LEDGER_JSON_LIMITS)
            return writePrivate(observations.resolve("observation-${OracleArtifacts.sha256(bytes)}.json"), bytes)
        }

        fun appendDocument(document: JsonObject, previous: BehaviorRevisionMismatchLedgerV1? = null): BehaviorRevisionMismatchLedgerV1 =
            BehaviorRevisionMismatchLedgerV1Store.append(GccDriverBehaviorMismatchLedger.profile, inputs, writeObservation(document), previous)

        fun append(
            runId: String,
            revision: Revision,
            previous: BehaviorRevisionMismatchLedgerV1? = null,
            change: (String, JsonObject) -> JsonObject = { _, case -> case },
        ): BehaviorRevisionMismatchLedgerV1 = appendFrom(inputs, runId, revision, previous, change)

        fun appendFrom(
            archived: BehaviorRevisionArchivedInputsV1,
            runId: String,
            revision: Revision,
            previous: BehaviorRevisionMismatchLedgerV1? = null,
            change: (String, JsonObject) -> JsonObject = { _, case -> case },
        ): BehaviorRevisionMismatchLedgerV1 = BehaviorRevisionMismatchLedgerV1Store.append(
            GccDriverBehaviorMismatchLedger.profile, archived, observation(runId, revision, change), previous,
        )

        fun publish(
            directory: Path,
            runId: String,
            revision: Revision,
            previous: BehaviorRevisionMismatchLedgerV1? = null,
            change: (String, JsonObject) -> JsonObject = { _, case -> case },
            limits: BehaviorRevisionMismatchLedgerLimitsV1 = BehaviorRevisionMismatchLedgerLimitsV1(),
        ): BehaviorRevisionMismatchLedgerV1 = BehaviorRevisionMismatchLedgerV1Store.publish(
            directory, GccDriverBehaviorMismatchLedger.profile, inputs, observation(runId, revision, change), previous, limits,
        )
    }

    private fun withFixture(action: (Fixture) -> Unit) {
        val buildDirectory = REPOSITORY_ROOT.resolve("build").also { Files.createDirectories(it) }
        val root = Files.createTempDirectory(
            buildDirectory,
            "gcc-mismatch-ledger-test-",
            PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY_PERMISSIONS),
        )
        try {
            action(Fixture(root))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private fun fileNames(directory: Path): Set<String> = Files.list(directory).use { paths ->
        paths.map { it.fileName.toString() }.toList().toSet()
    }

    private fun document(ledger: BehaviorRevisionMismatchLedgerV1): JsonObject =
        OracleJson.parseCanonical(ledger.canonicalBytes, LEDGER_JSON_LIMITS).jsonObject

    private companion object {
        val REPOSITORY_ROOT: Path = Path.of("").toAbsolutePath().normalize()
        val PROFILE: Path = REPOSITORY_ROOT.resolve("oracle/gcc/16.2.0")
        val PRIVATE_DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------")
        val PRIVATE_FILE_PERMISSIONS = PosixFilePermissions.fromString("rw-------")
        val ARCHIVED_FILE_NAMES = listOf(
            "behavior-corpus.json", "behavior-corpus-evidence.json", "source-lock.json", "oracle-manifest.json", "build-record.json",
        )
        val LEDGER_JSON_LIMITS = StrictJsonLimits(
            maximumInputBytes = 16 * 1024 * 1024,
            maximumCanonicalBytes = 16 * 1024 * 1024,
            maximumDepth = 16,
            maximumNodes = 500_000,
            maximumStringBytes = 16 * 1024 * 1024,
            maximumTotalStringBytes = 16 * 1024 * 1024,
        )
        val ARCHIVE_JSON_LIMITS = LEDGER_JSON_LIMITS.copy(maximumDepth = 32)

        val REVISION_A = Revision(
            sourceRevisionSha256 = digest("candidate source revision a"),
            executable = "candidate xgcc revision a".encodeToByteArray(),
            modules = mapOf(
                "gcc-main" to digest("gcc-main@1"),
                "opts-common" to digest("opts-common@1"),
                "spec-eval" to digest("spec-eval@1"),
            ),
        )
        val REVISION_B = Revision(
            sourceRevisionSha256 = digest("candidate source revision b"),
            executable = "candidate xgcc revision b".encodeToByteArray(),
            modules = REVISION_A.modules + ("opts-common" to digest("opts-common@2")),
        )
        val REVISION_C = Revision(
            sourceRevisionSha256 = digest("candidate source revision c"),
            executable = "candidate xgcc revision c".encodeToByteArray(),
            modules = mapOf(
                "collect-utils" to digest("collect-utils@1"),
                "gcc-main" to digest("gcc-main@2"),
                "opts-common" to digest("opts-common@2"),
            ),
        )

        fun digest(text: String): String = OracleArtifacts.sha256(text.encodeToByteArray())

        fun sha256(path: Path): String = OracleArtifacts.sha256(Files.readAllBytes(path))

        fun readObject(path: Path): JsonObject = OracleJson.parse(Files.readAllBytes(path), ARCHIVE_JSON_LIMITS).jsonObject

        /** The documented identity rule, restated without the production implementation. */
        fun independentMismatchId(caseSet: String, dimension: String): String {
            val preimage = "decomp-gcc-mismatch-v1\ngcc-16-2-0-driver-behavior\n$caseSet\n$dimension\ndriver-release"
            val hash = MessageDigest.getInstance("SHA-256").digest(preimage.toByteArray(Charsets.UTF_8))
            return "gcc-mismatch-" + hash.joinToString("") { "%02x".format(it) }
        }

        fun blob(bytes: ByteArray): JsonObject = JsonObject(linkedMapOf(
            "bytes" to JsonPrimitive(bytes.size),
            "sha256" to JsonPrimitive(OracleArtifacts.sha256(bytes)),
            "base64" to JsonPrimitive(Base64.getEncoder().encodeToString(bytes)),
        ))

        fun artifact(path: String, bytes: ByteArray, mode: String): JsonObject = JsonObject(
            linkedMapOf<String, JsonElement>("path" to JsonPrimitive(path), "present" to JsonPrimitive(true)) +
                blob(bytes) + ("mode" to JsonPrimitive(mode)),
        )

        fun absent(path: String): JsonObject = JsonObject(linkedMapOf(
            "path" to JsonPrimitive(path), "present" to JsonPrimitive(false), "bytes" to JsonNull,
            "sha256" to JsonNull, "base64" to JsonNull, "mode" to JsonNull,
        ))

        fun JsonObject.with(name: String, value: JsonElement): JsonObject = JsonObject(this + (name to value))
        fun JsonObject.obj(name: String): JsonObject = getValue(name).jsonObject
        fun JsonObject.array(name: String): List<JsonObject> = getValue(name).jsonArray.map { it.jsonObject }
        fun JsonObject.string(name: String): String = getValue(name).jsonPrimitive.content
        fun JsonObject.strings(name: String): List<String> = getValue(name).jsonArray.map { it.jsonPrimitive.content }
        fun JsonObject.int(name: String): Int = getValue(name).jsonPrimitive.int
        fun JsonObject.ints(name: String): List<Int> = getValue(name).jsonArray.map { it.jsonPrimitive.int }
        fun JsonObject.changeCase(id: String, change: (JsonObject) -> JsonObject): JsonObject =
            with("cases", JsonArray(array("cases").map { if (it.string("id") == id) change(it) else it }))
    }
}
