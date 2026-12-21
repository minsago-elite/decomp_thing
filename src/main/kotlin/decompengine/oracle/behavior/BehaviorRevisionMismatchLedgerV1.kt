package decompengine.oracle.behavior

import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.oracle.core.DescriptorBoundAtomicStateFile
import decompengine.oracle.core.DescriptorBoundStateFaultInjector
import decompengine.oracle.core.OracleArtifactLimits
import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.OracleSchemas
import decompengine.oracle.core.StrictJsonLimits
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.TreeMap
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * The pinned identity of one behavior profile. Program-specific values (corpus, oracle revision,
 * release module and identity domain) are supplied by that program's profile; the ledger mechanism
 * itself is program-neutral. Every archived input is authenticated by these SHA-256 pins before any
 * expected value is used, so a caller cannot substitute oracle truth.
 */
class BehaviorRevisionMismatchLedgerProfileV1(
    val profileId: String,
    val releaseModule: String,
    val mismatchIdDomain: String,
    val mismatchIdPrefix: String,
    val oracleId: String,
    val oracleSourceRevision: String,
    val corpusSha256: String,
    val referenceReportSha256: String,
    supportingInputSha256: Map<String, String>,
) {
    /** Role to SHA-256 for inputs that are retained and digest-checked but not interpreted. */
    val supportingInputSha256: Map<String, String> = Collections.unmodifiableMap(TreeMap(supportingInputSha256))

    init {
        require(IDENTIFIER.matches(profileId) && profileId.length <= 128) { "ledger profile identity is invalid" }
        require(IDENTIFIER.matches(releaseModule) && releaseModule.length <= 128) { "ledger release module is invalid" }
        require(IDENTIFIER.matches(mismatchIdDomain) && mismatchIdDomain.length <= 128) { "mismatch identity domain is invalid" }
        require(MISMATCH_PREFIX.matches(mismatchIdPrefix) && mismatchIdPrefix.length <= 129) { "mismatch identity prefix is invalid" }
        require(ORACLE_ID.matches(oracleId) && oracleId.length <= 128) { "ledger oracle identity is invalid" }
        require(SOURCE_REVISION.matches(oracleSourceRevision)) { "ledger oracle source revision is invalid" }
        require(SHA256.matches(corpusSha256) && SHA256.matches(referenceReportSha256)) {
            "ledger corpus and reference report pins must be lowercase SHA-256"
        }
        require(this.supportingInputSha256.size in 0..15) { "ledger has too many supporting archived inputs" }
        this.supportingInputSha256.forEach { (role, sha256) ->
            require(IDENTIFIER.matches(role) && role.length <= 128 && role !in RESERVED_ROLES) {
                "supporting archived input role is invalid"
            }
            require(SHA256.matches(sha256)) { "supporting archived input pin must be lowercase SHA-256" }
        }
    }

    /**
     * The stable identity excludes every candidate value: source revision, module revisions,
     * executable, run and observed bytes. One mismatch therefore keeps its identity across reruns
     * and across candidate revisions.
     */
    fun mismatchId(caseSet: String, dimension: String): String {
        require(IDENTIFIER.matches(caseSet) && caseSet.length <= 128) { "mismatch case set is invalid" }
        require(dimension.isNotEmpty() && dimension.none { it < ' ' }) { "mismatch dimension is invalid" }
        val preimage = listOf(mismatchIdDomain, profileId, caseSet, dimension, releaseModule).joinToString("\n")
        return mismatchIdPrefix + OracleArtifacts.sha256(preimage.encodeToByteArray())
    }
}

/** Locations of the archived inputs and reference observation that a profile pins by digest. */
class BehaviorRevisionArchivedInputsV1(
    val corpus: Path,
    val referenceReport: Path,
    supporting: Map<String, Path>,
) {
    val supporting: Map<String, Path> = Collections.unmodifiableMap(TreeMap(supporting))
}

/** Growth beyond any budget fails the whole operation before publication; nothing is truncated. */
data class BehaviorRevisionMismatchLedgerLimitsV1(
    val maximumEvents: Int = 64,
    val maximumLedgerBytes: Int = 64 * 1024 * 1024,
    val maximumObservationBytes: Int = 32 * 1024 * 1024,
    val maximumCumulativeObservationBytes: Long = 44L * 1024 * 1024,
) {
    init {
        require(maximumEvents in 1..HARD_EVENTS) { "ledger event limit must be between one and $HARD_EVENTS" }
        require(maximumLedgerBytes in 1..HARD_LEDGER_BYTES) { "ledger byte limit is outside the supported range" }
        require(maximumObservationBytes in 1..maximumLedgerBytes) { "observation byte limit is outside the supported range" }
        require(maximumCumulativeObservationBytes in 1..HARD_LEDGER_BYTES.toLong()) {
            "cumulative observation byte limit is outside the supported range"
        }
    }
}

/**
 * An immutable replay result. It is integrity evidence about retained caller-supplied
 * observations compared with authenticated archived inputs; it is never oracle, scoring or release
 * authority, and a ledger without open mismatches does not make a candidate release-eligible.
 */
sealed interface BehaviorRevisionMismatchLedgerV1 {
    val ledgerSha256: String
    val canonicalBytes: ByteArray
    val eventCount: Int
    val mismatchOccurrences: Int

    /** Every stable identity retained anywhere in history, sorted. */
    val mismatchIds: List<String>

    /** The identities present in the latest event, sorted. */
    val openMismatchIds: List<String>
    val authority: String
    val releaseEligible: Boolean
    val scoringAuthority: Boolean
}

/**
 * A ledger is a pure function of the authenticated archived inputs and the ordered, exactly
 * retained candidate observation documents. Writing derives that function for one more
 * observation; replay re-derives it from the archived inputs and the bytes retained in a snapshot
 * and requires byte-identical output. One lineage lives in one owner-controlled directory, whose
 * owner must exclude unrelated same-UID pathname mutation. No directory or process is created here.
 */
object BehaviorRevisionMismatchLedgerV1Store {
    fun append(
        profile: BehaviorRevisionMismatchLedgerProfileV1,
        inputs: BehaviorRevisionArchivedInputsV1,
        observation: Path,
        previous: BehaviorRevisionMismatchLedgerV1? = null,
        limits: BehaviorRevisionMismatchLedgerLimitsV1 = BehaviorRevisionMismatchLedgerLimitsV1(),
    ): BehaviorRevisionMismatchLedgerV1 {
        val context = authenticate(profile, inputs)
        val prior = previous?.let { replayBytes(context, it.canonicalBytes, it.ledgerSha256, limits) }
        val bytes = OracleArtifacts.readCanonical(
            observation, OracleArtifactLimits(limits.maximumObservationBytes), observationJsonLimits(limits),
        ).bytes
        // An exact observation already in history is an idempotent retry, not a fresh run.
        if (prior != null && prior.observations.any { MessageDigest.isEqual(it, bytes) }) return Replayed(prior)
        return Replayed(derive(context, (prior?.observations ?: emptyList()) + bytes, limits))
    }

    /**
     * Independently reproduces a snapshot. The digest is an external integrity pin; the archived
     * inputs are re-read and re-authenticated, every retained observation is compared again, and
     * the snapshot must equal the re-derived bytes exactly.
     */
    fun replay(
        path: Path,
        expectedLedgerSha256: String,
        profile: BehaviorRevisionMismatchLedgerProfileV1,
        inputs: BehaviorRevisionArchivedInputsV1,
        limits: BehaviorRevisionMismatchLedgerLimitsV1 = BehaviorRevisionMismatchLedgerLimitsV1(),
    ): BehaviorRevisionMismatchLedgerV1 {
        val context = authenticate(profile, inputs)
        val snapshot = OracleArtifacts.readCanonical(path, OracleArtifactLimits(limits.maximumLedgerBytes), ledgerJsonLimits(limits))
        return Replayed(replayBytes(context, snapshot.bytes, expectedLedgerSha256, limits))
    }

    fun publish(
        directory: Path,
        profile: BehaviorRevisionMismatchLedgerProfileV1,
        inputs: BehaviorRevisionArchivedInputsV1,
        observation: Path,
        previous: BehaviorRevisionMismatchLedgerV1? = null,
        limits: BehaviorRevisionMismatchLedgerLimitsV1 = BehaviorRevisionMismatchLedgerLimitsV1(),
    ): BehaviorRevisionMismatchLedgerV1 = publish(directory, profile, inputs, observation, previous, limits, null)

    /** Existing publication fault points exercise exact-byte crash recovery without a custom writer. */
    internal fun publish(
        directory: Path,
        profile: BehaviorRevisionMismatchLedgerProfileV1,
        inputs: BehaviorRevisionArchivedInputsV1,
        observation: Path,
        previous: BehaviorRevisionMismatchLedgerV1?,
        limits: BehaviorRevisionMismatchLedgerLimitsV1,
        faultInjector: DescriptorBoundStateFaultInjector?,
    ): BehaviorRevisionMismatchLedgerV1 {
        val root = directory.toAbsolutePath().normalize()
        require(root.toRealPath() == root) { "ledger directory may not contain symbolic links" }
        LinuxFilesystemSyscalls.openRoot(root).use { descriptor ->
            DescriptorBoundAtomicStateFile.requireOwnerOnlyParent(descriptor)
            require(LinuxFilesystemSyscalls.tryExclusiveLock(descriptor)) { "ledger directory is already locked" }
            try {
                val names = LinuxFilesystemSyscalls.directoryEntryNames(descriptor, limits.maximumEvents + 2)
                val snapshotNames = names.filter { SNAPSHOT_NAME.matches(it) }.sorted()
                require(snapshotNames == (1..snapshotNames.size).map(::snapshotName)) {
                    "ledger directory has holes or unsupported snapshot names"
                }
                require(snapshotNames.size <= limits.maximumEvents) { "ledger directory exceeds its event limit" }
                val temporaryNames = names - snapshotNames.toSet()
                val pendingName = DescriptorBoundAtomicStateFile.temporaryName(snapshotName(snapshotNames.size + 1))
                require(temporaryNames.isEmpty() || temporaryNames == listOf(pendingName)) {
                    "ledger directory contains alien entries or conflicting publication residue"
                }
                if (previous != null) {
                    val stored = DescriptorBoundAtomicStateFile.readManifestOrNull(
                        descriptor, snapshotName(previous.eventCount), limits.maximumLedgerBytes,
                    ) ?: error("previous ledger snapshot is not published in this directory")
                    require(MessageDigest.isEqual(stored.bytes, previous.canonicalBytes)) {
                        "previous published ledger differs from the supplied replayed snapshot"
                    }
                }
                val ledger = append(profile, inputs, observation, previous, limits)
                val suppliedHead = previous?.eventCount ?: 0
                require(snapshotNames.size == suppliedHead ||
                    (snapshotNames.size == ledger.eventCount && ledger.eventCount == suppliedHead + 1)) {
                    "supplied previous ledger is stale relative to the latest published head"
                }
                if (snapshotNames.isNotEmpty()) {
                    val latest = DescriptorBoundAtomicStateFile.readManifestOrNull(
                        descriptor, snapshotNames.last(), limits.maximumLedgerBytes,
                    ) ?: error("latest ledger snapshot disappeared")
                    val expected = if (snapshotNames.size == suppliedHead) requireNotNull(previous) else ledger
                    require(MessageDigest.isEqual(latest.bytes, expected.canonicalBytes)) {
                        "latest published head differs from the supplied lineage"
                    }
                }
                require(temporaryNames.isEmpty() ||
                    pendingName == DescriptorBoundAtomicStateFile.temporaryName(snapshotName(ledger.eventCount))) {
                    "pending ledger publication differs from the requested next event"
                }
                val stored = DescriptorBoundAtomicStateFile.publishManifestNoReplace(
                    descriptor, snapshotName(ledger.eventCount), ledger.canonicalBytes, limits.maximumLedgerBytes, faultInjector,
                )
                require(MessageDigest.isEqual(stored.bytes, ledger.canonicalBytes)) { "published ledger differs from its derived bytes" }
                return ledger
            } finally {
                LinuxFilesystemSyscalls.unlock(descriptor)
            }
        }
    }

    private class Replayed(private val value: DerivedLedger) : BehaviorRevisionMismatchLedgerV1 {
        override val ledgerSha256: String = value.sha256
        override val canonicalBytes: ByteArray get() = value.bytes.copyOf()
        override val eventCount: Int = value.observations.size
        override val mismatchOccurrences: Int = value.mismatchOccurrences
        override val mismatchIds: List<String> = Collections.unmodifiableList(value.mismatchIds.toList())
        override val openMismatchIds: List<String> = Collections.unmodifiableList(value.openMismatchIds.toList())
        override val authority: String = LEDGER_AUTHORITY
        override val releaseEligible: Boolean = false
        override val scoringAuthority: Boolean = false
    }
}

private class DerivedLedger(
    val bytes: ByteArray,
    val sha256: String,
    val document: JsonObject,
    val observations: List<ByteArray>,
    val mismatchOccurrences: Int,
    val mismatchIds: List<String>,
    val openMismatchIds: List<String>,
)

private class BlobState(val bytes: Int, val sha256: String)

/** A null [blob] is an artifact that is declared and absent. */
private class ArtifactState(val path: String, val blob: BlobState?, val mode: String?)

private class CaseState(
    val exitCode: Int,
    val stdout: BlobState,
    val stderr: BlobState,
    val artifacts: List<ArtifactState>,
)

private class CorpusBounds(val stdoutBytes: Int, val stderrBytes: Int, val artifactBytes: Int)

private class ArchivedContext(
    val profile: BehaviorRevisionMismatchLedgerProfileV1,
    val scope: JsonObject,
    val reference: JsonObject,
    val caseIds: List<String>,
    val expected: Map<String, CaseState>,
    val bounds: CorpusBounds,
)

private class ObservedRun(
    val sha256: String,
    val runId: String,
    val candidate: JsonObject,
    val modules: Map<String, String>,
    val summary: JsonObject,
    val mismatches: List<JsonObject>,
)

private fun authenticate(
    profile: BehaviorRevisionMismatchLedgerProfileV1,
    inputs: BehaviorRevisionArchivedInputsV1,
): ArchivedContext {
    val corpusBytes = readPinned(inputs.corpus, profile.corpusSha256, "behavior corpus")
    val corpus = OracleJson.parse(corpusBytes, ARCHIVED_JSON_LIMITS).jsonObject
    OracleSchemas.validate("behavior-corpus", corpus)
    require(corpus.string("id") == profile.profileId) { "archived behavior corpus identifies a different profile" }
    require(corpus["normalizations"]?.jsonArray?.isEmpty() != false) {
        "ledger v1 compares raw bytes; archived corpus normalizations are unsupported"
    }
    val limits = corpus.obj("limits")
    val bounds = CorpusBounds(limits.int("stdoutBytes"), limits.int("stderrBytes"), limits.int("artifactBytes"))
    val expected = LinkedHashMap<String, CaseState>()
    corpus.array("cases").forEach { raw ->
        val case = raw.jsonObject
        val id = case.string("id")
        require(expected.put(id, caseState(case.obj("expected"), bounds, "archived expected case $id")) == null) {
            "archived behavior corpus repeats a case identity"
        }
    }
    val caseIds = expected.keys.toList()

    val reportBytes = readPinned(inputs.referenceReport, profile.referenceReportSha256, "reference report")
    val report = OracleJson.parse(reportBytes, ARCHIVED_JSON_LIMITS).jsonObject
    OracleSchemas.validate("behavior-corpus-report", report)
    require(report.obj("corpus") == JsonObject(linkedMapOf(
        "id" to JsonPrimitive(profile.profileId),
        "sha256" to JsonPrimitive(profile.corpusSha256),
    ))) { "archived reference report is bound to a different corpus" }
    require(report.obj("executable") == JsonObject(linkedMapOf(
        "bytes" to corpus.obj("executable").getValue("bytes"),
        "sha256" to corpus.obj("executable").getValue("sha256"),
    ))) { "archived reference report observed a different oracle executable" }
    val referenceCases = report.array("cases").map { it.jsonObject }
    require(referenceCases.map { it.string("id") } == caseIds) { "archived reference report lists different cases" }
    // The retained reference observation is reproduced with the same comparator used for candidates.
    referenceCases.forEach { case ->
        val id = case.string("id")
        require(differences(expected.getValue(id), caseState(case, bounds, "archived reference case $id")).isEmpty()) {
            "archived reference observation does not reproduce its archived expected values"
        }
    }
    val reportSummary = report.obj("summary")
    require(reportSummary.int("cases") == caseIds.size && reportSummary.int("passed") == caseIds.size) {
        "archived reference report summary differs from its cases"
    }

    require(inputs.supporting.keys == profile.supportingInputSha256.keys) {
        "supporting archived inputs differ from the pinned profile roles"
    }
    profile.supportingInputSha256.forEach { (role, sha256) -> readPinned(inputs.supporting.getValue(role), sha256, role) }

    val archived = TreeMap(profile.supportingInputSha256).apply { put(CORPUS_ROLE, profile.corpusSha256) }
    val reference = JsonObject(linkedMapOf(
        "corpusId" to JsonPrimitive(profile.profileId),
        "corpusSha256" to JsonPrimitive(profile.corpusSha256),
        "reportSha256" to JsonPrimitive(profile.referenceReportSha256),
    ))
    val scope = JsonObject(linkedMapOf(
        "profileId" to JsonPrimitive(profile.profileId),
        "module" to JsonPrimitive(profile.releaseModule),
        "mismatchIdentity" to JsonObject(linkedMapOf(
            "domain" to JsonPrimitive(profile.mismatchIdDomain),
            "prefix" to JsonPrimitive(profile.mismatchIdPrefix),
            "rule" to JsonPrimitive(MISMATCH_ID_RULE),
        )),
        "oracle" to JsonObject(linkedMapOf(
            "id" to JsonPrimitive(profile.oracleId),
            "sourceRevision" to JsonPrimitive(profile.oracleSourceRevision),
        )),
        "archivedInputs" to JsonArray(archived.map { (role, sha256) ->
            JsonObject(linkedMapOf("role" to JsonPrimitive(role), "sha256" to JsonPrimitive(sha256)))
        }),
        "referenceObservation" to JsonObject(linkedMapOf(
            "role" to JsonPrimitive(REFERENCE_ROLE),
            "sha256" to JsonPrimitive(profile.referenceReportSha256),
            "cases" to JsonPrimitive(caseIds.size),
            "passed" to JsonPrimitive(caseIds.size),
        )),
        "caseIds" to JsonArray(caseIds.map(::JsonPrimitive)),
    ))
    return ArchivedContext(profile, scope, reference, caseIds, expected, bounds)
}

private fun readPinned(path: Path, expectedSha256: String, label: String): ByteArray {
    val bytes = OracleArtifacts.read(path, OracleArtifactLimits(HARD_LEDGER_BYTES)).bytes
    require(OracleArtifacts.sha256(bytes) == expectedSha256) { "archived $label differs from its pinned SHA-256" }
    return bytes
}

private fun replayBytes(
    context: ArchivedContext,
    bytes: ByteArray,
    expectedSha256: String,
    limits: BehaviorRevisionMismatchLedgerLimitsV1,
): DerivedLedger {
    require(SHA256.matches(expectedSha256)) { "ledger integrity pin must be lowercase SHA-256" }
    require(bytes.size <= limits.maximumLedgerBytes) { "ledger exceeds its byte limit" }
    require(OracleArtifacts.sha256(bytes) == expectedSha256) { "ledger differs from its external integrity pin" }
    val root = OracleJson.parseCanonical(bytes, ledgerJsonLimits(limits)).jsonObject
    OracleSchemas.validate(LEDGER_SCHEMA, root)
    require(root.obj("scope") == context.scope) { "ledger scope differs from the authenticated archived inputs" }
    val events = root.array("events").map { it.jsonObject }
    require(events.size in 1..limits.maximumEvents) { "ledger exceeds its cumulative event limit" }
    // Check every declared budget before expanding any retained base64.
    var cumulative = 0L
    events.forEach { event ->
        val size = event.int("observationBytes")
        require(size in 1..limits.maximumObservationBytes) { "retained observation exceeds its byte limit" }
        cumulative = Math.addExact(cumulative, size.toLong())
        require(cumulative <= limits.maximumCumulativeObservationBytes) { "ledger exceeds its cumulative observation byte limit" }
        require(event.string("observationBase64").length.toLong() == 4L * ((size.toLong() + 2) / 3)) {
            "retained observation base64 length differs from its size"
        }
    }
    val observations = events.map { event ->
        val encoded = event.string("observationBase64")
        val decoded = Base64.getDecoder().decode(encoded)
        require(decoded.size == event.int("observationBytes") && Base64.getEncoder().encodeToString(decoded) == encoded) {
            "retained observation encoding is not canonical"
        }
        require(OracleArtifacts.sha256(decoded) == event.string("observationSha256")) {
            "retained observation digest differs from its bytes"
        }
        decoded
    }
    val derived = derive(context, observations, limits)
    if (!MessageDigest.isEqual(derived.bytes, bytes)) {
        throw IllegalArgumentException(
            "ledger ${firstDifference(root, derived.document)} differs from the independent replay of its " +
                "archived inputs and retained observations",
        )
    }
    return derived
}

private fun firstDifference(actual: JsonObject, replayed: JsonObject): String {
    val actualEvents = actual.array("events")
    val replayedEvents = replayed.array("events")
    for (index in 0 until minOf(actualEvents.size, replayedEvents.size)) {
        if (actualEvents[index] == replayedEvents[index]) continue
        val left = actualEvents[index].jsonObject
        val right = replayedEvents[index].jsonObject
        val field = right.keys.firstOrNull { left[it] != right[it] } ?: "field set"
        return "event ${index + 1} $field"
    }
    return replayed.keys.firstOrNull { actual[it] != replayed[it] } ?: "encoding"
}

private fun derive(
    context: ArchivedContext,
    observations: List<ByteArray>,
    limits: BehaviorRevisionMismatchLedgerLimitsV1,
): DerivedLedger {
    require(observations.size in 1..limits.maximumEvents) { "ledger exceeds its cumulative event limit" }
    var cumulative = 0L
    observations.forEach { bytes ->
        require(bytes.size in 1..limits.maximumObservationBytes) { "candidate observation exceeds its byte limit" }
        cumulative = Math.addExact(cumulative, bytes.size.toLong())
        require(cumulative <= limits.maximumCumulativeObservationBytes) { "ledger exceeds its cumulative observation byte limit" }
    }
    val events = ArrayList<JsonObject>()
    val observationDigests = HashSet<String>()
    val runIds = HashSet<String>()
    val revisionModules = HashMap<String, JsonElement>()
    val executableSizes = HashMap<String, Int>()
    var previousModules: Map<String, String>? = null
    var previousHash: String? = null
    var document = JsonObject(emptyMap())
    var rendered = ByteArray(0)
    observations.forEachIndexed { index, bytes ->
        val run = observe(context, bytes, limits)
        require(observationDigests.add(run.sha256)) { "ledger retains one observation document more than once" }
        require(runIds.add(run.runId)) { "run identity is reused by different observations" }
        val modules = run.candidate.getValue("modules")
        val attributed = revisionModules.putIfAbsent(run.candidate.string("sourceRevisionSha256"), modules)
        require(attributed == null || attributed == modules) {
            "one candidate source revision is attributed to different module revisions"
        }
        val executable = run.candidate.obj("executable")
        val size = executable.int("bytes")
        val previousSize = executableSizes.putIfAbsent(executable.string("sha256"), size)
        require(previousSize == null || previousSize == size) {
            "one candidate executable digest is attributed to different byte lengths"
        }
        events += JsonObject(linkedMapOf(
            "sequence" to JsonPrimitive(index + 1),
            "previousLedgerSha256" to (previousHash?.let(::JsonPrimitive) ?: JsonNull),
            "runId" to JsonPrimitive(run.runId),
            "observationSha256" to JsonPrimitive(run.sha256),
            "observationBytes" to JsonPrimitive(bytes.size),
            "observationBase64" to JsonPrimitive(Base64.getEncoder().encodeToString(bytes)),
            "candidate" to run.candidate,
            "moduleChanges" to moduleChanges(index, previousModules, run.modules),
            "summary" to run.summary,
            "mismatches" to JsonArray(run.mismatches),
        ))
        previousModules = run.modules
        document = ledgerDocument(context.scope, events)
        rendered = OracleJson.canonicalBytes(document, ledgerJsonLimits(limits))
        previousHash = OracleArtifacts.sha256(rendered)
    }
    val index = document.array("mismatchIndex").map { it.jsonObject }
    return DerivedLedger(
        bytes = rendered,
        sha256 = requireNotNull(previousHash),
        document = document,
        observations = observations.map { it.copyOf() },
        mismatchOccurrences = document.obj("summary").int("mismatchOccurrences"),
        mismatchIds = index.map { it.string("mismatchId") },
        openMismatchIds = index.filter { it.string("state") == STATE_OPEN }.map { it.string("mismatchId") },
    )
}

private fun observe(
    context: ArchivedContext,
    bytes: ByteArray,
    limits: BehaviorRevisionMismatchLedgerLimitsV1,
): ObservedRun {
    val document = OracleJson.parseCanonical(bytes, observationJsonLimits(limits)).jsonObject
    OracleSchemas.validate(OBSERVATION_SCHEMA, document)
    require(document.obj("reference") == context.reference) {
        "candidate observations are bound to a different corpus or reference report"
    }
    val candidate = document.obj("candidate")
    val modules = LinkedHashMap<String, String>()
    var precedingModule: String? = null
    candidate.array("modules").forEach { raw ->
        val module = raw.jsonObject
        val id = module.string("moduleId")
        require(precedingModule.let { it == null || it < id }) { "candidate module revisions are not sorted and unique" }
        precedingModule = id
        modules[id] = module.string("sourceRevisionSha256")
    }
    val cases = document.array("cases").map { it.jsonObject }
    require(cases.map { it.string("id") } == context.caseIds) {
        "candidate observations do not list exactly the archived corpus cases in order"
    }
    val profile = context.profile
    val mismatches = ArrayList<JsonObject>()
    var observed = 0
    var notRun = 0
    var infrastructureFailed = 0
    var mismatching = 0
    cases.forEach { case ->
        val id = case.string("id")
        val status = case.string("status")
        if (status != STATUS_OBSERVED) {
            if (status == STATUS_NOT_RUN) notRun++ else infrastructureFailed++
            // The failure code stays in the occurrence, so one execution identity spans every cause.
            mismatches += mismatch(
                profile, id, KIND_EXECUTION, null,
                JsonObject(mapOf("status" to JsonPrimitive(STATUS_OBSERVED))),
                JsonObject(mapOf("status" to JsonPrimitive(status))),
                case.getValue("failureCode"),
            )
            return@forEach
        }
        observed++
        val found = differences(context.expected.getValue(id), caseState(case, context.bounds, "candidate case $id"))
        if (found.isNotEmpty()) mismatching++
        found.forEach { mismatches += mismatch(profile, id, it.kind, it.artifactPath, it.expected, it.observed, JsonNull) }
    }
    return ObservedRun(
        sha256 = OracleArtifacts.sha256(bytes),
        runId = document.string("runId"),
        candidate = candidate,
        modules = modules,
        summary = JsonObject(linkedMapOf(
            "cases" to JsonPrimitive(cases.size),
            "observed" to JsonPrimitive(observed),
            "notRun" to JsonPrimitive(notRun),
            "infrastructureFailed" to JsonPrimitive(infrastructureFailed),
            "matchingObserved" to JsonPrimitive(observed - mismatching),
            "mismatchingObserved" to JsonPrimitive(mismatching),
            "mismatchRecords" to JsonPrimitive(mismatches.size),
        )),
        mismatches = mismatches,
    )
}

private fun mismatch(
    profile: BehaviorRevisionMismatchLedgerProfileV1,
    caseId: String,
    kind: String,
    artifactPath: String?,
    expected: JsonObject,
    observed: JsonObject,
    failureCode: JsonElement,
): JsonObject {
    val dimension = if (artifactPath == null) kind else "$kind:$artifactPath"
    return JsonObject(linkedMapOf(
        "mismatchId" to JsonPrimitive(profile.mismatchId(caseId, dimension)),
        "caseId" to JsonPrimitive(caseId),
        "kind" to JsonPrimitive(kind),
        "dimension" to JsonPrimitive(dimension),
        "artifactPath" to (artifactPath?.let(::JsonPrimitive) ?: JsonNull),
        "module" to JsonPrimitive(profile.releaseModule),
        "expected" to expected,
        "observed" to observed,
        "failureCode" to failureCode,
    ))
}

private class Difference(val kind: String, val artifactPath: String?, val expected: JsonObject, val observed: JsonObject)

private fun differences(expected: CaseState, observed: CaseState): List<Difference> {
    val found = ArrayList<Difference>()
    if (expected.exitCode != observed.exitCode) {
        found += Difference(
            KIND_EXIT_CODE, null,
            JsonObject(mapOf("exitCode" to JsonPrimitive(expected.exitCode))),
            JsonObject(mapOf("exitCode" to JsonPrimitive(observed.exitCode))),
        )
    }
    if (!sameBytes(expected.stdout, observed.stdout)) {
        found += Difference(KIND_STDOUT, null, blobValue(expected.stdout), blobValue(observed.stdout))
    }
    if (!sameBytes(expected.stderr, observed.stderr)) {
        found += Difference(KIND_STDERR, null, blobValue(expected.stderr), blobValue(observed.stderr))
    }
    require(observed.artifacts.map { it.path } == expected.artifacts.map { it.path }) {
        "observed case does not list exactly the archived artifact paths in order"
    }
    expected.artifacts.zip(observed.artifacts).forEach { (wanted, actual) ->
        val wantedBlob = wanted.blob
        val actualBlob = actual.blob
        if (wantedBlob == null || actualBlob == null) {
            if ((wantedBlob == null) != (actualBlob == null)) {
                found += Difference(
                    KIND_ARTIFACT_PRESENCE, wanted.path,
                    JsonObject(mapOf("present" to JsonPrimitive(wantedBlob != null))),
                    JsonObject(mapOf("present" to JsonPrimitive(actualBlob != null))),
                )
            }
            return@forEach
        }
        if (!sameBytes(wantedBlob, actualBlob)) {
            found += Difference(KIND_ARTIFACT_CONTENT, wanted.path, blobValue(wantedBlob), blobValue(actualBlob))
        }
        if (wanted.mode != actual.mode) {
            found += Difference(
                KIND_ARTIFACT_MODE, wanted.path,
                JsonObject(mapOf("mode" to JsonPrimitive(wanted.mode))),
                JsonObject(mapOf("mode" to JsonPrimitive(actual.mode))),
            )
        }
    }
    return found
}

private fun sameBytes(left: BlobState, right: BlobState): Boolean = left.bytes == right.bytes && left.sha256 == right.sha256

private fun blobValue(blob: BlobState): JsonObject = JsonObject(linkedMapOf(
    "bytes" to JsonPrimitive(blob.bytes),
    "sha256" to JsonPrimitive(blob.sha256),
))

/** Reads the shared exit/stream/artifact shape used by corpus expectations, reports and candidates. */
private fun caseState(value: JsonObject, bounds: CorpusBounds, label: String): CaseState {
    val artifacts = value.array("artifacts").map { raw ->
        val artifact = raw.jsonObject
        val path = artifact.string("path")
        require(path.none { it < ' ' } && !path.startsWith("/")) { "$label has an unsupported artifact path" }
        val fields = listOf("bytes", "sha256", "base64", "mode").map(artifact::getValue)
        if (artifact.getValue("present").jsonPrimitive.boolean) {
            require(fields.none { it == JsonNull }) { "$label has an incomplete present artifact" }
            val mode = artifact.string("mode")
            require(MODE.matches(mode)) { "$label has an unsupported artifact mode" }
            ArtifactState(path, blobState(artifact, bounds.artifactBytes, "$label artifact $path"), mode)
        } else {
            require(fields.all { it == JsonNull }) { "$label has data for an absent artifact" }
            ArtifactState(path, null, null)
        }
    }
    require(artifacts.map { it.path }.toSet().size == artifacts.size) { "$label repeats an artifact path" }
    return CaseState(
        exitCode = value.int("exitCode"),
        stdout = blobState(value.obj("stdout"), bounds.stdoutBytes, "$label stdout"),
        stderr = blobState(value.obj("stderr"), bounds.stderrBytes, "$label stderr"),
        artifacts = artifacts,
    )
}

/** Recomputes a blob triple; the declared size is checked against the base64 length before decoding. */
private fun blobState(value: JsonObject, maximumBytes: Int, label: String): BlobState {
    require(value["normalizations"]?.jsonArray?.isEmpty() != false) { "$label declares an unsupported normalization" }
    val size = value.int("bytes")
    require(size in 0..maximumBytes) { "$label exceeds the archived corpus byte limit" }
    val encoded = value.string("base64")
    require(encoded.length.toLong() == 4L * ((size.toLong() + 2) / 3)) { "$label base64 length differs from its size" }
    val decoded = Base64.getDecoder().decode(encoded)
    require(decoded.size == size && Base64.getEncoder().encodeToString(decoded) == encoded) { "$label encoding is not canonical" }
    val sha256 = value.string("sha256")
    require(OracleArtifacts.sha256(decoded) == sha256) { "$label digest differs from its bytes" }
    return BlobState(size, sha256)
}

private fun moduleChanges(index: Int, previous: Map<String, String>?, current: Map<String, String>): JsonObject {
    val added = if (previous == null) emptyList() else current.keys.filter { it !in previous }
    val removed = if (previous == null) emptyList() else previous.keys.filter { it !in current }
    val revised = if (previous == null) emptyList() else current.entries.filter { (id, revision) ->
        previous[id].let { it != null && it != revision }
    }
    return JsonObject(linkedMapOf(
        "previousSequence" to (if (previous == null) JsonNull else JsonPrimitive(index)),
        "added" to JsonArray(added.map(::JsonPrimitive)),
        "removed" to JsonArray(removed.map(::JsonPrimitive)),
        "revised" to JsonArray(revised.map { (id, revision) ->
            JsonObject(linkedMapOf(
                "moduleId" to JsonPrimitive(id),
                "previousSourceRevisionSha256" to JsonPrimitive(previous!!.getValue(id)),
                "sourceRevisionSha256" to JsonPrimitive(revision),
            ))
        }),
        "unchanged" to JsonPrimitive(if (previous == null) 0 else current.size - added.size - revised.size),
    ))
}

private class IndexEntry(val identity: JsonObject) {
    val sequences = ArrayList<Int>()
    val revisions = sortedSetOf<String>()
}

private fun ledgerDocument(scope: JsonObject, events: List<JsonObject>): JsonObject {
    val index = TreeMap<String, IndexEntry>()
    val revisions = HashSet<String>()
    val executables = HashSet<String>()
    var occurrences = 0
    var retained = 0L
    events.forEach { event ->
        val candidate = event.obj("candidate")
        val revision = candidate.string("sourceRevisionSha256")
        revisions += revision
        executables += candidate.obj("executable").string("sha256")
        retained = Math.addExact(retained, event.int("observationBytes").toLong())
        event.array("mismatches").forEach { raw ->
            val mismatch = raw.jsonObject
            val identity = JsonObject(IDENTITY_FIELDS.associateWith(mismatch::getValue))
            val entry = index.getOrPut(mismatch.string("mismatchId")) { IndexEntry(identity) }
            require(entry.identity == identity) { "stable mismatch identity changed across ledger events" }
            entry.sequences += event.int("sequence")
            entry.revisions += revision
            occurrences = Math.addExact(occurrences, 1)
        }
    }
    val latest = events.size
    val entries = index.values.map { entry ->
        JsonObject(LinkedHashMap<String, JsonElement>(entry.identity).apply {
            put("state", JsonPrimitive(if (entry.sequences.last() == latest) STATE_OPEN else STATE_ABSENT))
            put("sequences", JsonArray(entry.sequences.map(::JsonPrimitive)))
            put("candidateSourceRevisions", JsonArray(entry.revisions.map(::JsonPrimitive)))
        })
    }
    return JsonObject(linkedMapOf(
        "schemaVersion" to JsonPrimitive(1),
        "authority" to JsonPrimitive(LEDGER_AUTHORITY),
        "releaseEligible" to JsonPrimitive(false),
        "scoringAuthority" to JsonPrimitive(false),
        "observationAuthority" to JsonPrimitive("untrusted-caller-supplied"),
        "scope" to scope,
        "previousLedgerSha256" to events.last().getValue("previousLedgerSha256"),
        "summary" to JsonObject(linkedMapOf(
            "events" to JsonPrimitive(events.size),
            "distinctCandidateSourceRevisions" to JsonPrimitive(revisions.size),
            "distinctCandidateExecutables" to JsonPrimitive(executables.size),
            "distinctMismatchIds" to JsonPrimitive(entries.size),
            "openMismatchIds" to JsonPrimitive(entries.count { it.string("state") == STATE_OPEN }),
            "mismatchOccurrences" to JsonPrimitive(occurrences),
            "retainedObservationBytes" to JsonPrimitive(retained),
        )),
        "mismatchIndex" to JsonArray(entries),
        "events" to JsonArray(events),
    ))
}

private fun snapshotName(sequence: Int): String = "ledger-${sequence.toString().padStart(4, '0')}.json"
private fun JsonObject.obj(name: String): JsonObject = getValue(name).jsonObject
private fun JsonObject.array(name: String): JsonArray = getValue(name).jsonArray
private fun JsonObject.string(name: String): String = getValue(name).jsonPrimitive.content
private fun JsonObject.int(name: String): Int = getValue(name).jsonPrimitive.int

private fun ledgerJsonLimits(limits: BehaviorRevisionMismatchLedgerLimitsV1) = StrictJsonLimits(
    maximumInputBytes = limits.maximumLedgerBytes,
    maximumCanonicalBytes = limits.maximumLedgerBytes,
    maximumDepth = 16,
    maximumNodes = 1_000_000,
    maximumStringBytes = limits.maximumLedgerBytes,
    maximumTotalStringBytes = limits.maximumLedgerBytes,
    maximumNumberCharacters = 32,
)

private fun observationJsonLimits(limits: BehaviorRevisionMismatchLedgerLimitsV1) = StrictJsonLimits(
    maximumInputBytes = limits.maximumObservationBytes,
    maximumCanonicalBytes = limits.maximumObservationBytes,
    maximumDepth = 16,
    maximumNodes = 500_000,
    maximumStringBytes = minOf(limits.maximumObservationBytes, MAXIMUM_BLOB_BASE64_BYTES),
    maximumTotalStringBytes = limits.maximumObservationBytes,
    maximumNumberCharacters = 32,
)

private val ARCHIVED_JSON_LIMITS = StrictJsonLimits(
    maximumInputBytes = HARD_LEDGER_BYTES,
    maximumCanonicalBytes = HARD_LEDGER_BYTES,
    maximumDepth = 32,
    maximumNodes = 1_000_000,
    maximumStringBytes = MAXIMUM_BLOB_BASE64_BYTES,
    maximumTotalStringBytes = HARD_LEDGER_BYTES,
    maximumNumberCharacters = 32,
)

private const val LEDGER_SCHEMA = "behavior-revision-mismatch-ledger-v1"
private const val OBSERVATION_SCHEMA = "behavior-revision-candidate-observations-v1"
private const val LEDGER_AUTHORITY = "integrity-only-replayable-candidate-observations-v1"
private const val MISMATCH_ID_RULE =
    "sha256(domain + newline + profileId + newline + caseSet + newline + dimension + newline + module)"
private const val CORPUS_ROLE = "behavior-corpus"
private const val REFERENCE_ROLE = "reference-report"
private const val STATUS_OBSERVED = "observed"
private const val STATUS_NOT_RUN = "not-run"
private const val STATE_OPEN = "open"
private const val STATE_ABSENT = "absent-at-latest-event"
private const val KIND_EXECUTION = "execution"
private const val KIND_EXIT_CODE = "exit-code"
private const val KIND_STDOUT = "stdout"
private const val KIND_STDERR = "stderr"
private const val KIND_ARTIFACT_PRESENCE = "artifact-presence"
private const val KIND_ARTIFACT_CONTENT = "artifact-content"
private const val KIND_ARTIFACT_MODE = "artifact-mode"
private const val HARD_EVENTS = 64
private const val HARD_LEDGER_BYTES = 64 * 1024 * 1024
private const val MAXIMUM_BLOB_BASE64_BYTES = 22_369_632
private val RESERVED_ROLES = setOf(CORPUS_ROLE, REFERENCE_ROLE)
private val IDENTITY_FIELDS = listOf("mismatchId", "caseId", "kind", "dimension", "artifactPath", "module")
private val SHA256 = Regex("[0-9a-f]{64}")
private val SOURCE_REVISION = Regex("[0-9a-f]{40}|[0-9a-f]{64}")
private val IDENTIFIER = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
private val ORACLE_ID = Regex("[a-z][a-z0-9.]*(?:-[a-z0-9.]+)*")
private val MISMATCH_PREFIX = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*-")
private val MODE = Regex("0o[4-7][0-7]{2}")
private val SNAPSHOT_NAME = Regex("ledger-[0-9]{4}\\.json")
