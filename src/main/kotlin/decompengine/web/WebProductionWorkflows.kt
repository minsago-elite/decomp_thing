package decompengine.web

import decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION
import decompengine.agent.AgentWorkflowPhase
import decompengine.agent.AgentWorkflowProgress
import decompengine.exploration.AutomaticExplorer
import decompengine.exploration.CandidateInput
import decompengine.exploration.CandidateSource
import decompengine.jobs.BestEffortProgressJournal
import decompengine.jobs.WorkflowAttempt
import decompengine.jobs.WorkflowCandidate
import decompengine.jobs.WorkflowExecutionLimits
import decompengine.jobs.WorkflowRepairBinding
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowTerminalReason
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import decompengine.project.ArchivalReconstructionService
import decompengine.project.GhidraHeadlessProgramModelAnalyzer
import decompengine.project.ReconstructionAdapters
import decompengine.project.ReconstructionProfiles
import decompengine.repair.RepairIndexProfile
import decompengine.repair.installedRepairSourceRevisionSha256
import decompengine.repair.ModuleRevisionStatus
import decompengine.repair.RepairPublicationCommitment
import decompengine.repair.RepairPublicationOwner
import decompengine.repair.RepairPublicationMode
import decompengine.repair.RepairValidationAssurance
import decompengine.repair.RepairHistoryReadStatus
import decompengine.repair.RepairHistorySnapshot
import decompengine.repair.RepairRunStatus
import decompengine.repair.RepairRuntimeConfiguration
import decompengine.repair.SecureRepairRuntime
import decompengine.repair.readProjectRecordedRepairHistory
import decompengine.validation.ProcessInput
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes

internal data class WebRepairResult(val status: RepairRunStatus, val publication: RepairPublicationCommitment? = null) {
    init { require(publication == null || status == RepairRunStatus.FULLY_ACCEPTED) }
}

/**
 * The existing CLI/legacy implementations behind each production adapter. Tests substitute inert
 * engines; production engines are the same exploration, archival reconstruction and secure repair
 * entry points the `explore`, `reconstruct` and `repair` commands use.
 */
internal interface WebWorkflowEngines {
    /** One registered profile selects both the pre-launch source index and the repair runtime. */
    val repairIndexProfile: RepairIndexProfile
        get() {
            val profile = ReconstructionProfiles.default
            return ReconstructionAdapters.resolve(profile).repairIndexProfile(profile)
        }

    /** [activity] is called after each completed exploration sample. */
    fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit)
    fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress)
    fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
        owner: RepairPublicationOwner?): WebRepairResult

    companion object {
        fun production(environment: Map<String, String>, sensitiveValues: Collection<String>): WebWorkflowEngines = object : WebWorkflowEngines {
            override fun explore(binary: Path, reportsDirectory: Path, activity: () -> Unit) {
                AutomaticExplorer(coverage = decompengine.exploration.OutputCoverageMeasurer(onSample = activity))
                    .explore(binary, listOf(CandidateInput("seed_default", CandidateSource.SEED)), reportsDirectory)
            }

            override fun reconstruct(binary: Path, reportsDirectory: Path, mode: WebReconstructionMode, progress: AgentWorkflowProgress) {
                // The explicit request mode replaces the legacy WEB_RECONSTRUCTION_MODE environment choice.
                val selected = environment + (WEB_RECONSTRUCTION_MODE_KEY to mode.configurationValue)
                val strategy = selectWebReconstructionStrategy(selected, progress)
                Files.createDirectories(reportsDirectory)
                Files.writeString(reportsDirectory.resolve("reconstruction_harness_selection.json"), renderWebReconstructionHarnessSelection(strategy))
                ArchivalReconstructionService(GhidraHeadlessProgramModelAnalyzer.bundled(), strategy.reconstructor,
                    profile = strategy.profile, progress = progress).reconstruct(binary, reportsDirectory)
            }

            override fun repair(project: Path, binary: Path, reportsDirectory: Path, harness: String,
                owner: RepairPublicationOwner?): WebRepairResult {
                val configuration = RepairRuntimeConfiguration(repairIndexProfile.profileId(), reportsDirectory.resolve("repair_history.json"),
                    harnessOverride = harness)
                return SecureRepairRuntime.open(configuration).use { runtime ->
                    val inputs = listOf(ProcessInput("default"))
                    val result = if (owner == null) runtime.runRepair(project, binary, inputs, reportsDirectory, REPAIR_ITERATIONS)
                        else runtime.runOwnedRepair(project, binary, inputs, reportsDirectory, REPAIR_ITERATIONS, owner)
                    WebRepairResult(result.runState.status, result.publication)
                }
            }
        }
    }
}

private const val WEB_RECONSTRUCTION_MODE_KEY = "WEB_RECONSTRUCTION_MODE"
private const val REPAIR_ITERATIONS = 5
/** Each repair iteration is one agent invocation bounded by the default agent limit of 256 tool calls. */
private val REPAIR_TOOL_CALLS: ULong = 1280uL

/** Deterministic identity: a revision identifier can never name a different source digest. */
internal fun webSourceRevisionId(sourceSha256: String): String {
    require(sourceSha256.matches(Regex("[0-9a-f]{64}")))
    return "source_$sourceSha256"
}

/** Builds production registrations. The configured agent selection names the agent harness option. */
internal fun productionDurableWebWorkflows(
    environment: Map<String, String> = System.getenv(),
    sensitiveValues: Collection<String> = environment.values,
    engines: WebWorkflowEngines = WebWorkflowEngines.production(environment, sensitiveValues),
    executor: BoundedWorkflowExecutor = BoundedWorkflowExecutor(),
): List<DurableWebWorkflowAdapter> {
    val agentHarness = WebHarnessReadinessProjector.agentHarnessCapabilityId(environment)
    return listOf(
        ExploreWorkflowAdapter(engines, executor),
        ReconstructWorkflowAdapter(engines, executor, WebReconstructionMode.AGENT, agentHarness, sensitiveValues),
        ReconstructWorkflowAdapter(engines, executor, WebReconstructionMode.EVIDENCE_ONLY, EVIDENCE_ONLY_CAPABILITY, sensitiveValues),
        RepairWorkflowAdapter(engines, executor, agentHarness),
    )
}

internal const val EVIDENCE_ONLY_CAPABILITY = "evidence-only"

/** Server-approved defaults; adjustable adapters accept lower values only. */
internal object WebWorkflowDefaults {
    val EXPLORE = WorkflowExecutionLimits(30uL * 60_000uL, 5uL * 60_000uL, 256uL * 1024uL * 1024uL, 0uL)
    val RECONSTRUCT_AGENT = WorkflowExecutionLimits(6uL * 3_600_000uL, 20uL * 60_000uL, 4uL * 1024uL * 1024uL * 1024uL, 10_000uL)
    val RECONSTRUCT_EVIDENCE = WorkflowExecutionLimits(2uL * 3_600_000uL, 20uL * 60_000uL, 4uL * 1024uL * 1024uL * 1024uL, 0uL)
    val REPAIR = WorkflowExecutionLimits(6uL * 3_600_000uL, 20uL * 60_000uL, 4uL * 1024uL * 1024uL * 1024uL, REPAIR_TOOL_CALLS)
}

private fun limitFailure(usage: decompengine.jobs.WorkflowUsage) =
    DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.LIMIT_EXHAUSTED, usage = usage)

/** Interruption belongs to the service: rethrow it so it records cancellation or interruption. */
private fun <T> unwrap(result: BoundedWorkflowResult<T>): BoundedWorkflowResult<T> {
    if (result is BoundedWorkflowResult.Threw) {
        val failure = result.failure
        if (failure is Error && failure !is OutOfMemoryError && failure !is StackOverflowError) throw failure
    }
    return result
}

internal class ExploreWorkflowAdapter(
    private val engines: WebWorkflowEngines,
    private val executor: BoundedWorkflowExecutor,
    // Inert executor/service controls only; production registrations never opt in (#71).
    private val allowTestOnlyExecution: Boolean = false,
) : DurableWebWorkflowAdapter {
    override val workflow = WorkflowKind.EXPLORE
    // No production checkpoint policy yet (no agent-session journal reconciliation), so POST R/recover
    // reports resume as RESUME_UNSUPPORTED; an explicit retry always starts a fresh linked attempt.
    override val checkpoints: DurableWebWorkflowCheckpointPolicy? = null
    override val limits = WebWorkflowDefaults.EXPLORE
    override val limitsAdjustable = true
    override val requirements = if (allowTestOnlyExecution) setOf(WebWorkflowRequirement.SANDBOX)
        else setOf(WebWorkflowRequirement.SANDBOX, WebWorkflowRequirement.EXPLORATION_HELPER_OWNERSHIP)
    override val input = DurableWebWorkflowInput.NONE
    override val launch = DurableWebWorkflowLaunch(DurableWebWorkflowMode.TOOLS, executesBinary = true, contactsAgent = false,
        requiredTools = listOf("sandbox", "angr"))

    override fun execute(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome {
        // Also fence direct dispatch and any already-admitted attempt: readiness alone is not a gate.
        if (!allowTestOnlyExecution) return DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED)
        val meter = WorkflowExecutionMeter(context.reportsDirectory, toolCallsMetered = false)
        // Completed samples are progress: a long healthy exploration writes its report only at the end.
        val (result, usage) = executor.run(context.attempt.limits, meter) {
            engines.explore(context.job.binaryPath, context.reportsDirectory, meter::activity)
        }
        return when (unwrap(result)) {
            is BoundedWorkflowResult.Returned -> DurableWebWorkflowOutcome.Completed(usage = usage)
            is BoundedWorkflowResult.Exhausted -> limitFailure(usage)
            is BoundedWorkflowResult.Threw -> DurableWebWorkflowOutcome.Failed(usage = usage)
        }
    }
}

internal class ReconstructWorkflowAdapter(
    private val engines: WebWorkflowEngines,
    private val executor: BoundedWorkflowExecutor,
    private val mode: WebReconstructionMode,
    override val harnessCapabilityId: String,
    private val sensitiveValues: Collection<String>,
    // Inert integration controls only. Production registration never opts into uncontained compilation.
    private val allowTestOnlyExecution: Boolean = false,
) : DurableWebWorkflowAdapter {
    private val agent = mode == WebReconstructionMode.AGENT
    override val workflow = WorkflowKind.RECONSTRUCT
    // Agent attempts reconcile their journals read-only (#2018). No continuation is registered, so POST R/recover
    // still reports resume as RESUME_UNSUPPORTED (live resume is #2020); an explicit retry starts a fresh attempt.
    override val checkpoints: DurableWebWorkflowCheckpointPolicy? = if (agent) AgentSessionCheckpointPolicy() else null
    override val limits = if (agent) WebWorkflowDefaults.RECONSTRUCT_AGENT else WebWorkflowDefaults.RECONSTRUCT_EVIDENCE
    override val limitsAdjustable = true
    override val requirements = if (agent) setOf(WebWorkflowRequirement.GHIDRA, WebWorkflowRequirement.AGENT_HARNESS) +
        if (!allowTestOnlyExecution) setOf(WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT) else emptySet()
        else setOf(WebWorkflowRequirement.GHIDRA)
    override val input = DurableWebWorkflowInput.NONE
    override val launch = if (agent) DurableWebWorkflowLaunch(DurableWebWorkflowMode.AGENT, executesBinary = false,
        contactsAgent = true, requiredTools = listOf("ghidra", "agent-harness", "c-toolchain"))
        else DurableWebWorkflowLaunch(DurableWebWorkflowMode.EVIDENCE_ONLY, executesBinary = false, contactsAgent = false,
        requiredTools = listOf("ghidra", "c-toolchain"))

    init { require(harnessCapabilityId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}"))) }

    override fun execute(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome {
        if (agent && !allowTestOnlyExecution) return DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED)
        // Evidence-only reconstruction still enforces its zero-tool-call limit.
        val meter = WorkflowExecutionMeter(context.reportsDirectory, toolCallsMetered = true)
        val (result, usage) = executor.run(context.attempt.limits, meter) {
            BestEffortProgressJournal(context.reportsDirectory, "reconstruction", sensitiveValues).use { journal ->
                val progress = MeteredWorkflowProgress(journal, meter)
                try {
                    engines.reconstruct(context.job.binaryPath, context.reportsDirectory, mode, progress)
                } catch (failure: Exception) {
                    progress.phase(AgentWorkflowPhase.FAILED)
                    throw failure
                }
            }
        }
        // Candidate output is recorded whenever a canonical source revision exists; it is never acceptance.
        val candidate = reconstructionCandidate(context.reportsDirectory.resolve("source-tree"))
        return when (unwrap(result)) {
            is BoundedWorkflowResult.Returned -> DurableWebWorkflowOutcome.Completed(candidate, usage)
            is BoundedWorkflowResult.Exhausted -> DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.LIMIT_EXHAUSTED, candidate, usage)
            is BoundedWorkflowResult.Threw -> DurableWebWorkflowOutcome.Failed(candidate = candidate, usage = usage)
        }
    }
}

/** The schema-3 build contract records the canonical source digest of the generated inputs. */
internal fun reconstructionCandidate(sourceTree: Path): WorkflowCandidate? {
    val contract = sourceTree.resolve("reports").resolve("build_contract.json")
    return try {
        if (!Files.isRegularFile(contract, NOFOLLOW_LINKS) || Files.size(contract) > MAXIMUM_CONTRACT_BYTES) return null
        val document = OracleJson.parse(Files.readAllBytes(contract), StrictJsonLimits(MAXIMUM_CONTRACT_BYTES.toInt(),
            MAXIMUM_CONTRACT_BYTES.toInt(), 16, 100_000, 64 * 1024, MAXIMUM_CONTRACT_BYTES.toInt(), 32)) as? JsonObject ?: return null
        val sha = (document["sourceRevisionSha256"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
        if (!sha.matches(Regex("[0-9a-f]{64}"))) null else WorkflowCandidate(webSourceRevisionId(sha), sha)
    } catch (_: Exception) { null }
}

private const val MAXIMUM_CONTRACT_BYTES = 16L * 1024 * 1024

internal class RepairWorkflowAdapter(
    private val engines: WebWorkflowEngines,
    private val executor: BoundedWorkflowExecutor,
    override val harnessCapabilityId: String,
    /** One read allowance per acceptance attestation; it never selects which evidence qualifies. */
    private val acceptanceLimits: RepairAcceptanceReadLimits = RepairAcceptanceReadLimits(),
) : DurableWebWorkflowAdapter {
    override val workflow = WorkflowKind.REPAIR
    // No production checkpoint policy yet (no agent-session journal reconciliation), so POST R/recover
    // reports resume as RESUME_UNSUPPORTED; an explicit retry always starts a fresh linked attempt.
    override val checkpoints: DurableWebWorkflowCheckpointPolicy? = null
    override val limits = WebWorkflowDefaults.REPAIR
    // The tool-call ceiling is structural (iterations times the per-invocation agent limit), so it is fixed.
    override val limitsAdjustable = false
    override val requirements = setOf(WebWorkflowRequirement.SANDBOX, WebWorkflowRequirement.AGENT_HARNESS,
        WebWorkflowRequirement.REPAIR_VALIDATOR)
    override val input = DurableWebWorkflowInput.RECORDED_REQUIRED
    override val launch = DurableWebWorkflowLaunch(DurableWebWorkflowMode.AGENT, executesBinary = true, contactsAgent = true,
        requiredTools = listOf("sandbox", "agent-harness", "c-toolchain"))
    // Bounded read-only attestation of the dispatch-bound graph, installed sources and receipt body.
    // An attempt without a persisted repair binding is never scanned for acceptance.
    override val publication = object : DurableWebWorkflowPublication {
        override fun eligibleForStartup(attempt: WorkflowAttempt) = attempt.repairBinding != null
        override fun verify(context: DurableWebWorkflowPublicationContext) = verifyRepairAcceptance(context, acceptanceLimits)
    }
    private val harness = when (harnessCapabilityId) {
        "agent-legacy-openai" -> "legacy-openai"
        else -> "acp"
    }

    override fun execute(context: DurableWebWorkflowContext): DurableWebWorkflowOutcome {
        val input = checkNotNull(context.inputSourceTree) { "repair requires a recorded input revision" }
        val project = context.reportsDirectory.resolve("source-tree")
        val meter = WorkflowExecutionMeter(context.reportsDirectory, toolCallsMetered = false)
        val (result, usage) = executor.run(context.attempt.limits, meter) {
            // The attempt owns a private copy; the selected revision's retained evidence is never modified.
            copyRepairInput(input, project, context.acceptedInputSha256)
            val owner = context.attempt.repairPublicationNonce?.let {
                RepairPublicationOwner(context.job.id, context.attempt.runId, it)
            }
            engines.repair(project, context.job.binaryPath, context.reportsDirectory, harness, owner)
        }
        val completed = unwrap(result)
        if (completed is BoundedWorkflowResult.Threw && completed.failure is AcceptedRepairSourceChanged) {
            System.err.println("Repair refused: SOURCE_REVISION_CHANGED (run ${context.attempt.runId})")
            return DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.REFUSED, usage = usage)
        }
        val binding = (completed as? BoundedWorkflowResult.Returned)?.value?.publication?.let {
            WorkflowRepairBinding.from(context.attempt, it)
        }
        val candidate = binding?.let { WorkflowCandidate(webSourceRevisionId(it.sourceSha256), it.sourceSha256) }
            ?: repairCandidate(project, context.attempt.startedAt?.toEpochMilli())
        return when (completed) {
            is BoundedWorkflowResult.Exhausted -> DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.LIMIT_EXHAUSTED, candidate, usage)
            is BoundedWorkflowResult.Threw -> DurableWebWorkflowOutcome.Failed(candidate = candidate, usage = usage)
            is BoundedWorkflowResult.Returned -> when (completed.value.status) {
                RepairRunStatus.FULLY_ACCEPTED, RepairRunStatus.COMPILE_VALID -> DurableWebWorkflowOutcome.Completed(candidate, usage, binding = binding)
                RepairRunStatus.NO_CHANGES -> DurableWebWorkflowOutcome.Completed(candidate, usage, WorkflowTerminalReason.NO_CHANGES)
                RepairRunStatus.ITERATION_EXHAUSTED, RepairRunStatus.RESOURCE_EXHAUSTED ->
                    DurableWebWorkflowOutcome.Failed(WorkflowTerminalReason.LIMIT_EXHAUSTED, candidate, usage)
                else -> DurableWebWorkflowOutcome.Failed(candidate = candidate, usage = usage)
            }
        }
    }

    private fun copyRepairInput(input: Path, project: Path, acceptedSha256: String?) {
        try {
            copyWebSourceTree(input, project)
            if (acceptedSha256 == null || installedRepairSourceRevisionSha256(project, engines.repairIndexProfile) == acceptedSha256) return
        } catch (cancelled: InterruptedException) {
            throw cancelled
        } catch (failure: Exception) {
            if (acceptedSha256 == null) throw failure
            // An unreadable or incomplete copy cannot be consumed under the accepted identity.
        }
        throw AcceptedRepairSourceChanged()
    }

    private class AcceptedRepairSourceChanged : Exception()
}

private val GRAPH_IDENTITY = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
private val DIGEST = Regex("[0-9a-f]{64}")

/** The source digest of one recorded graph node, when its identity and digest are disclosed. */
private fun nodeSource(snapshot: RepairHistorySnapshot, identity: decompengine.repair.RepairRecordedIdentity?): String? {
    if (identity == null || identity.rawIdentityWithheld || !identity.value.matches(GRAPH_IDENTITY)) return null
    val source = snapshot.attempts.singleOrNull { it.identity == identity }?.sourceRevisionSha256
        ?: snapshot.acceptedBaseline?.takeIf { it.identity == identity }?.sourceRevisionSha256
    return source?.takeIf { it.matches(DIGEST) }
}

/**
 * The repair graph's fully accepted head, bound to a fully accepted run that began within this
 * attempt (a copied input history cannot lend its earlier acceptance) and published for release.
 */
private fun acceptedHead(snapshot: RepairHistorySnapshot, attemptStartedMillis: Long?): Pair<String, String>? {
    val head = snapshot.fullyAcceptedHead ?: return null
    val started = attemptStartedMillis ?: return null
    if (snapshot.runs.none { it.status == RepairRunStatus.FULLY_ACCEPTED && it.acceptedHead == head && it.startedEpochMillis >= started }) return null
    if (head.rawIdentityWithheld || !head.value.matches(GRAPH_IDENTITY)) return null
    // A baseline that already validated is the accepted root itself; it has no iteration entry.
    snapshot.acceptedBaseline?.takeIf { it.identity == head }?.let { baseline ->
        if (baseline.assurance != RepairValidationAssurance.STRICT_CONTAINED) return null
        return head.value to (baseline.sourceRevisionSha256.takeIf { it.matches(DIGEST) } ?: return null)
    }
    val node = snapshot.attempts.singleOrNull { it.identity == head } ?: return null
    if (node.status != ModuleRevisionStatus.ACCEPTED) return null
    if (node.publicationMode == RepairPublicationMode.TEST_ONLY_NON_RELEASE) return null
    return head.value to (nodeSource(snapshot, head) ?: return null)
}

private fun recordedHistory(project: Path): RepairHistorySnapshot? {
    val history = try { readProjectRecordedRepairHistory(project) } catch (_: Exception) { return null }
    return history.snapshot?.takeIf { history.status == RepairHistoryReadStatus.RECORDED }
}

/** Candidate identity only, for attempts without a dispatch binding; recorded metadata never publishes acceptance. */
private fun repairCandidate(project: Path, attemptStartedMillis: Long?): WorkflowCandidate? {
    val snapshot = recordedHistory(project)
    // Prefer the accepted head; otherwise the published head remains an unaccepted candidate.
    val sha = snapshot?.let { acceptedHead(it, attemptStartedMillis)?.second ?: nodeSource(it, it.publishedHead) }
        ?: return reconstructionCandidate(project)
    return WorkflowCandidate(webSourceRevisionId(sha), sha)
}

/** Bounded copy of regular files and directories only; links and special files refuse the copy. */
internal fun copyWebSourceTree(source: Path, target: Path, maximumEntries: Int = 200_000, maximumBytes: Long = 4L * 1024 * 1024 * 1024) {
    require(Files.isDirectory(source, NOFOLLOW_LINKS)) { "selected source tree is unavailable" }
    require(!Files.exists(target, NOFOLLOW_LINKS)) { "attempt source tree already exists" }
    var entries = 0
    var bytes = 0L
    Files.walkFileTree(source, object : SimpleFileVisitor<Path>() {
        override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
            check(!attrs.isSymbolicLink && ++entries <= maximumEntries) { "selected source tree exceeds its copy limits" }
            if (Thread.currentThread().isInterrupted) throw InterruptedException("source copy interrupted")
            Files.createDirectory(target.resolve(source.relativize(dir).toString()))
            return FileVisitResult.CONTINUE
        }
        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
            check(attrs.isRegularFile && ++entries <= maximumEntries) { "selected source tree contains an unsupported entry" }
            bytes += attrs.size()
            check(bytes <= maximumBytes) { "selected source tree exceeds its copy limits" }
            if (Thread.currentThread().isInterrupted) throw InterruptedException("source copy interrupted")
            Files.copy(file, target.resolve(source.relativize(file).toString()), StandardCopyOption.COPY_ATTRIBUTES, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            return FileVisitResult.CONTINUE
        }
    })
}

internal val WEB_AGENT_CONTRACT_VERSION: Int = AGENT_EXECUTION_CONTRACT_VERSION
