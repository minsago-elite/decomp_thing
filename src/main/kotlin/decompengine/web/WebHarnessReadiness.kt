package decompengine.web

import decompengine.acp.AcpHarnessFactory
import decompengine.acp.AcpHarnessSelection
import decompengine.analysis.BundledGhidra
import decompengine.jobs.WorkflowKind
import decompengine.validation.BwrapCapability
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

/**
 * One runtime prerequisite as a fixed public reason; never exception text or configuration values.
 * [unknown] marks a prerequisite that only an explicit operator inspection can establish.
 */
internal data class WebPrerequisite(val available: Boolean, val reasonCode: String?, val message: String,
    val unknown: Boolean = false) {
    init { require(available == (reasonCode == null) && !(available && unknown)) }
    val uncheckedSandbox: Boolean get() = unknown && reasonCode == "SANDBOX_HELPER_UNCHECKED"

    companion object {
        val AVAILABLE = WebPrerequisite(true, null, "Available.")
        val UNKNOWN = WebPrerequisite(false, "PREREQUISITES_UNKNOWN",
            "Runtime prerequisites could not be determined. Refresh runtime readiness before retrying.", unknown = true)
        val EXPLORATION_OWNERSHIP = WebPrerequisite(false, "EXPLORATION_HELPERS_UNQUALIFIED",
            "Exploration helper ownership and cancellation are not yet qualified for production use, so exploration cannot run on this server.")
        val MODULE_COMPILATION = WebPrerequisite(false, "MODULE_COMPILATION_UNQUALIFIED",
            "Generated-C compilation is not yet contained and qualified for production agent reconstruction.")
        val REPAIR_VALIDATOR = WebPrerequisite(false, "REPAIR_VALIDATOR_UNQUALIFIED",
            "The contained repair validator is not yet qualified for production use, so repair cannot run on this server.")
        val SANDBOX_UNCHECKED = WebPrerequisite(false, "SANDBOX_HELPER_UNCHECKED",
            "Sandbox helpers are checked when this workflow starts; loading a page never runs them.", unknown = true)
        val SANDBOX_MISSING = WebPrerequisite(false, "SANDBOX_HELPER_MISSING",
            "The sandbox helpers required to run analyzed binaries are not available.")
        val SANDBOX_FAILED = WebPrerequisite(false, "PROBE_FAILED",
            "The sandbox helper check could not finish. Retry the start.")
        val SANDBOX_TIMEOUT = WebPrerequisite(false, "PROBE_TIMEOUT",
            "The sandbox helper check did not finish in time. Retry the start.")
        val GHIDRA_MISSING = WebPrerequisite(false, "GHIDRA_MISSING",
            "The bundled Ghidra distribution is not present; reinstall the complete application.")
        val HARNESS_UNSUPPORTED = WebPrerequisite(false, "HARNESS_UNSUPPORTED", "The configured harness selection is not supported.")
        val HARNESS_MISSING = WebPrerequisite(false, "HARNESS_NOT_CONFIGURED", "No agent harness is configured.")
        val HARNESS_INVALID = WebPrerequisite(false, "HARNESS_CONFIGURATION_INVALID", "The agent harness configuration is invalid.")
        val AGENT_FAILED = WebPrerequisite(false, WebAgentPreflight.REASON_FAILED, "The last operator inspection could not start the configured agent.")

        private val refusals = listOf(UNKNOWN, EXPLORATION_OWNERSHIP, MODULE_COMPILATION, REPAIR_VALIDATOR,
            SANDBOX_UNCHECKED, SANDBOX_MISSING, SANDBOX_FAILED, SANDBOX_TIMEOUT, GHIDRA_MISSING,
            HARNESS_UNSUPPORTED, HARNESS_MISSING, HARNESS_INVALID, AGENT_FAILED).associateBy { it.reasonCode }

        /** Only server-defined codes and copy cross the HTTP boundary. */
        fun refusal(code: String?): WebPrerequisite = refusals[code] ?: UNKNOWN
    }
}

internal data class WebWorkflowPrerequisites(
    val agent: WebPrerequisite,
    val sandbox: WebPrerequisite,
    val ghidra: WebPrerequisite,
    val repairValidator: WebPrerequisite = WebPrerequisite.AVAILABLE,
) {
    companion object {
        /** In-process callers without a runtime probe (inert fixtures). */
        val UNCHECKED = WebWorkflowPrerequisites(WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE, WebPrerequisite.AVAILABLE)
    }
}

internal fun repairValidatorPrerequisite(qualified: Boolean): WebPrerequisite =
    if (qualified) WebPrerequisite.AVAILABLE else WebPrerequisite.REPAIR_VALIDATOR

internal fun webBuildGatePrerequisites(
    repairValidatorQualified: () -> Boolean = decompengine.project.LinuxGeneratedCRepairValidationBoundary::productionQualified,
): WebWorkflowPrerequisites = WebWorkflowPrerequisites.UNCHECKED.copy(repairValidator = repairValidatorPrerequisite(repairValidatorQualified()))

/** One ordered prerequisite verdict for capability reporting, start controls, and admission. */
internal data class WebPrerequisiteDecision(val unmet: WebPrerequisite? = null, val checkedAtStart: Boolean = false)

internal fun webPrerequisiteDecision(
    requirements: Set<WebWorkflowRequirement>, passive: WebWorkflowPrerequisites?, observed: Boolean = true,
    buildGates: WebWorkflowPrerequisites = passive ?: webBuildGatePrerequisites(),
): WebPrerequisiteDecision {
    val buildGate = when {
        WebWorkflowRequirement.EXPLORATION_HELPER_OWNERSHIP in requirements -> WebPrerequisite.EXPLORATION_OWNERSHIP
        WebWorkflowRequirement.MODULE_COMPILATION_CONTAINMENT in requirements -> WebPrerequisite.MODULE_COMPILATION
        WebWorkflowRequirement.REPAIR_VALIDATOR in requirements && !buildGates.repairValidator.available -> WebPrerequisite.REPAIR_VALIDATOR
        else -> null
    }
    if (buildGate != null) return WebPrerequisiteDecision(buildGate)
    val agent = WebWorkflowRequirement.AGENT_HARNESS in requirements
    val sandbox = WebWorkflowRequirement.SANDBOX in requirements
    val ghidra = WebWorkflowRequirement.GHIDRA in requirements
    if (!agent && !sandbox && !ghidra) return WebPrerequisiteDecision()
    if (passive == null) return WebPrerequisiteDecision(WebPrerequisite.UNKNOWN, checkedAtStart = !observed)

    val unmet = when {
        agent && !passive.agent.available -> passive.agent
        sandbox && !passive.sandbox.available && !passive.sandbox.uncheckedSandbox -> passive.sandbox
        ghidra && !passive.ghidra.available -> passive.ghidra
        sandbox && passive.sandbox.uncheckedSandbox -> return WebPrerequisiteDecision(WebPrerequisite.SANDBOX_UNCHECKED, checkedAtStart = true)
        else -> return WebPrerequisiteDecision()
    }
    return WebPrerequisiteDecision(WebPrerequisite.refusal(unmet.reasonCode))
}

/** Public harness availability; [state] uses the contract's capability state vocabulary. */
internal data class WebHarnessReadiness(
    val state: String,
    val reasonCode: String?,
    val message: String,
    val configurationIdentity: String? = null,
    val observationKey: String? = null,
    val prerequisites: WebWorkflowPrerequisites? = null,
) {
    /** Internal identities never enter the public capability or preflight JSON. */
    fun withAgentInspection(snapshot: WebAgentPreflightSnapshot): WebHarnessReadiness {
        if (configurationIdentity != null && configurationIdentity != snapshot.configurationIdentity) {
            return withAgentInspection(null)
        }
        val folded = if (state == "unknown" && reasonCode == "SANDBOX_HELPER_UNCHECKED" && snapshot.status == "failed") failedInspection()
            else withAgentInspection(snapshot.status)
        // The agent fact is independent of the aggregate harness state: a matching failed inspection
        // blocks agent options even when another prerequisite already made the harness unavailable.
        return if (snapshot.status == "failed") folded.withFailedAgentFact() else folded
    }

    private fun withFailedAgentFact(): WebHarnessReadiness = prerequisites?.takeIf { it.agent.available }?.let { facts ->
        copy(prerequisites = facts.copy(agent = WebPrerequisite.AGENT_FAILED))
    } ?: this

    /**
     * Folds the last explicit agent preflight into a configured harness. Bootstrap never starts the
     * agent, so an absent, running or cancelled inspection leaves readiness unproven rather than assumed.
     */
    fun withAgentInspection(status: String?): WebHarnessReadiness = when {
        state != "supported" -> this
        status == "failed" -> failedInspection()
        status == "ready" -> copy(message = "An agent harness and sandbox helpers are available; the last operator inspection started the configured agent.")
        else -> copy(message = "An agent harness and sandbox helpers are available. The agent has not been started by an operator inspection, so its readiness is unproven.")
    }

    private fun failedInspection() = WebHarnessReadiness("unavailable", WebAgentPreflight.REASON_FAILED,
        "The last operator inspection could not start the configured agent. Inspect the agent configuration and retry.",
        prerequisites = prerequisites?.copy(agent = WebPrerequisite.AGENT_FAILED))
}

/** Atomically expires queued work or retains an admitted callback until its final exit. */
internal class WebHarnessProbeAdmission {
    private enum class State { QUEUED, RUNNING, FINISHED }
    private val state = AtomicReference(State.QUEUED)

    fun <T : Any> tryRun(probe: () -> T): T? {
        if (!state.compareAndSet(State.QUEUED, State.RUNNING)) return null
        return try { probe() } finally { state.set(State.FINISHED) }
    }

    fun abandon() { state.compareAndSet(State.QUEUED, State.FINISHED) }
    val isRunning: Boolean get() = state.get() == State.RUNNING
}

/**
 * Projects harness configuration readiness for bootstrap without launching a workflow.
 *
 * The probe runs on a dedicated daemon thread with a hard deadline and its result is cached for
 * [ttlNanos], so a slow or hung probe can never block a browser request for longer than
 * [timeoutMillis]. A probe that outlives its deadline is abandoned, and at most one abandoned probe
 * may keep running: no further probe starts until it ends. Reasons are fixed codes; exception text
 * and environment values are never copied into the projection.
 */
internal class WebHarnessReadinessProjector(
    private val probe: () -> WebHarnessReadiness = ::passiveEnvironment,
    private val timeoutMillis: Long = 5_000,
    private val ttlNanos: Long = TimeUnit.SECONDS.toNanos(10),
    private val nanoTime: () -> Long = System::nanoTime,
    private val inspectionProbe: () -> WebHarnessReadiness = ::inspectEnvironment,
    private val sandboxProbe: () -> WebPrerequisite = ::inspectSandboxHelpers,
) {
    private var executor: ExecutorService = newExecutor()
    private var closed = false
    private var cached: WebHarnessReadiness? = null
    private var cachedAt = 0L
    private var sandboxRefusal: WebPrerequisite? = null
    private var abandoned: WebHarnessProbeAdmission? = null
    private var inspected: WebHarnessReadiness? = null
    private var inspectedAt = 0L

    @Synchronized
    fun current(): WebHarnessReadiness {
        if (closed) return FAILED
        cachedObservation()?.let { return it }
        val now = nanoTime()
        val result = refresh(probe)
        cached = result
        cachedAt = now
        return withObservation(result, nanoTime())
    }

    /**
     * The cached passive observation while it is within the same TTL as [current], folded with a current operator
     * inspection, without refreshing it. Reads that must never start a probe use this; null means nothing has been
     * observed, or the observation expired, so prerequisites are unknown rather than reported from stale facts.
     */
    @Synchronized
    fun cachedObservation(): WebHarnessReadiness? {
        val now = nanoTime()
        val observation = cached ?: return null
        if (now - cachedAt < ttlNanos) return withObservation(observation, now)
        cached = null
        sandboxRefusal = null
        return null
    }

    /** Only an explicit operator inspection may run the existing execution-capable helper check. */
    @Synchronized
    fun inspect(): WebHarnessReadiness {
        val result = refresh(inspectionProbe)
        inspected = result
        inspectedAt = nanoTime()
        if (cached?.let { matchesInspection(it, result) } == true) {
            result.prerequisites?.sandbox?.let { rememberSandboxResult(it) }
        }
        return result
    }

    /**
     * Admission-time helper check. Starting a workflow is itself an explicit operator action, so it
     * may run the execution-capable helper check, bounded like every probe and independent of any
     * agent configuration. Page loads never call this.
     */
    @Synchronized
    fun inspectSandbox(): WebPrerequisite {
        val result = refresh { WebHarnessReadiness("supported", null, "", prerequisites =
            WebWorkflowPrerequisites(WebPrerequisite.AVAILABLE, sandboxProbe(), WebPrerequisite.AVAILABLE)) }
        val checked = result.prerequisites?.sandbox ?: WebPrerequisite.refusal(result.reasonCode)
        return rememberSandboxResult(checked)
    }

    private fun rememberSandboxResult(checked: WebPrerequisite): WebPrerequisite {
        val fact = when {
            checked.available -> WebPrerequisite.AVAILABLE
            checked.unknown -> WebPrerequisite.UNKNOWN
            checked.reasonCode in SANDBOX_FAILURE_CODES -> WebPrerequisite.refusal(checked.reasonCode)
            else -> WebPrerequisite.UNKNOWN
        }
        // The monitor pins the passive generation throughout admission. A slow inspection cannot
        // extend its life, and a successful check authorizes only the command that ran it.
        sandboxRefusal = fact.takeIf { it.reasonCode in SANDBOX_FAILURE_CODES &&
            cached?.prerequisites?.sandbox?.uncheckedSandbox == true && nanoTime() - cachedAt < ttlNanos }
        return fact
    }

    /** Select and inspect against one passive generation, outside the job-service monitor. */
    @Synchronized
    fun admissionPrerequisites(adapters: List<DurableWebWorkflowAdapter>, workflow: WorkflowKind,
        harness: String?, agent: () -> WebAgentPreflightSnapshot): WebWorkflowPrerequisites? {
        val passive = current().withAgentInspection(agent())
        return webAdmissionPrerequisites(adapters, workflow, harness, passive.prerequisites, ::inspectSandbox)
    }

    private fun matchesInspection(base: WebHarnessReadiness, inspection: WebHarnessReadiness): Boolean =
        base.state == "unknown" && base.reasonCode == "SANDBOX_HELPER_UNCHECKED" && base.configurationIdentity != null &&
            base.configurationIdentity == inspection.configurationIdentity && base.observationKey != null &&
            base.observationKey == inspection.observationKey

    private fun withObservation(base: WebHarnessReadiness, now: Long): WebHarnessReadiness {
        val inspection = inspected?.takeIf { now - inspectedAt < ttlNanos && matchesInspection(base, it) }
        val passive = base.prerequisites
        // A matching full inspection may describe the harness. Its success never supplies workflow admission facts.
        val harness = inspection?.copy(prerequisites = passive) ?: base
        if (passive?.sandbox?.uncheckedSandbox != true) return harness
        val refusal = sandboxRefusal ?: return harness
        val facts = passive.copy(sandbox = refusal)
        return if (base.reasonCode == "SANDBOX_HELPER_UNCHECKED")
            harness.copy(state = "unavailable", reasonCode = refusal.reasonCode, message = refusal.message, prerequisites = facts)
        else harness.copy(prerequisites = facts)
    }

    private fun refresh(callback: () -> WebHarnessReadiness): WebHarnessReadiness {
        if (closed) return FAILED
        if (abandoned?.isRunning == true) return TIMED_OUT
        abandoned = null
        val admission = WebHarnessProbeAdmission()
        val future = executor.submit(Callable { admission.tryRun(callback) ?: TIMED_OUT })
        return try {
            future.get(timeoutMillis, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            abandonProbe(admission, future)
            TIMED_OUT
        } catch (_: InterruptedException) {
            abandonProbe(admission, future)
            Thread.currentThread().interrupt()
            FAILED
        } catch (_: Exception) {
            FAILED
        }
    }

    private fun abandonProbe(admission: WebHarnessProbeAdmission, future: Future<*>) {
        // Expire before cancelling: FutureTask may already have passed its own state check.
        admission.abandon()
        future.cancel(true)
        executor.shutdownNow()
        executor = newExecutor()
        abandoned = admission
    }

    @Synchronized
    fun close() {
        closed = true
        cached = null
        sandboxRefusal = null
        inspected = null
        executor.shutdownNow()
    }

    private fun newExecutor(): ExecutorService = Executors.newSingleThreadExecutor { task ->
        Thread(task, "web-harness-readiness").apply { isDaemon = true }
    }

    companion object {
        private val SANDBOX_FAILURE_CODES = setOf("SANDBOX_HELPER_MISSING", "PROBE_FAILED", "PROBE_TIMEOUT")
        private val TIMED_OUT = WebHarnessReadiness("unavailable", "PROBE_TIMEOUT", "Harness readiness could not be determined in time.")
        private val FAILED = WebHarnessReadiness("unavailable", "PROBE_FAILED", "Harness readiness could not be determined.")

        /** Same fixed locations the sandboxed execution boundary uses before any analyzed binary is run. */
        private val BUBBLEWRAP: Path = Path.of("/usr/bin/bwrap")
        private val TIMEOUT: Path = Path.of("/usr/bin/timeout")

        fun probeEnvironment(
            environment: Map<String, String> = System.getenv(),
            bubblewrap: Path = BUBBLEWRAP,
            timeoutHelper: Path = TIMEOUT,
            jsonStatusSupported: (Path) -> Boolean = BwrapCapability::jsonStatusSupported,
            ghidraPresent: () -> Boolean = ::bundledGhidraPresent,
            repairValidatorQualified: () -> Boolean = decompengine.project.LinuxGeneratedCRepairValidationBoundary::productionQualified,
        ): WebHarnessReadiness = environmentReadiness(environment, bubblewrap, timeoutHelper,
            jsonStatusSupported, ghidraPresent, bindObservation = false, repairValidatorQualified)

        /** Passive page-load facts for tests: helper capability stays unchecked, nothing is launched. */
        internal fun passiveReadiness(
            environment: Map<String, String>, bubblewrap: Path, timeoutHelper: Path, ghidraPresent: () -> Boolean,
            repairValidatorQualified: () -> Boolean = decompengine.project.LinuxGeneratedCRepairValidationBoundary::productionQualified,
        ): WebHarnessReadiness = environmentReadiness(environment, bubblewrap, timeoutHelper, { null }, ghidraPresent,
            bindObservation = true, repairValidatorQualified)

        /** Configuration and file metadata only; a page load cannot launch a helper or agent. */
        private fun passiveEnvironment(): WebHarnessReadiness = environmentReadiness(
            System.getenv(), BUBBLEWRAP, TIMEOUT, { null }, ::bundledGhidraPresent, bindObservation = true)

        private fun inspectSandboxHelpers(): WebPrerequisite =
            if (Files.isExecutable(BUBBLEWRAP) && Files.isExecutable(TIMEOUT) && BwrapCapability.inspectJsonStatusSupported(BUBBLEWRAP))
                WebPrerequisite.AVAILABLE else WebPrerequisite.SANDBOX_MISSING

        private fun inspectEnvironment(): WebHarnessReadiness = environmentReadiness(
            System.getenv(), BUBBLEWRAP, TIMEOUT, BwrapCapability::inspectJsonStatusSupported,
            ::bundledGhidraPresent, bindObservation = true)

        private fun environmentReadiness(
            environment: Map<String, String>,
            bubblewrap: Path,
            timeoutHelper: Path,
            jsonStatusSupported: (Path) -> Boolean?,
            ghidraPresent: () -> Boolean,
            bindObservation: Boolean,
            repairValidatorQualified: () -> Boolean = decompengine.project.LinuxGeneratedCRepairValidationBoundary::productionQualified,
        ): WebHarnessReadiness {
            // Workflow facts are independent of the harness precedence below. Ghidra and helper
            // executability are file metadata only; helper capability (null = unchecked) is known only
            // from an explicit inspection, which runs after a configured agent starts.
            val helpersPresent = Files.isExecutable(bubblewrap) && Files.isExecutable(timeoutHelper)
            val ghidra = if (ghidraPresent()) WebPrerequisite.AVAILABLE
                else WebPrerequisite.GHIDRA_MISSING
            val repairValidator = repairValidatorPrerequisite(repairValidatorQualified())
            fun facts(agent: WebPrerequisite, helperStatus: Boolean?): WebWorkflowPrerequisites = WebWorkflowPrerequisites(agent, when {
                !helpersPresent || helperStatus == false -> WebPrerequisite.SANDBOX_MISSING
                helperStatus == null -> WebPrerequisite.SANDBOX_UNCHECKED
                else -> WebPrerequisite.AVAILABLE
            }, ghidra, repairValidator)
            val selected = environment["ACP_HARNESS"]
            if (selected != null && selected != "acp" && selected != "legacy-openai") {
                return WebHarnessReadiness("unsupported", "HARNESS_UNSUPPORTED", "The configured harness selection is not supported.",
                    prerequisites = facts(WebPrerequisite.HARNESS_UNSUPPORTED, null))
            }
            if ((selected == null || selected == "acp") && environment["ACP_CONFIG_FILE"].isNullOrBlank()) {
                return WebHarnessReadiness("unavailable", "HARNESS_NOT_CONFIGURED", "No agent harness is configured.",
                    prerequisites = facts(WebPrerequisite.HARNESS_MISSING, null))
            }
            val selection = try {
                val configured = AcpHarnessFactory.fromEnvironment(environment)
                configured.validateConfiguration()
                configured
            } catch (_: Exception) {
                return WebHarnessReadiness("unavailable", "HARNESS_CONFIGURATION_INVALID", "The agent harness configuration is invalid.",
                    prerequisites = facts(WebPrerequisite.HARNESS_INVALID, null))
            }
            val identity = if (bindObservation) selection.provenance.stableDescriptor else null
            if (!helpersPresent) {
                return WebHarnessReadiness("unavailable", "SANDBOX_HELPER_MISSING", "The sandbox helpers required to run analyzed binaries are not available.",
                    identity, prerequisites = facts(WebPrerequisite.AVAILABLE, false))
            }
            val key = if (bindObservation) observationKey(selection, bubblewrap, timeoutHelper) else null
            val jsonStatus = jsonStatusSupported(bubblewrap)
            if (jsonStatus == false) {
                return WebHarnessReadiness("unavailable", "SANDBOX_HELPER_MISSING", "The sandbox helpers required to run analyzed binaries are not available.", identity, key,
                    facts(WebPrerequisite.AVAILABLE, false))
            }
            if (!ghidra.available) {
                return WebHarnessReadiness("unavailable", "GHIDRA_MISSING", "The bundled Ghidra distribution is not present; reinstall the complete application.",
                    prerequisites = facts(WebPrerequisite.AVAILABLE, jsonStatus))
            }
            if (jsonStatus == null) {
                return WebHarnessReadiness("unknown", "SANDBOX_HELPER_UNCHECKED",
                    "A harness is configured. Inspect the agent to check helper readiness.", identity, key, facts(WebPrerequisite.AVAILABLE, null))
            }
            if (bindObservation && (key == null || key != observationKey(selection, bubblewrap, timeoutHelper))) {
                return WebHarnessReadiness("unknown", "SANDBOX_HELPER_UNCHECKED",
                    "Helper identity changed during inspection. Inspect the agent again to check readiness.", identity,
                    prerequisites = facts(WebPrerequisite.AVAILABLE, null))
            }
            return WebHarnessReadiness("supported", null, "An agent harness, sandbox helpers and bundled Ghidra are available.", identity, key,
                facts(WebPrerequisite.AVAILABLE, true))
        }

        /** A short-lived observation key, never execution or admission authority. */
        private fun observationKey(selection: AcpHarnessSelection, vararg helpers: Path): String? {
            return try {
                val parts = listOf(selection.provenance.stableDescriptor) + helpers.map { helper ->
                    val attributes = Files.readAttributes(helper, BasicFileAttributes::class.java)
                    val fileKey = attributes.fileKey() ?: return null
                    listOf(helper.toString(), fileKey.toString(), attributes.size().toString(),
                        attributes.lastModifiedTime().toString()).joinToString("\u0000")
                }
                MessageDigest.getInstance("SHA-256").digest(parts.joinToString("\u0001").toByteArray(Charsets.UTF_8))
                    .joinToString("") { "%02x".format(it) }
            } catch (_: Exception) { null }
        }

        /** Stable public identity of the configured agent selection; never a path or configuration value. */
        fun agentHarnessCapabilityId(environment: Map<String, String> = System.getenv()): String =
            if (environment["ACP_HARNESS"] == "legacy-openai") "agent-legacy-openai" else "agent-acp"

        // Presence only: the analysis run re-verifies the bundle, and launching it here would not be bounded.
        private fun bundledGhidraPresent(): Boolean = try {
            Files.isDirectory(BundledGhidra.locate().release)
        } catch (_: Exception) {
            false
        }
    }
}
