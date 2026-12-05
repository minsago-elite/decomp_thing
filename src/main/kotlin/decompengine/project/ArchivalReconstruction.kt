package decompengine.project

import decompengine.agent.AgentWorkflowProgress
import decompengine.agent.AgentWorkflowPhase
import decompengine.analysis.AnalysisDeadline
import decompengine.analysis.AnalysisNativeIoHelper
import decompengine.analysis.BundledGhidra
import decompengine.analysis.BoundedAnalysisProcessLaunch
import decompengine.analysis.BoundedProgramModelAcquisitionProcess
import decompengine.analysis.ExportSupervisorHelper
import decompengine.analysis.GhidraAnalysisException
import decompengine.analysis.GhidraInvocation
import decompengine.analysis.GhidraPostScript
import decompengine.analysis.GhidraProjectLocation
import decompengine.analysis.PreparedGhidraCommand
import decompengine.analysis.GhidraCommandKind
import decompengine.analysis.GhidraProcessStarterKind
import decompengine.analysis.GhidraInvocationReceipt
import decompengine.analysis.ModelWithInvocationReceipt
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.Duration
import java.util.LinkedHashSet
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.io.path.createDirectories
import kotlin.io.path.pathString
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText

fun interface ProgramModelAnalyzer {
    fun analyze(binaryPath: Path, workDir: Path): RecoveredProgramModel
}

/** Binds requested export budgets without starting analysis or raising existing limits. */
interface ExportBudgetedProgramModelAnalyzer : ProgramModelAnalyzer {
    fun withExportBudgets(budgets: ReconstructionBudgets): ProgramModelAnalyzer
}

data class RecoveredProgramWithCallSites(
    val programModel: RecoveredProgramModel,
    val callSites: RecoveredCallSiteReceipt,
)

data class GhidraProgramModelExportLimits(
    val wallClockTimeout: Duration = Duration.ofMinutes(10),
    val terminationGrace: Duration = Duration.ofSeconds(5),
    val maximumResidentBytes: Long = 4L * 1024 * 1024 * 1024,
    val maximumProgramModelBytes: Long = 512L * 1024 * 1024,
    val maximumDiagnosticBytesPerStream: Int = 16 * 1024 * 1024,
) {
    init {
        require(!wallClockTimeout.isZero && !wallClockTimeout.isNegative && wallClockTimeout <= Duration.ofHours(24)) {
            "Ghidra export timeout must be positive and at most 24 hours"
        }
        require(!terminationGrace.isNegative && terminationGrace <= Duration.ofSeconds(30)) {
            "Ghidra termination grace must be between zero and 30 seconds"
        }
        require(maximumDiagnosticBytesPerStream in 1..(16 * 1024 * 1024)) {
            "Ghidra diagnostic stream limit must be positive and at most 16 MiB"
        }
        require(maximumResidentBytes > 0) { "Ghidra resident-memory limit must be positive" }
        require(maximumProgramModelBytes in 1..(512L * 1024 * 1024)) {
            "Ghidra program-model byte limit must be positive and at most 512 MiB"
        }
    }

    companion object {
        fun from(profile: ReconstructionProfile): GhidraProgramModelExportLimits =
            GhidraProgramModelExportLimits(
                wallClockTimeout = Duration.ofMillis(profile.budgets.exportWallClockMillis),
                maximumResidentBytes = profile.budgets.exportMaximumResidentBytes,
            )
    }
}

class GhidraHeadlessProgramModelAnalyzer private constructor(
    private val commandFactory: (GhidraInvocation, (String) -> Unit) -> PreparedGhidraCommand,
    private val limits: GhidraProgramModelExportLimits,
    private val analysisToolSha256: String,
    private val recoveryMode: GhidraProgramModelRecoveryMode,
    private val processStarter: (List<String>, Path) -> Process,
    private val processStarterKind: GhidraProcessStarterKind,
    private val requiresLaunchPermit: Boolean,
    private val processLaunch: BoundedAnalysisProcessLaunch,
    private val processTreePolicy: ((ExportProcessView) -> ExportProcessTreePolicy)?,
    private val streamCloseSubmitter: (Runnable) -> CompletableFuture<*> = { task -> CompletableFuture.runAsync(task) },
    private val analysisTaskExecutor: Executor = ForkJoinPool.commonPool(),
    private val prePermitObserver: ((ExportProcessView) -> Unit)? = null,
) : ExportBudgetedProgramModelAnalyzer {
    internal constructor(
        commandFactory: (GhidraInvocation) -> List<String>,
        limits: GhidraProgramModelExportLimits = GhidraProgramModelExportLimits(),
        analysisToolSha256: String = UNAUTHENTICATED_ANALYSIS_TOOL_SHA256,
        recoveryMode: GhidraProgramModelRecoveryMode = GhidraProgramModelRecoveryMode.FULL,
    ) : this({ invocation, checkpoint -> PreparedGhidraCommand.custom(commandFactory(invocation), { checkpoint("while snapshotting custom Ghidra command") }) }, limits, analysisToolSha256, recoveryMode,
        exportProcessStarter(limits.terminationGrace), GhidraProcessStarterKind.DEFAULT_PROCESS_BUILDER, false,
        EXPORT_PROCESS_LAUNCH, null)

    internal constructor(
        commandFactory: (GhidraInvocation) -> List<String>,
        limits: GhidraProgramModelExportLimits,
        processStarter: (List<String>, Path) -> Process,
        requiresLaunchPermit: Boolean = false,
    ) : this({ invocation, checkpoint -> PreparedGhidraCommand.custom(commandFactory(invocation), { checkpoint("while snapshotting custom Ghidra command") }) }, limits,
        UNAUTHENTICATED_ANALYSIS_TOOL_SHA256, GhidraProgramModelRecoveryMode.FULL, processStarter, GhidraProcessStarterKind.INJECTED, requiresLaunchPermit,
        EXPORT_PROCESS_LAUNCH, null)

    constructor(
        limits: GhidraProgramModelExportLimits = GhidraProgramModelExportLimits(),
        analysisToolSha256: String = BundledGhidra.ARCHIVE_SHA256,
        recoveryMode: GhidraProgramModelRecoveryMode = GhidraProgramModelRecoveryMode.FULL,
    ) : this({ invocation, checkpoint ->
        BundledGhidra.locate().analysisCommandForOwnedLaunch(invocation, checkpoint)
    }, limits, analysisToolSha256, recoveryMode, exportProcessStarter(limits.terminationGrace),
        GhidraProcessStarterKind.DEFAULT_PROCESS_BUILDER, true, EXPORT_PROCESS_LAUNCH, null)

    init {
        require(analysisToolSha256.matches(Regex("[0-9a-f]{64}"))) {
            "Ghidra analysis-tool identity must be a lowercase SHA-256 digest"
        }
    }

    override fun withExportBudgets(budgets: ReconstructionBudgets): GhidraHeadlessProgramModelAnalyzer =
        GhidraHeadlessProgramModelAnalyzer(
            commandFactory = commandFactory,
            limits = limits.copy(
                wallClockTimeout = minOf(limits.wallClockTimeout, Duration.ofMillis(budgets.exportWallClockMillis)),
                maximumResidentBytes = minOf(limits.maximumResidentBytes, budgets.exportMaximumResidentBytes),
            ),
            analysisToolSha256 = analysisToolSha256,
            recoveryMode = recoveryMode,
            processStarter = processStarter,
            processStarterKind = processStarterKind,
            requiresLaunchPermit = requiresLaunchPermit,
            processLaunch = processLaunch,
            processTreePolicy = processTreePolicy,
            streamCloseSubmitter = streamCloseSubmitter,
            analysisTaskExecutor = analysisTaskExecutor,
            prePermitObserver = prePermitObserver,
        )

    internal fun withPrePermitObserverForTests(observer: (ExportProcessView) -> Unit) =
        GhidraHeadlessProgramModelAnalyzer(
            commandFactory, limits, analysisToolSha256, recoveryMode, processStarter, processStarterKind,
            requiresLaunchPermit, processLaunch, processTreePolicy, streamCloseSubmitter, analysisTaskExecutor, observer,
        )

    internal fun withProcessLifecycleForTests(
        controller: BoundedAnalysisProcessLaunch,
        treePolicy: (ExportProcessView) -> ExportProcessTreePolicy,
    ): GhidraHeadlessProgramModelAnalyzer = GhidraHeadlessProgramModelAnalyzer(
        commandFactory = commandFactory,
        limits = limits,
        analysisToolSha256 = analysisToolSha256,
        recoveryMode = recoveryMode,
        processStarter = processStarter,
        processStarterKind = processStarterKind,
        requiresLaunchPermit = requiresLaunchPermit,
        processLaunch = controller,
        processTreePolicy = treePolicy,
        streamCloseSubmitter = streamCloseSubmitter,
        analysisTaskExecutor = analysisTaskExecutor,
        prePermitObserver = prePermitObserver,
    )

    internal fun withStreamCloseSubmitterForTests(
        submitter: (Runnable) -> CompletableFuture<*>,
    ): GhidraHeadlessProgramModelAnalyzer = GhidraHeadlessProgramModelAnalyzer(
        commandFactory = commandFactory,
        limits = limits,
        analysisToolSha256 = analysisToolSha256,
        recoveryMode = recoveryMode,
        processStarter = processStarter,
        processStarterKind = processStarterKind,
        requiresLaunchPermit = requiresLaunchPermit,
        processLaunch = processLaunch,
        processTreePolicy = processTreePolicy,
        streamCloseSubmitter = submitter,
        analysisTaskExecutor = analysisTaskExecutor,
        prePermitObserver = prePermitObserver,
    )

    internal fun withAnalysisTaskExecutorForTests(executor: Executor): GhidraHeadlessProgramModelAnalyzer =
        GhidraHeadlessProgramModelAnalyzer(
            commandFactory = commandFactory,
            limits = limits,
            analysisToolSha256 = analysisToolSha256,
            recoveryMode = recoveryMode,
            processStarter = processStarter,
            processStarterKind = processStarterKind,
            requiresLaunchPermit = requiresLaunchPermit,
            processLaunch = processLaunch,
            processTreePolicy = processTreePolicy,
            streamCloseSubmitter = streamCloseSubmitter,
            analysisTaskExecutor = executor,
            prePermitObserver = prePermitObserver,
        )

    override fun analyze(binaryPath: Path, workDir: Path): RecoveredProgramModel =
        analyzeInternal(binaryPath, workDir, false, null).model

    internal fun analyzeWithDeadline(binaryPath: Path, workDir: Path, deadline: AnalysisDeadline): RecoveredProgramModel =
        analyzeInternal(binaryPath, workDir, false, deadline).model

    internal fun analyzeWithInvocationReceipt(binaryPath: Path, workDir: Path, deadline: AnalysisDeadline): ModelWithInvocationReceipt {
        val result = analyzeInternal(binaryPath, workDir, false, deadline)
        return ModelWithInvocationReceipt(result.model, result.invocationReceipt)
    }

    fun analyzeWithCallSites(binaryPath: Path, workDir: Path): RecoveredProgramWithCallSites {
        val result = analyzeInternal(binaryPath, workDir, true, null)
        return RecoveredProgramWithCallSites(result.model, checkNotNull(result.callSites))
    }

    private fun analyzeInternal(
        binaryPath: Path,
        workDir: Path,
        includeCallSites: Boolean,
        parentDeadline: AnalysisDeadline?,
    ): ExportResult {
        val deadline = AnalysisDeadline.start(
            limits.wallClockTimeout.toNanos(), "Ghidra program recovery", parentDeadline,
            AnalysisDeadline.RECOVERY_TIMEOUT_ADVICE,
        )
        return deadline.enforceDuring("Ghidra program recovery") {
            deadline.checkpoint("before export preparation")
            val reports = workDir.resolve("reports").createDirectories()
            val scripts = workDir.resolve("scripts").createDirectories()
            deadline.checkpoint("before reading export scripts")
            val scriptBytes = javaClass.getResourceAsStream("/ghidra_scripts/ExportProgramModelOwned.java")
                ?.use { it.readBytes() } ?: error("bundled ExportProgramModelOwned.java is missing")
            deadline.checkpoint("after reading export script")
            scripts.resolve("ExportProgramModelOwned.java").writeBytes(scriptBytes)
            deadline.checkpoint("after writing export script")
            val exporterSha256 = sha256(scriptBytes)
            val output = reports.resolve("program_model.json")
            val modelCandidate = uniqueExportCandidate(output, "model")
            val callOutput = reports.resolve("program_model_calls.json")
            val callScriptBytes = if (includeCallSites) {
                require(!Files.exists(callOutput, LinkOption.NOFOLLOW_LINKS)) { "call-site output already exists" }
                javaClass.getResourceAsStream("/ghidra_scripts/ExportRecoveredCallSites.java")
                    ?.use { it.readBytes() } ?: error("bundled ExportRecoveredCallSites.java is missing")
            } else null
            deadline.checkpoint("after preparing call-site script")
            val callCandidate = callScriptBytes?.let { uniqueExportCandidate(callOutput, "calls") }
            callScriptBytes?.let { scripts.resolve("ExportRecoveredCallSites.java").writeBytes(it) }
            deadline.checkpoint("before creating export project")
            val project = GhidraProjectLocation.forWorker(workDir.resolve("ghidra_project").createDirectories(), workDir)
            val postScripts = listOf(GhidraPostScript("ExportProgramModelOwned.java", listOf(
                exporterSha256, analysisToolSha256, recoveryMode.wireName, output.toAbsolutePath().normalize().pathString,
                OWNED_MODEL_CANDIDATE_ARGUMENT,
                modelCandidate.toAbsolutePath().normalize().pathString,
            ))) + if (callScriptBytes == null) emptyList() else listOf(
                GhidraPostScript("ExportRecoveredCallSites.java", listOf(
                    sha256(callScriptBytes), analysisToolSha256, modelCandidate.toAbsolutePath().normalize().pathString,
                    checkNotNull(callCandidate).toAbsolutePath().normalize().pathString,
                )),
            )
            deadline.checkpoint("before constructing export command")
            val command = commandFactory(GhidraInvocation(project, "archival_reconstruction", binaryPath, scripts, postScripts), deadline::checkpoint)
            deadline.checkpoint("after constructing export command")
            val launchDirectory = workDir.toAbsolutePath()
            val directoryText = launchDirectory.toString()
            PreparedGhidraCommand.validateWorkingDirectory(directoryText, command) {
                deadline.checkpoint("while snapshotting Ghidra working directory")
            }
            val execution = executeExport(command, launchDirectory, directoryText, reports, deadline,
                listOfNotNull(modelCandidate, callCandidate))
            val exitCode = execution.exitCode
            deadline.checkpoint("before export result validation")
            require(exitCode == 0) {
                "Ghidra program recovery failed with exit code $exitCode; see ${reports.resolve("ghidra_stderr.log")}"
            }
            val modelBytes = readStableProgramModel(modelCandidate, deadline)
            val model = ProgramModelJson.readCanonical(modelBytes, deadline::checkpoint)
            deadline.checkpoint("after canonical model validation")
            val calls = callScriptBytes?.let { script ->
                val callLimits = RecoveredCallSiteLimits()
                val callCandidatePath = checkNotNull(callCandidate)
                fun requireRemainingTime() {
                    deadline.checkpoint("during call-site export validation")
                }
                requireRemainingTime()
                require(Files.isRegularFile(callCandidatePath, LinkOption.NOFOLLOW_LINKS)) {
                    "call-site export did not produce a regular candidate"
                }
                val digest = MessageDigest.getInstance("SHA-256")
                var bytes = 0L
                Files.newInputStream(callCandidatePath, java.nio.file.StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { stream ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        requireRemainingTime()
                        val count = stream.read(buffer)
                        if (count < 0) break
                        bytes = Math.addExact(bytes, count.toLong())
                        require(bytes <= callLimits.maximumInputBytes) { "call-site export exceeds its input byte bound" }
                        digest.update(buffer, 0, count)
                    }
                }
                RecoveredCallSites.read(
                    callCandidatePath, digest.digest().joinToString("") { "%02x".format(it) },
                    RecoveredCallSiteBindings(model.inputSha256, sha256(modelBytes), sha256(script), analysisToolSha256),
                    callLimits,
                ) { requireRemainingTime() }.also { requireRemainingTime() }
            }
            deadline.checkpoint("before publishing validated export candidates")
            deadline.checkpoint("before publishing validated program model")
            moveExportCandidate(modelCandidate, output)
            if (callCandidate != null) {
                deadline.checkpoint("before publishing validated call-site evidence")
                moveExportCandidate(callCandidate, callOutput)
            }
            ExportResult(model, calls?.copy(path = callOutput.toAbsolutePath().normalize()), execution.receipt)
        }
    }

    private data class ExportResult(
        val model: RecoveredProgramModel,
        val callSites: RecoveredCallSiteReceipt?,
        val invocationReceipt: GhidraInvocationReceipt,
    )

    private fun executeExport(
        command: PreparedGhidraCommand,
        workDir: Path,
        directoryText: String,
        reports: Path,
        deadline: AnalysisDeadline,
        outputCandidates: List<Path>,
    ): ExportExecution {
        val remainingNanosAtLaunch = deadline.remainingNanos("before worker launch")
        val process = processLaunch.start(
            deadline::checkpoint,
            { processStarter(command.command, workDir) },
            { lateProcess -> stopLateExportProcess(lateProcess, limits.terminationGrace, processLaunch, outputCandidates) },
        )
        var processTree = ExportProcessTree(process, limits.terminationGrace)
        val taskSettlements = ArrayList<AtomicBoolean>()
        val captureSettlements = ArrayList<AtomicBoolean>()
        val taskFailures = ConcurrentLinkedQueue<Throwable>()
        val peakResidentBytes = AtomicLong(0)
        val memoryExceeded = AtomicBoolean(false)
        val diagnosticsExceeded = AtomicBoolean(false)
        val tasks = ArrayList<CompletableFuture<*>>()
        var stdout: CompletableFuture<ByteArray>? = null
        var stderr: CompletableFuture<ByteArray>? = null
        var diagnosticsPublished = false
        var primaryFailure: Throwable? = null
        fun publishDiagnostics(stdoutBytes: ByteArray, stderrBytes: ByteArray, beforeWrite: () -> Unit = {}) {
            beforeWrite()
            reports.resolve("ghidra_stdout.log").writeBytes(stdoutBytes)
            beforeWrite()
            reports.resolve("ghidra_stderr.log").writeBytes(stderrBytes)
            beforeWrite()
            reports.resolve("ghidra_resource_usage.json").writeText(
                "{\"maximumResidentBytesLimit\":${limits.maximumResidentBytes}," +
                    "\"maximumResidentBytesObserved\":${peakResidentBytes.get()}," +
                    "\"wallClockMillisLimit\":${limits.wallClockTimeout.toMillis()}," +
                    "\"parentWallClockMillisLimit\":${deadline.parentMaximumMillis}," +
                    "\"remainingWallClockNanosAtLaunch\":$remainingNanosAtLaunch," +
                    "\"maximumDiagnosticBytesPerStream\":${limits.maximumDiagnosticBytesPerStream}," +
                    "\"stdoutBytesRetained\":${stdoutBytes.size},\"stderrBytesRetained\":${stderrBytes.size}," +
                    "\"diagnosticLimitExceeded\":${diagnosticsExceeded.get()}," +
                    "\"processOwnership\":\"${processTree.ownership}\"}\n",
            )
            diagnosticsPublished = true
        }
        var callbackSettlement: AtomicBoolean? = null
        fun <T> awaitLifecycleCallback(name: String, action: () -> T): T {
            deadline.checkpoint("before pre-permit $name")
            val settled = AtomicBoolean()
            val result = CompletableFuture<T>()
            val actor = Thread({
                try {
                    result.complete(action())
                } catch (failure: Throwable) {
                    result.completeExceptionally(failure)
                } finally {
                    settled.set(true)
                }
            }, "ghidra-pre-permit-$name").apply { isDaemon = true }
            // Only one callback can be outstanding. A cancelled result never acknowledges its actor.
            callbackSettlement = settled
            taskSettlements += settled
            tasks += result
            try {
                actor.start()
            } catch (failure: Throwable) {
                settled.set(actor.state == Thread.State.NEW)
                throw failure
            }
            try {
                TimeUnit.NANOSECONDS.timedJoin(actor, minOf(TimeUnit.SECONDS.toNanos(5),
                    deadline.remainingNanos("during pre-permit $name")))
                if (actor.isAlive) throw GhidraAnalysisException("Pre-permit $name did not settle")
                val value = try { result.join() } catch (failed: java.util.concurrent.CompletionException) {
                    throw failed.cause ?: failed
                }
                deadline.checkpoint("after pre-permit $name")
                return value
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw interrupted
            } finally {
                if (actor.isAlive) {
                    result.cancel(false)
                    actor.interrupt()
                }
            }
        }
        try {
            deadline.checkpoint("after worker launch")
            // Callbacks never see the Process: its standard input is the launch channel, and a supervisor's
            // is also its control pipe, so only this owner may write the permit or close it.
            val view = LaunchedExportProcessView(process)
            processTreePolicy?.let { configure ->
                // The callback returns configuration only; this owner alone builds the replacement
                // cleanup tree, and only after a timely, settled return.
                val policy = awaitLifecycleCallback("tree-factory") { configure(view) }
                processTree = policy.treeFor(process, limits.terminationGrace)
            }
            prePermitObserver?.let { observe ->
                awaitLifecycleCallback("observer") { observe(view) }
            }
            val supervised = process is SupervisedExportProcess
            if (requiresLaunchPermit || supervised) {
                // A newly started bundled worker stays inert until its handle is owned here.
                // The two-byte permit fits in the fresh stdin pipe without a child-side read.
                // A supervisor starts no worker before it, then hands the worker the same permit.
                process.outputStream.write(byteArrayOf('1'.code.toByte(), '\n'.code.toByte()))
                process.outputStream.flush()
            }
            // A supervisor's standard input stays open as its control channel; closing it kills the tree.
            if (!supervised) process.outputStream.close()
            val memoryMonitorFinished = AtomicBoolean(false)
            taskSettlements += memoryMonitorFinished
            captureSettlements += memoryMonitorFinished
            val memoryMonitor = CompletableFuture.runAsync({
                try {
                    while (process.isAlive) {
                        val observed = processTree.residentBytes()
                        peakResidentBytes.accumulateAndGet(observed, ::maxOf)
                        if (observed > limits.maximumResidentBytes) {
                            memoryExceeded.set(true)
                            processTree.terminate()
                            break
                        }
                        Thread.sleep(25)
                    }
                } catch (failure: Throwable) {
                    taskFailures.add(failure)
                    throw failure
                } finally {
                    memoryMonitorFinished.set(true)
                }
            }, analysisTaskExecutor).also(tasks::add)
            fun capture(stream: java.io.InputStream): CompletableFuture<ByteArray> {
                val finished = AtomicBoolean(false)
                taskSettlements += finished
                captureSettlements += finished
                return CompletableFuture.supplyAsync({
                    try {
                        val bytes = stream.readNBytes(limits.maximumDiagnosticBytesPerStream + 1)
                        if (bytes.size > limits.maximumDiagnosticBytesPerStream) {
                            diagnosticsExceeded.set(true)
                            processTree.terminate()
                            bytes.copyOf(limits.maximumDiagnosticBytesPerStream)
                        } else bytes
                    } catch (failure: Throwable) {
                        taskFailures.add(failure)
                        throw failure
                    } finally {
                        finished.set(true)
                    }
                }, analysisTaskExecutor).also(tasks::add)
            }
            val stdoutTask = capture(process.inputStream).also { stdout = it }
            val stderrTask = capture(process.errorStream).also { stderr = it }
            val completed = try {
                process.waitFor(deadline.remainingNanosOrZero(), TimeUnit.NANOSECONDS)
            } catch (interrupted: InterruptedException) {
                if (deadline.remainingNanosOrZero() == 0L) false else throw interrupted
            }
            if (!completed) processTree.terminate()
            fun <T> await(task: CompletableFuture<T>): T {
                while (true) {
                    val remainingNanos = processTree.remainingCleanupNanosOrNull()
                        ?: deadline.remainingNanosOrZero()
                    val pollNanos = minOf(remainingNanos, TimeUnit.MILLISECONDS.toNanos(100))
                    try {
                        return task.get(pollNanos, TimeUnit.NANOSECONDS)
                    } catch (timeout: java.util.concurrent.TimeoutException) {
                        if (task.isDone) return task.get()
                        if (remainingNanos == 0L) throw timeout
                    }
                }
            }
            val stdoutBytes = await(stdoutTask)
            val stderrBytes = await(stderrTask)
            await(memoryMonitor)
            publishDiagnostics(stdoutBytes, stderrBytes)
            if (memoryExceeded.get()) throw GhidraAnalysisException(
                "Ghidra program recovery exceeded ${limits.maximumResidentBytes} resident bytes; " +
                    "rerun with the same output directory to resume durable function checkpoints",
            )
            if (diagnosticsExceeded.get()) throw GhidraAnalysisException(
                "Ghidra program recovery exceeded ${limits.maximumDiagnosticBytesPerStream} diagnostic bytes per stream; " +
                    "rerun with the same output directory to resume durable function checkpoints",
            )
            if (!completed) {
                val expired = try {
                    deadline.checkpoint("while waiting for export completion")
                    null
                } catch (failure: GhidraAnalysisException) {
                    failure
                }
                throw GhidraAnalysisException(
                    "${expired?.message ?: "Ghidra export exceeded its wall-clock allowance"}; " +
                        "rerun with the same output directory to resume durable function checkpoints",
                    expired,
                )
            }
            deadline.checkpoint("after export diagnostics")
            val exitCode = process.exitValue()
            return ExportExecution(exitCode, GhidraInvocationReceipt.captured(command, directoryText, exitCode, processStarterKind))
        } catch (failure: Throwable) {
            val reported = if (failure is java.util.concurrent.TimeoutException) {
                try {
                    deadline.checkpoint("while waiting for export output")
                    GhidraAnalysisException("Ghidra export diagnostic drain exceeded its allowance", failure)
                } catch (checkpointFailure: Throwable) {
                    checkpointFailure.addSuppressed(failure)
                    checkpointFailure
                }
            } else failure
            primaryFailure = reported
            throw reported
        } finally {
            var cleanupFailure: Throwable? = null
            var cleanupProblem: Throwable? = null
            var quarantineRequired = false
            var cleanupInterrupted = Thread.interrupted()
            fun cleanup(action: () -> Unit) {
                try { action() } catch (failure: Throwable) {
                    val previous = primaryFailure ?: cleanupFailure
                    if (previous == null) cleanupFailure = failure else previous.addSuppressed(failure)
                }
            }
            fun recordCleanupFailure(failure: Throwable) {
                if (cleanupProblem == null) cleanupProblem = failure
                quarantineRequired = true
                val previous = primaryFailure ?: cleanupFailure
                if (previous == null) cleanupFailure = failure
                else if (previous !== failure) previous.addSuppressed(failure)
            }
            val reportedTaskFailures = java.util.Collections.newSetFromMap(
                java.util.IdentityHashMap<Throwable, Boolean>(),
            )
            fun preserveTaskFailures() {
                taskFailures.forEach { failure ->
                    if (!reportedTaskFailures.add(failure)) return@forEach
                    val previous = primaryFailure ?: cleanupFailure
                    val captured = GhidraAnalysisException("Ghidra export monitor/capture task failed", failure)
                    if (previous == null) cleanupFailure = captured
                    else if (previous !== failure && previous.cause !== failure) previous.addSuppressed(captured)
                }
            }
            val treeResult = runCatching { processTree.terminate() }.getOrElse { failure ->
                ExportProcessCleanupResult(false, failure)
            }
            if (!treeResult.confirmedAbsent) {
                val failure = GhidraAnalysisException(
                    buildString {
                        append("Ghidra export cleanup could not prove absence of its retained process/handle inventory")
                        treeResult.diagnostic?.let { append(": ").append(it) }
                    },
                    treeResult.failure,
                )
                recordCleanupFailure(failure)
            } else if (treeResult.failure != null) {
                recordCleanupFailure(treeResult.failure)
            }
            preserveTaskFailures()
            // Cancelling a CompletableFuture that is still queued marks the future done without
            // running its body/finally settlement acknowledgement. Stop the owned process and
            // close its streams, then let every submitted task settle inside the original window.
            // A queued or running task that still has not acknowledged settlement at cutoff is
            // retained and quarantined by the same fail-closed path below.
            val streamCloseFailures = ConcurrentLinkedQueue<Throwable>()
            val streamSettlements = ArrayList<AtomicBoolean>()
            listOf(process.inputStream, process.errorStream, process.outputStream).forEach { stream ->
                val settled = AtomicBoolean(false)
                streamSettlements += settled
                taskSettlements += settled
                val closeTask = try { streamCloseSubmitter(Runnable {
                    try {
                        if (process is AuthenticatedExportSupervisor && stream === process.outputStream &&
                            treeResult.confirmedAbsent && treeResult.failure == null) {
                            process.closeReapedControlPipe { (processTree.remainingCleanupNanosOrNull() ?: 0L) > 0L }
                        } else stream.close()
                    } catch (failure: Throwable) {
                        streamCloseFailures.add(failure)
                        throw failure
                    } finally {
                        settled.set(true)
                    }
                }) } catch (failure: Throwable) {
                    // A rejected close task leaves settlement unknown even if another actor later
                    // closes the stream. Record it now and keep trying the other owned streams.
                    recordCleanupFailure(GhidraAnalysisException(
                        "Ghidra export cleanup could not submit a bounded stream close",
                        failure,
                    ))
                    return@forEach
                }
                tasks.add(closeTask)
            }
            var taskCleanupInterrupted = false
            while (taskSettlements.any { !it.get() }) {
                val remaining = processTree.remainingCleanupNanosOrNull() ?: 0L
                if (remaining == 0L) break
                try {
                    TimeUnit.NANOSECONDS.sleep(minOf(remaining, TimeUnit.MILLISECONDS.toNanos(25)))
                } catch (_: InterruptedException) {
                    taskCleanupInterrupted = true
                }
            }
            val callbackUnsettled = callbackSettlement?.get() == false
            val allSettlementsConfirmed = taskSettlements.all { it.get() }
            preserveTaskFailures()
            val captureTasksConfirmed = captureSettlements.all { it.get() }
            val streamClosuresConfirmed = streamSettlements.all { it.get() }
            if (callbackUnsettled) {
                recordCleanupFailure(GhidraAnalysisException(
                    "Ghidra export cleanup could not prove pre-permit callback completion within its original window",
                ))
            }
            if (!captureTasksConfirmed) {
                recordCleanupFailure(GhidraAnalysisException(
                    "Ghidra export cleanup could not prove bounded capture/monitor completion within its original window",
                ))
            }
            if (!streamClosuresConfirmed) {
                recordCleanupFailure(GhidraAnalysisException(
                    "Ghidra export cleanup could not prove bounded stream closure within its original window",
                ))
            }
            streamCloseFailures.forEach { failure ->
                recordCleanupFailure(GhidraAnalysisException("Ghidra export stream closure failed", failure))
            }
            if (quarantineRequired && cleanupProblem != null) {
                val retained = ExportProcessCleanupOwner(
                    processTree = processTree,
                    process = process,
                    tasks = tasks.toList(),
                    taskSettlements = taskSettlements.toList(),
                    taskFailures = taskFailures,
                    streams = listOf(process.inputStream, process.errorStream, process.outputStream),
                    outputCandidates = outputCandidates,
                )
                processLaunch.quarantineUnconfirmedCleanup(checkNotNull(cleanupProblem), process, retained)
            }
            if (treeResult.confirmedAbsent && allSettlementsConfirmed && primaryFailure != null && !diagnosticsPublished) {
                val stdoutTask = stdout
                val stderrTask = stderr
                if (stdoutTask != null && stderrTask != null) cleanup {
                    // The watchdog may interrupt the normal drain after the worker has timed out.
                    // Retain its bounded output before cancelling capture, without replacing the
                    // original failure or starting a fresh process-tree cleanup allowance.
                    fun remainingCleanup(): Long = (processTree.remainingCleanupNanosOrNull() ?: 0L).also {
                        if (it == 0L) throw java.util.concurrent.TimeoutException("export diagnostic cleanup allowance expired")
                    }
                    var interruptionRecorded = false
                    fun interrupted(failure: Throwable) {
                        cleanupInterrupted = true
                        if (!interruptionRecorded) {
                            primaryFailure?.addSuppressed(failure)
                            interruptionRecorded = true
                        }
                    }
                    fun <T> duringCleanup(action: (Long) -> T): T {
                        while (true) {
                            val remaining = remainingCleanup()
                            try {
                                return action(remaining)
                            } catch (failure: InterruptedException) {
                                interrupted(failure)
                            } catch (failure: java.nio.channels.ClosedByInterruptException) {
                                Thread.interrupted()
                                interrupted(failure)
                            }
                        }
                    }
                    val stdoutBytes = duringCleanup { stdoutTask.get(it, TimeUnit.NANOSECONDS) }
                    val stderrBytes = duringCleanup { stderrTask.get(it, TimeUnit.NANOSECONDS) }
                    // Each attempt opens fresh streams; an interrupt-closed channel is never reused.
                    duringCleanup { publishDiagnostics(stdoutBytes, stderrBytes) { remainingCleanup() } }
                }
            }
            val usagePath = reports.resolve("ghidra_resource_usage.json")
            if (primaryFailure is InterruptedException && !Files.exists(usagePath, LinkOption.NOFOLLOW_LINKS)) {
                cleanup {
                    usagePath.writeText(
                        "{\"maximumResidentBytesLimit\":${limits.maximumResidentBytes}," +
                            "\"maximumResidentBytesObserved\":${peakResidentBytes.get()}," +
                            "\"wallClockMillisLimit\":${limits.wallClockTimeout.toMillis()}," +
                            "\"parentWallClockMillisLimit\":${deadline.parentMaximumMillis}," +
                            "\"remainingWallClockNanosAtLaunch\":$remainingNanosAtLaunch," +
                            "\"maximumDiagnosticBytesPerStream\":${limits.maximumDiagnosticBytesPerStream}," +
                            "\"stdoutBytesRetained\":0,\"stderrBytesRetained\":0," +
                            "\"diagnosticLimitExceeded\":${diagnosticsExceeded.get()}," +
                            "\"processOwnership\":\"${processTree.ownership}\"}\n",
                    )
                }
            }
            if (taskCleanupInterrupted || treeResult.failure is InterruptedException) cleanupInterrupted = true
            if (cleanupInterrupted) Thread.currentThread().interrupt()
            cleanupFailure?.let { throw it }

        }
    }

    private data class ExportExecution(val exitCode: Int, val receipt: GhidraInvocationReceipt)

    private fun readStableProgramModel(path: Path, deadline: AnalysisDeadline): ByteArray {
        return MODEL_ACQUISITION.read(path, path.toAbsolutePath().normalize().parent,
            limits.maximumProgramModelBytes, limits.maximumResidentBytes, deadline)
    }

    companion object {
        private val EXPORT_PROCESS_LAUNCH = BoundedAnalysisProcessLaunch()
        private val MODEL_ACQUISITION = BoundedProgramModelAcquisitionProcess()

        internal fun forInvocationReceiptTests(
            command: PreparedGhidraCommand,
            limits: GhidraProgramModelExportLimits = GhidraProgramModelExportLimits(),
            processStarter: (List<String>, Path) -> Process,
        ): GhidraHeadlessProgramModelAnalyzer {
            require(command.kind != GhidraCommandKind.CUSTOM && command.mainClassIndex != null && command.analysisArgumentsIndex != null) {
                "Invocation receipt test command must have a typed Java layout"
            }
            val mainClassIndex = checkNotNull(command.mainClassIndex)
            val analysisArgumentsIndex = checkNotNull(command.analysisArgumentsIndex)
            return GhidraHeadlessProgramModelAnalyzer(
                { invocation, checkpoint ->
                    PreparedGhidraCommand.controlledTest(
                        command.command.take(analysisArgumentsIndex) + invocation.arguments(),
                        mainClassIndex,
                        analysisArgumentsIndex,
                    ) { checkpoint("while snapshotting controlled test Ghidra command") }
                }, limits, UNAUTHENTICATED_ANALYSIS_TOOL_SHA256,
                GhidraProgramModelRecoveryMode.FULL, processStarter, GhidraProcessStarterKind.INJECTED,
                false, EXPORT_PROCESS_LAUNCH, null,
            )
        }

        /** Admission seam for malformed/layout boundary controls. Always downgrades to controlled test evidence. */
        internal fun forInvocationReceiptFactoryTests(
            factory: (GhidraInvocation, (String) -> Unit) -> PreparedGhidraCommand,
            processStarter: (List<String>, Path) -> Process,
        ): GhidraHeadlessProgramModelAnalyzer = GhidraHeadlessProgramModelAnalyzer(
            { invocation, checkpoint ->
                val command = factory(invocation, checkpoint)
                PreparedGhidraCommand.controlledTest(command.command, checkNotNull(command.mainClassIndex),
                    checkNotNull(command.analysisArgumentsIndex)) { checkpoint("while snapshotting controlled command") }
            }, GhidraProgramModelExportLimits(), UNAUTHENTICATED_ANALYSIS_TOOL_SHA256,
            GhidraProgramModelRecoveryMode.FULL, processStarter, GhidraProcessStarterKind.INJECTED,
            false, EXPORT_PROCESS_LAUNCH, null,
        )

        internal const val UNAUTHENTICATED_ANALYSIS_TOOL_SHA256 =
            "0000000000000000000000000000000000000000000000000000000000000000"

        fun bundled(
            profile: ReconstructionProfile = GeneratedCMakeReconstructionProfile.descriptor,
            hostSafetyLimits: ReconstructionHostSafetyLimits = ReconstructionHostSafetyLimits.DEFAULT,
        ): GhidraHeadlessProgramModelAnalyzer {
            hostSafetyLimits.requireAllows(profile.budgets)
            return GhidraHeadlessProgramModelAnalyzer(GhidraProgramModelExportLimits.from(profile))
        }
    }
}

internal data class ExportProcessCleanupResult(
    val confirmedAbsent: Boolean,
    val failure: Throwable?,
    val diagnostic: String? = null,
    /** Retained handles that were not signalled because their identity could not be rechecked. */
    val refusedHandles: List<ExportProcessRefusal> = emptyList(),
)

/** A PID together with the start instant of the process holding it. */
internal data class ExportProcessIdentity(val pid: Long, val startInstant: java.time.Instant) {
    override fun toString(): String = "$pid@${startInstant.toEpochMilli()}"
}

/** A retained handle that was not signalled, with the reason. */
internal data class ExportProcessRefusal(val pid: Long, val startInstant: java.time.Instant?, val reason: String) {
    override fun toString(): String = "$pid@${startInstant?.toEpochMilli() ?: "unknown"} ($reason)"
}

/**
 * The export supervisor's Process. Its standard input is the supervisor's control channel, so a
 * destroy request becomes a control command and can never kill the supervisor ahead of its tree.
 */
internal open class SupervisedExportProcess(private val supervisor: Process) : Process() {
    /** Sends one control command; false once the channel is closed. */
    @Synchronized
    fun send(command: Char): Boolean = try {
        supervisor.outputStream.write(command.code)
        supervisor.outputStream.flush()
        true
    } catch (_: java.io.IOException) {
        false
    }

    override fun getOutputStream(): java.io.OutputStream = supervisor.outputStream
    override fun getInputStream(): java.io.InputStream = supervisor.inputStream
    override fun getErrorStream(): java.io.InputStream = supervisor.errorStream
    override fun waitFor(): Int = supervisor.waitFor()
    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = supervisor.waitFor(timeout, unit)
    override fun exitValue(): Int = supervisor.exitValue()
    override fun isAlive(): Boolean = supervisor.isAlive
    override fun destroy() { send('T') }
    override fun destroyForcibly(): Process = also { send('K') }
    override fun supportsNormalTermination(): Boolean = true
    override fun pid(): Long = supervisor.pid()
    override fun toHandle(): ProcessHandle = supervisor.toHandle()
    override fun info(): ProcessHandle.Info = supervisor.info()
    override fun onExit(): CompletableFuture<Process> = supervisor.onExit().thenApply { this }
    override fun children(): java.util.stream.Stream<ProcessHandle> = supervisor.children()
    override fun descendants(): java.util.stream.Stream<ProcessHandle> = supervisor.descendants()
}

/** Constructed only after the pinned supervisor's exec acknowledgement. */
private class AuthenticatedExportSupervisor(supervisor: Process) : SupervisedExportProcess(supervisor) {
    fun closeReapedControlPipe(withinCleanupWindow: () -> Boolean) {
        val pipe = outputStream
        try {
            pipe.close()
        } catch (failure: IOException) {
            // In OpenJDK 21, ProcessPipeOutputStream.processExited closes its descriptor and replaces
            // its sink with NullOutputStream. A buffered command can then fail in close's final flush.
            // FilterOutputStream.close still closes that sink in finally. Any different close outcome,
            // including an additional exception or a close past cutoff, remains a cleanup failure.
            if (pipe.javaClass.module !== OutputStream::class.java.module ||
                pipe.javaClass.name != "java.lang.ProcessImpl\$ProcessPipeOutputStream" ||
                failure.javaClass != IOException::class.java || failure.cause != null || failure.suppressed.isNotEmpty() ||
                !isDetachedPipeClose(failure.stackTrace) || !withinCleanupWindow()) throw failure
        }
    }

    private fun isDetachedPipeClose(trace: Array<StackTraceElement>): Boolean {
        val path = listOf(
            "java.lang.ProcessBuilder\$NullOutputStream.write",
            "java.io.OutputStream.write",
            "java.io.BufferedOutputStream.flushBuffer",
            "java.io.BufferedOutputStream.implFlush",
            "java.io.BufferedOutputStream.flush",
            "java.io.FilterOutputStream.close",
        )
        return trace.size >= path.size && path.indices.all { index ->
            val frame = trace[index]
            frame.moduleName == "java.base" && frame.className + "." + frame.methodName == path[index]
        }
    }
}

/**
 * What a pre-permit lifecycle callback may see of a launched export process: identity and liveness only.
 * It offers no stream, no Process and no ProcessHandle, so a callback can neither write the launch permit,
 * close or write a supervisor's control pipe, nor signal any process.
 */
internal interface ExportProcessView {
    fun pid(): Long
    fun isAlive(): Boolean
    fun info(): ProcessHandle.Info
    /** The PIDs of the process's current direct children, at most [MAXIMUM_CHILD_PIDS]. */
    fun childPids(): List<Long>

    companion object {
        const val MAXIMUM_CHILD_PIDS = 256L
    }
}

private class LaunchedExportProcessView(private val process: Process) : ExportProcessView {
    override fun pid(): Long = process.pid()
    override fun isAlive(): Boolean = process.isAlive
    override fun info(): ProcessHandle.Info = process.info()
    override fun childPids(): List<Long> = process.children().use { children ->
        children.limit(ExportProcessView.MAXIMUM_CHILD_PIDS).map { it.pid() }.toList()
    }
    override fun toString(): String = "ExportProcessView(pid=${process.pid()})"
}

/** A read-only snapshot of a process for observation hooks: its PID and start instant, never a handle. */
internal data class ExportProcessSnapshot(val pid: Long, val startInstant: java.time.Instant?)

/**
 * Test-only cleanup configuration that a pre-permit tree-policy callback returns. The callback never
 * receives a Process, a ProcessHandle or an [ExportProcessTree]: the launch owner alone constructs the
 * cleanup tree from this policy, so the callback can neither terminate nor kill the launch, nor write
 * its permit or a supervisor's control pipe. Its [descendantObservation] hook sees only a read-only
 * [ExportProcessSnapshot] of the root and may hand the tree authored handles to retain.
 *
 * This is a language-level boundary for test seams with no production callers, not an OS boundary:
 * nothing here stops a callback from calling `ProcessHandle.of(pid)` on the PID it can see. Preventing
 * that would need a separate OS security boundary, which is out of scope.
 */
internal class ExportProcessTreePolicy(
    val nanoTime: () -> Long = System::nanoTime,
    val sleepNanos: (Long) -> Unit = { TimeUnit.NANOSECONDS.sleep(it) },
    /** Supplies descendants to retain for the root; null observes the root's real descendants. */
    val descendantObservation: ((ExportProcessSnapshot, (ProcessHandle) -> Unit) -> Unit)? = null,
)

// File-private: only the launch owner turns a policy into a tree over the process it owns.
private fun ExportProcessTreePolicy.treeFor(process: Process, gracefulTermination: Duration): ExportProcessTree {
    val observe = descendantObservation
    return if (observe == null) ExportProcessTree(process, gracefulTermination, nanoTime, sleepNanos)
    else ExportProcessTree(process, gracefulTermination, nanoTime, sleepNanos) { root, retain ->
        val start = runCatching { root.info().startInstant().orElse(null) }.getOrNull()
        observe(ExportProcessSnapshot(root.pid(), start), retain)
    }
}

/** References retained after unresolved cleanup prevent another launch from assuming capacity. */
internal data class ExportProcessCleanupOwner(
    val processTree: ExportProcessTree,
    val process: Process,
    val tasks: List<CompletableFuture<*>>,
    val taskSettlements: List<AtomicBoolean>,
    val taskFailures: ConcurrentLinkedQueue<Throwable>,
    val streams: List<AutoCloseable>,
    val outputCandidates: List<Path>,
)

private const val OWNED_MODEL_CANDIDATE_ARGUMENT = "owned-model-candidate-v1"
        internal val EXPORT_CANDIDATE_NONCE = System.nanoTime().toULong().toString(16)
        internal val EXPORT_CANDIDATE_SEQUENCE = AtomicLong()

private fun uniqueExportCandidate(target: Path, kind: String): Path {
    require(kind.matches(Regex("[a-z]+")))
    val sequence = EXPORT_CANDIDATE_SEQUENCE.updateAndGet(Math::incrementExact)
    val candidate = target.resolveSibling(".${target.fileName}-$kind-$EXPORT_CANDIDATE_NONCE-${sequence.toString(16)}.candidate")
    require(!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) { "export candidate path already exists" }
    return candidate
}

private fun moveExportCandidate(candidate: Path, target: Path) {
    try {
        Files.move(candidate, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    } catch (unsupported: java.nio.file.AtomicMoveNotSupportedException) {
        Files.move(candidate, target, StandardCopyOption.REPLACE_EXISTING)
    }
}

/**
 * One invocation-wide grace + force/wait window.
 *
 * Under [SupervisedExportProcess], the production mode on Linux, the supervisor owns the whole tree:
 * cleanup sends it T, then K after the grace, and absence is proven only by its own exit below 128,
 * which it reaches only with no children left. Nothing is signalled through a ProcessHandle, and the
 * retained inventory serves resource monitoring alone.
 *
 * Elsewhere, a best-effort fallback that is not race-free: only the retained observations are covered,
 * and each retained handle is signalled only after its PID and start instant are read again. Start instants have clock-tick resolution, so this
 * fallback cannot tell apart a PID reused within one tick; a handle that fails the recheck is not
 * signalled and keeps cleanup unconfirmed.
 */
internal class ExportProcessTree(
    private val process: Process,
    private val gracefulTermination: Duration,
    private val nanoTime: () -> Long = System::nanoTime,
    private val sleepNanos: (Long) -> Unit = { TimeUnit.NANOSECONDS.sleep(it) },
    private val descendantObservation: (ProcessHandle, (ProcessHandle) -> Unit) -> Unit = { root, retain ->
        root.descendants().use { stream -> stream.forEach { retain(it) } }
    },
) {
    private val supervisor = process as? SupervisedExportProcess
    /** The ownership mode recorded in the export resource report. */
    val ownership: String = if (supervisor != null) "supervisor" else "retained-handles"
    private var terminationStartedNanos: Long? = null
    private var result: ExportProcessCleanupResult? = null
    private var rootHandle: ProcessHandle? = null
    private var rootIdentity: ExportProcessIdentity? = null
    // Each retained handle with the identity read when it was retained, or null when unreadable.
    private val observedHandles = LinkedHashMap<ProcessHandle, ExportProcessIdentity?>()
    private val refusals = LinkedHashSet<ExportProcessRefusal>()
    private var refusalsTruncated = false
    private var observationFailure: Throwable? = null

    /** Monitoring and cleanup share identities, limits and sticky observation failures. */
    fun residentBytes(): Long {
        val handles = synchronized(this) {
            // A monitor queued behind termination must not change a cached absence proof.
            // terminate() has already made the final bounded observations in that case.
            if (result == null) observe("while monitoring resident memory")
            observationFailure?.let { throw it }
            listOfNotNull(rootHandle) + observedHandles.keys.toList()
        }
        return handles.distinctBy { it.pid() }.sumOf { handle ->
            runCatching {
                Files.readAllLines(Path.of("/proc/${handle.pid()}/status"))
                    .firstOrNull { it.startsWith("VmRSS:") }
                    ?.split(Regex("\\s+"))
                    ?.getOrNull(1)
                    ?.toLong()
                    ?.let { Math.multiplyExact(it, 1024L) }
                    ?: 0L
            }.getOrDefault(0L)
        }
    }

    // Called only under this inventory's monitor/termination lock. Retain each yielded
    // identity before any later stream error, including observations made before cleanup.
    private fun observe(stage: String) {
        try {
            val root = rootHandle ?: process.toHandle().also {
                rootHandle = it
                rootIdentity = identityOf(it)
            }
            descendantObservation(root) { handle ->
                if (!observedHandles.containsKey(handle)) {
                    if (observedHandles.size + 1 >= MAXIMUM_RETAINED_HANDLES) {
                        throw IllegalStateException("Ghidra export process inventory exceeded $MAXIMUM_RETAINED_HANDLES retained handles")
                    }
                    // ProcessHandle equality, not PID alone, distinguishes reused identities.
                    // Only never-observed descendants remain outside this retained inventory.
                    observedHandles[handle] = identityOf(handle)
                }
            }
        } catch (failure: Throwable) {
            if (observationFailure == null) observationFailure = GhidraAnalysisException(
                "Ghidra export process observation failed $stage", failure,
            ) else if (observationFailure !== failure) observationFailure?.addSuppressed(failure)
        }
    }

    // The identity [handle] denotes now, or null once its process has exited or cannot be read.
    private fun identityOf(handle: ProcessHandle): ExportProcessIdentity? = runCatching {
        handle.info().startInstant().orElse(null)?.let { ExportProcessIdentity(handle.pid(), it) }
    }.getOrNull()

    // Whether [handle] may be signalled: its PID and start instant read now must equal [recorded].
    private fun rechecked(handle: ProcessHandle, recorded: ExportProcessIdentity?): Boolean {
        val current = identityOf(handle)
        if (recorded != null && current == recorded) return true
        // A process that has exited needs no signal and is not a refusal.
        if (current == null && !runCatching { handle.isAlive }.getOrDefault(true)) return false
        val reason = when {
            recorded == null -> "no start instant was recorded, so its identity cannot be rechecked"
            current == null -> "its start instant could not be read before signalling"
            else -> "its PID now names $current, not the retained $recorded"
        }
        val refusal = ExportProcessRefusal(handle.pid(), current?.startInstant ?: recorded?.startInstant, reason)
        if (refusal !in refusals) {
            if (refusals.size < MAXIMUM_RETAINED_HANDLES) refusals.add(refusal) else refusalsTruncated = true
        }
        return false
    }

    @Synchronized
    fun terminate(): ExportProcessCleanupResult {
        var interrupted = Thread.interrupted()
        try {
            return terminateObserved {
                interrupted = true
                Thread.interrupted()
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun terminateObserved(onWaitInterrupted: () -> Unit): ExportProcessCleanupResult {
        result?.let { return it }
        supervisor?.let { return terminateSupervised(it, onWaitInterrupted).also { cleaned -> result = cleaned } }
        val started = terminationStartedNanos ?: nanoTime().also { terminationStartedNanos = it }
        val graceNanos = gracefulTermination.toNanos()
        fun knownHandles(): List<ProcessHandle> = observedHandles.keys.toList()
        fun aliveOrUnknown(): Boolean {
            var alive = false
            try { alive = process.isAlive || alive } catch (failure: Throwable) {
                observationFailure = observationFailure ?: failure
            }
            val root = rootHandle
            if (root != null) try { alive = root.isAlive || alive } catch (failure: Throwable) {
                observationFailure = observationFailure ?: failure
            }
            for (handle in knownHandles()) try { alive = handle.isAlive || alive } catch (failure: Throwable) {
                observationFailure = observationFailure ?: failure
            }
            return alive || observationFailure != null
        }
        fun signal(force: Boolean) {
            knownHandles().asReversed().forEach { handle ->
                try {
                    if (handle.isAlive && rechecked(handle, observedHandles[handle])) {
                        if (force) handle.destroyForcibly() else handle.destroy()
                    }
                } catch (failure: Throwable) { observationFailure = observationFailure ?: failure }
            }
            val root = rootHandle
            var rootAlive: Boolean? = null
            if (root != null) try { rootAlive = root.isAlive } catch (failure: Throwable) {
                observationFailure = observationFailure ?: failure
            }
            // A ProcessHandle can report native exit before its owning Process acknowledges exit.
            // Do not signal that already-absent process through the stale Java view; waitFor below
            // settles the acknowledgement inside this same bounded cleanup window.
            if (rootAlive != false) try {
                if (process.isAlive) { if (force) process.destroyForcibly() else process.destroy() }
            } catch (failure: Throwable) { observationFailure = observationFailure ?: failure }
            if (rootAlive == true && root != null && rechecked(root, rootIdentity)) try {
                if (force) root.destroyForcibly() else root.destroy()
            } catch (failure: Throwable) { observationFailure = observationFailure ?: failure }
        }
        fun remaining(allowance: Long): Long {
            val elapsed = nanoTime() - started
            return if (elapsed < 0 || elapsed >= allowance) 0L else allowance - elapsed
        }
        fun waitPhase(allowance: Long): Boolean {
            while (true) {
                observe("while reconciling retained descendants")
                if (!aliveOrUnknown()) return true
                val remaining = remaining(allowance)
                if (remaining == 0L) return false
                val pollNanos = minOf(remaining, POLL_NANOS)
                val waitStarted = nanoTime()
                try {
                    // ProcessHandle can observe native exit before ProcessImpl acknowledges it.
                    // Wait through the owned Process API inside this same cleanup window before
                    // treating a still-reported Java process as a retained live owner.
                    if (process.isAlive && process.waitFor(pollNanos, TimeUnit.NANOSECONDS)) continue
                    val elapsed = nanoTime() - waitStarted
                    val elapsedNanos = if (elapsed < 0) 0L else elapsed
                    if (elapsedNanos < pollNanos) sleepNanos(pollNanos - elapsedNanos)
                } catch (_: InterruptedException) {
                    // Interrupted waiting says nothing about the retained process inventory.
                    // Continue observing within the same window and restore interruption on exit.
                    onWaitInterrupted()
                }
            }
        }

        observe("before graceful termination")
        signal(force = false)
        val gracefullyAbsent = waitPhase(graceNanos)
        if (!gracefullyAbsent) {
            observe("before forced termination")
            signal(force = true)
        }
        val cleanupAllowance = saturatingAdd(graceNanos, FORCE_EXIT_WAIT_NANOS)
        val confirmed = if (gracefullyAbsent && observationFailure == null) true else
            waitPhase(cleanupAllowance) && observationFailure == null
        if (!confirmed) {
            // Make one final independent Process + root/retained-handle observation at the cutoff.
            observe("at the cleanup cutoff")
        }
        val stillObservedAlive = aliveOrUnknown()
        val cleanupFailure = observationFailure
        val liveHandles = LinkedHashSet<String>()
        fun describe(role: String, handle: ProcessHandle) {
            val executable = runCatching { handle.info().command().orElse(null) }
                .getOrNull()?.substringAfterLast('/')?.take(80)
            liveHandles.add("$role=${handle.pid()}${executable?.let { "($it)" }.orEmpty()}")
        }
        runCatching { process.isAlive }.getOrDefault(false).takeIf { it }?.let {
            rootHandle?.let { describe("process", it) }
        }
        rootHandle?.let { handle ->
            if (runCatching { handle.isAlive }.getOrDefault(false)) describe("root", handle)
        }
        knownHandles().forEach { handle ->
            if (runCatching { handle.isAlive }.getOrDefault(false)) describe("descendant", handle)
        }
        val cleanupDiagnostic = when {
            cleanupFailure != null -> "process observation failed: ${cleanupFailure.message ?: cleanupFailure.javaClass.simpleName}"
            liveHandles.isNotEmpty() -> "live identities at cleanup cutoff: ${liveHandles.joinToString()}"
            !confirmed || stillObservedAlive -> "process absence was not confirmed within the cleanup allowance"
            else -> null
        }
        // A refused handle was never signalled, so its process may survive; keep that evidence and fail closed.
        val refusalDiagnostic = refusals.takeIf { it.isNotEmpty() }?.joinToString(
            prefix = "refused to signal retained handles: ",
            postfix = if (refusalsTruncated) ", and further refusals" else "",
        )
        val result = ExportProcessCleanupResult(
            confirmedAbsent = confirmed && !stillObservedAlive && cleanupFailure == null && refusals.isEmpty(),
            failure = cleanupFailure,
            diagnostic = listOfNotNull(cleanupDiagnostic, refusalDiagnostic).joinToString("; ").ifEmpty { null },
            refusedHandles = refusals.toList(),
        )
        this.result = result
        return result
    }

    // T, the grace, then K within the same window. The supervisor exits below 128 only when it has no
    // children left, so that exit alone proves the tree absent; ProcessHandles are never signalled.
    private fun terminateSupervised(control: SupervisedExportProcess, onWaitInterrupted: () -> Unit): ExportProcessCleanupResult {
        val started = terminationStartedNanos ?: nanoTime().also { terminationStartedNanos = it }
        val graceNanos = gracefulTermination.toNanos()
        fun exitedWithin(allowance: Long): Boolean {
            while (true) {
                try {
                    if (!process.isAlive) return true
                    val elapsed = nanoTime() - started
                    val remaining = if (elapsed < 0 || elapsed >= allowance) 0L else allowance - elapsed
                    if (remaining == 0L) return false
                    val pollNanos = minOf(remaining, POLL_NANOS)
                    val waitStarted = nanoTime()
                    if (process.waitFor(pollNanos, TimeUnit.NANOSECONDS)) return true
                    val waited = nanoTime() - waitStarted
                    val waitedNanos = if (waited < 0) 0L else waited
                    if (waitedNanos < pollNanos) sleepNanos(pollNanos - waitedNanos)
                } catch (_: InterruptedException) {
                    onWaitInterrupted()
                }
            }
        }
        // The retained inventory serves resource monitoring only; keep its last observation current.
        observe("before supervised termination")
        var exited = !process.isAlive
        if (!exited) exited = control.send('T') && exitedWithin(graceNanos)
        if (!exited) {
            control.send('K')
            exited = exitedWithin(saturatingAdd(graceNanos, FORCE_EXIT_WAIT_NANOS))
        }
        val status = if (exited) runCatching { process.exitValue() }.getOrNull() else null
        val proven = status != null && status in 0 until 128
        return ExportProcessCleanupResult(
            confirmedAbsent = proven,
            failure = null,
            diagnostic = when {
                !exited -> "export supervisor did not exit within the cleanup allowance"
                !proven -> "export supervisor ended with status $status, which does not prove its process tree absent"
                else -> null
            },
        )
    }

    @Synchronized
    fun remainingCleanupNanosOrNull(): Long? {
        val started = terminationStartedNanos ?: return null
        val elapsed = nanoTime() - started
        val allowance = saturatingAdd(gracefulTermination.toNanos(), FORCE_EXIT_WAIT_NANOS)
        return if (elapsed < 0 || elapsed >= allowance) 0L else allowance - elapsed
    }

    internal fun retainedHandleCount(): Int = synchronized(this) { observedHandles.size + if (rootHandle == null) 0 else 1 }

    private fun saturatingAdd(start: Long, vararg nanos: Long): Long {
        var value = start
        for (amount in nanos) value = if (Long.MAX_VALUE - value < amount) Long.MAX_VALUE else value + amount
        return value
    }

    private companion object {
        const val MAXIMUM_RETAINED_HANDLES = 32
        val FORCE_EXIT_WAIT_NANOS: Long = TimeUnit.SECONDS.toNanos(5)
        val POLL_NANOS: Long = TimeUnit.MILLISECONDS.toNanos(25)
    }
}

enum class GhidraProgramModelRecoveryMode(val wireName: String) {
    FULL("full"),
    PLANNING("planning"),
    ;

    companion object {
        fun fromWireName(value: String): GhidraProgramModelRecoveryMode = entries.singleOrNull { it.wireName == value }
            ?: throw IllegalArgumentException("unsupported Ghidra program-model recovery mode: $value")
    }
}

data class ArchivalReconstructionResult(
    val projectDir: Path,
    val build: BuildReport,
    val bundle: ArchivalBundle,
)

class ArchivalReconstructionService(
    private val analyzer: ProgramModelAnalyzer,
    private val reconstructor: ModuleReconstructor? = null,
    private val profile: ReconstructionProfile = GeneratedCMakeReconstructionProfile.descriptor,
    private val hostSafetyLimits: ReconstructionHostSafetyLimits = ReconstructionHostSafetyLimits.DEFAULT,
    private val progress: AgentWorkflowProgress = AgentWorkflowProgress.NONE,
) {
    init {
        hostSafetyLimits.requireAllows(profile.budgets)
    }

    private val adapter = ReconstructionAdapters.resolve(profile)

    fun reconstruct(binaryPath: Path, outputDir: Path): ArchivalReconstructionResult {
        if (Thread.interrupted()) throw InterruptedException("archival reconstruction cancelled")
        adapter.admitGeneration(outputDir.resolve("source-tree"), profile, reconstructor ?: adapter.defaultReconstructor())
        outputDir.createDirectories()
        val observedBehavior = ReconstructionExplorationInput.read(
            outputDir, profile.budgets.reconstructionMaximumContextCharacters,
        )
        val selectedAnalyzer = (analyzer as? ExportBudgetedProgramModelAnalyzer)
            ?.withExportBudgets(profile.budgets)
            ?: analyzer
        adapter.diagnostics.prepare(profile)
        progress.phase(AgentWorkflowPhase.ANALYZING)
        val model = selectedAnalyzer.analyze(binaryPath, outputDir.resolve("analysis"))
        progress.runContext(model.inputSha256, profile.sha256)
        val project = outputDir.resolve("source-tree")
        val compilerFeedback = ModuleCompilerFeedbackStore(outputDir, model.inputSha256, profile.sha256)
        val progressPath = outputDir.resolve("reconstruction_progress.json")
        progressPath.writeText("{\"phase\":\"planning\",\"completed\":0,\"total\":0}\n")
        progress.phase(AgentWorkflowPhase.PLANNING)
        var moduleTotal = 0
        SourceTreeGenerator.generateWithCompilerFeedback(
            model,
            project,
            hostSafetyLimits = hostSafetyLimits,
            reconstructor = reconstructor,
            observedBehavior = observedBehavior,
            profile = profile,
            progress = progress,
            compilerFeedback = { moduleId -> runCatching { compilerFeedback.read(moduleId) }.getOrNull() },
            onCompilerFeedback = { feedback -> runCatching { compilerFeedback.write(feedback) } },
        ) { completed, total, module ->
            moduleTotal = total
            progressPath.writeText("{\"phase\":\"modules\",\"completed\":$completed,\"total\":$total,\"module\":\"$module\"}\n")
        }
        progress.phase(AgentWorkflowPhase.BUILD_VALIDATING)
        val build = adapter.build(project, profile, hostSafetyLimits)
        val bundle = ArchivalPackager.create(
            project,
            outputDir.resolve("source-tree.zip"),
            ArchivalBundleLimits(
                maximumEntries = profile.budgets.archiveMaximumEntries,
                maximumFileBytes = profile.budgets.archiveMaximumFileBytes,
                maximumTotalBytes = profile.budgets.archiveMaximumTotalBytes,
            ),
            profile = profile,
            hostSafetyLimits = hostSafetyLimits,
        )
        val unresolvedEntities = requireNotNull(bundle.audit).unresolvedEntityIds
        val completeImplementation = !adapter.requiresUnresolvedOutput(profile) && unresolvedEntities.isEmpty()
        val implementationStatus = if (completeImplementation) "complete" else "unresolved"
        progressPath.writeText(
            "{\"phase\":\"$implementationStatus\",\"completed\":$moduleTotal,\"total\":$moduleTotal," +
                "\"unresolvedEntityCount\":${unresolvedEntities.size}}\n",
        )
        progress.phase(if (completeImplementation) AgentWorkflowPhase.COMPLETED else AgentWorkflowPhase.UNRESOLVED)
        outputDir.resolve("reconstruction.json").writeText(
            """
            {
              "inputSha256": "${model.inputSha256}",
              "project": "source-tree",
              "archive": "source-tree.zip",
              "archiveSha256": "${bundle.archiveSha256}",
              "profileId": "${profile.id}",
              "profileSha256": "${profile.sha256}",
              "archivePublication": ${bundle.publication?.toJson() ?: "null"},
              "moduleCount": $moduleTotal,
              "functionCount": ${model.functions.size},
              "globalCount": ${model.globals.size},
              "typeCount": ${model.types.size},
              "buildExitCode": ${build.returnCode},
              "implementationStatus": "$implementationStatus",
              "unresolvedEntityCount": ${unresolvedEntities.size}
            }
            """.trimIndent() + "\n",
        )
        return ArchivalReconstructionResult(project, build, bundle)
    }
}

private fun exportProcessStarter(terminationGrace: Duration): (List<String>, Path) -> Process = { command, workDir ->
    startExportProcess(command, workDir, terminationGrace)
}

/** On Linux every export runs under the authenticated supervisor; elsewhere it cannot exist. */
private fun startExportProcess(command: List<String>, workDir: Path, terminationGrace: Duration): Process {
    if (!ExportSupervisorHelper.required()) return ProcessBuilder(command).directory(workDir.toFile()).start()
    val leftoverGraceMillis = minOf(terminationGrace.toMillis(), ExportSupervisorHelper.MAXIMUM_LEFTOVER_GRACE_MILLIS)
    return startSupervisedExportProcess(ExportSupervisorHelper.command(command, leftoverGraceMillis), workDir)
}

/** Launches a pinned supervisor command; the supervisor starts no worker before its launch permit. */
internal fun startSupervisedExportProcess(command: ExportSupervisorHelper.Command, workDir: Path): Process {
    val supervisorCommand = command.pinned
    AnalysisNativeIoHelper.beforeLaunch(supervisorCommand)
    val started = try {
        ProcessBuilder(supervisorCommand).directory(workDir.toFile()).start()
    } catch (failure: Throwable) {
        AnalysisNativeIoHelper.launchUnknown(supervisorCommand)
        throw failure
    }
    try {
        AnalysisNativeIoHelper.launchReturned(supervisorCommand, started)
    } catch (failure: Throwable) {
        // Closing the control channel before any permit makes the supervisor exit without a worker.
        try { started.outputStream.close() } catch (closeFailure: Throwable) { failure.addSuppressed(closeFailure) }
        throw failure
    }
    return AuthenticatedExportSupervisor(started)
}

private fun stopLateExportProcess(
    process: Process,
    terminationGrace: Duration,
    processLaunch: BoundedAnalysisProcessLaunch,
    outputCandidates: List<Path>,
) {
    val interruptedOnEntry = Thread.interrupted()
    var failure: Throwable? = null
    fun cleanup(action: () -> Unit) {
        try { action() } catch (caught: Throwable) {
            val previous = failure
            if (previous == null) failure = caught else if (previous !== caught) previous.addSuppressed(caught)
        }
    }
    try {
        // A late supervisor never received its permit; closing its control channel ends it without a worker.
        if (process is SupervisedExportProcess) cleanup { process.outputStream.close() }
        val processTree = ExportProcessTree(process, terminationGrace)
        val result = try { processTree.terminate() } catch (caught: Throwable) {
            ExportProcessCleanupResult(false, caught)
        }
        if (!result.confirmedAbsent) cleanup {
            throw GhidraAnalysisException(
                buildString {
                    append("late Ghidra export cleanup could not prove absence of its retained process/handle inventory")
                    result.diagnostic?.let { append(": ").append(it) }
                },
                result.failure,
            )
        }
        cleanup { process.outputStream.close() }
        cleanup { process.inputStream.close() }
        cleanup { process.errorStream.close() }
        if (process.isAlive) cleanup { throw GhidraAnalysisException("late export worker did not stop within its cleanup allowance") }
        failure?.let {
            processLaunch.quarantineUnconfirmedCleanup(
                it,
                process,
                ExportProcessCleanupOwner(
                    processTree = processTree,
                    process = process,
                    tasks = emptyList(),
                    taskSettlements = emptyList(),
                    taskFailures = ConcurrentLinkedQueue(),
                    streams = listOf(process.inputStream, process.errorStream, process.outputStream),
                    outputCandidates = outputCandidates,
                ),
            )
            throw it
        }
    } finally {
        if (interruptedOnEntry) Thread.currentThread().interrupt()
    }
}
