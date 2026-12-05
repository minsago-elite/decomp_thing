package decompengine.git

import decompengine.git.GitStorage.hex
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

enum class GitOperationAction(val wireName: String, val workspace: Boolean = false) {
    INIT("git.init"), ATTACH("git.attach"),
    STAGE("git.stage", true), UNSTAGE("git.unstage", true), COMMIT("git.commit", true),
    BRANCH_CREATE("git.branch.create", true), SWITCH("git.switch", true), BRANCH_DELETE("git.branch.delete", true),
    TAG("git.tag", true), WORKTREE_ADD("git.worktree.add", true), WORKTREE_REMOVE("git.worktree.remove", true),
}

enum class GitOperationState(val wireName: String, val terminal: Boolean) {
    QUEUED("queued", false), RUNNING("running", false), COMPLETED("completed", true), FAILED("failed", true),
    INTERRUPTED("interrupted", true), RECOVERY_REQUIRED("recovery-required", true),
}

sealed interface GitRepositoryRequest {
    val action: GitOperationAction
    /** Normalized intent; equal requests have equal digests. */
    val digest: String

    data class Init(val runId: String, val revisionId: String, val initialBranch: String?) : GitRepositoryRequest {
        override val action get() = GitOperationAction.INIT
        override val digest get() = GitStorage.sha256("git.init\n$runId\n$revisionId\n${initialBranch ?: "\u0000"}\n")
    }

    data class Attach(val sourceName: String) : GitRepositoryRequest {
        override val action get() = GitOperationAction.ATTACH
        override val digest get() = GitStorage.sha256("git.attach\n$sourceName\n")
    }
}

/** Durable operation record. `requestKeySha256` scopes idempotency; the raw key is never stored. */
data class GitOperationRecord(
    val operationId: String,
    val jobId: String,
    val repositoryId: String,
    val worktreeId: String,
    val action: GitOperationAction,
    val state: GitOperationState,
    val revision: Int,
    val createdAt: Instant,
    val endedAt: Instant?,
    val resultObjectId: String?,
    val failureCode: String?,
    val message: String,
    val requestKeySha256: String,
    val request: GitRepositoryRequest,
) {
    val version: String get() = "operation_v$revision"
    val recoveryRequired: Boolean get() = state == GitOperationState.RECOVERY_REQUIRED
}

/** Registration published atomically with its repository directory. */
data class GitRepositoryRecord(
    val repositoryId: String,
    val worktreeId: String,
    val jobId: String,
    val operationId: String,
    val origin: String,
    val objectFormat: GitObjectFormat,
    val createdAt: Instant,
    val runId: String?,
    val candidateRevisionId: String?,
    val sourceSha256: String?,
    val sourceManifestSha256: String?,
    val initialHeadObjectId: String?,
) {
    val trackingPolicy: String get() = GitTrackingPolicy.VERSION
}

/** Read view of one registered repository plus its current bounded observation. */
data class GitWorkspaceView(
    val record: GitRepositoryRecord,
    val observation: GitWorkspaceObservation,
    val mapping: GitMappingView? = null,
    val worktreeId: String = record.worktreeId,
    val ownerRunId: String? = null,
) {
    val primary: Boolean get() = worktreeId == record.worktreeId
}

/** One diff read: the comparison, its changed files and an optional selected patch. */
data class GitDiffView(
    val record: GitRepositoryRecord,
    val scope: GitDiffScope,
    val commit: String?,
    val parent: String?,
    val listing: GitDiffListing,
    val patch: Pair<GitDiffFile, GitPatch>?,
    val worktreeId: String = record.worktreeId,
)

data class GitRepositoryListing(val repositories: List<GitRepositoryRecord>, val operations: List<GitOperationRecord>)

data class GitOperationAdmission(val operation: GitOperationRecord, val replayed: Boolean)

/** Recorded source snapshot selected for initialization; the resolver owns run/revision authority. */
/** One recorded build-input commitment of a candidate: exact SHA-256 and byte size. */
data class GitSourceCommitment(val sha256: String, val sizeBytes: Long) {
    init { require(sha256.matches(Regex("[0-9a-f]{64}")) && sizeBytes >= 0) }
}

/**
 * Recorded source snapshot selected for initialization. [commitments] are the candidate's canonical
 * build-input declarations (`path -> digest/size`); the copy must reproduce every one of them.
 */
data class GitSourceSnapshot(
    val directory: Path,
    val runId: String,
    val revisionId: String,
    val sourceSha256: String,
    val commitments: Map<String, GitSourceCommitment>,
) {
    init { require(commitments.isNotEmpty()) { "a source snapshot needs its recorded commitments" } }
}

fun interface GitSourceSnapshotResolver {
    /** Throws [ManagedGitException] `SOURCE_REVISION_UNAVAILABLE` when the attempt has no such candidate. */
    fun resolve(jobId: String, runId: String, revisionId: String): GitSourceSnapshot
}

/** Server policy for new repositories. The default branch is configuration, never assumed by code. */
data class GitRepositoryPolicy(
    val defaultBranch: String = "main",
    val objectFormat: GitObjectFormat = GitObjectFormat.SHA1,
    val identityName: String = "Decomp Workbench",
    val identityEmail: String = "workbench@localhost.invalid",
    /** No signing capability exists yet; a policy that requires signatures refuses every commit. */
    val requireSignedCommits: Boolean = false,
) {
    init {
        require(GitRefNames.isPlausibleBranchName(defaultBranch) && objectFormat != GitObjectFormat.UNKNOWN)
        require(identityName.isNotBlank() && identityName.length <= 128 && identityName.none { it.isISOControl() || it in "<>" })
        require(identityEmail.matches(Regex("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}")))
    }
}

class ManagedGitException(val code: String, message: String) : RuntimeException(message)

/** One reason a job's Git storage must be retained (#509); codes and messages are fixed public text. */
data class GitRetentionReason(val code: String, val message: String) {
    companion object {
        val OPERATION_ACTIVE = GitRetentionReason("GIT_OPERATION_ACTIVE",
            "A Git repository operation for this job is queued or running. Wait until it finishes, then review the job again.")
        val UNCOMMITTED_CHANGES = GitRetentionReason("GIT_UNCOMMITTED_CHANGES",
            "A managed Git work tree has uncommitted changes. Commit or remove them before deleting the job.")
        val UNPUSHED_COMMITS = GitRetentionReason("GIT_UNPUSHED_COMMITS",
            "Managed Git history has commits that no remote-tracking branch contains. Preserve them before deleting the job.")
        val UNREADABLE = GitRetentionReason("GIT_STATE_UNAVAILABLE",
            "A managed Git repository could not be inspected, so its work is retained. Check Git on the server.")
    }
}

/** Crash points for recovery tests; a crash leaves records and staging exactly as a process death would. */
enum class GitOperationCrashPoint { AFTER_RUNNING, AFTER_STAGING, BEFORE_PUBLISH, AFTER_PUBLISH, AFTER_SNAPSHOT_CAPTURE,
    AFTER_WORKSPACE_VALIDATION, AFTER_WORKSPACE_CAPTURE, BEFORE_WORKSPACE_ADMISSION_JOURNAL_RENAME,
    AFTER_WORKSPACE_RETIREMENT, AFTER_WORKSPACE_ADMISSION_REPLACEMENT }
internal class SimulatedGitCrash : Error("simulated process death")

/**
 * Registry and executor for managed repositories (#571-#573). Storage lives in each job's private
 * `git/` directory: durable operation records, an operation-private staging tree and published
 * repositories. A repository directory appears only through one atomic rename of a completely
 * prepared staging tree, so readers never see a half-initialized repository, and nothing is ever
 * written under the job's recorded source snapshots.
 */
class ManagedGitRepositories(
    storeRoot: Path,
    private val availability: GitAvailability,
    private val sources: GitSourceSnapshotResolver,
    importRoot: Path? = null,
    private val policy: GitRepositoryPolicy = GitRepositoryPolicy(),
    private val clock: Clock = Clock.systemUTC(),
    private val crash: (GitOperationCrashPoint) -> Unit = {},
    private val importLimits: GitCheckoutLimits = GitCheckoutLimits(),
    private val acceptance: GitAcceptanceResolver = GitAcceptanceResolver { _, _, _ -> "not-evaluated" to null },
    private val activity: GitJobActivity = GitJobActivity { emptyMap() },
    private val workspaceLeases: GitWorkspaceLeases = GitWorkspaceLeases(),
    /** How long [close] waits for the Git worker to stop before reporting it still running. */
    private val shutdownTimeout: java.time.Duration = java.time.Duration.ofSeconds(30),
) : AutoCloseable {
    private val root = storeRoot.toAbsolutePath().normalize()
    private val importRoot: Path? = importRoot?.let { configured ->
        try { configured.toRealPath().takeIf { Files.isDirectory(it) } } catch (_: IOException) { null }
    }
    private val lock = Any()
    private val reconciled = HashSet<String>()
    private val active = HashSet<String>()
    private val random = SecureRandom()
    private var closed = false
    private var runner: GitCommandRunner? = null
    private var runnerFactory: (GitAvailability.Available, GitEnvironment) -> GitCommandRunner = { available, environment ->
        available.runner(environment)
    }
    private val executor = ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(MAX_QUEUED)) { task ->
        Thread(task, "decomp-git-operations").apply { isDaemon = true }
    }

    val importConfigured: Boolean get() = importRoot != null

    /** Test-only constructor seam; the public constructor retains its original API. */
    internal constructor(
        storeRoot: Path,
        availability: GitAvailability,
        sources: GitSourceSnapshotResolver,
        importRoot: Path? = null,
        policy: GitRepositoryPolicy = GitRepositoryPolicy(),
        clock: Clock = Clock.systemUTC(),
        crash: (GitOperationCrashPoint) -> Unit = {},
        importLimits: GitCheckoutLimits = GitCheckoutLimits(),
        shutdownTimeout: java.time.Duration = java.time.Duration.ofSeconds(30),
        runnerFactory: (GitAvailability.Available, GitEnvironment) -> GitCommandRunner,
    ) : this(storeRoot, availability, sources, importRoot, policy, clock, crash, importLimits, shutdownTimeout = shutdownTimeout) {
        this.runnerFactory = runnerFactory
    }

    // ---- Admission ------------------------------------------------------------------------

    /**
     * Admit one request. A retained key replays its original operation before [precondition]
     * (the caller's fresh guard) runs, so a replay never depends on a guard that is now stale.
     */
    fun request(jobId: String, request: GitRepositoryRequest, requestKey: String,
        precondition: () -> Unit = {}): GitOperationAdmission {
        val runner = requireRunner()
        require(requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}")))
        val keyDigest = GitStorage.sha256("git-repositories-post\n$jobId\n$requestKey")
        synchronized(lock) {
            if (closed) throw ManagedGitException("SERVER_DRAINING", "The server is stopping; no new Git operation was admitted.")
            val directory = jobGitDirectory(jobId)
            reconcile(jobId)
            val operations = operations(jobId)
            operations.firstOrNull { it.requestKeySha256 == keyDigest }?.let { existing ->
                if (existing.request.digest != request.digest) {
                    throw ManagedGitException("IDEMPOTENCY_CONFLICT", "The request key was used for a different repository request.")
                }
                return GitOperationAdmission(existing, replayed = true)
            }
            precondition()
            if (repositories(jobId).isNotEmpty()) {
                throw ManagedGitException("REPOSITORY_EXISTS", "This job already has a managed repository.")
            }
            if (operations.any { !it.state.terminal }) {
                throw ManagedGitException("WORKTREE_BUSY", "Another repository operation is still running for this job.")
            }
            if (operations.size >= MAX_OPERATIONS || executor.queue.remainingCapacity() == 0) {
                throw ManagedGitException("QUOTA_EXCEEDED", "Repository operation capacity is exhausted. Review existing operations first.")
            }
            when (request) {
                is GitRepositoryRequest.Init -> {
                    sources.resolve(jobId, request.runId, request.revisionId)
                    request.initialBranch?.let { branch ->
                        try { GitRefNames.requireBranchName(runner, branch) } catch (_: IllegalArgumentException) {
                            throw ManagedGitException("VALIDATION_FAILED", "The initial branch name is not a valid Git branch name.")
                        }
                    }
                }
                is GitStageRequest, is GitCommitRequest, is GitRetainedCommit, is GitRefRequest -> throw IllegalArgumentException("workspace requests use requestWorkspace")
                is GitRepositoryRequest.Attach -> {
                    val admitted = importRoot ?: throw ManagedGitException("IMPORT_UNAVAILABLE",
                        "Repository import is not configured on this server.")
                    if (!GitRepositoryImport.isValidName(request.sourceName)) {
                        throw ManagedGitException("VALIDATION_FAILED", "The import source must be one admitted repository name.")
                    }
                    GitRepositoryImport.locate(admitted, request.sourceName) ?: throw ManagedGitException("IMPORT_SOURCE_UNAVAILABLE",
                        "No admitted repository has that name.")
                }
            }
            val operation = GitOperationRecord(identity("operation"), jobId, identity("repository"), identity("worktree"),
                request.action, GitOperationState.QUEUED, 1, clock.instant(), null, null, null, QUEUED_MESSAGE, keyDigest, request)
            persist(directory, operation)
            active += operation.operationId
            try {
                executor.execute { execute(operation) }
            } catch (_: RejectedExecutionException) {
                active -= operation.operationId
                persist(directory, finish(operation, GitOperationState.FAILED, "QUOTA_EXCEEDED",
                    "Repository operation capacity was exhausted before this operation started."))
            }
            return GitOperationAdmission(operations(jobId).single { it.operationId == operation.operationId }, replayed = false)
        }
    }

    // ---- Retention --------------------------------------------------------------------------

    /**
     * Why the job's Git storage must be retained (#509): a queued or running operation owns its
     * staging and records, and a work tree with uncommitted changes or a branch with commits no
     * remote-tracking ref contains would be lost by deletion. Read-only; an uninspectable repository
     * is retained. The caller (job deletion) serializes this check with Git admission.
     */
    fun retentionHolds(jobId: String): List<GitRetentionReason> {
        if (!jobId.matches(JOB_ID) || !Files.isDirectory(root.resolve(jobId).resolve("git"), NOFOLLOW_LINKS)) return emptyList()
        val reasons = LinkedHashSet<GitRetentionReason>()
        val records = try {
            synchronized(lock) {
                if (availability is GitAvailability.Available) reconcile(jobId)
                if (operations(jobId).any { !it.state.terminal || it.recoveryRequired }) reasons += GitRetentionReason.OPERATION_ACTIVE
                repositories(jobId)
            }
        } catch (_: Exception) { return listOf(GitRetentionReason.UNREADABLE) }
        if (records.isEmpty()) return reasons.toList()
        val runner = try { requireRunner() } catch (_: ManagedGitException) { return (reasons + GitRetentionReason.UNREADABLE).toList() }
        for (record in records) {
            val directory = root.resolve(jobId).resolve("git").resolve("repositories").resolve(record.repositoryId)
            try {
                val observation = GitRepositoryInspector.inspect(runner, directory.resolve(GIT_DIR), directory.resolve(WORK_TREE))
                // A fresh initialization with no commit whose work tree still holds exactly the job's
                // recorded candidate source contains no user work: deleting the job deletes only its own data.
                // Git status can hide ignored edits; a restored work tree can also hide different
                // staged bytes. Only an empty index plus the recorded work-tree manifest establishes
                // that an initialized unborn repository contains no additional user work.
                val initializedUnborn = record.origin == "initialized" && observation.head.state == GitHeadState.UNBORN
                val uncommitted = if (initializedUnborn) hasIndexEntries(runner, directory.resolve(GIT_DIR), directory.resolve(WORK_TREE)) ||
                    !unchangedInitialization(record, directory.resolve(WORK_TREE)) else observation.dirty
                if (uncommitted) reasons += GitRetentionReason.UNCOMMITTED_CHANGES
                val gitDir = directory.resolve(GIT_DIR)
                // A stash reflog can retain older saved work even when the current stash tip is
                // contained by a remote-tracking ref. Any stash ref or reflog therefore holds storage.
                if (hasStashOrReflog(runner, gitDir) || unpushed(runner, gitDir, observation.head.objectId)) {
                    reasons += GitRetentionReason.UNPUSHED_COMMITS
                }
                // Linked work trees have independent HEAD and index state. A detached linked
                // tip or uncommitted linked edit is just as much user work as the primary tree.
                for (linked in linkedWorktrees(jobId, record)) {
                    val linkedGitDir = gitDir.resolve("worktrees").resolve(linked.worktreeId)
                    val linkedPath = directory.resolve(LINKED_WORK_TREES).resolve(linked.worktreeId)
                    val linkedObservation = GitRepositoryInspector.inspect(runner, linkedGitDir, linkedPath, gitDir)
                    if (GitRefOperations.hasLocalFiles(runner, linkedGitDir, linkedPath, linkedObservation)) reasons += GitRetentionReason.UNCOMMITTED_CHANGES
                    if (unpushed(runner, gitDir, linkedObservation.head.objectId)) reasons += GitRetentionReason.UNPUSHED_COMMITS
                }
            } catch (_: Exception) {
                reasons += GitRetentionReason.UNREADABLE
            }
        }
        return reasons.toList()
    }

    /** Any index entry in an unborn repository is staged work; fresh initialization leaves it empty. */
    private fun hasIndexEntries(runner: GitCommandRunner, gitDir: Path, workTree: Path): Boolean =
        runner.run(GitInvocation("ls-files", listOf("--cached", "-z"), gitDir = gitDir, workTree = workTree,
            limits = GitExecutionLimits(java.time.Duration.ofSeconds(20), 256 * 1024, 16 * 1024,
                maxAddressSpaceBytes = 512L * 1024 * 1024))).stdout.isNotEmpty()

    /**
     * Whether an initialized work tree still holds exactly the files copied from its source snapshot:
     * no file added, modified or deleted. Anything unreadable or beyond the copy bound counts as changed.
     */
    private fun unchangedInitialization(record: GitRepositoryRecord, workTree: Path): Boolean {
        val expected = record.sourceManifestSha256?.takeIf { record.origin == "initialized" } ?: return false
        return GitSourceCopy.matchesManifest(workTree, expected)
    }

    /**
     * Stash state is always retained. Git can keep older saved work in the stash reflog after
     * `refs/stash` advances, so remote containment of the current tip says nothing about those
     * entries. This also preserves a ref without a reflog and a reflog without its current ref.
     * An empty existing reflog is conservatively retained; missing stash metadata is expendable.
     * Both queries are fixed, bounded, read-only Git calls. Malformed output and every result other
     * than the documented reflog exit codes fail closed through retentionHolds' unreadable hold.
     */
    private fun hasStashOrReflog(runner: GitCommandRunner, gitDir: Path): Boolean {
        val limits = GitExecutionLimits(java.time.Duration.ofSeconds(20), 4096, 16 * 1024,
            maxAddressSpaceBytes = 512L * 1024 * 1024)
        val ref = runner.run(GitInvocation("for-each-ref", listOf("--count=1", "--format=%(refname)", "refs/stash"),
            gitDir = gitDir, truncateStdout = false, limits = limits))
        if (ref.stdoutTruncated) throw IOException("Stash ref query output was truncated.")
        val refOutput = ref.text
        if (refOutput.isNotEmpty() && refOutput != "refs/stash\n") throw IOException("Stash ref query returned malformed output.")
        val reflog = runner.run(GitInvocation("reflog", listOf("exists", "refs/stash"), gitDir = gitDir,
            allowedExitCodes = setOf(0, 1), truncateStdout = false, limits = limits))
        if (reflog.stdoutTruncated || reflog.stdout.isNotEmpty()) throw IOException("Stash reflog query returned malformed output.")
        // Git's existence command can map a failed lstat to exit 1. Check only fixed metadata
        // paths as well, distinguishing a genuinely missing path from an unreadable/unsafe one.
        return refOutput.isNotEmpty() || reflog.exitCode == 0 ||
            stashMetadataExists(gitDir, "refs", "stash") || stashMetadataExists(gitDir, "logs", "refs", "stash")
    }

    private fun stashMetadataExists(gitDir: Path, vararg names: String): Boolean {
        var path = gitDir
        for ((index, name) in names.withIndex()) {
            path = path.resolve(name)
            val attributes = try {
                Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) { return false }
            val expectedKind = if (index == names.lastIndex) attributes.isRegularFile else attributes.isDirectory
            if (!expectedKind) throw IOException("Stash metadata has an unexpected filesystem kind.")
        }
        return true
    }

    /**
     * Local history is expendable only when a remote-tracking ref contains every tip, including
     * detached HEAD and tag-only history. No configured remote is not evidence of a push. Git's
     * contains check peels annotated tags; non-commit tags fail closed through the unreadable hold.
     */
    private fun unpushed(runner: GitCommandRunner, gitDir: Path, headObjectId: String?): Boolean {
        fun refs(vararg arguments: String) = runner.run(GitInvocation("for-each-ref", listOf(*arguments), gitDir = gitDir))
            .text.lines().filter { it.isNotBlank() }
        val tips = refs("--count=${MAX_RETENTION_BRANCHES + 1}", "--format=%(objectname)", "refs/heads/", "refs/tags/")
        if (tips.size > MAX_RETENTION_BRANCHES) return true
        return (tips + listOfNotNull(headObjectId)).distinct().any { tip ->
            refs("--count=1", "--format=%(refname)", "--contains", tip, "refs/remotes/").isEmpty()
        }
    }

    // ---- Reads ----------------------------------------------------------------------------

    fun listing(jobId: String): GitRepositoryListing = synchronized(lock) {
        requireReadable(jobId)
        GitRepositoryListing(repositories(jobId), operations(jobId).sortedWith(
            compareByDescending<GitOperationRecord> { it.createdAt }.thenByDescending { it.operationId }).take(MAX_LISTED_OPERATIONS))
    }

    fun operation(jobId: String, repositoryId: String, operationId: String): GitOperationRecord = synchronized(lock) {
        requireReadable(jobId)
        operations(jobId).singleOrNull { it.operationId == operationId && it.repositoryId == repositoryId }
            ?: throw ManagedGitException("NOT_FOUND", "The repository operation is unavailable.")
    }

    /** Fresh bounded observation of one work tree (the primary one by default). */
    fun workspace(jobId: String, repositoryId: String, worktreeId: String? = null): GitWorkspaceView {
        val located = locate(jobId, repositoryId, worktreeId)
        val runner = located.runner
        val record = located.record
        val observation = try {
            GitRepositoryInspector.inspect(runner, located.gitDir, located.workTree, located.commonDir)
        } catch (failure: GitRepositoryException) {
            throw ManagedGitException(failure.code, failure.message ?: "The repository could not be read.")
        }
        if (observation.objectFormat != record.objectFormat) {
            throw ManagedGitException("REPOSITORY_CORRUPT", "The repository object format changed after registration.")
        }
        // A repository .gitignore can re-include a policy exclusion; report those files as ignored too.
        val excluded = try {
            GitTrackingPolicy.excluded(runner, observation.status.entries.filter { it.untracked }.mapNotNull { it.path.exact }, readOnly = true)
        } catch (_: Exception) {
            throw ManagedGitException("REPOSITORY_UNAVAILABLE", "The server-owned tracking policy could not be read within its bounds.")
        }
        val shown = if (excluded.isEmpty()) observation else observation.copy(status = observation.status.copy(
            entries = observation.status.entries.map { if (it.untracked && it.path.exact in excluded) it.copy(untracked = false, ignored = true) else it }))
        return GitWorkspaceView(record, shown, observation.head.objectId?.let { mappingView(jobId, record, it) },
            located.worktreeId, located.ownerRunId)
    }

    /** The primary work tree and every registered linked work tree. */
    fun worktrees(jobId: String, repositoryId: String): List<GitWorkspaceView> {
        val record = repository(jobId, repositoryId)
        return listOf(workspace(jobId, repositoryId)) + linkedWorktrees(jobId, record).map { workspace(jobId, repositoryId, it.worktreeId) }
    }

    /** True while a queued or running operation holds this job's repository. */
    fun busy(jobId: String): Boolean = synchronized(lock) {
        requireReadable(jobId)
        operations(jobId).any { !it.state.terminal }
    }

    /** Resolved storage of one registered work tree; reads never create storage or recover. */
    private data class Located(val runner: GitCommandRunner, val record: GitRepositoryRecord, val gitDir: Path, val workTree: Path,
        val commonDir: Path, val worktreeId: String, val ownerRunId: String?) {
        val primary: Boolean get() = gitDir == commonDir
    }

    private fun repositoryDirectory(jobId: String, repositoryId: String): Path =
        root.resolve(jobId).resolve("git/repositories").resolve(repositoryId)

    /** Registrations and both physical directory inventories must agree before a checkout can be trusted. */
    private fun linkedWorktrees(jobId: String, record: GitRepositoryRecord): List<GitWorktreeRecord> {
        val directory = repositoryDirectory(jobId, record.repositoryId)
        val registrationDir = directory.resolve(WORKTREE_RECORDS)
        val checkoutDir = directory.resolve(LINKED_WORK_TREES)
        val adminDir = directory.resolve(GIT_DIR).resolve("worktrees")
        fun unavailable(): Nothing = throw ManagedGitException("REPOSITORY_UNAVAILABLE",
            "Linked work-tree storage could not be reconciled. Preserve it and inspect the repository.")
        fun entries(parent: Path): List<Path> {
            if (Files.notExists(parent, NOFOLLOW_LINKS)) return emptyList()
            GitManagedLayout.requireUnlinkedDirectory(parent)
            return Files.newDirectoryStream(parent).use { stream ->
                stream.take(GitRefOperations.MAX_LINKED_WORKTREES + 1).also {
                    if (it.size > GitRefOperations.MAX_LINKED_WORKTREES) unavailable()
                }
            }
        }
        return try {
            val records = entries(registrationDir).map { file ->
                val name = file.fileName.toString()
                if (!name.endsWith(".json") || !WORKTREE_ID.matches(name.removeSuffix(".json"))) unavailable()
                val decoded = GitRefOperations.decodeWorktree(record.repositoryId, name.removeSuffix(".json"), GitStorage.read(file, MAX_RECORD_BYTES))
                    ?: unavailable()
                if (decoded.jobId != jobId || !OPERATION_ID.matches(decoded.operationId) ||
                    decoded.ownerRunId?.let { !ID.matches(it) } == true) unavailable()
                decoded
            }
            val ids = records.map { it.worktreeId }.toSet()
            fun physicalIds(parent: Path) = entries(parent).map { path ->
                if (!Files.isDirectory(path, NOFOLLOW_LINKS) || !WORKTREE_ID.matches(path.fileName.toString())) unavailable()
                path.fileName.toString()
            }.toSet()
            if (ids != physicalIds(checkoutDir) || ids != physicalIds(adminDir)) unavailable()
            records.sortedBy { it.createdAt }
        } catch (_: Exception) { unavailable() }
    }

    private fun locate(jobId: String, repositoryId: String, worktreeId: String? = null): Located = synchronized(lock) {
        requireReadable(jobId)
        val record = repositories(jobId).singleOrNull { it.repositoryId == repositoryId }
            ?: throw ManagedGitException("NOT_FOUND", "The managed repository is unavailable.")
        val prepared = runner ?: throw ManagedGitException("CAPABILITY_UNAVAILABLE",
            "The server-owned Git runtime has not been prepared.")
        val directory = repositoryDirectory(jobId, record.repositoryId)
        val commonDir = directory.resolve(GIT_DIR)
        if (worktreeId == null || worktreeId == record.worktreeId) {
            Located(prepared, record, commonDir, directory.resolve(WORK_TREE), commonDir, record.worktreeId, null)
        } else {
            val linked = linkedWorktrees(jobId, record).singleOrNull { it.worktreeId == worktreeId }
                ?: throw ManagedGitException("NOT_FOUND", "The work tree is not registered.")
            Located(prepared, record, commonDir.resolve("worktrees").resolve(worktreeId),
                directory.resolve(LINKED_WORK_TREES).resolve(worktreeId), commonDir, worktreeId, linked.ownerRunId)
        }
    }

    fun repository(jobId: String, repositoryId: String): GitRepositoryRecord = locate(jobId, repositoryId).record

    private fun <T> reading(block: () -> T): T = try { block() } catch (failure: GitRepositoryException) {
        throw ManagedGitException(failure.code, failure.message ?: "The repository could not be read.")
    } catch (failure: GitCommandException) {
        throw ManagedGitException(if (failure.kind == GitCommandException.Kind.FAILED) "REPOSITORY_CORRUPT" else "REPOSITORY_UNAVAILABLE",
            "The repository could not be read within its bounds.")
    }

    private fun audit(runner: GitCommandRunner, located: Located) =
        if (located.primary) GitConfigurationAudit.requireManaged(runner, located.gitDir)
        else GitConfigurationAudit.requireManagedLinkedCheckout(runner, located.commonDir, located.gitDir, located.workTree)

    /** History from a fixed start object; null starts at the selected work tree's HEAD (an unborn HEAD has none). */
    fun history(jobId: String, repositoryId: String, start: String?, skip: Int, limit: Int, worktreeId: String? = null): Pair<String?, GitHistoryPage> {
        val located = locate(jobId, repositoryId, worktreeId)
        val runner = located.runner
        return reading {
            audit(runner, located)
            val format = located.record.objectFormat
            val origin = start ?: GitRepositoryInspector.head(runner, located.gitDir, format).objectId
                ?: return@reading null to GitHistoryPage(emptyList(), false)
            requireFormatObjectId(format, origin)
            if (!commitExists(runner, located.commonDir, origin)) throw ManagedGitException("NOT_FOUND", "The commit is not in this repository.")
            origin to GitReads.history(runner, located.commonDir, format, origin, skip, limit)
        }
    }

    /** Changed files for one comparison and, when [fileId] selects one, its bounded patch. */
    fun diff(jobId: String, repositoryId: String, scope: GitDiffScope, commit: String?, fileId: String?, worktreeId: String? = null): GitDiffView {
        val located = locate(jobId, repositoryId, worktreeId)
        val runner = located.runner
        return reading {
            audit(runner, located)
            val format = located.record.objectFormat
            val parent = commit?.let {
                requireFormatObjectId(format, it)
                if (!commitExists(runner, located.commonDir, it)) throw ManagedGitException("NOT_FOUND", "The commit is not in this repository.")
                GitReads.firstParent(runner, located.commonDir, format, it)
            }
            val listing = GitReads.diff(runner, located.gitDir, located.workTree, format, scope, commit, parent)
            val selected = fileId?.let { id ->
                listing.files.firstOrNull { it.path.fileId(located.worktreeId) == id }
                    ?: throw ManagedGitException("NOT_FOUND", "The file is not part of this comparison.")
            }
            GitDiffView(located.record, scope, commit, parent, listing,
                selected?.let { it to GitReads.patch(runner, located.gitDir, located.workTree, scope, commit, parent, it) }, located.worktreeId)
        }
    }

    fun refs(jobId: String, repositoryId: String, skip: Int, limit: Int): Pair<GitRepositoryRecord, GitRefsPage> {
        val located = locate(jobId, repositoryId)
        val runner = located.runner
        return reading {
            audit(runner, located)
            located.record to GitReads.refsPage(runner, located.gitDir, located.record.objectFormat, skip, limit)
        }
    }

    /** Deterministic export of one exact commit tree; ref names play no part in its identity. */
    fun export(jobId: String, repositoryId: String, objectId: String): GitSourceExport {
        val located = locate(jobId, repositoryId)
        val runner = located.runner
        return reading {
            GitConfigurationAudit.requireManaged(runner, located.commonDir)
            val format = located.record.objectFormat
            requireFormatObjectId(format, objectId)
            if (!commitExists(runner, located.commonDir, objectId)) {
                throw ManagedGitException("NOT_FOUND", "The commit is not in this repository.")
            }
            GitSourceExports.build(runner, located.commonDir, format, objectId)
        }
    }

    /**
     * Provenance envelope of one commit (#581): its exact object, the recorded revision mapping (with
     * the work tree's dirty state at commit time), the refs that currently name it for display only,
     * and the deterministic export's digest after independent blob-ID verification.
     */
    fun provenance(jobId: String, repositoryId: String, objectId: String): GitProvenanceView {
        val located = locate(jobId, repositoryId)
        val runner = located.runner
        val export = export(jobId, repositoryId, objectId)
        return reading {
            val format = located.record.objectFormat
            val commit = GitReads.history(runner, located.commonDir, format, objectId, 0, 1).entries.single()
            val refs = GitReads.allRefs(runner, located.commonDir, format)
            GitProvenanceView(located.record, commit, refs.filter { (it.peeledObjectId ?: it.objectId) == objectId }.map { it.name },
                mappingView(jobId, located.record, objectId), export, GitSourceExports.verify(export.bytes, format, export.blobs))
        }
    }

    /**
     * The HTTP layer admits either full width; only the repository's own format is an identity here. `cat-file -e`
     * resolves a 40-hex prefix in a SHA-256 repository, so the width must be checked before the existence lookup.
     */
    private fun requireFormatObjectId(format: GitObjectFormat, objectId: String) {
        if (format.objectIdOrNull(objectId) == null) {
            throw ManagedGitException("VALIDATION_FAILED", "Object IDs must be full lowercase hexadecimal in this repository's object format; abbreviations are not accepted.")
        }
    }

    private fun commitExists(runner: GitCommandRunner, gitDir: Path, objectId: String): Boolean =
        runner.run(GitInvocation("cat-file", listOf("-e", "$objectId^{commit}"), gitDir = gitDir,
            allowedExitCodes = setOf(0, 1, 128),
            limits = GitExecutionLimits(maxAddressSpaceBytes = GitExecutionLimits.MANAGED_READ_MEMORY_BYTES))).exitCode == 0

    /** Startup authority prepares the runtime and recovers retained jobs before serving reads. */
    fun recover(jobIds: Collection<String>) = synchronized(lock) {
        if (availability !is GitAvailability.Available) return@synchronized
        try { requireRunner() } catch (_: ManagedGitException) { return@synchronized }
        jobIds.filter { it.matches(JOB_ID) && Files.isDirectory(root.resolve(it).resolve("git"), NOFOLLOW_LINKS) }.forEach { jobId ->
            // An unreadable record must not block startup. Reads refuse this job without retrying;
            // recovery can be retried only by another explicit sweep or mutation admission.
            try { reconcile(jobId) } catch (_: Exception) { }
        }
    }

    /** Test and shutdown helper: wait until queued work has finished. */
    fun awaitIdle(timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (synchronized(lock) { active.isEmpty() }) return true
            Thread.sleep(10)
        }
        return false
    }

    /**
     * Stop admitting work, interrupt the Git worker and wait for it to stop. Long copy and cleanup
     * loops check interruption, and Git processes are killed on interrupt. [terminated] reports
     * whether the worker has stopped; storage ownership must not be released before it is true.
     */
    override fun close() {
        synchronized(lock) { closed = true }
        executor.shutdownNow()
        try { executor.awaitTermination(shutdownTimeout.toMillis(), TimeUnit.MILLISECONDS) } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /** True once no Git worker can still touch repository storage. */
    val terminated: Boolean get() = executor.isTerminated

    // ---- Execution ------------------------------------------------------------------------

    private fun execute(queued: GitOperationRecord) {
        val directory = root.resolve(queued.jobId).resolve("git")
        val staging = directory.resolve("staging").resolve(queued.operationId)
        var current = queued
        var published = false
        try {
            current = synchronized(lock) { advance(directory, current, GitOperationState.RUNNING, RUNNING_MESSAGE) }
            crash(GitOperationCrashPoint.AFTER_RUNNING)
            GitStorage.deleteTree(staging)
            GitStorage.directories(directory, "staging", queued.operationId)
            val record = when (val request = queued.request) {
                is GitRepositoryRequest.Init -> initialize(queued, request, staging)
                is GitRepositoryRequest.Attach -> import(queued, request, staging)
                is GitStageRequest, is GitCommitRequest, is GitRetainedCommit, is GitRefRequest -> error("workspace operations run separately")
            }
            crash(GitOperationCrashPoint.AFTER_STAGING)
            GitStorage.replaceAtomically(staging.resolve(RECORD), encode(record).toByteArray())
            GitStorage.forceDirectory(staging)
            crash(GitOperationCrashPoint.BEFORE_PUBLISH)
            synchronized(lock) {
                val repositories = GitStorage.directories(directory, "repositories")
                val target = repositories.resolve(queued.repositoryId)
                if (Files.exists(target, NOFOLLOW_LINKS) || repositories(queued.jobId).isNotEmpty()) {
                    throw GitOperationFailure("PUBLICATION_CONFLICT", "A repository already occupies this job's publication location; nothing was overwritten.")
                }
                // rename(2) of a directory onto a missing name; an existing target was refused above.
                Files.move(staging, target, ATOMIC_MOVE)
                published = true
                GitStorage.forceDirectory(repositories)
                crash(GitOperationCrashPoint.AFTER_PUBLISH)
                current = finish(current, GitOperationState.COMPLETED, null, completedMessage(queued.action), record.initialHeadObjectId)
                persist(directory, current)
            }
        } catch (_: SimulatedGitCrash) {
            // Leave the records exactly as a process death would; a new instance reconciles them.
            synchronized(lock) { active -= queued.operationId }
            return
        } catch (failure: Throwable) {
            val (code, message) = when (failure) {
                is GitOperationFailure -> failure.code to (failure.message ?: "")
                is GitRepositoryException -> failure.code to (failure.message ?: "")
                is ManagedGitException -> failure.code to (failure.message ?: "")
                is GitCommandException -> if (failure.kind == GitCommandException.Kind.INTERRUPTED) "INTERRUPTED" to INTERRUPTED_MESSAGE
                    else "REPOSITORY_UNAVAILABLE" to "Git did not complete within its bounds. Nothing was published."
                is InterruptedException, is java.io.InterruptedIOException -> "INTERRUPTED" to INTERRUPTED_MESSAGE
                else -> "STORAGE_FAILED" to "Repository storage could not be prepared. Nothing was published."
            }
            synchronized(lock) {
                if (published) {
                    // The repository is visible; only the record update failed. Restart reconciliation
                    // completes it from the registration, so never report a published repository as failed.
                    try { persist(directory, finish(current, GitOperationState.COMPLETED, null, completedMessage(queued.action))) }
                    catch (_: Exception) { /* reconciled after restart */ }
                    return
                }
                val cleaned = try { GitStorage.deleteTree(staging); true } catch (_: Exception) { false }
                current = when {
                    !cleaned -> finish(current, GitOperationState.RECOVERY_REQUIRED, "STAGING_RETAINED", STAGING_RETAINED_MESSAGE)
                    code == "INTERRUPTED" -> finish(current, GitOperationState.INTERRUPTED, code, message)
                    else -> finish(current, GitOperationState.FAILED, code, message.take(500))
                }
                try { persist(directory, current) } catch (_: Exception) { /* reconciled after restart */ }
            }
        } finally {
            synchronized(lock) { active -= queued.operationId }
        }
    }

    /** No commit, no staged index entry: every copied file is untracked until an explicit commit. */
    private fun initialize(operation: GitOperationRecord, request: GitRepositoryRequest.Init, staging: Path): GitRepositoryRecord {
        val runner = requireRunner()
        val snapshot = sources.resolve(operation.jobId, request.runId, request.revisionId)
        val workTree = GitStorage.directories(staging, WORK_TREE)
        val digests = GitSourceCopy.copy(snapshot.directory, workTree)
        // The retained tree may have changed after the attempt ended: every recorded build input must
        // be present with its committed digest and size, or the copy is not this revision.
        for ((path, commitment) in snapshot.commitments) {
            val copied = workTree.resolve(path)
            if (digests[path] != commitment.sha256 || !Files.isRegularFile(copied, NOFOLLOW_LINKS) || Files.size(copied) != commitment.sizeBytes) {
                throw GitOperationFailure("SOURCE_REVISION_UNAVAILABLE",
                    "The retained source snapshot no longer matches its recorded candidate commitments. Nothing was published.")
            }
        }
        val gitDir = staging.resolve(GIT_DIR)
        val branch = request.initialBranch ?: policy.defaultBranch
        runner.run(GitInvocation("init", listOf("--quiet", "--bare", "--initial-branch=$branch",
            "--object-format=${policy.objectFormat.wireName}", gitDir.toString())))
        configureManaged(runner, gitDir)
        val observation = GitRepositoryInspector.inspect(runner, gitDir, workTree)
        check(observation.head.state == GitHeadState.UNBORN && observation.refs.isEmpty())
        // The work tree must still hold exactly the copied bytes after Git has looked at it.
        if (digests.any { (path, digest) -> GitSourceCopy.digestOf(workTree.resolve(path)) != digest }) {
            throw GitOperationFailure("SOURCE_REVISION_UNAVAILABLE", "The work tree changed while the repository was initialized.")
        }
        return GitRepositoryRecord(operation.repositoryId, operation.worktreeId, operation.jobId, operation.operationId, "initialized",
            observation.objectFormat, clock.instant(), snapshot.runId, snapshot.revisionId, snapshot.sourceSha256,
            GitSourceCopy.manifestDigest(digests), null)
    }

    /** Fresh managed repository receiving only objects and branch/tag refs, then a server-side checkout. */
    private fun import(operation: GitOperationRecord, request: GitRepositoryRequest.Attach, staging: Path): GitRepositoryRecord {
        val runner = requireRunner()
        val source = importRoot?.let { GitRepositoryImport.locate(it, request.sourceName) }
            ?: throw GitOperationFailure("IMPORT_SOURCE_UNAVAILABLE", "No admitted repository has that name.")
        val layout = GitRepositoryImport.layout(runner, source)
        val gitDir = staging.resolve(GIT_DIR)
        runner.run(GitInvocation("init", listOf("--quiet", "--bare", "--initial-branch=${policy.defaultBranch}",
            "--object-format=${layout.objectFormat.wireName}", gitDir.toString())))
        GitRepositoryImport.copyHistory(layout, gitDir)
        configureManaged(runner, gitDir)
        GitRepositoryImport.verify(runner, gitDir)
        val workTree = GitStorage.directories(staging, WORK_TREE)
        val format = GitRepositoryInspector.objectFormat(runner, gitDir)
        val head = try { GitRepositoryInspector.head(runner, gitDir, format) } catch (failure: GitRepositoryException) {
            throw GitOperationFailure(failure.code, failure.message ?: "")
        }
        head.objectId?.let { objectId ->
            // Object-store limits do not bound expansion (one compressed blob may be referenced by many
            // paths), so the tree's declared sizes are checked before anything is written.
            GitRepositoryImport.requireCheckoutBounds(runner, gitDir, objectId, importLimits)
            runner.run(GitInvocation("read-tree", listOf("--reset", "-u", objectId), gitDir = gitDir, workTree = workTree,
                limits = GitExecutionLimits(java.time.Duration.ofMinutes(2), 1024 * 1024, 64 * 1024)))
        }
        val observation = GitRepositoryInspector.inspect(runner, gitDir, workTree)
        return GitRepositoryRecord(operation.repositoryId, operation.worktreeId, operation.jobId, operation.operationId, "imported",
            observation.objectFormat, clock.instant(), null, null, null, null, observation.head.objectId)
    }

    private fun configureManaged(runner: GitCommandRunner, gitDir: Path) {
        val config = gitDir.resolve("config").toString()
        for ((key, value) in listOf("user.name" to policy.identityName, "user.email" to policy.identityEmail, "user.useConfigOnly" to "true")) {
            runner.run(GitInvocation("config", listOf("--file", config, key, value)))
        }
        // Source-only exclusions plus the attribute file that keeps checkout byte-exact.
        GitManagedLayout.prepare(gitDir)
        GitConfigurationAudit.requireManaged(runner, gitDir)
    }

    // ---- Workspace mutations (#576, #577) -------------------------------------------------

    /**
     * Admit one stage, unstage or commit. Keyed replay precedes [precondition]; then the request's
     * guards and selection are checked against a fresh observation under the job lock, and again
     * by the executor immediately before Git runs, so a race with another tab, a worker or an
     * external edit fails instead of committing something nobody reviewed.
     */
    fun requestWorkspace(jobId: String, repositoryId: String, request: GitRepositoryRequest, requestKey: String,
        precondition: () -> Unit = {}): GitOperationAdmission {
        require(request.action.workspace && request !is GitRetainedCommit)
        val runner = requireRunner()
        require(requestKey.matches(Regex("[A-Za-z0-9_-]{16,128}")))
        val keyDigest = GitStorage.sha256("git-operations-post\n$jobId\n$repositoryId\n$requestKey")
        synchronized(lock) {
            if (closed) throw ManagedGitException("SERVER_DRAINING", "The server is stopping; no new Git operation was admitted.")
            val directory = jobGitDirectory(jobId)
            reconcile(jobId)
            val operations = operations(jobId)
            operations.firstOrNull { it.requestKeySha256 == keyDigest }?.let { existing ->
                if (existing.request.digest != request.digest || existing.repositoryId != repositoryId) {
                    throw ManagedGitException("IDEMPOTENCY_CONFLICT", "The request key was used for a different repository operation.")
                }
                return GitOperationAdmission(existing, replayed = true)
            }
            precondition()
            val located = locate(jobId, repositoryId, targetWorktree(request))
            if (operations.any { !it.state.terminal || (it.action == GitOperationAction.WORKTREE_ADD && it.recoveryRequired) }) {
                throw ManagedGitException("WORKTREE_BUSY", "Another repository operation is running or needs work-tree recovery for this job.")
            }
            val retirements = retirementCandidates(operations)
            if (operations.size > MAX_OPERATIONS || operations.size - retirements.size >= MAX_OPERATIONS || executor.queue.remainingCapacity() == 0) {
                throw ManagedGitException("QUOTA_EXCEEDED", "Repository operation capacity is exhausted. Review existing operations first.")
            }
            refusing { validate(runner, located, request) }
            // Only an admission that has passed both capacity and all reviewed guards can
            // retire replayable records. Keep the record count within its original bound.
            // A new work tree's identity is assigned at admission and is the operation's work tree.
            val worktreeId = if (request.action == GitOperationAction.WORKTREE_ADD) identity("worktree") else located.worktreeId
            val operation = GitOperationRecord(identity("operation"), jobId, repositoryId, worktreeId,
                request.action, GitOperationState.QUEUED, 1, clock.instant(), null, null, null, QUEUED_WORKSPACE_MESSAGE, keyDigest, request)
            persistWorkspaceAdmission(directory, operation, retirements)
            active += operation.operationId
            try {
                executor.execute { executeWorkspace(operation, located) }
            } catch (_: RejectedExecutionException) {
                active -= operation.operationId
                persist(directory, finish(operation, GitOperationState.FAILED, "QUOTA_EXCEEDED",
                    "Repository operation capacity was exhausted before this operation started."))
            }
            return GitOperationAdmission(operations(jobId).single { it.operationId == operation.operationId }, replayed = false)
        }
    }

    private fun targetWorktree(request: GitRepositoryRequest): String? = when (request) {
        is GitStageRequest -> request.worktreeId
        is GitCommitRequest -> request.worktreeId
        is GitRetainedCommit -> request.worktreeId
        is GitRefRequest -> request.worktreeId
        else -> null
    }

    /** Wait briefly for a just-admitted operation so small actions answer with their outcome. */
    fun awaitOperation(jobId: String, repositoryId: String, operationId: String, timeoutMillis: Long): GitOperationRecord {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline && synchronized(lock) { operationId in active }) Thread.sleep(10)
        return operation(jobId, repositoryId, operationId)
    }

    private fun <T> refusing(block: () -> T): T = try { block() } catch (refusal: GitOperationRefusal) {
        throw ManagedGitException(refusal.code, refusal.message ?: "The repository operation was refused.")
    } catch (failure: GitRepositoryException) {
        throw ManagedGitException(failure.code, failure.message ?: "The repository could not be read.")
    }

    /** Guards, selection and policy for one workspace request against the current observation. */
    private fun validate(runner: GitCommandRunner, located: Located, request: GitRepositoryRequest): GitWorkspaceObservation {
        val observation = GitRepositoryInspector.inspect(runner, located.gitDir, located.workTree, located.commonDir)
        when (request) {
            is GitStageRequest -> {
                GitWorkspaceMutations.checkGuards(located.record, observation, request.guards)
                val entries = GitWorkspaceMutations.select(located.record, observation, request.fileIds, request.stage, located.worktreeId)
                if (request.stage) {
                    val paths = entries.flatMap { listOfNotNull(it.path.exact, it.originalPath?.exact) }
                    if (GitTrackingPolicy.excluded(runner, paths).isNotEmpty()) {
                        GitWorkspaceMutations.refuse("EXCLUDED_PATH", "A selected file is excluded by the source-only tracking policy and cannot be staged.")
                    }
                }
            }
            is GitCommitRequest -> {
                GitWorkspaceMutations.validateMessage(request.message)
                if (policy.requireSignedCommits) GitWorkspaceMutations.refuse("SIGNING_UNAVAILABLE",
                    "Policy requires signed commits, but this server has no signing capability. Nothing was committed.")
                GitWorkspaceMutations.checkGuards(located.record, observation, request.guards)
                GitWorkspaceMutations.requireCommittableIndex(runner, located.gitDir, located.workTree, observation.head.objectId)
                GitWorkspaceMutations.requireStagedSet(located.record, observation, request.fileIds, located.worktreeId)
            }
            is GitRefRequest -> validateRef(runner, located, observation, request)
            else -> error("not a workspace request")
        }
        return observation
    }

    /**
     * A work tree is leased to active workflow attempts: the primary one to any active attempt of
     * the job, and a linked one to the attempt that owns it. Checkout or removal never replaces
     * files under a running worker.
     */
    private fun requireNoLease(located: Located) {
        val runs = activity.runs(located.record.jobId)
        val held = if (located.primary) runs.any { it.value } else located.ownerRunId?.let { runs[it] } == true
        if (held) GitRefOperations.refuse("ACTIVE_RUN", "A workflow attempt is running against this work tree. Wait for it to finish; nothing was changed.")
    }

    private fun relevant(observation: GitWorkspaceObservation) = observation.status.entries.filter { !it.ignored }

    /** Every work tree's symbolic HEAD, so a branch checked out anywhere is never deleted. */
    private fun checkedOutBranches(runner: GitCommandRunner, located: Located): Set<String> {
        val linked = linkedWorktrees(located.record.jobId, located.record).map { located.commonDir.resolve("worktrees").resolve(it.worktreeId) }
        return (listOf(located.commonDir) + linked).mapNotNull { gitDir ->
            if (gitDir != located.commonDir) GitConfigurationAudit.requireManagedLinkedCheckout(runner, located.commonDir, gitDir,
                located.commonDir.parent.resolve(LINKED_WORK_TREES).resolve(gitDir.fileName))
            val result = runner.run(GitInvocation("symbolic-ref", listOf("-q", "HEAD"), gitDir = gitDir, allowedExitCodes = setOf(0, 1)))
            result.text.trim().takeIf { result.exitCode == 0 && it.isNotEmpty() }
        }.toSet()
    }

    private fun branchFor(runner: GitCommandRunner, located: Located, refId: String?): Pair<String, String> {
        val id = refId ?: GitRefOperations.refuse("VALIDATION_FAILED", "A branch ref identity is required.")
        val refs = GitReads.allRefs(runner, located.commonDir, located.record.objectFormat)
        val ref = refs.singleOrNull { it.name.startsWith("refs/heads/") && GitWorkspaceVersions.refId(located.record.repositoryId, it.name) == id }
            ?: GitRefOperations.refuse("NOT_FOUND", "The branch is not registered in this repository.")
        return ref.name to ref.objectId
    }

    private fun validateRef(runner: GitCommandRunner, located: Located, observation: GitWorkspaceObservation, request: GitRefRequest) {
        val record = located.record
        val format = record.objectFormat
        GitWorkspaceMutations.checkGuards(record, observation, request.guards)
        when (request.action) {
            GitOperationAction.BRANCH_CREATE, GitOperationAction.TAG -> {
                val namespace = if (request.action == GitOperationAction.TAG) "tags" else "heads"
                val name = GitRefOperations.requireName(runner, request.name, namespace)
                GitRefOperations.requireCommit(runner, located.commonDir, format, request.objectId)
                if (GitRefOperations.refObject(runner, located.commonDir, format, "refs/$namespace/$name") != null) {
                    GitRefOperations.refuse(if (namespace == "tags") "TAG_EXISTS" else "BRANCH_EXISTS",
                        "That name already exists; nothing is ever overwritten. Choose another name.")
                }
            }
            GitOperationAction.SWITCH -> {
                requireNoLease(located)
                val entries = relevant(observation)
                if (entries.any { it.conflict != null }) GitRefOperations.refuse("CONFLICTED", "Resolve conflicted files before switching.")
                if (entries.any { it.staged != GitIndexChange.NONE || it.unstaged != GitIndexChange.NONE }) {
                    GitRefOperations.refuse("WORKTREE_DIRTY", "The work tree has uncommitted changes. Commit them, or unstage and keep them, before switching; switching never discards or stashes work.")
                }
                if (request.refId == null && request.objectId == null) {
                    GitRefOperations.refuse("VALIDATION_FAILED", "A switch names a branch (with its reviewed tip) or one commit.")
                }
                val target = request.refId?.let { refId ->
                    val (name, tip) = branchFor(runner, located, refId)
                    // The guards cover only the bounded ref observation; the reviewed tip covers the
                    // destination itself, so a branch that moved after review is never checked out.
                    if (request.objectId != null && request.objectId != tip) {
                        GitRefOperations.refuse("REF_CHANGED", "The branch moved since it was reviewed; nothing was checked out. Read it again first.")
                    }
                    if (request.objectId == null && observation.refsTruncated) GitRefOperations.refuse("VALIDATION_FAILED",
                        "This repository has more refs than one review covers, so a branch switch must name the branch's reviewed tip.")
                    // An imported name such as `--detach` would be read as a switch option; refuse it.
                    if (name.removePrefix("refs/heads/").startsWith("-")) {
                        GitRefOperations.refuse("VALIDATION_FAILED", "That branch name starts with '-' and cannot be switched to by the workbench.")
                    }
                    // The bare common layout hides the primary checkout from Git's own check; use ours.
                    if (name != observation.head.refName && name in checkedOutBranches(runner, located)) {
                        GitRefOperations.refuse("BRANCH_CURRENT", "That branch is checked out in another work tree. Use a new branch or switch that work tree first.")
                    }
                    tip
                } ?: GitRefOperations.requireCommit(runner, located.commonDir, format, request.objectId)
                GitRepositoryImport.requireCheckoutBounds(runner, located.commonDir, target, importLimits)
            }
            GitOperationAction.BRANCH_DELETE -> {
                val (name, tip) = branchFor(runner, located, request.refId)
                if (request.objectId != tip) GitRefOperations.refuse("REF_CHANGED", "The branch moved since it was reviewed; nothing was deleted.")
                if (name in checkedOutBranches(runner, located)) {
                    GitRefOperations.refuse("BRANCH_CURRENT", "The branch is checked out in a work tree. Switch that work tree first.")
                }
                GitRefOperations.requireBranchDeleteSafe(runner, located.commonDir, tip, name)
            }
            GitOperationAction.WORKTREE_ADD -> {
                if (!located.primary) GitRefOperations.refuse("VALIDATION_FAILED", "New work trees are created from the primary work tree.")
                if (linkedWorktrees(record.jobId, record).size >= GitRefOperations.MAX_LINKED_WORKTREES) {
                    GitRefOperations.refuse("QUOTA_EXCEEDED", "This repository already has the maximum of ${GitRefOperations.MAX_LINKED_WORKTREES} linked work trees.")
                }
                val start = GitRefOperations.requireCommit(runner, located.commonDir, format, request.objectId)
                request.name?.let { name ->
                    GitRefOperations.requireName(runner, name, "heads")
                    if (GitRefOperations.refObject(runner, located.commonDir, format, "refs/heads/$name") != null) {
                        GitRefOperations.refuse("BRANCH_EXISTS", "That branch already exists; nothing is ever overwritten.")
                    }
                }
                request.runId?.let { runId ->
                    if (runId !in activity.runs(record.jobId)) GitRefOperations.refuse("VALIDATION_FAILED", "The owning attempt is not a run of this job.")
                }
                GitRepositoryImport.requireCheckoutBounds(runner, located.commonDir, start, importLimits)
            }
            GitOperationAction.WORKTREE_REMOVE -> {
                if (located.primary) GitRefOperations.refuse("WORKTREE_PRIMARY", "The primary work tree cannot be removed.")
                requireNoLease(located)
                GitRefOperations.requireNoLocalFiles(runner, located.gitDir, located.workTree, observation)
                val head = observation.head
                if (head.state == GitHeadState.DETACHED) {
                    val unmerged = GitRefOperations.unmergedCount(runner, located.commonDir, checkNotNull(head.objectId), null)
                    if (unmerged > 0) GitRefOperations.refuse("WORKTREE_UNMERGED",
                        "$unmerged commit(s) exist only in this detached work tree. Create a branch or tag for them first.")
                }
            }
            else -> error("not a ref request")
        }
    }

    private fun executeWorkspace(queued: GitOperationRecord, located: Located) {
        val directory = root.resolve(queued.jobId).resolve("git")
        val staging = directory.resolve("staging").resolve(queued.operationId)
        var current = queued
        var worktreeAddAttempted = false
        var lease: AutoCloseable? = null
        var switchBranchLock: AutoCloseable? = null
        var publishedCommit: String? = null
        var publicationAttempted = false
        try {
            if (queued.action == GitOperationAction.SWITCH || queued.action == GitOperationAction.WORKTREE_REMOVE) {
                lease = workspaceLeases.tryGit(queued.jobId) ?: throw ManagedGitException("ACTIVE_RUN",
                    "A workflow is being admitted for this job. Wait for it to finish; nothing was changed.")
            }
            val runner = requireRunner()
            current = synchronized(lock) { advance(directory, current, GitOperationState.RUNNING, RUNNING_WORKSPACE_MESSAGE) }
            crash(GitOperationCrashPoint.AFTER_RUNNING)
            audit(runner, located)
            val switchRequest = (queued.request as? GitRefRequest)?.takeIf { it.action == GitOperationAction.SWITCH }
            switchRequest?.refId?.let { refId ->
                val branch = branchFor(runner, located, refId).first
                GitStorage.directories(directory, "staging", queued.operationId)
                GitStorage.forceDirectory(staging.parent)
                switchBranchLock = GitRefOperations.lockSwitchBranch(runner, located.commonDir, branch, staging)
            }
            // This active operation excludes other Git admissions for the job. Checkout ownership
            // excludes workflow admission through publication. Do not hold the Git monitor when
            // checking workflow activity: deletion/admission acquire the job monitor before Git.
            validate(runner, located, queued.request)
            crash(GitOperationCrashPoint.BEFORE_PUBLISH)
            var result: String? = null
            var message = completedMessage(queued.action)
            when (val request = queued.request) {
                is GitStageRequest -> {
                    GitStorage.deleteTree(staging)
                    GitStorage.directories(directory, "staging", queued.operationId)
                    GitStorage.forceDirectory(staging.parent)
                    GitStorage.forceDirectory(directory)
                    GitWorkspaceMutations.withWorkspaceLocks(runner, located.gitDir, staging, queued.operationId, located.record.objectFormat,
                        located.commonDir) {
                        // External Git writers obey index.lock, not our JVM lease. Validation,
                        // private mutation and atomic publication all live inside that lock.
                        val reviewed = synchronized(lock) { validate(runner, located, request) }
                        val entries = GitWorkspaceMutations.select(located.record, reviewed, request.fileIds, request.stage, located.worktreeId)
                        crash(GitOperationCrashPoint.AFTER_WORKSPACE_VALIDATION)
                        val index = staging.resolve("reviewed-index")
                        if (Files.exists(located.gitDir.resolve("index"), NOFOLLOW_LINKS)) {
                            Files.copy(located.gitDir.resolve("index"), index)
                        }
                        if (request.stage) {
                            // Ordinary status can hide skip-worktree entries as well as submodules.
                            // Check every private-index path before update-index can remove an
                            // unselected entry during a file/directory replacement.
                            GitWorkspaceMutations.requireNoStagedGitlinks(runner, located.gitDir, located.workTree,
                                request.guards.expectedHeadObjectId, index)
                            GitWorkspaceMutations.requireNoIndexPathConflicts(
                                runner, located.gitDir, located.workTree, index, entries,
                            )
                            GitWorkspaceMutations.stage(runner, located.gitDir, located.workTree, entries, reviewed, staging, index) {
                                crash(GitOperationCrashPoint.AFTER_WORKSPACE_CAPTURE)
                            }
                        } else {
                            // Ordinary status deliberately hides gitlinks. Reset uses pathspec
                            // semantics, so hidden staged gitlinks must block publication too.
                            GitWorkspaceMutations.requireNoStagedGitlinks(runner, located.gitDir, located.workTree,
                                request.guards.expectedHeadObjectId, index)
                            GitWorkspaceMutations.unstage(runner, located.gitDir, located.workTree, entries, request.guards.expectedHeadObjectId, index)
                        }
                        if (GitRepositoryInspector.head(runner, located.gitDir, reviewed.objectFormat) != reviewed.head) {
                            GitWorkspaceMutations.refuse("REF_CHANGED", "The reviewed HEAD changed. Nothing was staged; read the current state first.")
                        }
                        GitWorkspaceMutations.publishIndex(located.gitDir, index)
                    }
                }
                is GitCommitRequest -> {
                    GitStorage.deleteTree(staging)
                    GitStorage.directories(directory, "staging", queued.operationId)
                    // Retain the operation directory itself before publishing witnessed lock names.
                    GitStorage.forceDirectory(staging.parent)
                    GitStorage.forceDirectory(directory)
                    GitWorkspaceMutations.withCommitLocks(located.gitDir, staging, queued.operationId) {
                        val reviewed = synchronized(lock) { validate(runner, located, request) }
                        val messageFile = staging.resolve("message")
                        Files.writeString(messageFile, request.message)
                        val commit = GitWorkspaceMutations.createCommit(runner, located.gitDir, located.workTree, messageFile, policy, reviewed)
                        crash(GitOperationCrashPoint.AFTER_STAGING)
                        publicationAttempted = true
                        GitWorkspaceMutations.publishCommit(runner, located.gitDir, staging, reviewed.head, reviewed.objectFormat, commit, located.commonDir) {
                            publishedCommit = commit
                        }
                    }
                    result = checkNotNull(publishedCommit)
                    crash(GitOperationCrashPoint.AFTER_PUBLISH)
                    // Mapping is optional. Its IO must never turn a published commit into an
                    // apparently uncommitted failure, and HEAD may already name another commit.
                    val mapping = try {
                        val after = GitRepositoryInspector.inspect(runner, located.gitDir, located.workTree, located.commonDir)
                        recordMapping(runner, located, result, after.dirty)
                    } catch (_: Exception) { null }
                    if (mapping == null) {
                        message += " The reconstruction revision mapping could not be confirmed; treat this commit as not mapped until refreshed."
                    }
                }
                is GitRefRequest -> result = executeRef(runner, located, queued, request) { worktreeAddAttempted = true }
                else -> error("not a workspace request")
            }
            // Release before persisting a terminal record: a process death must not leave a lock
            // attached to an operation that restart reconciliation would otherwise skip.
            switchBranchLock?.close()
            switchBranchLock = null
            synchronized(lock) { current = finish(current, GitOperationState.COMPLETED, null, message, result); persist(directory, current) }
        } catch (_: SimulatedGitCrash) {
            synchronized(lock) { active -= queued.operationId }
            return
        } catch (failure: Throwable) {
            val (code, message) = when (failure) {
                is GitOperationRefusal -> failure.code to (failure.message ?: "")
                is GitRepositoryException -> failure.code to (failure.message ?: "")
                is ManagedGitException -> failure.code to (failure.message ?: "")
                is GitCommandException -> if (failure.kind == GitCommandException.Kind.INTERRUPTED) "INTERRUPTED" to INTERRUPTED_MESSAGE
                    else "REPOSITORY_UNAVAILABLE" to "Git did not complete within its bounds. Read the current status before trying again."
                else -> "STORAGE_FAILED" to "Repository storage could not be written. Read the current status before trying again."
            }
            switchBranchLock?.close()
            switchBranchLock = null
            synchronized(lock) {
                current = if (worktreeAddAttempted) {
                    // Git can create -b's branch before checkout fails inside the command, and storage
                    // can fail after checkout. Reconcile either partial intent just like restart recovery;
                    // never record terminal failure while leaving an unowned branch or checkout.
                    val recovered = reconcileRef(queued.jobId, current, queued.request as GitRefRequest)
                    if (recovered.state == GitOperationState.INTERRUPTED) finish(current, GitOperationState.FAILED, code,
                        "Work-tree creation failed. The unpublished checkout and its unchanged new branch were rolled back; nothing remains.")
                    else recovered
                } else if (publishedCommit != null || (publicationAttempted && failure !is GitOperationRefusal)) {
                    finish(current, GitOperationState.RECOVERY_REQUIRED, "COMMIT_OUTCOME_REQUIRES_REVIEW",
                        "Commit publication was attempted before an error. Inspect history before any new commit.", publishedCommit)
                } else finish(current, if (code == "INTERRUPTED") GitOperationState.INTERRUPTED else GitOperationState.FAILED, code, message.take(500))
                if (current.recoveryRequired && queued.action == GitOperationAction.WORKTREE_ADD) reconciled -= queued.jobId
                try { persist(directory, current) } catch (_: Exception) { /* reconciled after restart */ }
            }
        } finally {
            try {
                switchBranchLock?.close()
                try { GitStorage.deleteTree(staging) } catch (_: Exception) { /* removed by reconciliation */ }
            } finally {
                synchronized(lock) { active -= queued.operationId }
                lease?.close()
            }
        }
    }

    /** Apply one validated branch, tag or work-tree intent. Returns the resulting object, if any. */
    private fun executeRef(runner: GitCommandRunner, located: Located, operation: GitOperationRecord, request: GitRefRequest,
        worktreeAddStarting: () -> Unit): String? {
        val format = located.record.objectFormat
        return when (request.action) {
            GitOperationAction.BRANCH_CREATE, GitOperationAction.TAG -> {
                val namespace = if (request.action == GitOperationAction.TAG) "tags" else "heads"
                val objectId = checkNotNull(request.objectId)
                GitRefOperations.createRef(runner, located.commonDir, "refs/$namespace/${request.name}", objectId,
                    if (namespace == "tags") "TAG_EXISTS" else "BRANCH_EXISTS")
                crash(GitOperationCrashPoint.AFTER_PUBLISH)
                objectId
            }
            GitOperationAction.SWITCH -> {
                val destination = request.refId?.let { branchFor(runner, located, it) }
                if (destination != null) {
                    // Persist the exact pinned target even for guard-covered switches that omit objectId.
                    // Restart must not mistake a later external branch move for our checkout result.
                    val staging = root.resolve(operation.jobId).resolve("git/staging").resolve(operation.operationId)
                    GitStorage.replaceAtomically(staging.resolve("switch-target"), destination.second.toByteArray(Charsets.US_ASCII))
                }
                GitRefOperations.switch(runner, located.gitDir, located.workTree, destination?.first?.removePrefix("refs/heads/"), request.objectId)
                crash(GitOperationCrashPoint.AFTER_PUBLISH)
                GitRepositoryInspector.head(runner, located.gitDir, format).objectId
            }
            GitOperationAction.BRANCH_DELETE -> {
                val (name, tip) = branchFor(runner, located, request.refId)
                val expected = checkNotNull(request.objectId)
                if (tip != expected) GitRefOperations.refuse("REF_CHANGED", "The branch moved since it was reviewed; nothing was deleted.")
                // Repeat reachability and symbolic-ref checks at the destructive boundary; an external
                // Git writer can change aliases after request validation.
                GitRefOperations.requireBranchDeleteSafe(runner, located.commonDir, tip, name)
                GitRefOperations.deleteRef(runner, located.commonDir, name, expected)
                crash(GitOperationCrashPoint.AFTER_PUBLISH)
                null
            }
            GitOperationAction.WORKTREE_ADD -> {
                val directory = repositoryDirectory(operation.jobId, operation.repositoryId)
                val path = GitStorage.directories(directory, LINKED_WORK_TREES).resolve(operation.worktreeId)
                if (Files.exists(path, NOFOLLOW_LINKS)) GitRefOperations.refuse("STORAGE_FAILED", "The work-tree location is already occupied.")
                val objectId = checkNotNull(request.objectId)
                // From this point even a command exception may have published part of the intent.
                worktreeAddStarting()
                GitRefOperations.addWorktree(runner, located.commonDir, path, objectId, request.name)
                // The durable admission already binds operation, target identity and reviewed
                // intent. Only a successful Git add may publish its matching ownership receipt.
                // A crash before this receipt leaves any checkout/branch for operator review.
                val admin = located.commonDir.resolve("worktrees").resolve(operation.worktreeId)
                GitConfigurationAudit.requireManagedLinkedCheckout(runner, located.commonDir, admin, path)
                val head = GitRepositoryInspector.head(runner, admin, format)
                if (head.objectId != objectId || head.refName != request.name?.let { "refs/heads/$it" }) {
                    GitRefOperations.refuse("WORKTREE_OWNERSHIP_UNKNOWN", "The new checkout's reviewed identity could not be confirmed. Preserve it for review.")
                }
                writeWorktreeAddReceipt(admin, operation)
                crash(GitOperationCrashPoint.AFTER_STAGING)
                val records = GitStorage.directories(directory, WORKTREE_RECORDS)
                GitStorage.replaceAtomically(records.resolve("${operation.worktreeId}.json"), GitRefOperations.encodeWorktree(
                    GitWorktreeRecord(operation.worktreeId, operation.repositoryId, operation.jobId, operation.operationId, request.runId,
                        clock.instant())).toByteArray())
                crash(GitOperationCrashPoint.AFTER_PUBLISH)
                objectId
            }
            GitOperationAction.WORKTREE_REMOVE -> {
                // Repeat the full local-file and ownership gate at the destructive boundary.
                val current = GitRepositoryInspector.inspect(runner, located.gitDir, located.workTree, located.commonDir)
                GitRefOperations.requireNoLocalFiles(runner, located.gitDir, located.workTree, current)
                GitRefOperations.removeWorktree(runner, located.commonDir, located.workTree)
                crash(GitOperationCrashPoint.AFTER_STAGING)
                Files.deleteIfExists(repositoryDirectory(operation.jobId, operation.repositoryId).resolve(WORKTREE_RECORDS).resolve("${located.worktreeId}.json"))
                null
            }
            else -> error("not a ref request")
        }
    }

    /**
     * Record a commit-to-revision mapping only when the commit tree holds exactly the copied bytes of
     * the repository's candidate snapshot. Any other commit is a new candidate and stays unmapped.
     */
    private fun recordMapping(runner: GitCommandRunner, located: Located, commit: String, dirty: Boolean): GitMappingRecord? {
        val record = located.record
        val revisionId = record.candidateRevisionId ?: return null
        val runId = record.runId ?: return null
        val sourceSha256 = record.sourceSha256 ?: return null
        val snapshot = try { sources.resolve(record.jobId, runId, revisionId) } catch (_: Exception) { return null }
        if (snapshot.sourceSha256 != sourceSha256) return null
        val capture = GitWorkspaceMutations.captureSnapshot(snapshot.directory, record.objectFormat) ?: return null
        crash(GitOperationCrashPoint.AFTER_SNAPSHOT_CAPTURE)
        // Bind the entire file set to initialization, including undeclared copied source files.
        // Canonical commitments and Git blob IDs must describe the exact same captured bytes.
        if (GitSourceCopy.manifestDigest(capture.commitments.mapValues { it.value.sha256 }) != record.sourceManifestSha256 ||
            snapshot.commitments.any { (path, commitment) -> capture.commitments[path] != commitment }) return null
        // Policy-excluded files are copied but can never be committed, so they are not expected.
        val expected = capture.blobs - GitTrackingPolicy.excluded(runner, capture.blobs.keys)
        val actual = GitWorkspaceMutations.commitBlobs(runner, located.commonDir, record.objectFormat, commit) ?: return null
        if (expected != actual) return null
        val mapping = GitMappingRecord(record.repositoryId, commit, revisionId, sourceSha256, clock.instant(), dirty)
        val mappings = GitStorage.directories(located.commonDir.parent, "mappings")
        GitStorage.replaceAtomically(mappings.resolve("$commit.json"), GitWorkspaceMutations.encodeMapping(mapping).toByteArray())
        return mapping
    }

    /** The recorded mapping for one object with acceptance derived from canonical job evidence. */
    private fun mappingView(jobId: String, record: GitRepositoryRecord, objectId: String): GitMappingView? {
        if (record.objectFormat.objectIdOrNull(objectId) == null) return null
        val file = root.resolve(jobId).resolve("git/repositories").resolve(record.repositoryId).resolve("mappings").resolve("$objectId.json")
        if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) return null
        val mapping = GitWorkspaceMutations.decodeMapping(record.repositoryId, objectId,
            try { GitStorage.read(file, MAX_RECORD_BYTES) } catch (_: IOException) { return null }) ?: return null
        val (state, artifact) = try { acceptance.acceptance(jobId, mapping.revisionId, mapping.sourceSha256) } catch (_: Exception) { "unknown" to null }
        return GitMappingView(mapping, state, artifact.takeIf { state == "accepted" })
    }

    /** Mappings for listed commits; absent records stay null rather than being inferred. */
    fun mappings(jobId: String, repositoryId: String, objectIds: Collection<String>): Map<String, GitMappingView> {
        val record = repository(jobId, repositoryId)
        return objectIds.mapNotNull { objectId -> mappingView(jobId, record, objectId)?.let { objectId to it } }.toMap()
    }

    /**
     * After a restart a workspace operation is never repeated. Stage and unstage may have partly
     * updated the index, so they become `interrupted` and status must be re-read. A commit is
     * `interrupted` while HEAD is still the reviewed parent and no unproven Git locks remain;
     * otherwise it is `recovery-required`. A moved HEAD is included because the commit may or
     * may not be the requested one; external or legacy partial locks are never removed blindly.
     */
    private fun reconcileWorkspace(jobId: String, operation: GitOperationRecord): GitOperationRecord {
        (operation.request as? GitRefRequest)?.let { return reconcileRef(jobId, operation, it) }
        if (operation.action != GitOperationAction.COMMIT) {
            // Stage/unstage use the same witnessed Git locks as commits. Reclaim only inodes
            // proven to belong to this operation; never replay an interrupted index publication.
            val record = repositories(jobId).singleOrNull { it.repositoryId == operation.repositoryId }
            if (record != null) {
                val commonDir = root.resolve(jobId).resolve("git/repositories").resolve(record.repositoryId).resolve(GIT_DIR)
                val gitDir = if (operation.worktreeId == record.worktreeId) commonDir
                    else commonDir.resolve("worktrees").resolve(operation.worktreeId)
                if (gitDir != commonDir) try {
                    val checkout = commonDir.parent.resolve(LINKED_WORK_TREES).resolve(operation.worktreeId)
                    GitConfigurationAudit.requireManagedLinkedCheckout(requireRunner(), commonDir, gitDir, checkout)
                } catch (_: Exception) {
                    return finish(operation, GitOperationState.RECOVERY_REQUIRED, "WORKTREE_OWNERSHIP_UNKNOWN",
                        "The linked checkout could not be confirmed. Preserve it and inspect ownership before retrying.")
                }
                GitWorkspaceMutations.reclaimCommitLocks(gitDir,
                    root.resolve(jobId).resolve("git/staging").resolve(operation.operationId), operation.operationId, commonDir)
            }
            return finish(operation, GitOperationState.INTERRUPTED, "INTERRUPTED",
                "Interrupted by a server restart. Review the current index before a new request.")
        }
        val guards = (operation.request as? GitRetainedCommit)?.guards
        val head = try {
            val runner = requireRunner()
            // Reconciliation runs inside reconcile(); read the registration directly, never through locate().
            val record = repositories(jobId).single { it.repositoryId == operation.repositoryId }
            val commonDir = root.resolve(jobId).resolve("git/repositories").resolve(record.repositoryId).resolve(GIT_DIR)
            // Index and HEAD are private to a linked work tree; branch refs are shared.
            val gitDir = if (operation.worktreeId == record.worktreeId) commonDir else commonDir.resolve("worktrees").resolve(operation.worktreeId)
            if (gitDir != commonDir) GitConfigurationAudit.requireManagedLinkedCheckout(runner, commonDir, gitDir,
                commonDir.parent.resolve(LINKED_WORK_TREES).resolve(operation.worktreeId))
            val observed = GitRepositoryInspector.head(runner, gitDir, record.objectFormat)
            GitWorkspaceMutations.reclaimCommitLocks(gitDir, root.resolve(jobId).resolve("git/staging").resolve(operation.operationId), operation.operationId, commonDir)
            val locks = listOf(gitDir.resolve("index.lock"), gitDir.resolve("HEAD.lock")) +
                listOfNotNull(observed.refName?.let { commonDir.resolve("$it.lock") })
            if (locks.any { Files.exists(it, NOFOLLOW_LINKS) }) {
                return finish(operation, GitOperationState.RECOVERY_REQUIRED, "COMMIT_LOCKS_REQUIRE_REVIEW",
                    "Interrupted by a server restart with a Git lock whose ownership could not be confirmed. Inspect the repository and its writers before a new request.",
                    observed.objectId.takeIf { it != guards?.expectedHeadObjectId })
            }
            observed.objectId
        } catch (_: Exception) { return finish(operation, GitOperationState.RECOVERY_REQUIRED, "HEAD_UNKNOWN",
            "Interrupted by a server restart and HEAD could not be read. Inspect the repository before a new request.") }
        return if (head == guards?.expectedHeadObjectId) finish(operation, GitOperationState.INTERRUPTED, "INTERRUPTED",
            "Interrupted by a server restart before a commit was created. Review the staged files and commit again explicitly.")
        else finish(operation, GitOperationState.RECOVERY_REQUIRED, "HEAD_MOVED",
            "Interrupted by a server restart after HEAD moved. Inspect the latest history entry before any new commit.", head)
    }

    /** Fixed receipt bound to the exact durable admission, including the request's normalized guards and identity. */
    private fun worktreeAddReceipt(operation: GitOperationRecord): ByteArray =
        ("decomp-worktree-add-v1\n${operation.jobId}\n${operation.repositoryId}\n${operation.worktreeId}\n" +
            "${operation.operationId}\n${operation.request.digest}\n").toByteArray(Charsets.UTF_8)

    private fun writeWorktreeAddReceipt(admin: Path, operation: GitOperationRecord) {
        // Create exclusively, never overwrite an existing receipt. A partial write is not proof.
        FileChannel.open(admin.resolve(WORKTREE_ADD_RECEIPT), CREATE_NEW, WRITE, NOFOLLOW_LINKS).use { channel ->
            val bytes = ByteBuffer.wrap(worktreeAddReceipt(operation))
            while (bytes.hasRemaining()) channel.write(bytes)
            channel.force(true)
        }
        GitStorage.forceDirectory(admin)
        GitStorage.forceDirectory(admin.parent)
    }

    private fun hasWorktreeAddReceipt(admin: Path, operation: GitOperationRecord): Boolean = try {
        GitStorage.read(admin.resolve(WORKTREE_ADD_RECEIPT), MAX_RECORD_BYTES).contentEquals(worktreeAddReceipt(operation))
    } catch (_: IOException) { false }

    /**
     * Compare a branch, tag or work-tree intent with the actual refs after a restart. An effect that
     * is fully present completes the operation; an absent effect makes it `interrupted`; anything
     * in between is `recovery-required`. HEAD states are named explicitly, including a HEAD left on
     * a branch that no longer exists. Nothing is repeated and accepted snapshots are never touched.
     */
    private fun reconcileRef(jobId: String, operation: GitOperationRecord, request: GitRefRequest): GitOperationRecord {
        fun interrupted(message: String) = finish(operation, GitOperationState.INTERRUPTED, "INTERRUPTED", message)
        fun completed(message: String, objectId: String? = null) = finish(operation, GitOperationState.COMPLETED, null, message, objectId)
        fun recovery(code: String, message: String, objectId: String? = null) =
            finish(operation, GitOperationState.RECOVERY_REQUIRED, code, message, objectId)
        return try {
            val runner = requireRunner()
            val record = repositories(jobId).single { it.repositoryId == operation.repositoryId }
            val directory = repositoryDirectory(jobId, record.repositoryId)
            val commonDir = directory.resolve(GIT_DIR)
            val format = record.objectFormat
            when (request.action) {
                GitOperationAction.BRANCH_CREATE, GitOperationAction.TAG -> {
                    val namespace = if (request.action == GitOperationAction.TAG) "tags" else "heads"
                    when (GitRefOperations.refObject(runner, commonDir, format, "refs/$namespace/${request.name}")) {
                        null -> interrupted("Interrupted by a server restart before the name was created. Create it again explicitly.")
                        request.objectId -> completed("The name was created before the server restarted.", request.objectId)
                        else -> recovery("REF_CONFLICT", "A ref with that name now names a different object. Inspect it before any new request.")
                    }
                }
                GitOperationAction.BRANCH_DELETE -> {
                    val refs = GitReads.allRefs(runner, commonDir, format)
                    val present = refs.any { it.name.startsWith("refs/heads/") && GitWorkspaceVersions.refId(record.repositoryId, it.name) == request.refId }
                    if (present) interrupted("Interrupted by a server restart before the branch was deleted; it is unchanged.")
                    else completed("The branch was deleted before the server restarted.")
                }
                GitOperationAction.SWITCH -> {
                    val gitDir = if (operation.worktreeId == record.worktreeId) commonDir else commonDir.resolve("worktrees").resolve(operation.worktreeId)
                    if (gitDir != commonDir) GitConfigurationAudit.requireManagedLinkedCheckout(runner, commonDir, gitDir,
                        commonDir.parent.resolve(LINKED_WORK_TREES).resolve(operation.worktreeId))
                    val staging = root.resolve(jobId).resolve("git/staging").resolve(operation.operationId)
                    GitWorkspaceMutations.reclaimCommitLocks(gitDir, staging, operation.operationId, commonDir)
                    val head = GitRepositoryInspector.head(runner, gitDir, format)
                    val target = request.refId?.let { refId ->
                        GitReads.allRefs(runner, commonDir, format).singleOrNull { GitWorkspaceVersions.refId(record.repositoryId, it.name) == refId }?.name
                    }
                    if (target != null && Files.exists(commonDir.resolve("$target.lock"), NOFOLLOW_LINKS)) {
                        return recovery("SWITCH_LOCK_REQUIRES_REVIEW", "The destination branch has a Git lock whose ownership could not be confirmed. Inspect its writers before switching again.")
                    }
                    val targetFile = staging.resolve("switch-target")
                    val expectedTarget = request.objectId ?: if (Files.isRegularFile(targetFile, NOFOLLOW_LINKS))
                        format.objectIdOrNull(GitStorage.read(targetFile, 128).toString(Charsets.US_ASCII)) else null
                    when {
                        head.state == GitHeadState.UNBORN && head.refName != null && target == null && request.refId != null ->
                            recovery("REF_DELETED", "HEAD names a branch that no longer exists (unborn). Choose a branch or commit before new work.")
                        target != null && head.refName == target && (expectedTarget == null || head.objectId != expectedTarget) ->
                            recovery("REF_CHANGED", "The destination's reviewed object cannot be confirmed after restart. Inspect the checkout before any new request.", head.objectId)
                        target != null && head.refName == target -> completed("The switch finished before the server restarted.", expectedTarget)
                        request.refId == null && request.objectId != null && head.state == GitHeadState.DETACHED && head.objectId == request.objectId ->
                            completed("The switch finished before the server restarted.", head.objectId)
                        head.objectId == request.guards.expectedHeadObjectId && (request.guards.expectedRefId == null ||
                            head.refName?.let { GitWorkspaceVersions.refId(record.repositoryId, it) } == request.guards.expectedRefId) ->
                            interrupted("Interrupted by a server restart before HEAD moved. Read the status before switching again.")
                        else -> recovery("HEAD_MOVED", "Interrupted by a server restart during checkout; HEAD is ${head.state.wireName}. " +
                            "Read the status and inspect the work tree before any new request.", head.objectId)
                    }
                }
                GitOperationAction.WORKTREE_ADD -> {
                    val recordFile = directory.resolve(WORKTREE_RECORDS).resolve("${operation.worktreeId}.json")
                    val path = directory.resolve(LINKED_WORK_TREES).resolve(operation.worktreeId)
                    val worktreeAdmin = commonDir.resolve("worktrees").resolve(operation.worktreeId)
                    val recordsDir = recordFile.parent
                    // A non-directory regular file may obstruct initial registration, but cannot
                    // contain one. A linked or otherwise unreadable parent is not evidence of absence.
                    if (!Files.notExists(recordsDir, NOFOLLOW_LINKS) && !Files.isRegularFile(recordsDir, NOFOLLOW_LINKS)) {
                        GitManagedLayout.requireUnlinkedDirectory(recordsDir)
                    }
                    val registrationAbsent = Files.isRegularFile(recordsDir, NOFOLLOW_LINKS) || Files.notExists(recordFile, NOFOLLOW_LINKS)
                    val bothAbsent = Files.notExists(path, NOFOLLOW_LINKS) && Files.notExists(worktreeAdmin, NOFOLLOW_LINKS)
                    val owned = if (bothAbsent) false else try {
                        GitConfigurationAudit.requireManagedLinkedCheckout(runner, commonDir, worktreeAdmin, path)
                        true
                    } catch (_: Exception) { false }
                    if (!bothAbsent && !owned) return recovery("WORKTREE_OWNERSHIP_UNKNOWN",
                        "The checkout and Git administrative entry could not be proven to belong together. Preserve them and inspect ownership.")
                    if (!registrationAbsent) {
                        val registered = try {
                            GitRefOperations.decodeWorktree(record.repositoryId, operation.worktreeId, GitStorage.read(recordFile, MAX_RECORD_BYTES))
                        } catch (_: Exception) { null }
                        if (!owned || registered == null || registered.jobId != jobId || registered.operationId != operation.operationId ||
                            registered.ownerRunId != request.runId) return recovery("WORKTREE_OWNERSHIP_UNKNOWN",
                            "The work-tree registration could not be confirmed. Preserve the checkout and inspect ownership.")
                        completed("The work tree was created before the server restarted.", request.objectId)
                    } else {
                        // Matching pointers identify a checkout, not its creator. No rollback
                        // is authorized without the post-success receipt for THIS admission.
                        if (owned && !hasWorktreeAddReceipt(worktreeAdmin, operation)) {
                            return recovery("WORKTREE_OWNERSHIP_UNKNOWN",
                                "No operation-owned creation receipt identifies this checkout. Preserve it and any branch for review.")
                        }
                        val branch = request.name?.let { "refs/heads/$it" }
                        val tip = branch?.let { GitRefOperations.refObject(runner, commonDir, format, it) }
                        when {
                            branch != null && tip != null && tip != request.objectId ->
                                recovery("REF_CONFLICT", "The work tree's new branch now names a different commit. Inspect it before any new request.")
                            branch != null && tip == request.objectId && !owned ->
                                recovery("WORKTREE_BRANCH_OWNERSHIP_UNKNOWN",
                                    "The requested branch exists at the start commit, but this operation cannot prove that it created the branch. Preserve it and inspect ownership before any new request.")
                            else -> {
                                if (owned) {
                                    val observation = GitRepositoryInspector.inspect(runner, worktreeAdmin, path, commonDir)
                                    val expectedRef = branch
                                    if (observation.head.objectId != request.objectId || observation.head.refName != expectedRef ||
                                        GitRefOperations.hasLocalFiles(runner, worktreeAdmin, path, observation)) {
                                        return recovery("WORKTREE_RECOVERY_REQUIRED",
                                            "The unpublished work tree may hold local work or a changed HEAD. Preserve it and inspect before retrying.")
                                    }
                                    // Never force removal, and never substitute a recursive deletion
                                    // if Git refuses. Keep the branch until the checkout is gone.
                                    try {
                                        GitRefOperations.removeWorktree(runner, commonDir, path)
                                    } catch (_: Exception) {
                                        return recovery("WORKTREE_RECOVERY_REQUIRED",
                                            "Git could not remove the unpublished work tree. Preserve it and inspect before retrying.")
                                    }
                                    if (!Files.notExists(path, NOFOLLOW_LINKS) || !Files.notExists(worktreeAdmin, NOFOLLOW_LINKS)) {
                                        return recovery("WORKTREE_RECOVERY_REQUIRED",
                                            "Git did not confirm complete work-tree removal. Preserve remaining storage and inspect before retrying.")
                                    }
                                }
                                if (branch != null && tip != null) GitRefOperations.deleteRef(runner, commonDir, branch, tip)
                                interrupted("Interrupted by a server restart before the work tree was registered; nothing remains.")
                            }
                        }
                    }
                }
                GitOperationAction.WORKTREE_REMOVE -> {
                    val path = directory.resolve(LINKED_WORK_TREES).resolve(operation.worktreeId)
                    val admin = commonDir.resolve("worktrees").resolve(operation.worktreeId)
                    if (Files.notExists(path, NOFOLLOW_LINKS) && Files.notExists(admin, NOFOLLOW_LINKS)) {
                        val records = directory.resolve(WORKTREE_RECORDS)
                        GitManagedLayout.requireUnlinkedDirectory(records)
                        Files.deleteIfExists(records.resolve("${operation.worktreeId}.json"))
                        completed("The work tree was removed before the server restarted.")
                    } else {
                        try { GitConfigurationAudit.requireManagedLinkedCheckout(runner, commonDir, admin, path) }
                        catch (_: Exception) { return recovery("WORKTREE_OWNERSHIP_UNKNOWN", "Work-tree removal cannot be confirmed. Preserve remaining storage and inspect ownership.") }
                        interrupted("Interrupted by a server restart before the work tree was removed; it is unchanged.")
                    }
                }
                else -> interrupted("Interrupted by a server restart.")
            }
        } catch (_: Exception) {
            recovery("STATE_UNKNOWN", "Interrupted by a server restart and the repository state could not be read. Inspect it before a new request.")
        }
    }

    private fun encodeGuards(guards: GitGuards) = buildJsonObject {
        put("repositoryVersion", guards.repositoryVersion); put("worktreeVersion", guards.worktreeVersion)
        put("expectedHeadObjectId", guards.expectedHeadObjectId?.let(::JsonPrimitive) ?: JsonNull)
        put("expectedRefId", guards.expectedRefId?.let(::JsonPrimitive) ?: JsonNull)
        put("expectedRefObjectId", guards.expectedRefObjectId?.let(::JsonPrimitive) ?: JsonNull)
    }

    private fun decodeGuards(value: JsonObject) = GitGuards(value.text("repositoryVersion"), value.text("worktreeVersion"),
        value.nullableText("expectedHeadObjectId"), value.nullableText("expectedRefId"), value.nullableText("expectedRefObjectId"))

    private fun fileIds(request: JsonObject): List<String> = (request.getValue("fileIds") as kotlinx.serialization.json.JsonArray)
        .map { (it as JsonPrimitive).also { primitive -> require(primitive.isString) }.content }

    // ---- Recovery -------------------------------------------------------------------------

    /**
     * Reconcile records left by an earlier process under startup or mutation authority. A
     * published repository whose operation record still says queued/running completed before the
     * restart. Anything else stopped before publication: its private staging tree is removed and
     * the operation becomes `interrupted`, never retried. A staging tree that cannot be removed
     * makes the operation `recovery-required` and is left untouched for inspection.
     */
    private fun reconcile(jobId: String) {
        if (jobId in reconciled) return
        val directory = root.resolve(jobId).resolve("git")
        if (Files.isDirectory(directory, NOFOLLOW_LINKS)) {
            val registered = repositories(jobId)
            val published = registered.associateBy { it.operationId }
            // Recovery is the sole authority for the explicit legacy-attributes upgrade.
            // Audit every registered repository before changing any operation or staging
            // evidence. In particular, workspace recovery may invoke Git and reclaim locks.
            if (registered.isNotEmpty()) {
                val prepared = runner ?: requireRunner()
                for (repository in registered) {
                    val commonDir = directory.resolve("repositories").resolve(repository.repositoryId).resolve(GIT_DIR)
                    GitConfigurationAudit.migrateLegacyAttributes(prepared, commonDir)
                    val admins = commonDir.resolve("worktrees")
                    if (Files.exists(admins, NOFOLLOW_LINKS)) {
                        require(Files.isDirectory(admins, NOFOLLOW_LINKS))
                        Files.newDirectoryStream(admins).use { entries ->
                            val linked = entries.take(GitRefOperations.MAX_LINKED_WORKTREES + 1)
                            require(linked.size <= GitRefOperations.MAX_LINKED_WORKTREES)
                            linked.forEach { GitConfigurationAudit.requireManagedWorktree(prepared, commonDir, it) }
                        }
                    }
                }
            }
            recoverWorkspaceAdmission(jobId, directory.resolve("operations"))
            for (operation in operations(jobId)) {
                val pendingWorktreeRecovery = operation.action == GitOperationAction.WORKTREE_ADD && operation.recoveryRequired
                if ((operation.state.terminal && !pendingWorktreeRecovery) || operation.operationId in active) continue
                val staging = directory.resolve("staging").resolve(operation.operationId)
                if (operation.action.workspace) {
                    persist(directory, reconcileWorkspace(jobId, operation))
                    try { GitStorage.deleteTree(staging) } catch (_: Exception) { /* retained for inspection */ }
                    continue
                }
                val recovered = published[operation.operationId]?.let { repository ->
                    finish(operation, GitOperationState.COMPLETED, null,
                        "Publication finished before the server restarted; the repository is available.", repository.initialHeadObjectId)
                } ?: try {
                    GitStorage.deleteTree(staging)
                    finish(operation, GitOperationState.INTERRUPTED, "INTERRUPTED", RESTART_MESSAGE)
                } catch (_: Exception) {
                    finish(operation, GitOperationState.RECOVERY_REQUIRED, "STAGING_RETAINED", STAGING_RETAINED_MESSAGE)
                }
                persist(directory, recovered)
            }
            // Staging trees without a live operation belong to no visible state; remove them.
            val stagingRoot = directory.resolve("staging")
            if (Files.isDirectory(stagingRoot, NOFOLLOW_LINKS)) {
                val live = operations(jobId).filter { it.state == GitOperationState.RECOVERY_REQUIRED || it.operationId in active }
                    .map { it.operationId }.toSet()
                Files.newDirectoryStream(stagingRoot).use { entries ->
                    entries.take(MAX_OPERATIONS * 2).filter { it.fileName.toString() !in live }.forEach { stale ->
                        try { GitStorage.deleteTree(stale) } catch (_: Exception) { /* retained for inspection */ }
                    }
                }
            }
        }
        if (operations(jobId).none { it.action == GitOperationAction.WORKTREE_ADD && it.recoveryRequired }) reconciled += jobId
    }

    // ---- Records --------------------------------------------------------------------------

    /** Called under [lock]. Checking read readiness neither creates storage nor retries recovery. */
    private fun requireReadable(jobId: String) {
        val current = availability
        if (current is GitAvailability.Unavailable) throw ManagedGitException("CAPABILITY_UNAVAILABLE", current.message)
        if (!jobId.matches(JOB_ID) || !Files.isDirectory(root.resolve(jobId), NOFOLLOW_LINKS)) {
            throw ManagedGitException("NOT_FOUND", "The requested job is unavailable.")
        }
        if (jobId !in reconciled && Files.exists(root.resolve(jobId).resolve("git"), NOFOLLOW_LINKS)) {
            throw ManagedGitException("STORAGE_UNAVAILABLE",
                "Repository startup recovery has not completed. Preserve storage and inspect the server before retrying recovery.")
        }
    }

    private fun requireRunner(): GitCommandRunner = when (val current = availability) {
        is GitAvailability.Unavailable -> throw ManagedGitException("CAPABILITY_UNAVAILABLE", current.message)
        is GitAvailability.Available -> synchronized(lock) {
            runner ?: try {
                runnerFactory(current, GitEnvironment.prepare(root.resolve(".git-runtime"))).also(GitTrackingPolicy::prepare)
            } catch (_: Exception) {
                throw ManagedGitException("CAPABILITY_UNAVAILABLE", "The server-owned Git runtime directory is unavailable.")
            }.also { runner = it }
        }
    }

    private fun jobGitDirectory(jobId: String): Path {
        if (!jobId.matches(JOB_ID) || !Files.isDirectory(root.resolve(jobId), NOFOLLOW_LINKS)) {
            throw ManagedGitException("NOT_FOUND", "The requested job is unavailable.")
        }
        return try { GitStorage.directories(root.resolve(jobId), "git") } catch (_: IOException) {
            throw ManagedGitException("STORAGE_FAILED", "Repository storage is unavailable.")
        }
    }

    private fun identity(kind: String): String = "${kind}_" + ByteArray(16).also(random::nextBytes).hex()

    private fun advance(directory: Path, operation: GitOperationRecord, state: GitOperationState, message: String) =
        operation.copy(state = state, revision = operation.revision + 1, message = message).also { persist(directory, it) }

    private fun finish(operation: GitOperationRecord, state: GitOperationState, code: String?, message: String,
        resultObjectId: String? = null) = operation.copy(state = state, revision = operation.revision + 1,
        endedAt = clock.instant(), failureCode = code, message = message, resultObjectId = resultObjectId)

    private fun persist(directory: Path, operation: GitOperationRecord) {
        val operations = GitStorage.directories(directory, "operations")
        GitStorage.replaceAtomically(operations.resolve("${operation.operationId}.json"), encode(operation).toByteArray())
    }

    /**
     * Routine work-tree operations must not use up the job's record quota. When the next
     * admission would reach it, the oldest terminal work-tree records are retired so that the
     * newest `MAX_OPERATIONS - 1` stay replayable by their keys. Initialization and import
     * records are never retired. A retired key that is sent again is admitted as a new request,
     * and its reviewed guards then refuse it unless the state it was reviewed against still
     * holds.
     */
    private fun retirementCandidates(operations: List<GitOperationRecord>): List<GitOperationRecord> {
        val excess = operations.size - (MAX_OPERATIONS - 1)
        if (excess <= 0) return emptyList()
        // A recovery-required record awaits an operator and keeps its staging tree; it is never retired.
        return operations.filter { it.action.workspace && it.state.terminal && it.state != GitOperationState.RECOVERY_REQUIRED }
            .sortedBy { it.createdAt }.take(excess)
    }

    /**
     * Write a bounded durable undo journal before retiring any record. The original strict
     * record quota stays intact: old names disappear before the new name is published. Until
     * the journal is removed durably, no operation is exposed or dispatched.
     */
    private fun persistWorkspaceAdmission(directory: Path, operation: GitOperationRecord, retirements: List<GitOperationRecord>) {
        if (retirements.isEmpty()) {
            persist(directory, operation)
            return
        }
        require(retirements.size <= MAX_ADMISSION_RETIREMENTS)
        val operations = GitStorage.directories(directory, "operations")
        val journal = operations.resolve(ADMISSION_JOURNAL)
        val staging = operations.resolve(ADMISSION_STAGING)
        val replacement = encode(operation).toByteArray()
        require(replacement.size <= MAX_RECORD_BYTES)
        fun entry(id: String, bytes: ByteArray) = buildJsonObject {
            put("operationId", id)
            put("record", Base64.getEncoder().encodeToString(bytes))
        }
        val retained = retirements.map { record ->
            entry(record.operationId, GitStorage.read(operations.resolve("${record.operationId}.json"), MAX_RECORD_BYTES))
        }
        val journalBytes = buildJsonObject {
            put("schemaVersion", 1)
            put("replacement", entry(operation.operationId, replacement))
            put("retired", JsonArray(retained))
        }.toString().toByteArray()
        require(journalBytes.size <= MAX_ADMISSION_JOURNAL_BYTES)
        // Disallow reads/admission if either the write or rollback fails. Explicit audited
        // recovery must finish the transaction before the job becomes readable again.
        reconciled.remove(operation.jobId)
        check(Files.notExists(journal, NOFOLLOW_LINKS) && Files.notExists(staging, NOFOLLOW_LINKS))
        try {
            GitStorage.replaceAtomicallyFromStaging(journal, staging, journalBytes) {
                crash(GitOperationCrashPoint.BEFORE_WORKSPACE_ADMISSION_JOURNAL_RENAME)
            }
            for (record in retirements) Files.delete(operations.resolve("${record.operationId}.json"))
            GitStorage.forceDirectory(operations)
            crash(GitOperationCrashPoint.AFTER_WORKSPACE_RETIREMENT)
            GitStorage.replaceAtomicallyFromStaging(operations.resolve("${operation.operationId}.json"), staging, replacement)
            crash(GitOperationCrashPoint.AFTER_WORKSPACE_ADMISSION_REPLACEMENT)
            Files.delete(journal)
            GitStorage.forceDirectory(operations)
            reconciled += operation.jobId
        } catch (failure: Exception) {
            try {
                recoverWorkspaceAdmission(operation.jobId, operations)
                // If the marker was already removed, keep the job unreconciled: the replacement
                // may have been published durably but has not been dispatched.
                if (Files.notExists(operations.resolve("${operation.operationId}.json"), NOFOLLOW_LINKS)) {
                    reconciled += operation.jobId
                }
            } catch (rollback: Exception) { failure.addSuppressed(rollback) }
            throw failure
        }
    }

    /** Undo an unacknowledged admission, including a crash after replacement but before commit. */
    private fun recoverWorkspaceAdmission(jobId: String, operations: Path) {
        val journal = operations.resolve(ADMISSION_JOURNAL)
        val staging = operations.resolve(ADMISSION_STAGING)
        if (Files.notExists(operations, NOFOLLOW_LINKS)) return
        try {
            require(Files.isDirectory(operations, NOFOLLOW_LINKS))
            // The admission lock serializes this single reserved name. A pre-rename file
            // is never authoritative, even when the durable journal has not yet appeared.
            if (!Files.notExists(staging, NOFOLLOW_LINKS)) {
                require(Files.isRegularFile(staging, NOFOLLOW_LINKS))
                Files.delete(staging)
                GitStorage.forceDirectory(operations)
            }
            if (Files.notExists(journal, NOFOLLOW_LINKS)) return
            val value = Json.parseToJsonElement(GitStorage.read(journal, MAX_ADMISSION_JOURNAL_BYTES).toString(Charsets.UTF_8)).jsonObject
            require(value.keys == setOf("schemaVersion", "replacement", "retired") && value.int("schemaVersion") == 1)
            fun entry(value: JsonElement): Pair<GitOperationRecord, ByteArray> {
                val item = value.jsonObject
                require(item.keys == setOf("operationId", "record"))
                val id = item.text("operationId")
                require(id.matches(OPERATION_ID))
                val bytes = Base64.getDecoder().decode(item.text("record"))
                require(bytes.size in 1..MAX_RECORD_BYTES)
                return decodeOperation(jobId, id, bytes) to bytes
            }
            val (replacement, replacementBytes) = entry(value.getValue("replacement"))
            val retiredArray = value.getValue("retired") as JsonArray
            require(retiredArray.size in 1..MAX_ADMISSION_RETIREMENTS)
            val retired = retiredArray.map(::entry)
            require(replacement.action.workspace && replacement.state == GitOperationState.QUEUED && replacement.revision == 1)
            require(retired.all { (record, _) ->
                record.action.workspace && record.state.terminal && record.state != GitOperationState.RECOVERY_REQUIRED
            })
            val entries = retired + (replacement to replacementBytes)
            require(entries.map { it.first.operationId }.toSet().size == entries.size)
            fun file(record: GitOperationRecord) = operations.resolve("${record.operationId}.json")
            // Check every surviving name before modifying anything. A conflicting record or
            // corrupt journal refuses recovery rather than replacing unrelated evidence.
            for ((record, bytes) in entries) {
                val path = file(record)
                if (!Files.notExists(path, NOFOLLOW_LINKS)) {
                    require(GitStorage.read(path, MAX_RECORD_BYTES).contentEquals(bytes))
                }
            }
            val replacementPresent = Files.exists(file(replacement), NOFOLLOW_LINKS)
            val missing = retired.count { (record, _) -> Files.notExists(file(record), NOFOLLOW_LINKS) }
            val count = Files.newDirectoryStream(operations).use { files ->
                files.filter { OPERATION_ID.matches(it.fileName.toString().removeSuffix(".json")) && it.fileName.toString().endsWith(".json") }
                    .take(MAX_OPERATIONS + 1).count()
            }
            // Even rollback remains within the same strict admitted operation-record quota.
            require(count <= MAX_OPERATIONS && count - (if (replacementPresent) 1 else 0) + missing <= MAX_OPERATIONS)
            Files.deleteIfExists(file(replacement))
            GitStorage.forceDirectory(operations)
            for ((record, bytes) in retired) {
                if (Files.notExists(file(record), NOFOLLOW_LINKS)) {
                    GitStorage.replaceAtomicallyFromStaging(file(record), staging, bytes)
                }
            }
            Files.delete(journal)
            GitStorage.forceDirectory(operations)
        } catch (_: Exception) {
            throw ManagedGitException("STORAGE_FAILED", "A repository admission journal could not be recovered. Preserve storage and inspect it.")
        }
    }

    private fun operations(jobId: String): List<GitOperationRecord> {
        val directory = root.resolve(jobId).resolve("git").resolve("operations")
        if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) return emptyList()
        return Files.newDirectoryStream(directory).use { entries ->
            entries.filter { it.fileName.toString().matches(Regex("operation_[0-9a-f]{32}\\.json")) }.take(MAX_OPERATIONS + 1).map { file ->
                decodeOperation(jobId, file.fileName.toString().removeSuffix(".json"), file)
            }
        }
    }

    private fun repositories(jobId: String): List<GitRepositoryRecord> {
        val directory = root.resolve(jobId).resolve("git").resolve("repositories")
        if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) return emptyList()
        return Files.newDirectoryStream(directory).use { entries ->
            // A directory is a repository only with its registration: publication renames a complete
            // staging tree that already contains it, so anything else was never published by us.
            entries.filter { it.fileName.toString().matches(Regex("repository_[0-9a-f]{32}")) &&
                Files.exists(it.resolve(RECORD), NOFOLLOW_LINKS) }.take(2).map { published ->
                decodeRepository(jobId, published.fileName.toString(), published.resolve(RECORD))
            }
        }
    }

    private fun encode(operation: GitOperationRecord): String = buildJsonObject {
        put("schemaVersion", 1)
        put("operationId", operation.operationId); put("jobId", operation.jobId)
        put("repositoryId", operation.repositoryId); put("worktreeId", operation.worktreeId)
        put("action", operation.action.wireName); put("state", operation.state.wireName); put("revision", operation.revision)
        put("createdAt", operation.createdAt.toString()); put("endedAt", operation.endedAt?.toString()?.let(::JsonPrimitive) ?: JsonNull)
        put("resultObjectId", operation.resultObjectId?.let(::JsonPrimitive) ?: JsonNull)
        put("failureCode", operation.failureCode?.let(::JsonPrimitive) ?: JsonNull)
        put("message", operation.message); put("requestKeySha256", operation.requestKeySha256)
        put("request", when (val request = operation.request) {
            is GitRepositoryRequest.Init -> buildJsonObject {
                put("runId", request.runId); put("revisionId", request.revisionId)
                put("initialBranch", request.initialBranch?.let(::JsonPrimitive) ?: JsonNull)
            }
            is GitRepositoryRequest.Attach -> buildJsonObject { put("sourceName", request.sourceName) }
            is GitStageRequest -> buildJsonObject {
                put("worktreeId", request.worktreeId); put("guards", encodeGuards(request.guards))
                put("fileIds", kotlinx.serialization.json.JsonArray(request.fileIds.map(::JsonPrimitive)))
            }
            is GitCommitRequest -> buildJsonObject {
                put("worktreeId", request.worktreeId); put("guards", encodeGuards(request.guards))
                put("fileIds", kotlinx.serialization.json.JsonArray(request.fileIds.map(::JsonPrimitive)))
                put("messageSha256", GitStorage.sha256(request.message))
            }
            is GitRefRequest -> buildJsonObject {
                put("worktreeId", request.worktreeId); put("guards", encodeGuards(request.guards))
                put("name", request.name?.let(::JsonPrimitive) ?: JsonNull); put("refId", request.refId?.let(::JsonPrimitive) ?: JsonNull)
                put("objectId", request.objectId?.let(::JsonPrimitive) ?: JsonNull); put("runId", request.runId?.let(::JsonPrimitive) ?: JsonNull)
            }
            is GitRetainedCommit -> buildJsonObject {
                put("worktreeId", request.worktreeId); put("guards", encodeGuards(request.guards))
                put("fileIds", kotlinx.serialization.json.JsonArray(request.fileIds.map(::JsonPrimitive)))
                put("messageSha256", request.messageSha256)
            }
        })
    }.toString()

    private fun encode(repository: GitRepositoryRecord): String = buildJsonObject {
        put("schemaVersion", 1)
        put("repositoryId", repository.repositoryId); put("worktreeId", repository.worktreeId); put("jobId", repository.jobId)
        put("operationId", repository.operationId); put("origin", repository.origin)
        put("objectFormat", repository.objectFormat.wireName); put("trackingPolicy", repository.trackingPolicy)
        put("createdAt", repository.createdAt.toString())
        fun nullable(name: String, value: String?) = put(name, value?.let(::JsonPrimitive) ?: JsonNull)
        nullable("runId", repository.runId); nullable("candidateRevisionId", repository.candidateRevisionId)
        nullable("sourceSha256", repository.sourceSha256); nullable("sourceManifestSha256", repository.sourceManifestSha256)
        nullable("initialHeadObjectId", repository.initialHeadObjectId)
    }.toString()

    private fun decodeOperation(jobId: String, operationId: String, file: Path): GitOperationRecord = try {
        decodeOperation(jobId, operationId, GitStorage.read(file, MAX_RECORD_BYTES))
    } catch (_: Exception) {
        throw ManagedGitException("STORAGE_FAILED", "A repository operation record is unreadable. Preserve storage and inspect it.")
    }

    private fun decodeOperation(jobId: String, operationId: String, bytes: ByteArray): GitOperationRecord = try {
        val value = Json.parseToJsonElement(bytes.toString(Charsets.UTF_8)).jsonObject
        require(value.int("schemaVersion") == 1 && value.text("operationId") == operationId && value.text("jobId") == jobId)
        val action = GitOperationAction.entries.single { it.wireName == value.text("action") }
        val request = value.getValue("request").jsonObject.let { request ->
            when (action) {
                GitOperationAction.INIT -> GitRepositoryRequest.Init(request.text("runId"), request.text("revisionId"), request.nullableText("initialBranch"))
                GitOperationAction.ATTACH -> GitRepositoryRequest.Attach(request.text("sourceName"))
                GitOperationAction.STAGE, GitOperationAction.UNSTAGE -> GitStageRequest(request.text("worktreeId"),
                    decodeGuards(request.getValue("guards").jsonObject), fileIds(request), action == GitOperationAction.STAGE)
                // The message itself is kept only for execution; a retained record proves its digest.
                GitOperationAction.BRANCH_CREATE, GitOperationAction.SWITCH, GitOperationAction.BRANCH_DELETE, GitOperationAction.TAG,
                GitOperationAction.WORKTREE_ADD, GitOperationAction.WORKTREE_REMOVE -> GitRefRequest(action, request.text("worktreeId"),
                    decodeGuards(request.getValue("guards").jsonObject), request.nullableText("name"), request.nullableText("refId"),
                    request.nullableText("objectId"), request.nullableText("runId"))
                GitOperationAction.COMMIT -> GitRetainedCommit(request.text("worktreeId"), decodeGuards(request.getValue("guards").jsonObject),
                    fileIds(request), request.text("messageSha256"))
            }
        }
        GitOperationRecord(operationId, jobId, value.text("repositoryId").also { require(it.matches(ID)) },
            value.text("worktreeId").also { require(it.matches(ID)) }, action,
            GitOperationState.entries.single { it.wireName == value.text("state") }, value.int("revision").also { require(it in 1..1_000_000) },
            Instant.parse(value.text("createdAt")), value.nullableText("endedAt")?.let(Instant::parse),
            value.nullableText("resultObjectId")?.also { require(it.matches(Regex("[0-9a-f]{40}|[0-9a-f]{64}"))) },
            value.nullableText("failureCode"), value.text("message").also { require(it.length <= 500) },
            value.text("requestKeySha256").also { require(it.matches(Regex("[0-9a-f]{64}"))) }, request)
    } catch (_: Exception) {
        throw ManagedGitException("STORAGE_FAILED", "A repository operation record is unreadable. Preserve storage and inspect it.")
    }

    private fun decodeRepository(jobId: String, repositoryId: String, file: Path): GitRepositoryRecord = try {
        val bytes = GitStorage.read(file, MAX_RECORD_BYTES)
        val value = Json.parseToJsonElement(bytes.toString(Charsets.UTF_8)).jsonObject
        require(value.int("schemaVersion") == 1 && value.text("repositoryId") == repositoryId && value.text("jobId") == jobId &&
            value.text("trackingPolicy") == GitTrackingPolicy.VERSION)
        GitRepositoryRecord(repositoryId, value.text("worktreeId").also { require(it.matches(ID)) }, jobId,
            value.text("operationId").also { require(it.matches(ID)) }, value.text("origin").also { require(it in setOf("initialized", "imported")) },
            GitObjectFormat.fromGit(value.text("objectFormat")).also { require(it != GitObjectFormat.UNKNOWN) },
            Instant.parse(value.text("createdAt")), value.nullableText("runId"), value.nullableText("candidateRevisionId"),
            value.nullableText("sourceSha256"), value.nullableText("sourceManifestSha256"), value.nullableText("initialHeadObjectId"))
    } catch (_: Exception) {
        throw ManagedGitException("STORAGE_FAILED", "A repository registration is unreadable. Preserve storage and inspect it.")
    }

    private fun JsonObject.text(name: String): String = (getValue(name) as JsonPrimitive).also { require(it.isString) }.content
    private fun JsonObject.nullableText(name: String): String? = getValue(name).let { if (it == JsonNull) null else (it as JsonPrimitive).also { p -> require(p.isString) }.content }
    private fun JsonObject.int(name: String): Int = (getValue(name) as JsonPrimitive).also { require(!it.isString) }.intOrNull ?: error("integer")

    private fun completedMessage(action: GitOperationAction) = when (action) {
        GitOperationAction.INIT -> "Initialized without a commit. Every copied source file is untracked until an explicit commit."
        GitOperationAction.ATTACH -> "Imported branches, tags and objects into an isolated managed copy. Imported configuration, hooks and submodules were not copied."
        GitOperationAction.STAGE -> "Staged exactly the selected files. Nothing was committed."
        GitOperationAction.UNSTAGE -> "Unstaged exactly the selected files. Work-tree contents were not changed."
        GitOperationAction.COMMIT -> "Committed exactly the reviewed staged files. A commit records source state; it is not validation or acceptance."
        GitOperationAction.BRANCH_CREATE -> "Created the branch at the reviewed commit. Nothing was checked out."
        GitOperationAction.SWITCH -> "Switched the work tree. No changes were discarded or stashed."
        GitOperationAction.BRANCH_DELETE -> "Deleted the branch; all of its commits remain reachable from other refs."
        GitOperationAction.TAG -> "Created the tag at the reviewed commit. Existing tags are never overwritten."
        GitOperationAction.WORKTREE_ADD -> "Created a linked work tree at the reviewed commit."
        GitOperationAction.WORKTREE_REMOVE -> "Removed the clean linked work tree; its commits remain reachable."
    }

    internal companion object {
        const val GIT_DIR = "repository.git"
        const val WORK_TREE = "worktree"
        const val LINKED_WORK_TREES = "worktrees"
        const val WORKTREE_RECORDS = "worktree-records"
        private const val WORKTREE_ADD_RECEIPT = "decomp-worktree-add.receipt"
        const val RECORD = "repository.json"
        const val MAX_OPERATIONS = 64
        const val MAX_LISTED_OPERATIONS = 20
        const val MAX_QUEUED = 8
        const val MAX_RECORD_BYTES = 16 * 1024
        private const val ADMISSION_JOURNAL = ".admission-journal.json"
        private const val ADMISSION_STAGING = ".admission-staging.tmp"
        // A valid admission owns at most MAX_OPERATIONS records; at most one retires.
        private const val MAX_ADMISSION_RETIREMENTS = 1
        private const val MAX_ADMISSION_JOURNAL_BYTES = (MAX_ADMISSION_RETIREMENTS + 1) * (MAX_RECORD_BYTES * 2 + 256)
        private val OPERATION_ID = Regex("operation_[0-9a-f]{32}")
        private val WORKTREE_ID = Regex("worktree_[0-9a-f]{32}")
        /** Local branch/tag tips inspected for unpushed work; excess tips retain conservatively. */
        const val MAX_RETENTION_BRANCHES = 256
        val JOB_ID = Regex("[a-f0-9]{32}")
        val ID = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
        const val QUEUED_MESSAGE = "Queued. The repository becomes visible only after it is completely prepared."
        const val RUNNING_MESSAGE = "Preparing the repository in private staging."
        const val QUEUED_WORKSPACE_MESSAGE = "Queued. Guards are rechecked immediately before Git runs."
        const val RUNNING_WORKSPACE_MESSAGE = "Rechecking the reviewed state and applying the change."
        const val INTERRUPTED_MESSAGE = "Stopped before publication. No repository was published; start a new request explicitly."
        const val RESTART_MESSAGE = "Interrupted by a server restart before publication. No repository was published and the source snapshot was not changed. Start a new request explicitly."
        const val STAGING_RETAINED_MESSAGE = "Interrupted staging could not be removed. Preserve storage and inspect it before retrying."
    }
}
