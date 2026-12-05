package decompengine.web

import decompengine.jobs.JobStore
import decompengine.jobs.WorkflowAttemptStore
import java.nio.file.Path

/**
 * `web-structure-projection --data-dir DIR --job JOB --run RUN`: publish the structure projection of one ended
 * attempt's candidate through the same trusted path a finishing workflow uses. It takes the store's web
 * ownership, so it refuses to run beside a live server, and it backfills only an attempt without a commitment.
 */
internal fun runWebStructureProjection(args: List<String>): Int {
    var dataDir: Path? = null; var jobId: String? = null; var runId: String? = null
    var index = 0
    while (index < args.size) {
        val value = args.getOrNull(index + 1) ?: return usage()
        when (args[index]) {
            "--data-dir" -> dataDir = Path.of(value)
            "--job" -> jobId = value
            "--run" -> runId = value
            else -> return usage()
        }
        index += 2
    }
    val root = (dataDir ?: return usage()).toAbsolutePath().normalize()
    WebJobStoreOwnership.acquire(root).use { ownership ->
        WebJobService(JobStore(root), AutomaticJobAnalyzer(), SourceTreeJobReconstructor(), attemptStoreFactory = { storage ->
            ownership.ensureLockFile()
            WorkflowAttemptStore.open(storage)
        }).use { jobs ->
            jobs.initializeExistingStorage(startupRecoveryLimitsForWeb(WebUiMode.SPA)) { false }
            val published = jobs.publishStructureProjection(jobId ?: return usage(), runId ?: return usage())?.structureProjection
            if (published == null) {
                System.err.println("No structure projection was published for that attempt.")
                return 1
            }
            println("structure-projection format=${published.formatVersion} sha256=${published.sha256}")
            return 0
        }
    }
}

private fun usage(): Int {
    System.err.println("Usage: web-structure-projection --data-dir DIR --job JOB --run RUN")
    return 2
}
