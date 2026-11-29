package decompengine.web

import decompengine.jobs.MAX_JOB_INPUT_BYTES
import decompengine.jobs.WorkflowKind
import decompengine.jobs.WorkflowResumeRestoration.PROJECT_EVIDENCE
import decompengine.repair.RepairBudgetExceededException
import decompengine.repair.StableRegularFileAbsentException
import decompengine.repair.hashStableRegularFile
import decompengine.repair.readStableRegularFile
import decompengine.web.DurableWebWorkflowCheckpointRefusal.*

/** Both admission and dispatch authenticate the same owner record against descriptor-bound reads. */
internal class WebEvidenceModelCheckpoint(private val profileSha256: String) : DurableWebWorkflowCheckpointPolicy {
    companion object {
        const val MODEL_PATH = "analysis/reports/program_model.json"
    }

    override fun inspect(request: DurableWebWorkflowCheckpointRequest) = verify(request) {}

    fun capture(request: DurableWebWorkflowCheckpointRequest): VerifiedWebCheckpoint? {
        var capture: VerifiedWebCheckpoint? = null
        verify(request) { capture = VerifiedWebCheckpoint(it, PROJECT_EVIDENCE) }
        return capture
    }

    private fun verify(request: DurableWebWorkflowCheckpointRequest, capture: (ByteArray) -> Unit): DurableWebWorkflowCheckpoint {
        val (job, predecessor, reports) = request
        val record = predecessor.evidenceModel ?: return DurableWebWorkflowCheckpoint.Refused(CHECKPOINT_MISSING)
        if (record.jobId != job.id || predecessor.jobId != job.id || record.runId != predecessor.runId ||
            predecessor.workflow != WorkflowKind.RECONSTRUCT || predecessor.harnessCapabilityId != EVIDENCE_ONLY_CAPABILITY ||
            record.profileSha256 != profileSha256) return DurableWebWorkflowCheckpoint.Refused(CHECKPOINT_MISMATCH)

        val root = job.binaryPath.parent?.parent ?: return DurableWebWorkflowCheckpoint.Refused(WORKSPACE_UNVERIFIED)
        val run = "${job.id}/reports/runs/${predecessor.runId}"
        if (reports != root.resolve(run) || job.binaryPath != root.resolve("${job.id}/input.elf") ||
            job.sizeBytes !in 1..MAX_JOB_INPUT_BYTES) return DurableWebWorkflowCheckpoint.Refused(WORKSPACE_UNVERIFIED)

        fun checkpoint() { if (Thread.currentThread().isInterrupted) throw InterruptedException() }
        val model = try {
            readStableRegularFile(root, "$run/$MODEL_PATH", record.modelBytes.toLong(), cancellationCheck = ::checkpoint)
        } catch (_: StableRegularFileAbsentException) {
            return DurableWebWorkflowCheckpoint.Refused(CHECKPOINT_MISSING)
        } catch (_: RepairBudgetExceededException) {
            return DurableWebWorkflowCheckpoint.Refused(CHECKPOINT_MISMATCH)
        } catch (interrupted: InterruptedException) {
            throw interrupted
        } catch (_: Exception) {
            return DurableWebWorkflowCheckpoint.Refused(WORKSPACE_UNVERIFIED)
        }
        if (model.bytes.size != record.modelBytes || model.sha256 != record.modelSha256)
            return DurableWebWorkflowCheckpoint.Refused(CHECKPOINT_MISMATCH)

        val upload = try {
            hashStableRegularFile(root, "${job.id}/input.elf", declaredSize = { require(it == job.sizeBytes.toLong()) },
                readBytes = { _, total -> require(total <= job.sizeBytes) }, cancellationCheck = ::checkpoint)
        } catch (interrupted: InterruptedException) {
            throw interrupted
        } catch (_: Exception) {
            return DurableWebWorkflowCheckpoint.Refused(WORKSPACE_UNVERIFIED)
        }
        if (upload.sha256 != record.inputSha256) return DurableWebWorkflowCheckpoint.Refused(WORKSPACE_UNVERIFIED)
        capture(model.bytes)
        return DurableWebWorkflowCheckpoint.Verified(model.sha256, PROJECT_EVIDENCE)
    }
}
