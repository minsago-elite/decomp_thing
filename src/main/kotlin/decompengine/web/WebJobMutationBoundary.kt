package decompengine.web

import com.sun.net.httpserver.HttpExchange
import decompengine.jobs.PublishedJobUpload
import decompengine.jobs.NewWorkflowAttempt
import decompengine.jobs.WorkflowPinActor
import decompengine.jobs.WorkflowRecoveryMode
import decompengine.jobs.WorkflowPinRequestResult
import decompengine.jobs.WorkflowCancellationActor
import decompengine.jobs.WorkflowCancellationRequestResult
import java.io.InputStream

/**
 * Mints a request-scoped capability only after the shared local mutation policy succeeds.
 * HTTP adapters keep their transport parsing and response shapes, but cannot reach a persisted
 * job mutation through this boundary without the same session, Origin, content-type and CSRF
 * checks. The service remains the sole owner of storage admission and lifecycle transitions.
 */
internal class WebJobMutationBoundary(
    private val access: LocalWebAccess,
    private val jobs: WebJobService,
) {
    fun authorizeUpload(exchange: HttpExchange): AuthorizedWebJobUpload {
        val session = checkNotNull(access.authorize(exchange, WebEndpointPolicy.multipartUpload()))
        return AuthorizedWebJobUpload(session, jobs)
    }

    fun authorizeLegacyStart(exchange: HttpExchange): AuthorizedLegacyWebJobStart {
        checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST")))
        return AuthorizedLegacyWebJobStart(jobs)
    }

    fun authorizeProgressPin(exchange: HttpExchange): AuthorizedWebProgressPin {
        val session = checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("PUT")))
        return AuthorizedWebProgressPin(session, jobs)
    }

    fun authorizeDurableStart(exchange: HttpExchange): AuthorizedWebWorkflowStart {
        checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST")))
        return AuthorizedWebWorkflowStart(jobs)
    }

    fun authorizeRecovery(exchange: HttpExchange): AuthorizedWebRecovery {
        checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST")))
        return AuthorizedWebRecovery(jobs)
    }

    fun authorizeCancellation(exchange: HttpExchange): AuthorizedWebCancellation {
        val session = checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST")))
        return AuthorizedWebCancellation(session, jobs)
    }

    fun authorizeJobOrganization(exchange: HttpExchange): AuthorizedWebJobOrganization {
        val session = checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("PATCH")))
        return AuthorizedWebJobOrganization(session, jobs)
    }

    fun authorizeJobDeletion(exchange: HttpExchange): AuthorizedWebJobDeletion {
        val session = checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("DELETE")))
        return AuthorizedWebJobDeletion(session, jobs)
    }

    fun authorizeGitRepository(exchange: HttpExchange): AuthorizedWebGitRepository {
        checkNotNull(access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST")))
        return AuthorizedWebGitRepository(jobs)
    }
}

/**
 * Repository-creation capability; the body selects only typed intent, never a path or command.
 * Admission is serialized with job deletion, so deletion never purges storage a Git operation owns.
 */
internal class AuthorizedWebGitRepository internal constructor(private val jobs: WebJobService) {
    fun request(repositories: decompengine.git.ManagedGitRepositories, jobId: String,
        request: decompengine.git.GitRepositoryRequest, requestKey: String, precondition: () -> Unit,
    ): decompengine.git.GitOperationAdmission = jobs.withGitAdmission(jobId) { repositories.request(jobId, request, requestKey, precondition) }

    fun requestWorkspace(repositories: decompengine.git.ManagedGitRepositories, jobId: String, repositoryId: String,
        request: decompengine.git.GitRepositoryRequest, requestKey: String,
    ): decompengine.git.GitOperationAdmission = jobs.withGitAdmission(jobId) { repositories.requestWorkspace(jobId, repositoryId, request, requestKey) }
}

/** Display-metadata capability; the body selects only allowlisted label/archive values. */
internal class AuthorizedWebJobOrganization internal constructor(
    private val session: AuthorizedWebSession,
    private val jobs: WebJobService,
) {
    fun request(jobId: String, expectedVersion: String, change: decompengine.jobs.JobOrganizationChange, requestKey: String) =
        jobs.requestJobOrganization(jobId, expectedVersion, change, session.sessionId, requestKey)
}

/** Deletion capability; attribution and key scope come only from the authorized session. */
internal class AuthorizedWebJobDeletion internal constructor(
    private val session: AuthorizedWebSession,
    private val jobs: WebJobService,
) {
    fun request(jobId: String, expectedVersion: String, requestKey: String): WebJobDeletionAdmission =
        jobs.requestJobDeletion(jobId, expectedVersion, session.sessionId, requestKey)
}

/** Upload-only capability shared by the legacy and versioned HTTP adapters. */
internal class AuthorizedWebJobUpload internal constructor(
    private val session: AuthorizedWebSession,
    private val jobs: WebJobService,
) {
    val sessionId: String get() = session.sessionId

    fun uploadMultipartReceipt(
        input: InputStream,
        contentType: String,
        idempotencyKey: String? = null,
        progress: WebUploadProgress.Transfer? = null,
    ): PublishedJobUpload = jobs.uploadMultipartReceipt(input, contentType, idempotencyKey, progress)
}

/** Legacy workflow-start capability. */
internal class AuthorizedLegacyWebJobStart internal constructor(
    private val jobs: WebJobService,
) {
    fun start(jobId: String, workflow: WebWorkflow): WebWorkflowAdmission = jobs.start(jobId, workflow)
}

/** Versioned start capability; caller input cannot select paths, adapters or commands. */
internal class AuthorizedWebWorkflowStart internal constructor(private val jobs: WebJobService) {
    fun request(jobId: String, expectedJobVersion: String, request: NewWorkflowAttempt,
        requestKey: String, prerequisites: WebWorkflowPrerequisites?): DurableWebWorkflowStartResult =
        jobs.requestDurableStart(jobId, expectedJobVersion, request, requestKey, prerequisites)
}

/** Recovery capability for one identified predecessor; callers cannot select a workflow, harness, path or session. */
internal class AuthorizedWebRecovery internal constructor(private val jobs: WebJobService) {
    fun request(jobId: String, runId: String, expectedRunVersion: String, mode: WorkflowRecoveryMode,
        expectedInputRevisionId: String?, requestKey: String,
        prerequisites: WebWorkflowPrerequisites? = WebWorkflowPrerequisites.UNCHECKED): DurableWebWorkflowStartResult =
        jobs.requestDurableRecovery(jobId, runId, expectedRunVersion, mode, expectedInputRevisionId, requestKey, prerequisites)
}

/** Cancellation-only capability; the body cannot select the authenticated actor. */
internal class AuthorizedWebCancellation internal constructor(
    private val session: AuthorizedWebSession,
    private val jobs: WebJobService,
) {
    fun request(jobId: String, runId: String, expectedRunVersion: String,
        requestKey: String): WorkflowCancellationRequestResult = jobs.requestDurableCancellation(
            jobId, runId, expectedRunVersion, WorkflowCancellationActor.browserSession(session.sessionId), requestKey,
        )
}

/** Progress-retention capability whose actor identity can only come from authorization. */
internal class AuthorizedWebProgressPin internal constructor(
    private val session: AuthorizedWebSession,
    private val jobs: WebJobService,
) {
    fun request(
        jobId: String,
        runId: String,
        expectedRunVersion: String,
        pinned: Boolean,
        requestKey: String,
    ): WorkflowPinRequestResult = jobs.requestProgressRetentionPinned(
        jobId,
        runId,
        expectedRunVersion,
        pinned,
        WorkflowPinActor.browserSession(session.sessionId),
        requestKey,
    )
}
