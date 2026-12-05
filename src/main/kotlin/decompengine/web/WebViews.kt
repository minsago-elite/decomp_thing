package decompengine.web

import decompengine.repair.historyText
import decompengine.repair.repairAttemptLabel
import decompengine.repair.repairRunLabel
import decompengine.repair.validateRepairHistoryProjection
import decompengine.repair.RepairRecordedHistoryPage
import decompengine.repair.RepairRecordedHistorySelection
import decompengine.repair.RepairRecordedReceiptCheck
import decompengine.repair.RepairRecordedIdentity
import decompengine.repair.RepairRecordedValidationObservation
import decompengine.repair.RepairValidationObservedOutcome
import decompengine.repair.recordedRepairSummary
import decompengine.repair.recordedRepairEvidenceLabel
import decompengine.repair.recordedRepairAssuranceLabel

import decompengine.jobs.Job
import decompengine.jobs.JobRecoveryInventory
import decompengine.jobs.toJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

fun renderDashboard(jobs: List<Job>, diagnostics: List<WebJobDiagnostic> = emptyList(),
    recovery: JobRecoveryInventory = JobRecoveryInventory(0, 0, 0, 0, 0, inventoryComplete = true)): String =
    renderDashboardDocument(jobs, diagnostics, recovery).body

internal fun renderDashboardDocument(jobs: List<Job>, diagnostics: List<WebJobDiagnostic> = emptyList(),
    recovery: JobRecoveryInventory? = JobRecoveryInventory(0, 0, 0, 0, 0, inventoryComplete = true)):
    WebApplicationDocument = pageDocument(
    title = "Binary workbench",
    body = """
      <header class="hero shell">
        <div class="eyebrow"><span class="signal"></span> Binary reconstruction workbench</div>
        <h1>Understand the binary.<br><em>Keep the evidence.</em></h1>
        <p class="lede">Upload a Linux x86-64 ELF, generate validation inputs, inspect observed behavior, and carry every artifact into repair.</p>
      </header>
      <main class="shell dashboard-grid">
        <section class="panel upload-panel" aria-labelledby="upload-title">
          <div class="section-heading">
            <span class="step">01</span>
            <div><p class="kicker">New analysis</p><h2 id="upload-title">Add an ELF binary</h2></div>
          </div>
          <form action="/jobs" method="post" enctype="multipart/form-data" class="upload-form">
            <label class="drop-zone" for="binary">
              <span class="upload-mark" aria-hidden="true">↑</span>
              <strong>Choose a binary</strong>
              <span id="file-name">or drop it here · maximum 32 MiB</span>
              <input id="binary" name="binary" type="file" accept=".elf,application/x-elf" required>
            </label>
            <button class="button primary" type="submit">Create analysis job <span>↗</span></button>
          </form>
          <div class="guardrails">
            <span>ELF64</span><span>x86-64</span><span>Sandboxed execution</span>
          </div>
        </section>
        <section class="panel queue-panel" aria-labelledby="jobs-title">
          <div class="section-heading compact">
            <span class="step">02</span>
            <div><p class="kicker">Workspace</p><h2 id="jobs-title">Recent jobs</h2></div>
            <span class="count">${jobs.size + diagnostics.size}</span>
          </div>
          ${renderJobList(jobs)}
          ${diagnostics.joinToString("") { diagnostic -> "<div class=\"job-row\"><span class=\"job-copy\"><strong>Unavailable job ${diagnostic.jobId.escapeHtml()}</strong><small>${diagnostic.code.escapeHtml()}: ${diagnostic.message.escapeHtml()}</small></span></div>" }}
          ${renderRecoveryInventory(recovery)}
          <section aria-labelledby="auth-inspection-title">
            <h3 id="auth-inspection-title">Agent authentication</h3>
            <p>Inspect advertised methods. Login is not yet supported.</p>
            <button class="button secondary" type="button" id="inspect-auth-methods">Inspect authentication methods</button>
            <button class="button secondary" type="button" id="cancel-auth-inspection" disabled>Cancel inspection</button>
            <p id="auth-inspection-status" role="status"></p>
            <ol id="auth-method-list"></ol>
          </section>
        </section>
      </main>
    """.trimIndent(),
    script = """
      const authButton = document.querySelector('#inspect-auth-methods');
      const cancelAuthButton = document.querySelector('#cancel-auth-inspection');
      let authInspectionGeneration = 0;
      let authInspectionId = null;
      const validInspectionId = id => typeof id === 'string' && /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id);
      cancelAuthButton.addEventListener('click', async () => {
        cancelAuthButton.disabled = true;
        const generation = authInspectionGeneration;
        const inspectionId = authInspectionId;
        if (!validInspectionId(inspectionId)) return;
        const showCancellationStatus = (text, retry = false) => {
          if (generation === authInspectionGeneration && authButton.disabled) {
            document.querySelector('#auth-inspection-status').textContent = text;
            if (retry) cancelAuthButton.disabled = false;
          }
        };
        try {
          const response = await window.legacySession.mutate('/api/operator/auth-methods/cancel', {
            method: 'POST', headers: {'X-Decomp-Operator-Action': 'cancel-auth-inspection', 'X-Decomp-Inspection-Id': inspectionId}
          });
          showCancellationStatus(response.ok ? 'Cancellation requested; waiting for cleanup.'
            : 'Cancellation request failed; inspection status is still being checked.', !response.ok);
        } catch (_) {
          showCancellationStatus('Cancellation request failed; inspection status is still being checked.', true);
        }
      });
      authButton.addEventListener('click', async () => {
        authInspectionGeneration++;
        authInspectionId = null;
        authButton.disabled = true;
        const status = document.querySelector('#auth-inspection-status');
        const list = document.querySelector('#auth-method-list');
        list.replaceChildren();
        status.textContent = 'Inspecting advertised methods…';
        try {
          try {
            const response = await window.legacySession.mutate('/api/operator/auth-methods', {
              method: 'POST', cache: 'no-store', headers: {'X-Decomp-Operator-Action': 'inspect-auth'}
            });
            if (response.status !== 202 && response.status !== 409) throw new Error('unavailable');
            // A 409 attaches to the current inspection. Polling can recover a missing acknowledgement.
            try {
              const admitted = await response.json();
              if (validInspectionId(admitted.inspectionId)) authInspectionId = admitted.inspectionId;
            } catch (_) { }
          } catch (_) {
            status.textContent = 'Admission response was lost; checking inspection status…';
          }
          let inventory = {status: 'inspecting'};
          cancelAuthButton.disabled = !validInspectionId(authInspectionId);
          while (inventory.status === 'inspecting') {
            await new Promise(resolve => setTimeout(resolve, 300));
            try {
              const update = await window.legacySession.request('/api/operator/auth-methods', {cache: 'no-store'});
              if (!update.ok) throw new Error('unavailable');
              const observed = await update.json();
              if (!observed || !['idle', 'inspecting', 'ready', 'failed', 'cancelled'].includes(observed.status))
                throw new Error('unavailable');
              if (validInspectionId(observed.inspectionId) && authInspectionId &&
                  observed.inspectionId !== authInspectionId) {
                status.textContent = 'This inspection is no longer active; start a new inspection.';
                return;
              }
              if (observed.status === 'inspecting') {
                if (!validInspectionId(observed.inspectionId)) throw new Error('unavailable');
                if (!authInspectionId) {
                  authInspectionId = observed.inspectionId;
                  cancelAuthButton.disabled = false;
                  status.textContent = 'Inspecting advertised methods…';
                }
              }
              if (observed.status !== 'inspecting' && !validInspectionId(authInspectionId)) {
                status.textContent = 'Authentication inspection is unavailable. Check ACP configuration and cleanup.';
                return;
              }
              inventory = observed;
              if (inventory.status === 'inspecting' && status.textContent.startsWith(
                  'Inspection status is unavailable; retrying.'))
                status.textContent = 'Inspecting advertised methods…';
            } catch (_) {
              status.textContent = validInspectionId(authInspectionId)
                ? 'Inspection status is unavailable; retrying. Cancellation remains available.'
                : 'Inspection status is unavailable; retrying.';
              cancelAuthButton.disabled = !validInspectionId(authInspectionId);
            }
          }
          if (inventory.status === 'cancelled') {
            status.textContent = 'Inspection cancelled; no login attempted.';
            return;
          }
          if (inventory.status !== 'ready') throw new Error('unavailable');
          for (const method of inventory.methods) {
            const item = document.createElement('li');
            item.textContent = [method.idPreview, method.variant, method.namePreview, method.descriptionPreview]
              .filter(Boolean).join(' · ');
            list.append(item);
          }
          if (inventory.logoutAdvertised) {
            const item = document.createElement('li');
            item.textContent = inventory.logoutSupported
              ? 'Logout advertised · logout capability reported by the agent'
              : 'Logout advertised · logout remains unsupported here';
            list.append(item);
          }
          status.textContent = inventory.methods.length
            ? 'Advertised method previews. Login is unsupported; no login attempted.'
            : (inventory.logoutAdvertised
              ? 'No authentication methods advertised; the agent advertised logout. Login is unsupported; no login attempted.'
              : 'No authentication methods advertised; no login attempted.');
        } catch (_) {
          status.textContent = 'Authentication inspection is unavailable. Check ACP configuration and cleanup.';
        } finally {
          authButton.disabled = false;
          cancelAuthButton.disabled = true;
        }
      });
      const input = document.querySelector('#binary');
      const name = document.querySelector('#file-name');
      input?.addEventListener('change', () => {
        name.textContent = input.files?.[0]?.name || 'or drop it here · maximum 32 MiB';
      });
    """.trimIndent(),
)

/** A null inventory means inspection was paused for an active upload, never an empty result. */
private fun renderRecoveryInventory(inventory: JobRecoveryInventory?): String {
    if (inventory == null) return """
        <section class="recovery-note" aria-labelledby="recovery-title">
          <h3 id="recovery-title">Recovery inspection paused</h3>
          <p>An upload is in progress. Refresh after uploads finish to inspect recovery files.</p>
        </section>
    """.trimIndent()
    if (inventory.inventoryComplete && inventory.retainedUploadStages == 0 && inventory.retainedMetadataFiles == 0) return ""
    val qualifier = if (inventory.inventoryComplete) "Observed" else "At least"
    val coverage = if (inventory.inventoryComplete) {
        "The scoped scan finished. Files may still belong to active work."
    } else {
        "Inspection is incomplete. More files or bytes may remain beyond this summary."
    }
    return """
        <section class="recovery-note" aria-labelledby="recovery-title">
          <h3 id="recovery-title">Retained recovery files</h3>
          <p>$qualifier ${inventory.retainedUploadStages} upload stages and ${inventory.retainedMetadataFiles} metadata temporary files; ${inventory.observedBytes} observed bytes.</p>
          <p>$coverage No files were deleted. This summary does not establish that cleanup is safe.</p>
          <a href="/api/recovery">View recovery summary</a>
        </section>
    """.trimIndent()
}

fun renderJob(job: Job, reportContext: WebReportContext? = null,
    diagnostics: List<decompengine.jobs.WorkflowStoreDiagnostic> = emptyList(),
    sourceTree: SourceTreeView? = null, sourceTreeUnavailable: Boolean = false,
    progressSnapshot: JsonObject? = null, explorationReport: JsonObject? = null,
    repairHistory: JsonObject? = null, reconstructionProgress: JsonObject? = null,
    artifacts: List<WebArtifactSummary>? = null,
    repairEvidenceArtifactStates: Map<String, RepairEvidenceArtifactState>? = null,
    repairReceiptBindingStates: Map<RepairReceiptBindingIdentity, RepairEvidenceArtifactState>? = null): String = renderJobDocument(
    job, reportContext, diagnostics, sourceTree, sourceTreeUnavailable, progressSnapshot, explorationReport,
    repairHistory, reconstructionProgress, artifacts, repairEvidenceArtifactStates, repairReceiptBindingStates,
).body

internal fun renderJobDocument(job: Job, reportContext: WebReportContext? = null,
    diagnostics: List<decompengine.jobs.WorkflowStoreDiagnostic> = emptyList(),
    sourceTree: SourceTreeView? = null, sourceTreeUnavailable: Boolean = false,
    progressSnapshot: JsonObject? = null, explorationReport: JsonObject? = null,
    repairHistory: JsonObject? = null, reconstructionProgress: JsonObject? = null,
    artifacts: List<WebArtifactSummary>? = null,
    repairEvidenceArtifactStates: Map<String, RepairEvidenceArtifactState>? = null,
    repairReceiptBindingStates: Map<RepairReceiptBindingIdentity, RepairEvidenceArtifactState>? = null,
    recordedRepairHistory: RecordedRepairHistoryView? = null,
    explorationClassification: WebExplorationClassification? = null,
    redaction: WebRedactionPolicy = WebRedactionPolicy.BASELINE): WebApplicationDocument {
    requirePublicElfCategories(job.metadata)
    val reports = reportsFor(job, reportContext)
    val active = job.status in setOf("queued", "analyzing")
    val metadata = job.metadata.toJson().entries.joinToString("") { (key, value) ->
        // The legacy JSON keeps a signed numeric entry point; HTML shows the unsigned address.
        val display = if (key == "entry_point") "0x" + job.metadata.entryPoint.toString(16) else value.toString().trim('"')
        "<div class=\"datum\"><dt>${key.replace('_', ' ').title().escapeHtml()}</dt><dd>${display.escapeHtml()}</dd></div>"
    }
    val action = if (reports.runId != null) {
        "<span class=\"status-note\">Legacy workflow actions are unavailable for jobs with durable attempts.</span>"
    } else if (active) {
        "<button class=\"button primary\" disabled>Analysis in progress <span class=\"spinner\"></span></button>"
    } else {
        val label = if (job.status == "complete") "Run exploration again" else "Start automatic exploration"
        """
        <form action="/jobs/${job.id}/reconstruct" method="post"><button class="button primary" type="submit">Generate source tree <span>↗</span></button></form>
        <form action="/jobs/${job.id}/explore" method="post"><button class="button secondary" type="submit">$label</button></form>
        """.trimIndent()
    }
    val script = if (active) """
        const initialStatus = ${jsString(job.status)};
        const poll = async () => {
          if (!window.legacySession.isActive()) return;
          try {
            const eventsResponse = await window.legacySession.request('/api/jobs/${job.id}/events${reports.runId?.let { "?runId=$it" }.orEmpty()}', {cache: 'no-store'});
            if (eventsResponse.ok) {
              const snapshot = await eventsResponse.json();
              if (!window.legacySession.isActive()) return;
              const list = document.querySelector('#agent-event-list');
              list.replaceChildren();
              for (const event of snapshot.events.slice(-30)) {
                const item = document.createElement('li');
                item.textContent = [event.sequence,
                  event.workflowRunIdSha256 ? 'workflow commitment ' + event.workflowRunIdSha256 : '',
                  event.taskIdSha256 ? 'task commitment ' + event.taskIdSha256 : '',
                  event.revisionIdSha256 ? 'revision commitment ' + event.revisionIdSha256 : '',
                  event.phase || event.kind, event.role || '',
                  event.status || event.stopReason || event.failureKind || event.decision || '',
                  event.acceptedRevisionSha256 ? 'accepted source ' + event.acceptedRevisionSha256 : '',
                  event.presentationOmittedFields ? 'Some event fields withheld' : '',
                  ...[['inputTokens', 'input tokens'], ['outputTokens', 'output tokens'],
                    ['cachedInputTokens', 'cached input tokens'], ['toolCalls', 'tool calls'],
                    ['wallClock', 'elapsed'], ['contextUsedTokens', 'context used'],
                    ['contextWindowTokens', 'context capacity'], ['reportedCostAmount', 'reported cost'],
                    ['reportedCostCurrency', 'cost currency']].filter(([key]) => event[key] !== undefined && event[key] !== null)
                    .map(([key, label]) => label + ': ' + event[key])].filter(value => value !== '').join(' · ');
                list.append(item);
              }
              document.querySelector('#agent-event-gap').textContent = (snapshot.truncated
                ? 'Some progress events were not retained. Earlier events were omitted from this bounded view. Inspect the invocation receipts for retained evidence.'
                : snapshot.events.length === 0 ? 'The retained journal currently contains no events.' : '') + (snapshot.events.length > 30 ? ' Showing the latest 30 of ' + snapshot.events.length + ' retained events.' : '');
            } else {
              document.querySelector('#agent-event-gap').textContent = 'Retained progress is unavailable. Missing data does not establish an empty history.';
            }
            const response = await window.legacySession.request('/api/jobs/${job.id}', {cache: 'no-store'});
            if (!response.ok) return;
            const job = await response.json();
            if (!window.legacySession.isActive()) return;
            if (job.status !== initialStatus || !['queued', 'analyzing'].includes(job.status)) location.reload();
          } catch (error) {
            if (window.legacySession.isActive()) document.querySelector('#agent-event-gap').textContent = 'Progress connection interrupted; retrying.';
          } finally {
            if (window.legacySession.isActive()) setTimeout(poll, 1500);
          }
        };
        setTimeout(poll, 900);
    """.trimIndent() else ""
    return pageDocument(
        title = job.filename,
        body = """
          <main class="shell job-shell">
            <a class="back-link" href="/">← All jobs</a>
            <section class="job-header">
              <div>
                <div class="eyebrow"><span class="signal"></span> Analysis job</div>
                <h1>${job.filename.escapeHtml()}</h1>
                <p class="job-id">${job.id.escapeHtml()}</p>
              </div>
              <div class="job-actions">
                ${statusPill(job.status)}
                $action
              </div>
            </section>
            ${job.statusMessage?.let { "<div class=\"status-note ${job.status.escapeHtml()}\"><span></span>Stored diagnostic details are withheld because they may contain private data.</div>" }.orEmpty()}
            ${reports.runId?.let { "<p class=\"status-note\">Reports for workflow attempt ${it.escapeHtml()}. Completion does not establish acceptance.</p>" }.orEmpty()}
            ${diagnostics.joinToString("") { "<p class=\"status-note\">${it.code.escapeHtml()}: ${it.message.escapeHtml()}</p>" }}
            <div class="job-grid">
              <section class="panel overview-panel">
                <div class="section-heading compact"><span class="step">01</span><div><p class="kicker">Binary profile</p><h2>ELF metadata</h2></div></div>
                <dl class="metadata-grid">
                  <div class="datum"><dt>Original filename</dt><dd>${job.filename.escapeHtml()}</dd></div>
                  <div class="datum"><dt>Size</dt><dd>${formatBytes(job.sizeBytes)}</dd></div>
                  <div class="datum"><dt>Created</dt><dd>${formatTimestamp(job.createdAt).escapeHtml()}</dd></div>
                  <div class="datum"><dt>Updated</dt><dd>${formatTimestamp(job.updatedAt).escapeHtml()}</dd></div>
                  $metadata
                </dl>
              </section>
              <section class="panel workflow-panel">
                <div class="section-heading compact"><span class="step">02</span><div><p class="kicker">Workflow</p><h2>What exploration does</h2></div></div>
                <ol class="workflow-list">
                  <li><span>1</span><div><strong>Symbolic paths</strong><p>angr derives reachable argv and stdin candidates.</p></div></li>
                  <li><span>2</span><div><strong>Static + mutations</strong><p>Binary strings seed bounded input variations.</p></div></li>
                  <li><span>3</span><div><strong>Observed evidence</strong><p>Recorded executions show observed outputs and exploration breadth.</p></div></li>
                </ol>
              </section>
            </div>
            ${renderExploration(job, reports, explorationClassification ?: presentWebExploration(WebRedactionPolicy.BASELINE,
                explorationReport?.toString()?.encodeToByteArray()))}
            ${runCatching { renderReconstructionProgress(reconstructionProgress) }.getOrElse { renderReconstructionProgress(null) }}
            ${renderAgentProgress(progressSnapshot)}
            ${sourceTree?.let { renderSourceTree(job, it, reports) }.orEmpty()}
            ${if (sourceTreeUnavailable) "<section class=\"panel\"><p>Source-tree evidence is unavailable or has not been generated for this revision.</p></section>" else ""}
            ${runCatching { recordedRepairHistory?.let { renderRecordedRepairHistory(job, it, redaction) }
                ?: renderRepairHistory(job, reports, repairHistory, artifacts, repairEvidenceArtifactStates, repairReceiptBindingStates) }
                .getOrElse { renderRepairHistory(job, reports, null, artifacts, null) }}
            ${renderArtifacts(job, artifacts)}
          </main>
        """.trimIndent(),
        script = script,
    )
}

private fun renderAgentProgress(snapshot: JsonObject?): String {
    val retained = snapshot?.get("events")?.jsonArray.orEmpty()
    val events = retained.takeLast(30)
    val rows = events.joinToString("") { item ->
        val event = item.jsonObject
        val summary = listOf(event.text("sequence"),
            event.text("workflowRunIdSha256").let { if (it.isBlank()) "" else "workflow commitment $it" },
            event.text("taskIdSha256").let { if (it.isBlank()) "" else "task commitment $it" },
            event.text("revisionIdSha256").let { if (it.isBlank()) "" else "revision commitment $it" },
            event.text("phase").ifBlank { event.text("kind") }, event.text("role"),
            event.text("status").ifBlank { event.text("stopReason") }.ifBlank { event.text("failureKind") }
                .ifBlank { event.text("decision") },
            event.text("acceptedRevisionSha256").let { if (it.isBlank()) "" else "accepted source $it" },
            if ("presentationOmittedFields" in event) "Some event fields withheld" else "",
            listOf("inputTokens" to "input tokens", "outputTokens" to "output tokens",
                "cachedInputTokens" to "cached input tokens", "toolCalls" to "tool calls", "wallClock" to "elapsed",
                "contextUsedTokens" to "context used", "contextWindowTokens" to "context capacity",
                "reportedCostAmount" to "reported cost", "reportedCostCurrency" to "cost currency")
                .mapNotNull { (key, label) -> event.text(key).takeIf { it.isNotBlank() }?.let { "$label: $it" } }
                .joinToString(" · "))
            .filter(String::isNotBlank).joinToString(" · ")
        "<li>${summary.escapeHtml()}</li>"
    }
    val gap = (when {
        snapshot == null -> "Retained progress is unavailable. Missing data does not establish an empty history."
        snapshot["truncated"]?.toString() == "true" -> "Some progress events were not retained. Earlier events were omitted from this bounded view. Inspect the invocation receipts for retained evidence."
        events.isEmpty() -> "The retained journal currently contains no events."
        else -> ""
    }) + if (retained.size > 30) " Showing the latest 30 of ${retained.size} retained events." else ""
    return """
        <section class="panel agent-progress" aria-labelledby="agent-progress-title">
          <h2 id="agent-progress-title">Agent progress</h2>
          <p>Message, plan and tool text is withheld because this journal does not certify public visibility.</p>
          <p>Agent completion is followed by policy and validation checks. Accepted revisions are recorded separately.</p>
          <p id="agent-event-gap" role="status">${gap.escapeHtml()}</p>
          <ol id="agent-event-list" aria-live="polite">$rows</ol>
        </section>
    """.trimIndent()
}

fun renderSourceFile(
    job: Job,
    relativePath: String,
    source: String,
    reportContext: WebReportContext? = null,
    manifest: JsonObject? = null,
    confidence: JsonObject? = null,
    currentBuildVerified: Boolean = false,
): String = renderSourceFile(
    job, relativePath, source, reportContext, manifest, confidence, currentBuildVerified, null,
)

internal fun renderSourceFile(
    job: Job,
    relativePath: String,
    source: String,
    reportContext: WebReportContext?,
    manifest: JsonObject?,
    confidence: JsonObject?,
    currentBuildVerified: Boolean,
    declaredModuleId: String?,
): String {
    val reports = reportsFor(job, reportContext)
    val fileEvidence = manifest?.get("files")?.jsonArray?.mapNotNull { it as? JsonObject }
        ?.firstOrNull { it.text("path") == relativePath }
    val generator = fileEvidence?.text("generator").orEmpty()
    val implementation = when (fileEvidence?.get("acceptedImplementation")?.jsonPrimitive?.content) {
        "true" -> "accepted"
        "false" -> "unresolved or rejected"
        else -> "not classified as an implementation"
    }
    val entities = fileEvidence?.get("entityIds")?.jsonArray?.joinToString(", ") { it.jsonPrimitive.content }.orEmpty()
    val moduleId = declaredModuleId ?: relativePath.substringAfterLast('/').substringBeforeLast('.')
    val moduleConfidence = runCatching {
        confidence?.get("modules")?.jsonArray
            ?.mapNotNull { it as? JsonObject }?.firstOrNull { it.text("id") == moduleId }
            ?.get("score")?.jsonPrimitive?.doubleOrNull?.takeIf { it.isFinite() && it in 0.0..1.0 }
    }.getOrNull()
    val provenance = if (fileEvidence == null) "" else """
        <div class="source-provenance"><span><b>Generator</b>${generator.escapeHtml()}</span><span><b>Entities</b>${entities.escapeHtml().ifBlank { "none" }}</span><span><b>Implementation</b>${implementation.escapeHtml()}</span><span><b>Scored recovery evidence</b>Not available in this view</span>${moduleConfidence?.let { "<span><b>Reported structural heuristic</b>${"%.3f".format(java.util.Locale.ROOT, it)} · uncalibrated</span>" }.orEmpty()}</div>
    """.trimIndent()
    return page(
        title = relativePath,
        body = """
      <main class="shell source-shell">
        <a class="back-link" href="/jobs/${job.id}">← ${job.filename.escapeHtml()}</a>
        <section class="source-heading"><div><p class="kicker">Generated source</p><h1>${relativePath.escapeHtml()}</h1></div><a class="button secondary" href="${artifactHref(job, "${reports.artifactPrefix}/source-tree/$relativePath")}">Download</a></section>
        $provenance
        <p class="tree-note">${if (currentBuildVerified) "Current build identity verified against the archive and this source revision." else "Current build verification is unavailable for this source revision."} Compilation does not imply behavioral equivalence.</p>
        <pre class="source-view"><code>${source.escapeHtml()}</code></pre>
      </main>
        """.trimIndent(),
    )
}

fun renderErrorPage(status: Int, title: String, message: String): String = page(
    title = title,
    body = """
      <main class="shell error-shell">
        <p class="error-code">$status</p>
        <h1>${title.escapeHtml()}</h1>
        <p>${message.escapeHtml()}</p>
        <a class="button primary" href="/">Return to workbench</a>
      </main>
    """.trimIndent(),
)

internal fun uploadPublicationProblem(jobId: String) = kotlinx.serialization.json.buildJsonObject {
    put("error", kotlinx.serialization.json.JsonPrimitive("upload_publication_uncertain"))
    put("job_id", kotlinx.serialization.json.JsonPrimitive(jobId))
    put("job_url", kotlinx.serialization.json.JsonPrimitive("/jobs/$jobId"))
    put("retry_upload", kotlinx.serialization.json.JsonPrimitive(false))
}

internal fun renderUploadPublicationUncertainPage(jobId: String): String = page(
    title = "Upload requires review",
    body = """
      <main class="shell error-shell">
        <p class="error-code">409</p>
        <h1>Upload requires review</h1>
        <p>The upload may have been saved, but its completion could not be confirmed. Check the job before uploading again.</p>
        <a class="button primary" href="/jobs/${URLEncoder.encode(jobId, StandardCharsets.UTF_8).escapeHtml()}">Check job</a>
        <a href="/">Return to workbench</a>
      </main>
    """.trimIndent(),
)

private fun renderJobList(jobs: List<Job>): String {
    if (jobs.isEmpty()) return """
        <div class="empty-state">
          <span>◇</span><strong>No jobs yet</strong><p>Your uploaded binaries will appear here.</p>
        </div>
    """.trimIndent()
    return "<div class=\"job-list\">" + jobs.joinToString("") { job ->
        requirePublicElfCategories(job.metadata)
        """
        <a class="job-row" href="/jobs/${job.id}">
          <span class="file-glyph">ELF</span>
          <span class="job-copy"><strong>${job.filename.escapeHtml()}</strong><small>${formatBytes(job.sizeBytes)} · ${formatTimestamp(job.createdAt).escapeHtml()}</small></span>
          ${statusPill(job.status)}
          <span class="arrow">→</span>
        </a>
        """.trimIndent()
    } + "</div>"
}

private fun renderExploration(job: Job, reports: WebReportContext, classification: WebExplorationClassification): String {
    val download = if (classification.downloadAvailable)
        "<a class=\"text-link\" href=\"${artifactHref(job, "${reports.artifactPrefix}/exploration.json")}\">Download JSON ↓</a>"
    else ""
    val heading = "<div class=\"section-heading compact\"><span class=\"step\">03</span><div><p class=\"kicker\">Evidence</p><h2>Exploration report</h2></div>$download</div>"
    val downloadNote = if (classification.bytesCaptured && !classification.downloadAvailable)
        "<p>The JSON download is unavailable because this report could not be safely redacted.</p>" else ""
    if (classification.state != "available") {
        val (stateLabel, wording) = when (classification.state) {
            "unknown" -> "unknown" to "Report bytes are unavailable, inaccessible, or changed during the bounded read."
            "partial" -> "partial" to "The report is incomplete; summary metrics are withheld."
            "unsupported" -> "unsupported" to "The declared producer schema is not supported by this presentation."
            "invalid" -> "invalid" to "The captured report is malformed or internally inconsistent."
            else -> "unknown" to "The report state is not recognized; summary metrics are withheld."
        }
        // The unknown wording already states the read limitation; do not repeat it.
        val limitation = if (stateLabel == "unknown") "" else "<p>${classification.limitation.escapeHtml()}</p>"
        return "<section class=\"panel evidence-panel pending-evidence\">$heading" +
            "<p>Evidence state: ${stateLabel.escapeHtml()}.</p><p>${wording.escapeHtml()}</p>" +
            "$limitation$downloadNote</section>"
    }

    val summary = classification.summary ?: return "<section class=\"panel evidence-panel pending-evidence\">$heading" +
        "<p>Evidence state: invalid.</p><p>The available classification omitted its required summary.</p></section>"
    val confidence = summary["confidence"] as? JsonObject
    val scorePrimitive = confidence?.get("score") as? JsonPrimitive
    val score = scorePrimitive?.takeUnless { it.isString }?.doubleOrNull?.takeIf { it.isFinite() && it in 0.0..1.0 }
    val scoreText = scorePrimitive?.content ?: "Not reported"
    fun exact(value: String?): String =
        value?.takeIf { it.matches(Regex("0|[1-9][0-9]{0,19}")) && it.toULongOrNull() != null } ?: "Not reported"
    fun count(objectValue: JsonObject?, name: String): String = exact((objectValue?.get(name) as? JsonPrimitive)?.content)
    fun reportedBoolean(name: String): String = when ((confidence?.get(name) as? JsonPrimitive)?.booleanOrNull) {
        true -> "yes"
        false -> "no"
        null -> "not reported"
    }
    fun capped(value: String, maximum: Int): String = if (value.length > maximum) value.take(maximum) + "…" else value
    fun hexBytes(value: String?, visibleBytes: Int): String? {
        if (value == null || value.length % 2 != 0 || !value.matches(Regex("[0-9a-fA-F]*"))) return null
        if (value.isEmpty()) return ""
        val prefix = value.take(visibleBytes * 2).chunked(2).joinToString(" ")
        return if (value.length > visibleBytes * 2) "$prefix …" else prefix
    }
    fun stringArray(value: JsonElement?): String = (value as? JsonArray)?.let { args ->
        if (args.isEmpty()) "—"
        else if (args.any { it.stringContentOrNull() == null }) "Not reported"
        else args.mapNotNull { it.stringContentOrNull() }.joinToString(" ") { capped(it, 256) }
    } ?: "Not reported"

    // Rows hold projected (redacted) fields only, already paired by the original identifiers.
    val rows = classification.rows?.joinToString("") { row ->
        val candidate = row.candidate
        val id = candidate?.get("id").stringContentOrNull()?.takeIf { it.isNotEmpty() }?.let { capped(it, 128) } ?: "Not reported"
        val source = candidate?.get("source").stringContentOrNull()?.let { capped(it, 64) } ?: "Not reported"
        val sourceClass = when (source.lowercase()) {
            "angr", "mutation", "static_hint", "seed" -> source.lowercase()
            else -> "unknown"
        }
        val exitCode = (row.observation?.get("exitCode") as? JsonPrimitive)?.let { value ->
            value.takeUnless { it.isString }?.intOrNull?.toString()
        } ?: "Not reported"
        val output = row.stdout
        val outputCell = when {
            output != null && output.byteCount == 0 -> "<span aria-hidden=\"true\">∅</span><span class=\"sr-only\">empty output</span>"
            output != null -> output.preview.escapeHtml() + if (output.clipped) " …" else ""
            row.attribution == WebExplorationAttribution.AMBIGUOUS_CANDIDATE -> "Not reported (ambiguous candidate id)"
            row.attribution == WebExplorationAttribution.AMBIGUOUS_OBSERVATION -> "Not reported (several observations)"
            else -> "Not reported"
        }
        val stdin = hexBytes(candidate?.get("stdinHex").stringContentOrNull(), 12)
            ?.let { if (it.isEmpty()) "—" else it } ?: "Not reported"
        "<tr><th scope=\"row\"><code>${id.escapeHtml()}</code></th><td><span class=\"source-tag $sourceClass\">${source.escapeHtml()}</span></td>" +
            "<td>${stringArray(candidate?.get("args")).escapeHtml()}</td><td><code>${stdin.escapeHtml()}</code></td>" +
            "<td>${exitCode.escapeHtml()}</td><td><code>$outputCell</code></td></tr>"
    }
    val candidateRows = if (rows == null) {
        // Classification checked the original bytes, but rows are shown only through the redacted projection.
        val withheld = if (classification.downloadAvailable) "Candidate rows are withheld" else "Candidate rows and the JSON download are withheld"
        "<p>$withheld because this report could not be safely redacted.</p>"
    } else """
        <div class="table-wrap" role="region" aria-labelledby="exploration-candidates-caption" tabindex="0">
          <table class="exploration-table"><caption id="exploration-candidates-caption">Exploration candidates and recorded observations</caption><thead><tr><th scope="col">Case</th><th scope="col">Source</th><th scope="col">Arguments</th><th scope="col">stdin · hex</th><th scope="col">Exit</th><th scope="col">stdout</th></tr></thead><tbody>$rows</tbody></table>
        </div>
        ${if (classification.candidateTotal > classification.rows.orEmpty().size) "<p class=\"table-note\">Showing ${classification.rows.orEmpty().size} of ${classification.candidateTotal} candidates.${if (classification.downloadAvailable) " Download JSON for the full report." else ""}</p>" else ""}
    """.trimIndent()
    return """
      <section class="panel evidence-panel">
        $heading
        <p>Evidence state: available.</p>
        <p>${classification.limitation.escapeHtml()}</p>
        <p>Isolation is producer-reported: sandboxed ${reportedBoolean("sandboxed")}; network isolated ${reportedBoolean("networkIsolated")}.</p>
        <div class="metric-grid">
          ${metric("Exploration heuristic", scoreText, "Uncalibrated", score)}
          ${metric("Candidates", count(summary, "candidateCount"), "Generated inputs")}
          ${metric("Baseline output signatures", exact(classification.baselineOutputSignatures), "Before exploration")}
          ${metric("Expanded output signatures", count(summary, "expandedOutputSignatures"), "After exploration")}
          ${metric("Reported inputs", count(confidence, "inputCount"), "Producer-reported")}
          ${metric("Reported sources", count(confidence, "sourceCount"), "Producer-reported")}
          ${metric("Reported output signatures", count(confidence, "outputSignatureCount"), "Producer-reported")}
          ${metric("Reported new output signatures", count(confidence, "newOutputSignatureCount"), "Producer-reported")}
        </div>
        $candidateRows
      </section>
    """.trimIndent()
}

/** Canonical captured metadata only. Arbitrary history/peer text is never a presentation input. */
internal fun renderRecordedRepairHistory(job: Job, view: RecordedRepairHistoryView,
    redaction: WebRedactionPolicy = WebRedactionPolicy.BASELINE): String {
    val snapshot = view.recorded.snapshot?.takeIf { view.recorded.status == decompengine.repair.RepairHistoryReadStatus.RECORDED }
    if (snapshot == null) return if (view.recorded.status == decompengine.repair.RepairHistoryReadStatus.NOT_RECORDED)
        "<section class=\"panel history-panel\"><h2>Repair history</h2><p>No canonical repair history is recorded.</p></section>"
    else "<section class=\"panel history-panel\"><h2>Repair history</h2><p>Repair history is unavailable or corrupt.</p></section>"
    val page = view.page ?: RepairRecordedHistoryPage.select(snapshot, RepairRecordedHistorySelection(),
        MAXIMUM_VISIBLE_RECORDED_REPAIR_ATTEMPTS)
    require(page.snapshot === snapshot) { "Recorded history page does not match its capture." }
    fun evidence(label: String, value: decompengine.repair.RepairRecordedEvidence?): String {
        if (value == null) return "<p class=\"evidence-line\"><b>$label:</b> Not recorded.</p>"
        val kind = recordedRepairEvidenceLabel(value.kind)
        val reference = value.artifact
        val target = reference?.let(view.targets::get)
        val detail = when {
            reference == null -> "Evidence artifact was not retained."
            view.evidenceStates[reference] == RepairEvidenceArtifactState.CORRUPT -> "Retained evidence is corrupt."
            target == null || view.evidenceStates[reference] != RepairEvidenceArtifactState.AVAILABLE -> "Retained evidence is unavailable."
            else -> "<a href=\"${artifactHref(job, target)}\">Open retained evidence</a>"
        }
        val identity = reference?.let { " · Recorded reference: <code>${it.value.escapeHtml()}</code>" }.orEmpty()
        return "<p class=\"evidence-line\"><b>$label:</b> $kind evidence · $detail$identity</p>"
    }
    fun assurance(attempt: decompengine.repair.RepairRecordedAttempt): String = recordedRepairAssuranceLabel(attempt,
        when (view.receiptStates[attempt.identity]) {
            RepairEvidenceArtifactState.AVAILABLE -> RepairRecordedReceiptCheck.VERIFIED
            RepairEvidenceArtifactState.CORRUPT -> RepairRecordedReceiptCheck.CORRUPT
            else -> RepairRecordedReceiptCheck.UNAVAILABLE
        })
    fun link(label: String, historyPage: Int, casePage: Int, evidenceAttempt: String? = null, evidenceRun: String? = null,
        validationPage: Int = 1): String {
        val parameters = buildList {
            view.runId?.let { add("runId=" + URLEncoder.encode(it, StandardCharsets.UTF_8)) }
            add("historyPage=$historyPage")
            add("historyCasesPage=$casePage")
            add("historyGraph=${snapshot.graphSha256}")
            evidenceAttempt?.let { add("historyEvidence=" + URLEncoder.encode(it, StandardCharsets.UTF_8)) }
            evidenceRun?.let { add("historyRunEvidence=" + URLEncoder.encode(it, StandardCharsets.UTF_8)) }
            if (validationPage != 1) add("historyValidationPage=$validationPage")
        }.joinToString("&")
        val target = "/jobs/${job.id}?$parameters"
        return "<a href=\"${target.escapeHtml()}\">$label</a>"
    }
    fun normalCases(cases: RecordedRepairValidationCasePage?, owner: RepairRecordedIdentity, isRun: Boolean): String {
        fun caseLink(label: String, target: Int) = link(label, page.selection.pageNumber, page.selection.casePageNumber,
            evidenceAttempt = owner.value.takeUnless { isRun }, evidenceRun = owner.value.takeIf { isRun }, validationPage = target)
        if (cases == null || cases.state == RecordedRepairValidationCaseState.UNAVAILABLE)
            return "<p>Case comparisons are unavailable; no completed case outcomes are inferred.</p>"
        if (cases.state == RecordedRepairValidationCaseState.CORRUPT)
            return "<p>Case comparison evidence is corrupt or inconsistent.</p>"
        if (cases.state == RecordedRepairValidationCaseState.OUT_OF_RANGE)
            return "<p>Recorded validation case page is out of range. ${caseLink("Show first validation case page", 1)}</p>"
        fun preview(label: String, value: RecordedRepairValidationPreview?): String {
            if (value == null) return ""
            if (value.totalBytes == 0L) return "<p>$label: empty output (0 bytes).</p>"
            // The same whole-prefix decision as the versioned report: neither spelling is shown.
            if (redaction.withholdsBytePreview(value)) {
                val extent = if (value.truncated) "Recorded prefix truncated." else "Recorded prefix complete."
                return "<p>$label: $RECORDED_VALIDATION_PREVIEW_WITHHELD (${value.totalBytes} observed bytes, ${value.prefixBytes} recorded prefix bytes, 0 visible bytes). $extent</p>"
            }
            val bound = if (value.truncated) "Showing first ${value.prefixBytes} of ${value.totalBytes} bytes; preview truncated."
                else "Showing all ${value.totalBytes} bytes; preview complete."
            val text = value.text?.let { "<p>Escaped UTF-8 prefix (${value.textBytes} bytes).</p><pre>${it.escapeHtml()}</pre>" }
                ?: "<p>This prefix is not valid UTF-8; use the exact hexadecimal bytes below.</p>"
            val suffix = if (value.textBytes != null && value.textBytes < value.prefixBytes)
                "<p>An incomplete UTF-8 character at the preview boundary is shown only in hexadecimal.</p>" else ""
            return "<details><summary>$label byte preview</summary><p>$bound</p>$text$suffix" +
                "<p>Exact byte prefix (hexadecimal).</p><pre>${value.hex.escapeHtml()}</pre></details>"
        }
        val counts = cases.matchedCount?.let { "Recorded byte comparisons: $it matched; ${cases.inputCount - it} mismatched. " }.orEmpty()
        val rows = cases.cases.joinToString("") { value ->
            val outcome = when (value.outcome) {
                RecordedRepairValidationCaseOutcome.MATCHED -> "Matched"
                RecordedRepairValidationCaseOutcome.MISMATCH -> "Mismatch"
                RecordedRepairValidationCaseOutcome.COMPILE_FAILED -> "Not compared: compilation failed"
                RecordedRepairValidationCaseOutcome.COMPILE_ONLY -> "Not compared: compile-only validation"
            }
            fun equal(flag: Boolean?) = when (flag) { true -> "Same"; false -> "Different"; null -> "Not compared" }
            fun stream(flag: Boolean?, first: Long?, second: Long?, original: RecordedRepairValidationPreview?,
                rebuilt: RecordedRepairValidationPreview?): String = equal(flag) +
                (if (first == null || second == null) "" else "<br>Original: $first B; rebuilt: $second B") +
                preview("Original", original) + preview("Rebuilt", rebuilt)
            "<tr><th scope=\"row\">${value.ordinal}. <code>${value.identity.value.escapeHtml()}</code></th>" +
                "<td>$outcome</td><td>${equal(value.exitCodeMatches)}</td>" +
                "<td>${stream(value.stdoutMatches, value.originalStdoutBytes, value.rebuiltStdoutBytes,
                    value.originalStdoutPreview, value.rebuiltStdoutPreview)}</td>" +
                "<td>${stream(value.stderrMatches, value.originalStderrBytes, value.rebuiltStderrBytes,
                    value.originalStderrPreview, value.rebuiltStderrPreview)}</td></tr>"
        }
        val table = if (rows.isEmpty()) "<p>No input cases are recorded.</p>" else
            "<div class=\"table-wrap\" role=\"region\" aria-label=\"Recorded validation case comparisons\" tabindex=\"0\">" +
                "<table><caption>Recorded exact-byte comparisons</caption><thead><tr><th scope=\"col\">Case</th>" +
                "<th scope=\"col\">Comparison</th><th scope=\"col\">Exit code</th><th scope=\"col\">Standard output</th>" +
                "<th scope=\"col\">Standard error</th></tr></thead><tbody>$rows</tbody></table></div>"
        val navigation = buildList {
            if (cases.pageNumber > 1) add(caseLink("Previous validation cases", cases.pageNumber - 1))
            if (cases.pageNumber < cases.totalPages) add(caseLink("More validation cases", cases.pageNumber + 1))
        }.joinToString(" · ")
        val mismatchNavigation = buildList {
            cases.firstMismatchPage?.takeIf { it != cases.pageNumber }?.let { add(caseLink("First page with a mismatch", it)) }
            cases.previousMismatchPage?.let { add(caseLink("Previous page with a mismatch", it)) }
            cases.nextMismatchPage?.let { add(caseLink("Next page with a mismatch", it)) }
        }.joinToString(" · ")
        return "<p>$counts Validation case page ${cases.pageNumber} of ${cases.totalPages} (at most 20 cases). " +
            "Comparisons describe retained bytes; missing observations are not skipped or successful executions.</p>" +
            "<p>Comparison uses every retained byte without normalization. Previews show at most 128 bytes per stream; " +
            "text escapes backslashes, line endings, tabs and control characters. Previews do not change the full-byte comparison.</p>$table" +
            (if (navigation.isEmpty()) "" else "<nav aria-label=\"Recorded validation case pages\">$navigation</nav>") +
            (if (mismatchNavigation.isEmpty()) "" else "<nav aria-label=\"Validation mismatch pages\">$mismatchNavigation</nav>")
    }
    fun normalEvidence(binding: RepairRecordedValidationObservation?, owner: RepairRecordedIdentity,
        isRun: Boolean = false, offerRunLink: Boolean = false): String {
        if (binding == null) return ""
        val chosen = if (isRun) page.selection.evidenceRun == owner.value else page.selection.evidenceAttempt == owner.value
        if (!chosen) return if (offerRunLink) "<p>" + link("Inspect baseline validation evidence",
            page.selection.pageNumber, page.selection.casePageNumber, evidenceRun = owner.value) + "</p>" else ""
        val detail = view.validationObservations[owner]
        if (detail?.primaryState == RepairEvidenceArtifactState.CORRUPT)
            return "<p>Recorded validation receipt is corrupt or does not match this assessment.</p>"
        val target = view.targets[binding.primary.artifact]
        if (detail?.primaryState != RepairEvidenceArtifactState.AVAILABLE || target == null)
            return "<p>Recorded validation receipt is unavailable for this assessment.</p>"
        val operation = when (binding.outcome) {
            RepairValidationObservedOutcome.COMPILE_FAILED -> "Compilation failed"
            RepairValidationObservedOutcome.COMPILE_VALID -> "Compilation checked"
            RepairValidationObservedOutcome.BEHAVIOR_CHECKED -> "Behavior checked"
        }
        val derived = binding.diff?.let { diff ->
            val diffTarget = view.targets[diff.artifact]
            when {
                detail.diffState == RepairEvidenceArtifactState.CORRUPT -> "<br>Derived diff is corrupt or changed."
                detail.diffState == RepairEvidenceArtifactState.AVAILABLE && diffTarget != null ->
                    "<br><a href=\"${artifactHref(job, diffTarget)}\">Open retained derived diff</a>"
                else -> "<br>Derived diff is unavailable."
            }
        }.orEmpty()
        return "<p>Recorded validation: $operation · Receipt records ${detail.completedCasePairs} of ${detail.inputCount} completed case pairs." +
            "<br>Comparison policy: exact bytes (v1)." +
            "<br>Source snapshot: <code>${binding.proof.sourceRevisionSha256.escapeHtml()}</code> · " +
            "<code>${binding.candidate.value.escapeHtml()}</code>" +
            "<br><a href=\"${artifactHref(job, target)}\">Open retained primary validation receipt</a>$derived</p>" +
            if (binding.candidate.rawIdentityWithheld || owner.rawIdentityWithheld ||
                binding.diff != null && (detail.diffState != RepairEvidenceArtifactState.AVAILABLE ||
                    view.targets[binding.diff.artifact] == null))
                "<p>Required recorded diff or identity evidence is unavailable; case comparisons are withheld.</p>"
            else normalCases(detail.casePage, owner, isRun)
    }
    val visible = page.attempts
    val items = visible.joinToString("") { attempt ->
        val index = attempt.iterationIndex ?: attempt.ordinal
        val outcome = decompengine.repair.recordedRepairAttemptLabel(attempt)
        val references = page.caseReferences(attempt)
        val cases = if (attempt.corpusSha256 == null) "<p>Retained case references are unavailable; the recorded corpus is missing.</p>"
            else "<p>Retained case corpus: <code>${attempt.corpusSha256.escapeHtml()}</code></p>" +
                if (references.isEmpty()) "<p>No retained case references are on this page.</p>"
                else references.joinToString("", "<ul class=\"repair-case-references\">", "</ul>") {
                    "<li><code>${it.value.escapeHtml()}</code></li>" }
        val omittedCases = attempt.retainedCases.size - references.size
        val inspectEvidence = if (attempt.before?.artifact != null || attempt.after?.artifact != null || attempt.invocation != null ||
            attempt.validationObservation != null) {
            if (page.selection.evidenceAttempt == attempt.identity.value)
                "<p>Inspecting this iteration's evidence. " + link("Show page evidence", page.selection.pageNumber,
                    page.selection.casePageNumber) + "</p>"
            else "<p>" + link("Inspect evidence for this iteration", page.selection.pageNumber,
                page.selection.casePageNumber, attempt.identity.value) + "</p>"
        } else ""
        """<article class="history-item"><div class="history-index" aria-label="Attempt $index">$index</div><div>
          <div class="history-title"><strong>${recordedRepairSummary(attempt).escapeHtml()}</strong>${statusPill(outcome)}</div>
          <p>Attempt revision: <code>${attempt.identity.value.escapeHtml()}</code></p>
          <p>Recorded run: <code>${(attempt.run?.value ?: "none").escapeHtml()}</code></p>
          <p>Rollback: ${decompengine.repair.recordedRepairRollbackLabel(attempt.rollback).escapeHtml()}</p>
          <p>Evidence assurance: ${assurance(attempt).escapeHtml()}</p>
          $inspectEvidence${evidence("Before", attempt.before)}${evidence("After", attempt.after)}
          ${normalEvidence(attempt.validationObservation, attempt.identity)}
          <p class="regressions"><b>Retained regression cases:</b> ${attempt.retainedCases.size}</p>
          $cases${if (omittedCases > 0) "<p>$omittedCases case references omitted from this page.</p>" else ""}
        </div></article>""".trimIndent()
    }
    val runs = page.runs.joinToString("") { run ->
        val failure = run.rollbackFailureAttempt?.let { attempt ->
            "<br>Rollback failure attempt: <code>${attempt.value.escapeHtml()}</code> · " +
                requireNotNull(run.rollbackResolution).name.lowercase().replace('_', '-').escapeHtml()
        }.orEmpty()
        val diagnostic = run.validationDiagnostic?.let { binding ->
            val detail = view.validationDiagnostics[run.identity]
            val inspect = link("Inspect run validation evidence", page.selection.pageNumber,
                page.selection.casePageNumber, evidenceRun = run.identity.value)
            when {
                page.selection.evidenceRun != run.identity.value -> "<br>$inspect"
                detail?.state == RepairEvidenceArtifactState.AVAILABLE -> {
                    val position = detail.inputIndex?.let { " · Producer corpus position ${it + 1} of ${detail.inputCount}" }.orEmpty()
                    "<br>Validation diagnostic: ${requireNotNull(detail.reason).replace('-', ' ').escapeHtml()} · " +
                        "${requireNotNull(detail.phase).replace('-', ' ').escapeHtml()}$position" +
                        "<br>Source snapshot: <code>${binding.sourceRevisionSha256.escapeHtml()}</code> · " +
                        "<code>${binding.candidate.value.escapeHtml()}</code>" +
                        view.targets[binding.diagnostic]?.let { "<br><a href=\"${artifactHref(job, it)}\">Open retained diagnostic</a>" }.orEmpty() +
                        "<br>Producer observation only; unobserved case outcomes remain unknown."
                }
                detail?.state == RepairEvidenceArtifactState.CORRUPT -> "<br>Validation diagnostic is corrupt or does not match this invocation."
                else -> "<br>Validation diagnostic is unavailable for this invocation."
            }
        }.orEmpty()
        "<p class=\"repair-run\">Repair run: ${repairRunLabel(run.status.name.lowercase()).escapeHtml()} · " +
            "${run.attemptedCount}/${run.maximumAttempts} attempts · <code>${run.identity.value.escapeHtml()}</code>$failure$diagnostic</p>" +
            normalEvidence(run.baselineValidationObservation, run.identity, isRun = true,
                offerRunLink = run.validationDiagnostic == null)
    }
    val failures = snapshot.attempts.count { it.rollback?.failureCode != null } +
        if (snapshot.pending?.rollback?.failureCode != null) 1 else 0
    val navigation = buildList {
        if (page.selection.pageNumber > 1) add(link("Newer history", page.selection.pageNumber - 1, 1))
        if (page.selection.pageNumber < page.totalPages) add(link("Older history", page.selection.pageNumber + 1, 1))
        if (page.selection.casePageNumber > 1) add(link("Previous case references", page.selection.pageNumber, page.selection.casePageNumber - 1, page.selection.evidenceAttempt))
        if (page.selection.casePageNumber < page.casePages) add(link("More case references", page.selection.pageNumber, page.selection.casePageNumber + 1, page.selection.evidenceAttempt))
    }.joinToString(" · ")
    return """<section class="panel history-panel"><h2>Repair History</h2>
      <p>Recorded repair metadata; current source and execution have not been revalidated.</p>
      <p>Recorded graph: <code>${snapshot.graphSha256.escapeHtml()}</code></p>
      <p>History page ${page.selection.pageNumber} of ${page.totalPages}; case reference page ${page.selection.casePageNumber} of ${page.casePages} (at most 20 per attempt).</p>
      <p>Published revision: <code>${snapshot.publishedHead.value.escapeHtml()}</code><br>
      Provisional revision: <code>${(snapshot.provisionalHead?.value ?: "none").escapeHtml()}</code><br>
      Fully accepted revision: <code>${(snapshot.fullyAcceptedHead?.value ?: "none").escapeHtml()}</code></p>
      <p>History projection: ${view.recorded.projection.status.name.lowercase().replace('_', '-').escapeHtml()}</p>
      <p>Recorded restoration failure records retained: $failures</p>
      ${if (page.earlierRuns > 0) "<p>${page.earlierRuns} earlier recorded runs omitted from this page.</p>" else ""}
      ${if (page.newerRuns > 0) "<p>${page.newerRuns} newer recorded runs omitted from this page.</p>" else ""}
      $runs${if (page.earlierAttempts > 0) "<p>${page.earlierAttempts} earlier recorded attempts omitted from this page.</p>" else ""}
      ${if (page.newerAttempts > 0) "<p>${page.newerAttempts} newer recorded attempts omitted from this page.</p>" else ""}
      ${if (visible.isEmpty()) "<p>" + (if (snapshot.attempts.isEmpty() && snapshot.pending == null)
          "No repair attempts are recorded." else "No repair attempts are on this page.") + "</p>"
          else "<div class=\"history-list\">$items</div>"}
      ${if (navigation.isNotEmpty()) "<nav aria-label=\"Recorded repair history pages\">$navigation</nav>" else ""}
      <p class="history-privacy-note">Prompts, source contents, diagnostics, and peer text are withheld. Retained evidence links use the job’s checked artifact access.</p>
    </section>""".trimIndent()
}

fun renderRepairHistory(
    job: Job,
    reportContext: WebReportContext? = null,
    payload: JsonObject? = null,
    authorizedArtifacts: List<WebArtifactSummary>? = null,
    artifactStates: Map<String, RepairEvidenceArtifactState>? = null,
    receiptBindingStates: Map<RepairReceiptBindingIdentity, RepairEvidenceArtifactState>? = null,
): String {
    if (payload == null) return "<section class=\"panel history-panel\"><h2>Repair history</h2><p>Repair history is unavailable or corrupt.</p></section>"
    if (runCatching { validateRepairHistoryProjection(payload) }.isFailure) {
        return "<section class=\"panel history-panel\"><h2>Repair history</h2><p>Repair history is unavailable or corrupt.</p></section>"
    }
    val reports = reportsFor(job, reportContext)
    val iterations = payload.getValue("iterations").jsonArray.map { it.jsonObject }
    val runs = payload["runs"]?.jsonArray?.map { it.jsonObject }.orEmpty()
    val runItems = runs.joinToString("") { run ->
        val label = repairRunLabel(run.historyText("status"))
        val attempted = run.historyCount("attemptedCount")
        val maximum = run.historyCount("maximumAttempts")
        val accepted = safeRevisionIdentity(run.historyText("acceptedHeadId"))
        val rollback = decompengine.repair.repairRollbackRunLabel(
            decompengine.repair.parseRepairRunState(run.toString()))?.let {
            "<br>${it.escapeHtml()}"
        }.orEmpty()
        "<p class=\"repair-run\">Repair run: ${label.escapeHtml()} · $attempted/$maximum attempts" +
            "<br>Accepted revision: <code>${accepted.escapeHtml()}</code>$rollback</p>"
    }
    if (iterations.isEmpty() && runs.isEmpty()) return "<section class=\"panel history-panel\"><h2>Repair history</h2><p>No repair attempts are recorded.</p></section>"
    val items = iterations.joinToString("") { iteration ->
        val reportedIndex = iteration.historyCount("index", allowZero = false).takeUnless { it == "not reported" }
        val index = reportedIndex ?: "?"
        val indexLabel = reportedIndex?.let { "Attempt $it" } ?: "Attempt index not reported"
        val failureKind = safeRepairFailureKind(iteration.historyText("failureKind"))
        val regressions = (iteration["retainedRegressionIds"] as? JsonArray)?.size ?: 0
        val before = renderEvidence("Before", iteration["before"] as? JsonObject, job, reports, authorizedArtifacts, artifactStates)
        val after = renderEvidence("After", iteration["after"] as? JsonObject, job, reports, authorizedArtifacts, artifactStates)
        val outcome = repairAttemptLabel(iteration)
        val revision = safeRevisionIdentity(iteration.historyText("revisionId"))
        val rollback = repairRollbackLabel(iteration)
        val assurance = repairEvidenceAssurance(iteration, receiptBindingStates)
        """<article class="history-item"><div class="history-index" aria-label="$indexLabel">$index</div><div>
          <div class="history-title"><strong>$failureKind — ${outcome.escapeHtml()}</strong>${statusPill(outcome)}</div>
          <p>Attempt revision: <code>${revision.escapeHtml()}</code></p>
          <p>Rollback: ${rollback.escapeHtml()}</p><p>Evidence assurance: ${assurance.escapeHtml()}</p>
          $before$after<p class="regressions"><b>Retained regression cases:</b> $regressions</p>
        </div></article>""".trimIndent()
    }
    return """
      <section class="panel history-panel">
        <div class="section-heading compact"><span class="step">04</span><div><p class="kicker">Iteration log</p><h2>Repair History</h2></div></div>
        $runItems
        <div class="history-list">$items</div>
        <p class="history-privacy-note">Prompts, source contents, diagnostics, and peer text are withheld. Retained evidence links use the job’s checked artifact access.</p>
      </section>
    """.trimIndent()
}

private fun renderEvidence(
    label: String,
    evidence: JsonObject?,
    job: Job,
    reports: WebReportContext,
    authorizedArtifacts: List<WebArtifactSummary>?,
    artifactStates: Map<String, RepairEvidenceArtifactState>?,
): String {
    if (evidence == null) return ""
    val kind = safeRepairEvidenceKind(evidence.historyText("kind"))
    val path = evidence.historyText("artifactPath")
    val target = safeRepairEvidenceTarget(path, reports, authorizedArtifacts)
    val artifact = when {
        path.isNullOrBlank() -> "Evidence artifact was not retained."
        target == null -> "Evidence artifact is unavailable."
        artifactStates == null -> "Evidence artifact is unavailable."
        artifactStates[target] == RepairEvidenceArtifactState.CORRUPT -> "Retained evidence is corrupt."
        artifactStates[target] == RepairEvidenceArtifactState.UNAVAILABLE || artifactStates[target] == null ->
            "Retained evidence is unavailable."
        else -> "<a href=\"${artifactHref(job, target)}\">Open retained evidence</a>"
    }
    return "<p class=\"evidence-line\"><b>${label.escapeHtml()}:</b> ${kind.escapeHtml()} evidence · $artifact</p>"
}

private fun safeRepairFailureKind(value: String?): String = when (value) {
    "compile" -> "Compile repair"
    "behavior" -> "Behavior repair"
    else -> "Repair attempt"
}

private fun safeRepairEvidenceKind(value: String?): String = when (value) {
    "compile", "compile-valid" -> "Build validation"
    "behavior", "valid" -> "Behavior validation"
    "retained-regression" -> "Regression validation"
    "crash-recovery" -> "Recovery"
    "no-validated-improvement" -> "Validation"
    else -> "Repair"
}

private fun safeRevisionIdentity(value: String?): String =
    value?.takeIf { it == "root" || it == "baseline" || it.matches(Regex("revision_[0-9]{8}_[a-f0-9]{16}")) }
        ?: "unavailable"

/** Shows the recorded canonical count unchanged; absent or malformed values are never rendered as zero. */
private fun JsonObject.historyCount(name: String, allowZero: Boolean = true): String =
    historyText(name)?.takeIf { it.matches(Regex("0|[1-9][0-9]{0,19}")) && it.toULongOrNull() != null && (allowZero || it != "0") }
        ?: "not reported"

private fun repairRollbackLabel(iteration: JsonObject): String = when (iteration.historyText("disposition")) {
    // Rejection alone carries no canonical restoration state.
    "rejected" -> "Unverified; this history does not record restoration completion or failure."
    "fully_accepted" -> if (repairAttemptLabel(iteration) == "accepted") {
        "Not required; the candidate was accepted."
    } else "Unverified; the accepted disposition lacks a complete canonical assessment."
    "provisional" -> "Not confirmed; the candidate remains provisional."
    "legacy_unverified" -> "Unverified; the legacy record does not establish rollback."
    else -> when (repairAttemptLabel(iteration)) {
        "pending" -> "Pending; completion is not recorded."
        else -> "Unverified; completion or failure is not recorded."
    }
}

private fun repairEvidenceAssurance(
    iteration: JsonObject,
    receiptBindingStates: Map<RepairReceiptBindingIdentity, RepairEvidenceArtifactState>?,
): String {
    return when (iteration.historyText("publicationMode")) {
        "test_only_non_release" -> "Test-only evidence; release completeness is not established."
        "acp_release" -> {
            val invocation = iteration["agentInvocation"] as? JsonObject
            val receiptState = repairReceiptBindingIdentity(iteration)?.let { receiptBindingStates?.get(it) }
            when (receiptState) {
                RepairEvidenceArtifactState.CORRUPT -> "ACP receipt is corrupt; release completeness is not established."
                RepairEvidenceArtifactState.UNAVAILABLE, null -> "ACP receipt is unavailable; release completeness is not established."
                RepairEvidenceArtifactState.AVAILABLE -> {
                    val receiptComplete = (invocation?.get("receiptReleaseComplete") as? JsonPrimitive)?.booleanOrNull == true &&
                        invocation.historyText("terminalOutcome") == "returned-completed"
                    val accepted = repairAttemptLabel(iteration) == "accepted"
                    when {
                        !receiptComplete -> "ACP receipt is available but does not establish release completeness."
                        accepted -> "Release-complete ACP evidence; the retained receipt was verified."
                        else -> "ACP receipt is complete, but repair release acceptance was not established."
                    }
                }
            }
        }
        else -> "Evidence assurance is unavailable; release completeness is not recorded."
    }
}

private fun renderArtifacts(job: Job, artifacts: List<WebArtifactSummary>?): String {
    if (artifacts == null) return "<section class=\"panel artifacts-panel\"><h2>Artifacts</h2><p>Artifact listing is unavailable.</p></section>"
    if (artifacts.isEmpty()) return ""
    val links = artifacts.joinToString("") { artifact ->
        val relative = artifact.relativePath
        "<a class=\"artifact-row\" href=\"${artifactHref(job, relative)}\"><span class=\"artifact-icon\">${artifact.displayName.substringAfterLast('.', "FILE").uppercase().take(4).escapeHtml()}</span><span><strong>${artifact.displayName.escapeHtml()}</strong><small>${relative.escapeHtml()} · ${formatBytes(artifact.sizeBytes)}</small></span><span>↓</span></a>"
    }
    return """
      <section class="panel artifacts-panel">
        <div class="section-heading compact"><span class="step">05</span><div><p class="kicker">Deliverables</p><h2>Artifacts</h2></div><span class="count">${artifacts.size}</span></div>
        <div class="artifact-list">$links</div>
      </section>
    """.trimIndent()
}

private fun renderSourceTree(job: Job, source: SourceTreeView, reports: WebReportContext): String {
    val files = source.files
    val rows = files.joinToString("") { entry ->
        val relative = entry.path
        val depth = relative.count { it == '/' }.coerceAtMost(12)
        val kind = entry.roles.first().wireName.uppercase().take(4)
        "<li class=\"source-depth-$depth\"><a href=\"/jobs/${job.id}/source/${encodePath(relative)}${reports.runId?.let { "?runId=$it" }.orEmpty()}\"><span>$kind</span><code>${relative.escapeHtml()}</code><i>→</i></a></li>"
    }
    val confidence = runCatching {
        source.confidence?.get("projectScore")?.jsonPrimitive?.doubleOrNull?.takeIf { it.isFinite() && it in 0.0..1.0 }
    }.getOrNull()
    return """
      <section class="panel source-tree-panel">
        <div class="section-heading compact"><span class="step">04</span><div><p class="kicker">Reconstructed project</p><h2>Archival source tree</h2></div>${confidence?.let { "<span class=\"count\">${"%.3f".format(java.util.Locale.ROOT, it)} heuristic</span>" }.orEmpty()}</div>
        <p class="tree-note">${files.size} readable project files. Structural heuristic scores are uncalibrated. Recovery accuracy and behavioral equivalence are not established by these scores.</p>
        <ul class="source-tree">$rows</ul>
        ${source.archiveSha256?.let { digest ->
            "<a class=\"button primary archive-download\" href=\"${artifactHref(job, "${reports.artifactPrefix}/source-tree.zip")}?sha256=${digest.escapeHtml()}\">Download verified source archive ↓</a><p class=\"tree-note\">SHA-256: <code>${digest.escapeHtml()}</code>. Verified payload and current source/build identity; not behavioral equivalence or release certification.</p>"
        } ?: "<p class=\"tree-note\">Archive verification is unavailable for the current source/build revision.</p>"}
      </section>
    """.trimIndent()
}

private fun renderReconstructionProgress(progress: JsonObject?): String {
    if (progress == null) return "<section class=\"panel reconstruction-progress\"><h2>Source reconstruction</h2><p>Reconstruction progress is unavailable or has not been generated for this attempt.</p></section>"
    val phase = progress.text("phase")
    fun exactCount(name: String): String {
        val value = progress[name] as? JsonPrimitive ?: return "Not reported"
        if (value.isString) return "Not reported"
        return value.content.takeIf { it.matches(Regex("0|[1-9][0-9]*")) && it.toULongOrNull() != null } ?: "Not reported"
    }
    val completed = exactCount("completed")
    val total = exactCount("total")
    val module = progress.text("module")
    return """
      <section class="panel reconstruction-progress">
        <div><p class="kicker">Source reconstruction · ${phase.escapeHtml()}</p><h2>${completed.escapeHtml()} / ${total.escapeHtml()} modules</h2></div>
        ${if (module.isBlank()) "" else "<code>${module.escapeHtml()}</code>"}
      </section>
    """.trimIndent()
}

private fun reportsFor(job: Job, supplied: WebReportContext?): WebReportContext =
    supplied ?: WebReportContext(job.binaryPath.toAbsolutePath().parent.resolve("reports"))

private fun metric(label: String, value: String, detail: String, score: Double? = null): String {
    val gauge = score?.let {
        "<meter class=\"gauge\" min=\"0\" max=\"1\" value=\"${it.coerceIn(0.0, 1.0)}\" aria-label=\"${label.escapeHtml()} score\"></meter>"
    }.orEmpty()
    return "<div class=\"metric\"><p>${label.escapeHtml()}</p><strong>${value.escapeHtml()}</strong><small>${detail.escapeHtml()}</small>$gauge</div>"
}

private fun statusPill(status: String): String =
    "<span class=\"status-pill ${status.escapeHtml()}\"><i></i>${status.replace('_', ' ').title().escapeHtml()}</span>"

private fun artifactHref(job: Job, relative: String): String =
    "/jobs/${job.id}/artifacts/" + relative.split('/', '\\').joinToString("/") {
        URLEncoder.encode(it, StandardCharsets.UTF_8).replace("+", "%20")
    }

private fun encodePath(relative: String): String = relative.split('/').joinToString("/") {
    URLEncoder.encode(it, StandardCharsets.UTF_8).replace("+", "%20")
}

private fun page(title: String, body: String, script: String = ""): String =
    pageDocument(title, body, script).body

private fun pageDocument(title: String, body: String, script: String = ""): WebApplicationDocument =
    WebApplicationDocument("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>${title.escapeHtml()} · decomp_engine</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <nav class="topbar"><a href="/" class="brand"><span>de</span> decomp_engine</a><span class="build-label">LOCAL WORKBENCH</span></nav>
$body
  <footer class="shell"><span>decomp_engine</span><span>Evidence over assumptions.</span></footer>
  <script>$LEGACY_SESSION_SCRIPT</script>
  ${if (script.isBlank()) "" else "<script>$script</script>"}
</body>
</html>
""", buildList {
        add(LEGACY_SESSION_SCRIPT)
        if (script.isNotBlank()) add(script)
    })

private fun JsonObject.text(name: String): String = get(name)?.jsonPrimitive?.contentOrNull.orEmpty()
private fun JsonElement?.stringContentOrNull(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content

private fun String.escapeHtml(): String =
    replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;")

private fun String.title(): String = split(' ').joinToString(" ") { it.replaceFirstChar(Char::uppercase) }
private fun formatTimestamp(value: String): String = value.replace('T', ' ').removeSuffix("Z").substringBefore('.') + " UTC"
internal fun formatBytes(bytes: Int): String = formatBytes(bytes.toLong())

internal fun formatBytes(bytes: Long): String = when {
    bytes >= 1024 * 1024 -> "%.1f MiB (%d bytes)".format(java.util.Locale.ROOT, bytes / (1024.0 * 1024.0), bytes)
    bytes >= 1024 -> "%.1f KiB (%d bytes)".format(java.util.Locale.ROOT, bytes / 1024.0, bytes)
    bytes == 1L -> "1 byte"
    else -> "$bytes bytes"
}
private fun jsString(value: String): String = "'" + value
    .replace("\\", "\\\\")
    .replace("'", "\\'")
    .replace("<", "\\u003c")
    .replace(">", "\\u003e")
    .replace("&", "\\u0026")
    .replace("\u2028", "\\u2028")
    .replace("\u2029", "\\u2029") + "'"

val APP_CSS = """
:root {
  --ink: #edf0e8;
  --muted: #98a199;
  --void: #0b0e0d;
  --surface: #121715;
  --surface-2: #181e1b;
  --line: #2a332e;
  --acid: #c9f55a;
  --cyan: #72d7d0;
  --danger: #ff7b69;
  --warning: #efbd55;
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: var(--ink);
  background: var(--void);
  font-synthesis: none;
}
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; background: radial-gradient(circle at 85% 8%, rgba(114,215,208,.08), transparent 28rem), var(--void); }
body::before { content: ""; position: fixed; inset: 0; pointer-events: none; opacity: .025; background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 180 180' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='.6'/%3E%3C/svg%3E"); }
a { color: inherit; }
.shell { width: min(1180px, calc(100% - 40px)); margin-inline: auto; }
.topbar { height: 68px; padding: 0 max(20px, calc((100vw - 1180px)/2)); display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--line); background: rgba(11,14,13,.84); backdrop-filter: blur(16px); position: sticky; top: 0; z-index: 10; }
.brand { text-decoration: none; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; letter-spacing: -.04em; }
.brand span { display: inline-grid; place-items: center; width: 28px; height: 28px; margin-right: 8px; color: var(--void); background: var(--acid); border-radius: 4px; }
.build-label, .kicker, .eyebrow, .job-id { font: 700 11px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .12em; text-transform: uppercase; color: var(--muted); }
.hero { padding-block: 88px 54px; }
.eyebrow { color: var(--cyan); display: flex; align-items: center; gap: 9px; }
.signal { width: 7px; height: 7px; background: var(--acid); border-radius: 50%; box-shadow: 0 0 18px var(--acid); }
h1, h2, p { margin-top: 0; }
h1 { margin: 20px 0 24px; font-size: clamp(3rem, 7vw, 6.6rem); line-height: .92; letter-spacing: -.075em; max-width: 900px; }
h1 em { color: var(--acid); font-style: normal; }
.lede { max-width: 650px; color: var(--muted); font-size: 18px; line-height: 1.65; }
.dashboard-grid, .job-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
.panel { border: 1px solid var(--line); border-radius: 14px; background: linear-gradient(145deg, rgba(24,30,27,.96), rgba(15,19,17,.96)); box-shadow: 0 24px 80px rgba(0,0,0,.18); }
.upload-panel, .queue-panel, .overview-panel, .workflow-panel, .evidence-panel, .history-panel, .artifacts-panel, .source-tree-panel { padding: 28px; }
.section-heading { display: flex; align-items: flex-start; gap: 14px; margin-bottom: 28px; }
.section-heading.compact { align-items: center; }
.section-heading h2 { margin: 2px 0 0; font-size: 23px; letter-spacing: -.035em; }
.section-heading .kicker { margin: 0; color: var(--cyan); }
.step { display: grid; place-items: center; flex: 0 0 34px; height: 34px; border: 1px solid #3a463f; border-radius: 50%; font: 700 10px ui-monospace, monospace; color: var(--acid); }
.count { margin-left: auto; display: grid; place-items: center; min-width: 30px; height: 30px; padding: 0 9px; border-radius: 15px; background: #222a26; color: var(--muted); font: 700 12px ui-monospace, monospace; }
.upload-form { display: grid; gap: 14px; }
.drop-zone { min-height: 220px; display: grid; place-items: center; align-content: center; gap: 8px; border: 1px dashed #4a5a51; border-radius: 10px; background: rgba(8,11,9,.5); cursor: pointer; transition: .2s ease; text-align: center; }
.drop-zone:hover { border-color: var(--acid); background: rgba(201,245,90,.035); transform: translateY(-1px); }
.drop-zone input { position: absolute; width: 1px; height: 1px; opacity: 0; }
.drop-zone strong { font-size: 17px; }
.drop-zone span:not(.upload-mark) { color: var(--muted); font-size: 13px; }
.upload-mark { display: grid; place-items: center; width: 46px; height: 46px; border-radius: 50%; background: var(--acid); color: #11160d; font-size: 25px; }
.button { min-height: 48px; padding: 0 19px; border: 0; border-radius: 7px; display: inline-flex; align-items: center; justify-content: center; gap: 14px; font: 750 14px inherit; text-decoration: none; cursor: pointer; transition: .18s ease; }
.button.primary { color: #11160d; background: var(--acid); }
.button.primary:hover { background: #ddff82; transform: translateY(-1px); }
.button.secondary { color: var(--ink); background: #252d29; border: 1px solid #3a463f; }
.button.secondary:hover { border-color: var(--cyan); }
.button:disabled { opacity: .6; cursor: wait; transform: none; }
.button span { margin-left: auto; }
.guardrails { display: flex; flex-wrap: wrap; gap: 7px; margin-top: 18px; }
.guardrails span, .source-tag { padding: 5px 8px; background: #222a26; border-radius: 4px; color: var(--muted); font: 700 10px ui-monospace, monospace; letter-spacing: .05em; text-transform: uppercase; }
.job-list { margin: 0 -8px; }
.recovery-note { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--line); font-size: 13px; }
.recovery-note h3 { margin: 0 0 8px; }
.recovery-note p { color: var(--muted); line-height: 1.5; }
.job-row { display: flex; align-items: center; gap: 13px; padding: 15px 10px; text-decoration: none; border-bottom: 1px solid var(--line); border-radius: 7px; transition: .15s ease; }
.job-row:last-child { border-bottom: 0; }
.job-row:hover { background: #202722; }
.file-glyph { display: grid; place-items: center; flex: 0 0 42px; height: 42px; border: 1px solid #3a463f; border-radius: 6px; font: 800 10px ui-monospace, monospace; color: var(--cyan); }
.job-copy { min-width: 0; flex: 1; }
.job-copy strong, .job-copy small { display: block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.job-copy small { color: var(--muted); margin-top: 5px; font-size: 11px; }
.arrow { color: var(--muted); }
.status-pill { width: max-content; display: inline-flex; align-items: center; gap: 7px; padding: 6px 9px; border-radius: 20px; background: #222a26; color: var(--muted); font: 700 10px ui-monospace, monospace; letter-spacing: .04em; text-transform: uppercase; white-space: nowrap; }
.status-pill i { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.status-pill.complete { color: var(--acid); background: rgba(201,245,90,.09); }
.status-pill.failed { color: var(--danger); background: rgba(255,123,105,.09); }
.status-pill.queued, .status-pill.analyzing { color: var(--warning); background: rgba(239,189,85,.09); }
.empty-state { min-height: 240px; display: grid; place-items: center; align-content: center; color: var(--muted); text-align: center; }
.empty-state span { font-size: 35px; color: var(--acid); }.empty-state strong { margin: 12px 0 5px; color: var(--ink); }.empty-state p { font-size: 13px; }
.job-shell { padding-block: 44px 80px; }.back-link { color: var(--muted); font-size: 13px; text-decoration: none; }.back-link:hover { color: var(--acid); }
.job-header { display: flex; justify-content: space-between; gap: 28px; align-items: flex-end; padding: 45px 0 28px; }
.job-header h1 { font-size: clamp(2.8rem, 6vw, 5rem); margin: 13px 0 12px; word-break: break-word; }.job-id { margin: 0; text-transform: none; letter-spacing: .04em; }
.job-actions { display: flex; align-items: center; gap: 12px; padding-bottom: 8px; }.job-actions form { margin: 0; }
.status-note { display: flex; gap: 10px; align-items: center; margin-bottom: 18px; padding: 13px 16px; border: 1px solid var(--line); border-radius: 8px; color: var(--muted); font-size: 13px; }.status-note span { width: 7px; height: 7px; border-radius: 50%; background: var(--cyan); }.status-note.failed span { background: var(--danger); }
.metadata-grid { display: grid; grid-template-columns: 1fr 1fr; margin: 0; }.datum { padding: 15px 0; border-bottom: 1px solid var(--line); }.datum:nth-child(odd) { padding-right: 20px; }.datum dt { color: var(--muted); font: 700 10px ui-monospace, monospace; text-transform: uppercase; letter-spacing: .06em; }.datum dd { margin: 7px 0 0; font-weight: 650; overflow-wrap: anywhere; }
.workflow-list { list-style: none; padding: 0; margin: 0; }.workflow-list li { display: flex; gap: 14px; padding: 13px 0; border-bottom: 1px solid var(--line); }.workflow-list li:last-child { border: 0; }.workflow-list li > span { color: var(--acid); font: 700 11px ui-monospace, monospace; }.workflow-list strong { font-size: 14px; }.workflow-list p { margin: 4px 0 0; color: var(--muted); font-size: 12px; line-height: 1.45; }
.evidence-panel, .history-panel, .artifacts-panel { margin-top: 18px; }.pending-evidence { color: var(--muted); }
.text-link { margin-left: auto; color: var(--acid); font-size: 12px; text-decoration: none; }
.metric-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 24px; }.metric { min-height: 126px; padding: 16px; border: 1px solid var(--line); border-radius: 8px; background: rgba(8,11,9,.35); }.metric p, .metric small { color: var(--muted); font-size: 11px; }.metric strong { display: block; margin: 12px 0 4px; font-size: 30px; letter-spacing: -.05em; overflow-wrap: anywhere; }.gauge { display: block; width: 100%; height: 6px; margin-top: 13px; accent-color: var(--acid); }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }table { width: 100%; border-collapse: collapse; font-size: 12px; }th { color: var(--muted); background: #101411; font: 700 9px ui-monospace, monospace; letter-spacing: .07em; text-transform: uppercase; text-align: left; }th, td { padding: 12px; border-bottom: 1px solid var(--line); white-space: nowrap; }tbody tr:last-child td { border: 0; }.exploration-table tbody tr:last-child th { border: 0; }.exploration-table tbody th { color: inherit; background: none; font: inherit; letter-spacing: normal; text-transform: none; }.exploration-table caption { padding: 10px 12px; color: var(--muted); font-size: 11px; text-align: left; }code { font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #c9d0ca; }.source-tag.angr { color: var(--cyan); }.source-tag.mutation { color: var(--warning); }.source-tag.static_hint { color: #ba9cff; }.source-tag.seed { color: var(--acid); }.table-note { color: var(--muted); font-size: 11px; margin: 12px 0 0; }
.history-list { display: grid; gap: 10px; }.history-item { display: grid; grid-template-columns: minmax(40px, max-content) 1fr; gap: 15px; padding: 17px; border: 1px solid var(--line); border-radius: 8px; }.history-index { display: grid; place-items: center; min-width: 32px; width: max-content; height: 32px; padding: 0 6px; box-sizing: border-box; border-radius: 16px; background: #252d28; color: var(--acid); font: 700 11px ui-monospace, monospace; }.history-title { display: flex; align-items: center; justify-content: space-between; }.history-item p { color: var(--muted); font-size: 12px; }.evidence-line { display: grid; gap: 5px; padding: 9px 11px; border-left: 2px solid var(--cyan); background: rgba(114,215,208,.04); }.evidence-line b { color: var(--ink); }.regressions { margin-bottom: 0; }
.artifact-list { display: grid; grid-template-columns: 1fr 1fr; gap: 9px; }.artifact-row { display: flex; align-items: center; gap: 12px; padding: 13px; border: 1px solid var(--line); border-radius: 8px; text-decoration: none; transition: .15s; }.artifact-row:hover { border-color: #526157; background: #202722; }.artifact-row > span:last-child { margin-left: auto; color: var(--acid); }.artifact-icon { display: grid; place-items: center; width: 38px; height: 38px; border-radius: 5px; background: #252d28; color: var(--cyan); font: 700 9px ui-monospace, monospace; }.artifact-row strong, .artifact-row small { display: block; }.artifact-row small { margin-top: 4px; color: var(--muted); font-size: 10px; }
.source-tree-panel { margin-top: 18px; }.tree-note { color: var(--muted); font-size: 13px; }.source-tree { list-style: none; padding: 0; margin: 18px 0; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }.source-tree li + li { border-top: 1px solid var(--line); }.source-tree a { display: grid; grid-template-columns: 42px 1fr 20px; gap: 11px; align-items: center; min-height: 43px; padding: 7px 12px; text-decoration: none; background: rgba(8,11,9,.25); }.source-depth-1 a { padding-left: 30px; }.source-depth-2 a { padding-left: 48px; }.source-depth-3 a { padding-left: 66px; }.source-depth-4 a { padding-left: 84px; }.source-depth-5 a { padding-left: 102px; }.source-depth-6 a { padding-left: 120px; }.source-depth-7 a { padding-left: 138px; }.source-depth-8 a { padding-left: 156px; }.source-depth-9 a { padding-left: 174px; }.source-depth-10 a { padding-left: 192px; }.source-depth-11 a { padding-left: 210px; }.source-depth-12 a { padding-left: 228px; }.source-tree a:hover { background: #202722; }.source-tree span { color: var(--cyan); font: 700 9px ui-monospace, monospace; }.source-tree i { color: var(--acid); font-style: normal; }.archive-download { width: max-content; }.source-shell { padding-block: 44px 80px; }.source-heading { display: flex; align-items: flex-end; justify-content: space-between; gap: 20px; padding: 42px 0 24px; }.source-heading h1 { margin: 8px 0 0; font: 700 clamp(1.8rem,4vw,3.5rem)/1.05 ui-monospace, monospace; letter-spacing: -.05em; }.source-view { overflow: auto; min-height: 420px; padding: 24px; border: 1px solid var(--line); border-radius: 10px; background: #080b09; line-height: 1.55; tab-size: 4; }.source-view code { font-size: 12px; color: #dbe2dc; }
.reconstruction-progress { margin-top: 18px; padding: 20px 28px; display: flex; align-items: center; justify-content: space-between; }.reconstruction-progress h2 { margin: 5px 0 0; }.source-provenance { display: grid; grid-template-columns: repeat(3,1fr); gap: 10px; margin-bottom: 16px; }.source-provenance span { padding: 12px; border: 1px solid var(--line); border-radius: 7px; color: var(--muted); font: 11px ui-monospace,monospace; }.source-provenance b { display: block; margin-bottom: 6px; color: var(--cyan); text-transform: uppercase; font-size: 9px; }
.spinner { width: 12px; height: 12px; border: 2px solid rgba(0,0,0,.25); border-top-color: #111; border-radius: 50%; animation: spin .8s linear infinite; }@keyframes spin { to { transform: rotate(360deg); } }
.error-shell { display: grid; place-items: start; align-content: center; min-height: calc(100vh - 150px); max-width: 760px; }.error-shell h1 { font-size: 58px; margin: 5px 0 20px; }.error-shell > p:not(.error-code) { color: var(--muted); font-size: 17px; }.error-code { color: var(--danger); font: 700 12px ui-monospace, monospace; }.error-shell .button { margin-top: 20px; }
footer { display: flex; justify-content: space-between; padding-block: 32px; margin-top: 60px; border-top: 1px solid var(--line); color: var(--muted); font: 700 10px ui-monospace, monospace; letter-spacing: .08em; text-transform: uppercase; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }
.history-panel code { overflow-wrap: anywhere; word-break: break-word; }.history-item > div { min-width: 0; }.history-item .history-title { flex-wrap: wrap; gap: 8px; }
@media (max-width: 820px) { .dashboard-grid, .job-grid { grid-template-columns: 1fr; }.hero { padding-top: 58px; }.job-header { align-items: flex-start; flex-direction: column; }.job-actions { align-items: flex-start; flex-direction: column; }.metric-grid { grid-template-columns: 1fr 1fr; }.artifact-list { grid-template-columns: 1fr; }.build-label { display: none; } }
@media (max-width: 520px) { .shell { width: min(100% - 24px, 1180px); }.upload-panel, .queue-panel, .overview-panel, .workflow-panel, .evidence-panel, .history-panel, .artifacts-panel, .source-tree-panel { padding: 19px; }.metric-grid, .metadata-grid { grid-template-columns: 1fr; }.datum:nth-child(odd) { padding-right: 0; }h1 { font-size: 3rem; }.job-row .status-pill { display: none; }.source-heading { align-items: flex-start; flex-direction: column; } }
""".trimIndent()
