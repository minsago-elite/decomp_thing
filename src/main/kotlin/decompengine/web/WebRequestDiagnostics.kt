package decompengine.web

/** A request ID is the only connection between public failures and server diagnostics.
 * Never put a request target, header, rejected value, exception, or persisted message on this line.
 */
private val canonicalRequestId = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

private val publicErrorCodes = setOf(
    "ARTIFACT_CHANGED", "BODY_TOO_LARGE", "BOOTSTRAP_EXPIRED", "BOOTSTRAP_REQUIRED", "CSRF_DENIED",
    "CURSOR_EXPIRED", "EVENT_GAP", "FORWARDED_HEADERS_DENIED", "HOST_DENIED", "IDEMPOTENCY_CONFLICT",
    "INTERNAL_ERROR", "INVALID_CURSOR", "INVALID_ELF", "INVALID_HEADER", "INVALID_IDEMPOTENCY_KEY",
    "INVALID_REQUEST", "INVALID_STORAGE_ENTRY", "INVALID_UPLOAD", "INVALID_UPLOAD_ID", "JOB_NOT_FOUND",
    "JOB_RECORD_UNAVAILABLE", "JOB_STORAGE_UNAVAILABLE", "LISTING_BUSY", "LISTING_LIMIT", "MALFORMED_JSON",
    "METHOD_NOT_ALLOWED", "NOT_FOUND", "ORIGIN_DENIED", "PIN_RECEIPT_CAPACITY", "PRECONDITION_REQUIRED",
    "OPERATOR_INSPECTION_REJECTED", "OPERATOR_INSPECTION_UNAVAILABLE",
    "PROXY_BASE_PATH_MISMATCH", "PROXY_FORWARDING_INVALID", "PROXY_PEER_DENIED",
    "PROGRESS_UNAVAILABLE", "RECOVERY_REQUIRED", "RECOVERY_INSPECTION_BUSY", "REPORT_CHANGED", "RUN_NOT_FOUND", "SERVER_DRAINING", "VALIDATION_REPORT_BUSY",
    "SESSION_EXPIRED", "SESSION_LIMIT", "SESSION_REQUIRED", "STREAM_LIMIT", "UNSUPPORTED_HEADER",
    "UNSUPPORTED_MEDIA_TYPE", "UPLOAD_CAPACITY", "JOB_LIBRARY_FULL", "UPLOAD_ID_REUSED", "UPLOAD_RECEIPT_UNAVAILABLE",
    "UPLOAD_STORAGE", "UPLOAD_TOO_LARGE", "VALIDATION_FAILED", "VERSION_CONFLICT",
    "UI_ASSET_NOT_FOUND", "UI_ASSET_UNAVAILABLE", "NOT_ACCEPTABLE", "STREAMS_DRAINING",
    "UPLOAD_PROGRESS_CAPACITY", "LISTING_UNAVAILABLE", "CORRUPT_WORKFLOW_STATE",
    // Storage/public projection codes are emitted by WebJobService and UploadServer too.
    "LEGACY_INTERRUPTED", "LEGACY_RECOVERY_REQUIRED", "PUBLICATION_PENDING", "RECOVERY_REQUIRED",
    "CORRUPT_LEGACY_JOB", "UPLOAD_STAGING_RECOVERY_REQUIRED", "STORE_LIMIT", "STORE_DURABILITY_UNAVAILABLE", "PERSISTENCE_FAILED", "SERVICE_NOT_INITIALIZED",
    "SERVICE_STOPPED", "PROGRESS_RETENTION_FAILED", "VERSION_CONFLICT", "PROGRESS_UNAVAILABLE",
    "STORAGE_ACCOUNTING_UNAVAILABLE", "INPUT_REVISION_UNAVAILABLE", "SHUTDOWN_INCOMPLETE",
    "SERVER_BUSY", "HEADERS_TOO_LARGE", "AGENT_PREFLIGHT_IN_PROGRESS", "CANCELLATION_RECEIPT_CAPACITY",
)

/** The closed public vocabulary; anything else is counted and logged as UNCLASSIFIED. */
internal fun publicWebFailureCode(code: String): String = code.takeIf(publicErrorCodes::contains) ?: "UNCLASSIFIED"

private val diagnosticExecutor = java.util.concurrent.ThreadPoolExecutor(
    1, 1, 0L, java.util.concurrent.TimeUnit.MILLISECONDS,
    java.util.concurrent.ArrayBlockingQueue<Runnable>(256),
    { task -> Thread(task, "decomp-web-diagnostics").apply { isDaemon = true } },
    java.util.concurrent.ThreadPoolExecutor.DiscardPolicy(),
)

/** Finite private listing refusal stages; never include caller or persisted values. */
internal enum class WebListingRefusalBoundary(val label: String) {
    WORKFLOW_EPOCH("workflow_epoch"), SERVICE_EPOCH("service_epoch"),
    WORKFLOW_CAPTURE("workflow_capture"), LEGACY_METADATA("legacy_metadata"),
    ELF_CATEGORIES("elf_categories"), ORGANIZATION("organization"),
    WORKFLOW_VERSION("workflow_version"), REPORT_CONTEXT("report_context"),
}

internal fun recordWebListingRefusal(boundary: WebListingRefusalBoundary, output: (String) -> Unit) {
    val line = "web-listing-refusal boundary=${boundary.label}"
    diagnosticExecutor.execute { try { output(line) } catch (_: Exception) { } }
}

internal fun recordWebRequestFailure(
    requestId: String,
    status: Int,
    code: String,
    output: (String) -> Unit,
) {
    if (!canonicalRequestId.matches(requestId)) return
    val safeStatus = status.takeIf { it in 400..599 } ?: 500
    val safeCode = publicWebFailureCode(code)
    val line = "web-http-failure request_id=$requestId status=$safeStatus code=$safeCode"
    // Queueing is bounded and nonblocking, so a stalled sink cannot delay the response.
    diagnosticExecutor.execute { try { output(line) } catch (_: Exception) { } }
}

/** Aggregate capacity lines are built only from counts and fixed names by WebCapacityMetrics. */
internal fun recordWebCapacityEvent(line: String, output: (String) -> Unit) {
    if (!line.matches(Regex("web-(?:capacity-summary|overload)(?: [a-z_]+=[0-9]+)+"))) return
    diagnosticExecutor.execute { try { output(line) } catch (_: Exception) { } }
}
