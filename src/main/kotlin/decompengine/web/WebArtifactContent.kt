package decompengine.web

import com.sun.net.httpserver.HttpExchange
import decompengine.repair.StableFileChangedException
import decompengine.jobs.WorkflowJobInspection
import java.util.UUID
import java.util.concurrent.CancellationException

/** The job service as an artifact store; every call authorizes the job and attempt before touching storage. */
internal class WebJobArtifactStore(private val jobs: WebJobService) : WebArtifactStore {
    override fun attempts(jobId: String) = when (val inspection = jobs.inspectDurableJob(jobId)) {
        is WorkflowJobInspection.Available -> inspection.snapshot.attempts
        is WorkflowJobInspection.Unavailable -> throw WebAccessDenied(404, "NOT_FOUND", "The requested job is unavailable.")
    }
    override fun present(jobId: String, runId: String, path: String) = jobs.runArtifactPresent(jobId, runId, path)
    override fun stream(jobId: String, runId: String, path: String, declaredSize: (Long) -> Unit,
        consume: (ByteArray, Int) -> Unit, cancellationCheck: () -> Unit) =
        jobs.streamRunArtifact(jobId, runId, path, declaredSize, consume, cancellationCheck)
    override fun revisionCommitments(jobId: String, runId: String, revisionId: String, budget: WebArtifactReadBudget): Pair<String, String?>? = try {
        jobs.readArtifactRevisionSources(jobId, runId, revisionId, budget).let { it.manifestSha256 to it.buildContractSha256 }
    } catch (failure: Exception) {
        if (failure is InterruptedException || failure is CancellationException) throw failure
        null // Unavailable or inconsistent metadata is reported as not verified, never as verified.
    }
}

/** One satisfiable byte range (inclusive end) of a representation of [size] bytes. */
internal data class WebByteRange(val start: Long, val endInclusive: Long) {
    val length: Long get() = endInclusive - start + 1
}

/**
 * Parse one `bytes` range. Unsupported or malformed syntax returns null so the complete representation is sent
 * (RFC 9110 permits ignoring Range); an unsatisfiable range throws 416.
 */
internal fun parseWebByteRange(header: String, size: Long): WebByteRange? {
    val match = Regex("bytes=(?:(0|[1-9][0-9]{0,18})-(0|[1-9][0-9]{0,18})?|-(0|[1-9][0-9]{0,18}))").matchEntire(header.trim()) ?: return null
    val (first, last, suffix) = match.destructured
    val range = if (suffix.isNotEmpty()) {
        val count = suffix.toLongOrNull() ?: return null
        if (count == 0L || size == 0L) null else WebByteRange(maxOf(0, size - count), size - 1)
    } else {
        val start = first.toLongOrNull() ?: return null
        val end = if (last.isEmpty()) size - 1 else (last.toLongOrNull() ?: return null).coerceAtMost(size - 1)
        if (last.isNotEmpty() && (last.toLongOrNull() ?: return null) < start) return null
        if (start >= size) null else WebByteRange(start, end)
    }
    return range ?: throw WebRangeNotSatisfiable()
}

internal class WebRangeNotSatisfiable : RuntimeException("range is not satisfiable")

internal class WebArtifactProjectionTooLarge : RuntimeException("report exceeds its projection limit")

/** Shared admission for artifact hashing (catalog, detail, content and archive observations), released on success or failure. */
internal class WebArtifactDownloads(private val maximum: Int = 4, private val perSession: Int = 2) {
    private val active = HashMap<String, Int>()
    private var total = 0

    fun <T> admit(sessionId: String, work: () -> T): T {
        synchronized(this) {
            if (total >= maximum || (active[sessionId] ?: 0) >= perSession) {
                throw WebAccessDenied(429, "DOWNLOAD_LIMIT", "Artifact read capacity is in use. Finish or cancel another artifact read, then retry.")
            }
            total++; active[sessionId] = (active[sessionId] ?: 0) + 1
        }
        try { return work() } finally {
            synchronized(this) {
                total--
                val remaining = (active[sessionId] ?: 1) - 1
                if (remaining == 0) active.remove(sessionId) else active[sessionId] = remaining
            }
        }
    }

    fun activeCount(): Int = synchronized(this) { total }
}

/**
 * Digest-bound artifact delivery. A first pinned pass confirms the listed digest before any header is sent;
 * the second pass streams with a held-back final chunk that is written only after that pass also reproduces the
 * digest and unchanged file identity. A changed or interrupted stream is closed short of its declared length.
 * Report families are instead buffered within their projection limit by the first pass and served as the shared
 * redacted report projection; their validators then describe the projection, never the stored bytes.
 */
internal class WebArtifactContent(private val store: WebArtifactStore,
    private val maximumBytes: Long = WebArtifactCatalog.MAXIMUM_ARTIFACT_BYTES) {

    fun send(exchange: HttpExchange, jobId: String, artifactId: String) {
        val headers = exchange.requestHeaders
        if (headers.keys.any { it.equals("If-Modified-Since", true) || it.equals("If-Unmodified-Since", true) }) {
            throw WebAccessDenied(400, "UNSUPPORTED_HEADER", "Artifact downloads use strong ETag preconditions; date preconditions are unsupported.")
        }
        for (name in listOf("Range", "If-Range", "If-Match", "If-None-Match")) {
            val values = headers[name] ?: continue
            if (values.size != 1 || values.single().length > 1024) throw WebAccessDenied(400, "INVALID_HEADER", "A conditional or range header is repeated or too long.")
        }
        val selection = resolveWebArtifact(store, jobId, artifactId)
        // A bound receipt has a known digest. Let the pinned open distinguish loss from replacement.
        if (selection.family != WebArtifactFamily.RECEIPT &&
            !store.present(jobId, selection.attempt.runId, selection.path)) webArtifactUnavailable()
        val cancellation = webExchangeCancellation(exchange)
        val deadline = WebRequestDeadline.of(exchange)
        val family = selection.family
        val progress = family == WebArtifactFamily.PROGRESS
        var size = -1L
        // Report families are buffered within their projection limit, against this request's read budget, so the
        // projection is computed from exactly the bytes whose digest pass 1 reproduces.
        var stored: java.io.ByteArrayOutputStream? = null
        val receipt = family == WebArtifactFamily.RECEIPT
        val read = try {
            store.readForProjection(jobId, selection.attempt.runId, selection.path, selection.sha256.takeIf { receipt }, {
                if (it > maximumBytes) throw WebArtifactTooLarge()
                if (family.redactedContent && !receipt) {
                    if (it > WebReportProjection.limit(progress)) throw WebArtifactProjectionTooLarge()
                    WebArtifactReadBudget(WebReportProjection.limit(progress), cancellation).reserve(it)
                    stored = java.io.ByteArrayOutputStream(it.toInt())
                }
                size = it
            }, { bytes, count ->
                deadline?.renew()
                stored?.let { buffer -> check(buffer.size() + count <= size) { "artifact grew" }; buffer.write(bytes, 0, count) }
            }, cancellation)
        } catch (failure: Exception) {
            if (failure is WebAccessDenied || failure is CancellationException || failure is InterruptedException) throw failure
            if (selection.family == WebArtifactFamily.RECEIPT) {
                if (failure is decompengine.repair.StableHashTargetAbsentException) webArtifactUnavailable()
                if (failure is StableFileChangedException) webArtifactChanged()
            }
            if (failure is WebArtifactTooLarge) throw WebAccessDenied(413, "ARTIFACT_TOO_LARGE", "The artifact exceeds the download byte ceiling.")
            if (failure is WebArtifactProjectionTooLarge) webArtifactProjectionUnavailable()
            throw WebAccessDenied(503, "ARTIFACT_UNAVAILABLE", "The artifact could not be read consistently. Refresh the artifact catalog.")
        }
        // The stored commitment is confirmed before any projection, header or body byte.
        val observed = read.digest
        if (observed.sha256 != selection.sha256 || observed.size != size) webArtifactChanged()
        val projected = if (receipt) read.receiptSummary ?: webArtifactProjectionUnavailable() else stored?.let { buffer ->
            val bytes = buffer.toByteArray()
            if (bytes.size.toLong() != size) webArtifactChanged()
            try { WebReportProjection.project(progress, bytes, WebRedactionPolicy.of(exchange)) } catch (failure: Exception) {
                if (failure is CancellationException || failure is InterruptedException) throw failure
                webArtifactProjectionUnavailable() // Never a raw fallback.
            }
        }
        // Validators, lengths and ranges describe the representation actually served.
        val servedSha256 = projected?.let(WebExplorationArtifact::sha256) ?: selection.sha256
        val servedSize = projected?.size?.toLong() ?: size
        val etag = "\"$servedSha256\""
        // RFC 9110: If-Match uses strong comparison; If-None-Match uses weak comparison (a W/ prefix still matches).
        fun matches(value: String) = value.split(',').any { it.trim() == "*" || it.trim() == etag }
        fun weaklyMatches(value: String) = value.split(',').any { it.trim() == "*" || it.trim().removePrefix("W/") == etag }
        headers.getFirst("If-Match")?.let { if (!matches(it)) throw WebAccessDenied(412, "PRECONDITION_FAILED", "The artifact representation does not match If-Match.") }
        val notModified = headers.getFirst("If-None-Match")?.let(::weaklyMatches) == true
        val ifRange = headers.getFirst("If-Range")
        val range = if (notModified || exchange.requestMethod == "HEAD" || (ifRange != null && ifRange.trim() != etag)) null else try {
            headers.getFirst("Range")?.let { parseWebByteRange(it, servedSize) }
        } catch (_: WebRangeNotSatisfiable) {
            webApiHeaders(exchange, UUID.randomUUID().toString())
            exchange.responseHeaders.set("Content-Range", "bytes */$servedSize")
            throw WebAccessDenied(416, "RANGE_NOT_SATISFIABLE", "The requested byte range is outside this artifact.")
        }
        val name = java.net.URLEncoder.encode(family.displayName, Charsets.UTF_8).replace("+", "%20").replace("*", "%2A")
        webApiHeaders(exchange, UUID.randomUUID().toString())
        exchange.responseHeaders.set("ETag", etag)
        exchange.responseHeaders.set("Accept-Ranges", "bytes")
        exchange.responseHeaders.set("X-Decomp-Artifact-ID", selection.artifactId)
        exchange.responseHeaders.set("X-Decomp-Content-SHA256", servedSha256)
        exchange.responseHeaders.set("X-Decomp-Artifact-SHA256", selection.sha256)
        exchange.responseHeaders.set("X-Decomp-Content-Projection", if (projected != null) WebReportProjection.REDACTED else WebReportProjection.VERBATIM)
        // The listed media type stays metadata; the transport is always an inert attachment.
        exchange.responseHeaders.set("Content-Type", "application/octet-stream")
        exchange.responseHeaders.set("Content-Disposition", "attachment; filename=\"${family.displayName}\"; filename*=UTF-8''$name")
        try {
            if (notModified) { exchange.responseHeaders.remove("Content-Type"); exchange.sendResponseHeaders(304, -1); return }
            val length = range?.length ?: servedSize
            exchange.responseHeaders.set("Content-Length", length.toString())
            range?.let { exchange.responseHeaders.set("Content-Range", "bytes ${it.start}-${it.endInclusive}/$servedSize") }
            val status = if (range == null) 200 else 206
            if (exchange.requestMethod == "HEAD" || length == 0L) { exchange.sendResponseHeaders(status, -1); return }
            exchange.sendResponseHeaders(status, length)
            val slice = range ?: WebByteRange(0, servedSize - 1)
            if (projected != null) {
                exchange.responseBody.write(projected, slice.start.toInt(), slice.length.toInt())
                exchange.responseBody.flush()
            } else stream(exchange, selection, size, slice, cancellation)
        } finally { exchange.close() }
    }

    private fun stream(exchange: HttpExchange, selection: WebArtifactSelection, size: Long, range: WebByteRange, cancellation: () -> Unit) {
        val output = exchange.responseBody
        val deadline = WebRequestDeadline.of(exchange)
        val forwarder = WebRangeForwarder(range, { output.write(it) }, { deadline?.renew() })
        val digest = store.stream(selection.jobId, selection.attempt.runId, selection.path, {
            if (it != size) webArtifactChanged()
        }, forwarder::accept, cancellation)
        // The final bytes are released only after the complete pass reproduced the listed digest and identity.
        if (digest.sha256 != selection.sha256 || digest.size != size) throw IllegalStateException("artifact changed while streaming")
        check(forwarder.finish() == range.length)
        output.flush()
    }

}

/** Stops hashing or streaming once the handler is interrupted or this exchange's own deadline closed it. */
internal fun webExchangeCancellation(exchange: Any): () -> Unit {
    val deadline = WebRequestDeadline.of(exchange)
    return {
        if (Thread.currentThread().isInterrupted) throw CancellationException("artifact read interrupted")
        if (deadline?.expired == true) throw CancellationException("artifact read deadline expired")
    }
}

/**
 * Forwards the selected byte range of a verification pass, holding back its final slice until [finish]. Every
 * consumed chunk, including chunks outside the range, reports progress so a long verification keeps its deadline.
 */
internal class WebRangeForwarder(private val range: WebByteRange, private val write: (ByteArray) -> Unit, private val progress: () -> Unit) {
    private var pending: ByteArray? = null
    private var position = 0L
    private var written = 0L

    fun accept(buffer: ByteArray, count: Int) {
        val chunkStart = position; val chunkEnd = position + count - 1
        position += count
        val from = maxOf(chunkStart, range.start); val to = minOf(chunkEnd, range.endInclusive)
        if (from <= to) {
            pending?.let { write(it); written += it.size }
            pending = buffer.copyOfRange((from - chunkStart).toInt(), (to - chunkStart + 1).toInt())
        }
        progress()
    }

    /** Releases the held-back slice; call only after the pass has been verified. Returns the bytes written. */
    fun finish(): Long {
        pending?.let { write(it); written += it.size }
        pending = null
        return written
    }
}
