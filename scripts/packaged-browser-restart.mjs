import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

const RUN = 'run_fixture_3';
/** Visible markers of each connection condition (frontend copy); a condition must show its own and no other (#525). */
export const CONDITION_NOTICES = Object.freeze({
  offline: 'Browser reports offline. Activity reads are suspended.',
  reconnecting: 'Reconnecting activity: retry ',
  restarted: 'Application instance changed.',
});
const CONNECTION_AGAIN = 'The browser reports a connection again.';
export const MAX_REPORT_BYTES = 512 * 1024;
const DOCUMENT_POLICIES_ENCODING = 'csp-document-policies-from-document-requests/v1';
const DOCUMENT_POLICIES_MARKER = '__cspDocumentPoliciesEncoding';

/** Replace-by-rename publication, so a reader never observes a partial progress journal. */
export async function publishAtomically(path, text, fsApi = fs) {
  const publication = path + '.browser-publication';
  await fsApi.rm(publication, { force: true });
  await fsApi.writeFile(publication, text, { flag: 'wx', mode: 0o600 });
  await fsApi.rename(publication, path);
}

/** Finds one local-bootstrap handoff in captured JVM output; returns null if absent. */
export function findBootstrap(output, origin) {
  const prefix = origin + '/nested/#bootstrap=';
  const url = String(output).split(/\s+/).find(part => part.startsWith(prefix) && /^[A-Za-z0-9_-]+$/.test(part.slice(prefix.length)));
  return url ? { url, token: url.slice(prefix.length) } : null;
}

/** In-page expression that applies a bootstrap token through the document's hash-change path. */
export const bootstrapHashExpression = token => {
  assert.match(token, /^[A-Za-z0-9_-]+$/, 'Bootstrap token is malformed');
  return `location.hash = ${JSON.stringify('#bootstrap=' + token)}`;
};

/** Graceful means exactly one SIGTERM, then a normal JVM exit; never a kill escalation. */
export function assertGracefulShutdown({ signalsSent, exitCode, signalCode }) {
  assert.deepEqual(signalsSent, ['SIGTERM'], 'Restart must send exactly one SIGTERM and no other signal');
  const clean = (exitCode === 0 || exitCode === 143) && signalCode === null || exitCode === null && signalCode === 'SIGTERM';
  assert.ok(clean, `Application did not exit as a graceful SIGTERM shutdown: code=${exitCode} signal=${signalCode}`);
  return { signalsSent: ['SIGTERM'], exitCode, signalCode };
}

export function scrubTokens(value, tokens) {
  const live = tokens.filter(Boolean);
  const text = value => {
    let safe = value.replaceAll(/#bootstrap=[A-Za-z0-9_-]+/g, '#bootstrap=[redacted]');
    for (const token of live) safe = safe.replaceAll(token, '[redacted]');
    return safe;
  };
  if (Array.isArray(value)) return value.map(item => scrubTokens(item, tokens));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrubTokens(v, tokens)]));
  return typeof value === 'string' ? text(value) : value;
}

/** Keeps a retained report under a byte bound by replacing request lists with counts. */
export function boundReport(report, maxBytes = MAX_REPORT_BYTES) {
  if (Buffer.byteLength(JSON.stringify(report), 'utf8') <= maxBytes) return report;
  const bounded = structuredClone(report);
  // Each target records the same response-policy entries twice. On oversized reports only,
  // encode the duplicate as a versioned reconstruction marker; request records themselves
  // (including headers, failures, and odd shapes) remain untouched.
  const inspectedTargets = bounded.mode === 'audit' && Array.isArray(bounded.contentSecurityPolicy?.inspectedTargets)
    ? bounded.contentSecurityPolicy.inspectedTargets : [];
  for (const target of inspectedTargets) {
    if (!target || typeof target !== 'object' || Array.isArray(target) ||
        Object.hasOwn(target, DOCUMENT_POLICIES_MARKER) ||
        !Array.isArray(target.documentRequests) || !Array.isArray(target.documentPolicies) ||
        !target.documentRequests.every(request => request && typeof request === 'object' && !Array.isArray(request) && !Object.hasOwn(request, DOCUMENT_POLICIES_MARKER))) continue;
    const policies = target.documentRequests.filter(request => request.source !== null);
    if (JSON.stringify(target.documentPolicies) === JSON.stringify(policies)) {
      const marker = { [DOCUMENT_POLICIES_MARKER]: DOCUMENT_POLICIES_ENCODING, count: policies.length };
      if (Buffer.byteLength(JSON.stringify(target.documentPolicies), 'utf8') > Buffer.byteLength(JSON.stringify(marker), 'utf8')) {
        target.documentPolicies = marker;
      }
    }
  }
  if (bounded.requests) bounded.requests = Object.fromEntries(Object.entries(bounded.requests)
    .map(([name, list]) => [name, Array.isArray(list) ? { count: list.length, truncated: true } : list]));
  const boundedBytes = Buffer.byteLength(JSON.stringify(bounded), 'utf8');
  const largestFields = Object.entries(bounded).map(([name, value]) => [name, Buffer.byteLength(JSON.stringify(value), 'utf8')])
    .sort((left, right) => right[1] - left[1]).slice(0, 5);
  if (boundedBytes > maxBytes) {
    const measure = () => Buffer.byteLength(JSON.stringify(bounded), 'utf8');
    const diagnostics = largeDiagnostics(bounded);
    if (diagnostics.length && excerptDiagnostics(bounded, diagnostics, maxBytes, measure)) return bounded;
  }
  assert.ok(boundedBytes <= maxBytes, `Report exceeds its byte bound after truncation (${boundedBytes}/${maxBytes} bytes; largest fields ${JSON.stringify(largestFields)})`);
  return bounded;
}

const DIAGNOSTIC_KEYS = ['error', 'applicationError', 'browserError', 'viteError', 'workCleanupError'];

/** Scrubbed diagnostic strings over 4 KiB (top-level and cleanupErrors entries), indexed for UTF-8-safe excerpts. */
function largeDiagnostics(target) {
  const diagnostics = [];
  const addDiagnostic = (name, key, value, set) => {
    if (typeof value !== 'string' || !value) return;
    const serializedBytes = Buffer.byteLength(JSON.stringify(value), 'utf8') - 2;
    // Short diagnostics are more useful intact; the excerpt metadata itself would cost more.
    if (serializedBytes <= 4096) return;
    const byteOffsets = [0];
    const codeUnitOffsets = [0];
    let codeUnits = 0;
    let codePoints = 0;
    let originalBytes = 0;
    for (const character of value) {
      const point = character.codePointAt(0);
      const bytes = point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
      codeUnits += character.length;
      originalBytes += bytes;
      codePoints++;
      if (codePoints % 256 === 0) {
        byteOffsets.push(originalBytes);
        codeUnitOffsets.push(codeUnits);
      }
    }
    if (byteOffsets.at(-1) !== originalBytes) {
      byteOffsets.push(originalBytes);
      codeUnitOffsets.push(codeUnits);
    }
    diagnostics.push({ name, key, value, set, byteOffsets, codeUnitOffsets, originalBytes,
      serializedBytes, sha256: createHash('sha256').update(value, 'utf8').digest('hex') });
  };
  for (const name of DIAGNOSTIC_KEYS) {
    addDiagnostic(name, name, target[name], value => { target[name] = value; });
  }
  if (Array.isArray(target.cleanupErrors)) target.cleanupErrors.forEach((value, index) => {
    addDiagnostic(`cleanupErrors[${index}]`, 'cleanupErrors', value, next => { target.cleanupErrors[index] = next; });
  });
  return diagnostics;
}

/** Head and tail of one diagnostic within budget UTF-8 bytes, never splitting a character. */
function diagnosticExcerpt(diagnostic, budget) {
  const { value, byteOffsets, codeUnitOffsets, originalBytes, sha256 } = diagnostic;
  const checkpointBefore = target => {
    let low = 0;
    let high = byteOffsets.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (byteOffsets[middle] <= target) low = middle + 1;
      else high = middle;
    }
    return Math.max(0, low - 1);
  };
  const advance = (unitOffset, byteOffset, target, before) => {
    let units = unitOffset;
    let bytes = byteOffset;
    while (units < value.length) {
      const point = value.codePointAt(units);
      const pointBytes = point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
      if (before ? bytes + pointBytes > target : bytes >= target) break;
      units += point > 0xffff ? 2 : 1;
      bytes += pointBytes;
    }
    return { units, bytes };
  };
  const leftTarget = Math.floor(budget / 2);
  const leftCheckpoint = checkpointBefore(leftTarget);
  const left = advance(codeUnitOffsets[leftCheckpoint], byteOffsets[leftCheckpoint], leftTarget, true);
  const remaining = Math.max(0, budget - left.bytes);
  const rightTarget = originalBytes - remaining;
  const rightCheckpoint = checkpointBefore(rightTarget);
  const right = advance(codeUnitOffsets[rightCheckpoint], byteOffsets[rightCheckpoint], rightTarget, false);
  const suffixStart = Math.max(left.units, right.units);
  const prefix = value.slice(0, left.units);
  const suffix = value.slice(suffixStart);
  const retained = prefix + suffix;
  const retainedBytes = Buffer.byteLength(retained, 'utf8');
  const marker = `\n...[diagnostic excerpt; omitted ${originalBytes - retainedBytes} of ${originalBytes} UTF-8 bytes; sha256=${sha256}]...\n`;
  return { text: prefix + marker + suffix,
    metadata: { originalBytes, retainedBytes, omittedBytes: originalBytes - retainedBytes, sha256 } };
}

/**
 * Replaces each large diagnostic with an excerpt, recorded in target.diagnosticTruncation, sized to the room
 * measure() leaves under maxBytes. beforeExpand runs with zero-byte excerpts in place (for other compaction).
 * Returns false when even zero-byte excerpts cannot fit.
 */
function excerptDiagnostics(target, diagnostics, maxBytes, measure, beforeExpand = () => {}) {
  const truncation = {};
  let diagnosticBytes = 0;
  for (const diagnostic of diagnostics) {
    const zero = diagnosticExcerpt(diagnostic, 0);
    diagnostic.set(zero.text);
    truncation[diagnostic.name] = zero.metadata;
    diagnosticBytes += diagnostic.serializedBytes;
  }
  target.diagnosticTruncation = truncation;
  beforeExpand();
  const zeroBytes = measure();
  if (zeroBytes > maxBytes) return false;
  const available = maxBytes - zeroBytes;
  const setBudgets = factor => {
    for (const diagnostic of diagnostics) {
      const budget = Math.floor(available * 0.8 * diagnostic.serializedBytes / diagnosticBytes * factor);
      const result = diagnosticExcerpt(diagnostic, budget);
      diagnostic.set(result.text);
      truncation[diagnostic.name] = result.metadata;
    }
  };
  setBudgets(1);
  let currentBytes = measure();
  for (let attempt = 0; currentBytes > maxBytes && attempt < 8; attempt++) {
    const used = currentBytes - zeroBytes;
    const room = maxBytes - zeroBytes;
    setBudgets(used > 0 ? Math.max(0, Math.min(0.8, (room / used) * 0.8)) : 0);
    currentBytes = measure();
  }
  if (currentBytes > maxBytes) {
    setBudgets(0);
    currentBytes = measure();
  }
  assert.ok(currentBytes <= maxBytes, `Report exceeds its byte bound after diagnostic compaction (${currentBytes}/${maxBytes} bytes)`);
  return true;
}

// Lossless report publication (#1882). The retained primary report.json keeps its 512 KiB bound;
// a larger scrubbed report is published byte-exact as at most 16 x 4 MiB parts (64 MiB of parts).
// Including the bounded primary, retained output is at most 64 MiB + 512 KiB in 17 files.
export const REPORT_PART_BYTES = 4 * 1024 * 1024;
export const MAX_REPORT_PARTS = 16;
const FAILURE_PREVIEW_BYTES = 16 * 1024;
const FAILURE_RECORD_BYTES = 64 * 1024;
const prettyJSON = value => JSON.stringify(value, null, 2) + '\n';
const REQUIRED_REPORT_FACTS = new Set(['mode', 'exitCode', 'auditVerdict', 'gates', 'failures', 'budgetFailures', 'requestFailures']);

/** Longest UTF-8 prefix of text within maxBytes, never splitting a character. */
function utf8Prefix(text, maxBytes) {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
  return bytes.subarray(0, end).toString('utf8');
}

/** A bounded, already-scrubbed view of a string fact with the size and digest of the whole fact. */
function factPreview(text, maxBytes = FAILURE_PREVIEW_BYTES) {
  const bytes = Buffer.from(text, 'utf8');
  const preview = utf8Prefix(text, maxBytes);
  return { bytes: bytes.length, sha256: sha256(bytes), preview, complete: preview.length === text.length };
}

/**
 * Primary report: every top-level fact inline until the bound is met. Large diagnostics become bounded
 * head/tail excerpts (#1992) given at least a quarter of the bound: the largest other facts are replaced by
 * digest references first; a diagnostic is itself referenced only if zero-byte excerpts still cannot fit.
 */
function primaryReport(full, evidence, maxBytes) {
  let primary = { ...full, reportEvidence: evidence };
  const measure = () => Buffer.byteLength(prettyJSON(primary), 'utf8');
  if (measure() <= maxBytes) return prettyJSON(primary);
  const sizes = Object.entries(full).filter(([key, value]) => key !== 'status' && value !== undefined)
    .map(([key, value]) => [key, Buffer.from(JSON.stringify(value) ?? 'null', 'utf8')])
    .sort((a, b) => b[1].length - a[1].length);
  // A reference is kept only when it shrinks the measured report, referencedKeys entry included (#1992).
  const reference = (keys, limit = maxBytes) => {
    for (const [key, bytes] of sizes) {
      const before = measure();
      if (before <= limit) break;
      if (!keys(key)) continue;
      const value = primary[key];
      primary[key] = { reportEvidence: key, bytes: bytes.length, sha256: sha256(bytes) };
      evidence.referencedKeys.push(key);
      if (measure() < before) continue;
      primary[key] = value;
      evidence.referencedKeys.pop();
    }
  };
  // Verdict, exit and cleanup facts stay inline; they are referenced only if nothing else can meet the bound.
  const optional = key => typeof full[key] !== 'boolean' && !REQUIRED_REPORT_FACTS.has(key);
  if (Array.isArray(primary.cleanupErrors)) primary.cleanupErrors = [...primary.cleanupErrors];
  const diagnostics = largeDiagnostics(primary);
  const excerpted = new Set(diagnostics.map(diagnostic => diagnostic.key));
  // Reserve a quarter of the bound for excerpts before other evidence may stay inline, so a report whose
  // markers barely fit still keeps a useful head and tail of each diagnostic (#1992).
  const reserve = Math.min(Math.floor(maxBytes / 4), diagnostics.reduce((sum, diagnostic) => sum + diagnostic.serializedBytes, 0));
  if (!diagnostics.length || !excerptDiagnostics(primary, diagnostics, maxBytes, measure,
    () => {
      reference(key => optional(key) && !excerpted.has(key), maxBytes - reserve);
      // Required facts are referenced beside the markers before any diagnostic is referenced (#1992).
      reference(key => !excerpted.has(key));
    })) {
    // No large diagnostics, or even marker-only excerpts cannot fit: reference the largest facts
    // of the unmodified report, as before excerpts existed. The parts remain lossless either way.
    primary = { ...full, reportEvidence: evidence };
    evidence.referencedKeys.length = 0;
    reference(optional);
    reference(() => true);
  }
  const text = prettyJSON(primary);
  assert.ok(Buffer.byteLength(text, 'utf8') <= maxBytes, 'Primary report exceeds its byte bound after evidence references');
  return text;
}

/** A failed publication never claims a report or cleanup it did not retain; it repeats the facts it can bound. */
function failureRecord(full, fullBytes, reason, written, partAttempted, limits) {
  const record = { status: 'failed', mode: typeof full.mode === 'string' ? utf8Prefix(full.mode, 256) : null,
    statusBeforePublication: typeof full.status === 'string' ? utf8Prefix(full.status, 256) : null,
    reportPublication: { status: 'failed', reason: factPreview(reason), primaryReportRetained: false,
      fullBytes: fullBytes.length, fullSha256: sha256(fullBytes), ...limits, partsWritten: written,
      // A rejected write may have left this file partially present; it is not verified evidence.
      partAttempted, partAttemptedUnverified: partAttempted !== null } };
  for (const key of ['shutdownConfirmed', 'forcedShutdown', 'workRetained', 'workCleanupConfirmed', 'installationUnchanged']) {
    if (typeof full[key] === 'boolean') record[key] = full[key];
  }
  for (const key of ['error', 'workCleanupError', 'applicationError', 'browserError', 'viteError']) {
    if (typeof full[key] === 'string') record[key] = factPreview(full[key], 4096);
  }
  if (Array.isArray(full.cleanupErrors)) record.cleanupErrors = { count: full.cleanupErrors.length,
    first: full.cleanupErrors.slice(0, 8).map(item => factPreview(String(item), 2048)) };
  let text = prettyJSON(record);
  // JSON escaping can expand a bounded UTF-8 preview (for example a NUL) sixfold.
  // Preserve exact scrubbed lengths/digests and cleanup facts even when previews
  // cannot fit. This is one in-memory encoding choice, not another write attempt.
  if (Buffer.byteLength(text, 'utf8') > FAILURE_RECORD_BYTES) {
    const omitPreview = fact => { fact.preview = ''; fact.complete = fact.bytes === 0; };
    omitPreview(record.reportPublication.reason);
    for (const key of ['error', 'workCleanupError', 'applicationError', 'browserError', 'viteError']) {
      if (record[key]) omitPreview(record[key]);
    }
    for (const fact of record.cleanupErrors?.first ?? []) omitPreview(fact);
    record.reportPublication.previewsOmittedForByteBound = true;
    text = prettyJSON(record);
  }
  assert.ok(Buffer.byteLength(text, 'utf8') <= FAILURE_RECORD_BYTES, 'Report publication failure record exceeds its bound');
  return text;
}

/**
 * Scrubs once, then publishes report.json (and, only when needed, byte-exact parts of the full report).
 * Every emitted byte and digest is computed from the scrubbed text. Throws after a bounded failure record
 * on any cap or I/O failure; never retries, overwrites a part, or reports success it did not achieve.
 */
export async function publishReport(directory, report, tokens, { fsApi = fs, maxBytes = MAX_REPORT_BYTES,
  partBytes = REPORT_PART_BYTES, maxParts = MAX_REPORT_PARTS } = {}) {
  // Injected I/O may override only writeFile; removal and rename default to the real filesystem.
  const io = { rm: fs.rm, rename: fs.rename, ...fsApi };
  const full = scrubTokens(report, tokens);
  const text = prettyJSON(full);
  const fullBytes = Buffer.from(text, 'utf8');
  const primaryPath = join(directory, 'report.json');
  const limits = { primaryMaxBytes: maxBytes, partBytes, maxParts };
  const written = [];
  let partAttempted = null;
  let primaryText = text;
  let evidence = null;
  try {
    if (fullBytes.length > maxBytes) {
      assert.ok(fullBytes.length <= partBytes * maxParts,
        `Scrubbed report has ${fullBytes.length} bytes, over its ${partBytes * maxParts}-byte evidence bound`);
      const parts = [];
      for (let offset = 0; offset < fullBytes.length; offset += partBytes) {
        const data = fullBytes.subarray(offset, offset + partBytes);
        parts.push({ file: `report.full.part-${String(parts.length).padStart(3, '0')}`, bytes: data.length, sha256: sha256(data), data });
      }
      evidence = { format: 'Concatenate parts in order: UTF-8 JSON.stringify(report, null, 2) plus newline', ...limits,
        bytes: fullBytes.length, sha256: sha256(fullBytes), parts: parts.map(({ file, bytes, sha256 }) => ({ file, bytes, sha256 })),
        referencedKeys: [] };
      primaryText = primaryReport(full, evidence, maxBytes);
      for (const { file, bytes, sha256, data } of parts) {
        partAttempted = file;
        await io.writeFile(join(directory, file), data, { flag: 'wx' });
        written.push({ file, bytes, sha256 });
        partAttempted = null;
      }
    }
    await publishAtomically(primaryPath, primaryText, io);
  } catch (error) {
    const reason = scrubTokens(String(error?.stack ?? error), tokens);
    let recorded = false;
    try {
      await publishAtomically(primaryPath, failureRecord(full, fullBytes, reason, written, partAttempted, limits), io);
      recorded = true;
    } catch {}
    throw new Error(`Report publication failed (${recorded ? 'bounded failure record written' : 'no failure record written'}; ` +
      `${written.length} evidence part(s) written): ${utf8Prefix(reason, 4096)}`);
  }
  return { primaryText, evidence };
}

export function summarizeRequests(requests) {
  const methods = {};
  for (const request of requests) methods[request.method] = (methods[request.method] ?? 0) + 1;
  return { total: requests.length, methods, mutations: requests.filter(r => !['GET', 'HEAD'].includes(r.method)) };
}

export function isProgressReadUrl(value) {
  try {
    const path = new URL(value).pathname;
    return path.endsWith('/events') || path.endsWith('/snapshot');
  } catch {
    return false;
  }
}

export function matchingResponse(request, responses) {
  return responses.find(response => response.requestId === request.requestId) ?? null;
}

/** Release a paused 200 only after restart rejection, requiring a terminal network outcome for its own request. */
export async function releaseHeldPin({ cdp, tab, paused, waitFor }) {
  const { networkId, requestId } = paused;
  assert.ok(networkId && requestId, 'Expected both network and interception IDs for the held pin response');
  const canceledBeforeRelease = tab.failed.get(networkId)?.canceled === true;
  let finished = false;
  const unsubscribe = cdp.on('Network.loadingFinished', event => {
    if (event.requestId === networkId) finished = true;
  }, tab.sessionId);
  try {
    if (!canceledBeforeRelease) {
      await cdp.call('Fetch.continueResponse', { requestId }, tab.sessionId);
      await waitFor(() => finished && tab.responses.some(response => response.requestId === networkId
        && response.url === paused.request.url && response.status === 200), 'completed first-process pin response');
    }
    return { pageAbandonedRequest: canceledBeforeRelease, deliveredToPage: !canceledBeforeRelease };
  } finally {
    unsubscribe();
    await cdp.call('Fetch.disable', {}, tab.sessionId);
  }
}

export function hasOpenEventStream(streams) {
  return [...streams.values()].some(stream => stream.open);
}

/** Only the known session exchanges and progress-pin PUTs may mutate in this fixture. */
export function assertOnlyPinWrites(requests, pinUrl, expectedPuts, sessionUrl = null, expectedSessionPosts = 0) {
  const mutations = requests.filter(r => !['GET', 'HEAD'].includes(r.method));
  const pinWrites = mutations.filter(r => r.method === 'PUT' && r.url === pinUrl);
  const sessionPosts = mutations.filter(r => r.method === 'POST' && sessionUrl !== null && r.url === sessionUrl);
  assert.ok(mutations.every(r => (r.method === 'PUT' && r.url === pinUrl) ||
    (r.method === 'POST' && sessionUrl !== null && r.url === sessionUrl)),
  `Unexpected mutation outside the selected attempt and session exchange: ${JSON.stringify(mutations)}`);
  assert.equal(pinWrites.length, expectedPuts, `Expected ${expectedPuts} pin PUT request(s), saw ${pinWrites.length}`);
  assert.equal(sessionPosts.length, expectedSessionPosts,
    `Expected ${expectedSessionPosts} explicit session exchange(s), saw ${sessionPosts.length}`);
  assert.equal(mutations.length, expectedPuts + expectedSessionPosts, 'Unexpected mutation count');
}

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

/**
 * Activity reconnect schedule (frontend/src/jobs/Activity.tsx): retry n waits 1000 * 2^(n-1) ms scaled by a uniform
 * factor in [0.8, 1.2], at most four times. The jittered envelopes of successive steps are disjoint, so each measured
 * gap between consecutive failed reads names exactly one step (#525).
 */
export const ACTIVITY_RETRY = Object.freeze({ baseMs: 1000, jitter: 0.2, maxRetries: 4 });
/** Allowance above a step's envelope for request failure, timer and DevTools delivery latency; keeps envelopes disjoint. */
export const RETRY_GAP_SLACK_MS = 350;

/**
 * Classifies the gaps between consecutive progress-read start times (ms) observed while the server was unreachable.
 * Fails unless there are at most 1 + maxRetries reads, every gap falls inside one jittered backoff envelope (never
 * sooner than its lower bound) and successive gaps take successive, doubling steps.
 */
export function assertBoundedJitteredBackoff(startsMs, schedule = ACTIVITY_RETRY, slackMs = RETRY_GAP_SLACK_MS) {
  const { baseMs, jitter, maxRetries } = schedule;
  assert.ok(Array.isArray(startsMs) && startsMs.every(Number.isFinite), 'Retry start times must be finite numbers');
  assert.ok(startsMs.length <= maxRetries + 1,
    `Expected at most ${maxRetries + 1} activity reads while unreachable, saw ${startsMs.length}`);
  const gapsMs = startsMs.slice(1).map((start, index) => start - startsMs[index]);
  const steps = gapsMs.map(gap => {
    for (let step = 0; step < maxRetries; step++) {
      const nominal = baseMs * 2 ** step;
      if (gap >= nominal * (1 - jitter) && gap <= nominal * (1 + jitter) + slackMs) return step;
    }
    assert.fail(`Activity reconnect gap ${Math.round(gap)} ms is outside every jittered backoff envelope`);
  });
  steps.forEach((step, index) => {
    if (index > 0) assert.equal(step, steps[index - 1] + 1, `Activity reconnect gaps must double: steps ${JSON.stringify(steps)}`);
  });
  return { reads: startsMs.length, gapsMs: gapsMs.map(gap => Math.round(gap)), steps };
}

// Wait past even the upper jitter bound of a hypothetical fifth, doubling retry.
export const RETRY_QUIET_MS = ACTIVITY_RETRY.baseMs * 2 ** ACTIVITY_RETRY.maxRetries * (1 + ACTIVITY_RETRY.jitter) + RETRY_GAP_SLACK_MS;

export function qualifyStoppedReads({ timed, failed, requests, stream, snapshotUrl }) {
  assert.equal(summarizeRequests(requests).mutations.length, 0, 'A mutation was sent during the stopped-server observation');
  const progress = timed.filter(read => read.progress);
  const retries = ACTIVITY_RETRY.maxRetries;
  // Short EOF or stream failure starts the retry budget on the already-open stream.
  // A clean leased EOF instead schedules a fresh read whose failure starts the budget.
  assert.ok(progress.length === retries || progress.length === retries + 1,
    `Expected four retries and at most one initial activity read, saw ${progress.length}`);
  for (const read of progress) {
    assert.equal(read.method, 'GET');
    assert.equal(read.url, snapshotUrl, 'Expected the followed attempt reconciliation snapshot');
    const failure = failed.get(read.requestId);
    assert.ok(failure && !failure.canceled && /^net::ERR_/.test(failure.errorText) && failure.errorText !== 'net::ERR_ABORTED',
      'Expected a matching network failure for each stopped-server progress read');
  }
  const starts = progress.map(read => read.startMs);
  if (progress.length === retries) {
    starts.unshift(stream.endMs);
  } else {
    assert.equal(stream.terminalEvent, 'Network.loadingFinished', 'An initial read outside the retry budget requires a clean stream EOF');
    const reopenMs = starts[0] - stream.endMs;
    assert.ok(reopenMs >= 2500 && reopenMs <= 2500 + RETRY_GAP_SLACK_MS,
      'Expected a normal leased-stream reopen before the first failure');
  }
  const backoff = assertBoundedJitteredBackoff(starts);
  return { ...backoff, reads: progress.length, failedReads: progress.length,
    schedule: ACTIVITY_RETRY, slackMs: RETRY_GAP_SLACK_MS, quietMs: RETRY_QUIET_MS,
    bootstrapReads: timed.length - progress.length, mutations: 0 };
}

/** The connection, session and activity notices one document shows; distinct conditions must not share text. */
export const conditionNoticesExpression = `(() => ({
  connection: document.querySelector('#connection-notice-heading')?.textContent.trim() ?? null,
  session: [...document.querySelectorAll('.session-notice [role="status"]')].map(node => node.textContent.trim()).filter(Boolean),
  activity: [...document.querySelectorAll('section[aria-labelledby="activity-title"] p[role="status"]')].map(node => node.textContent.trim()),
  online: navigator.onLine,
}))()`;

/** One observed condition: its own notice is present and no other condition's notice is. */
export function assertDistinctCondition(name, facts, notices) {
  const text = [facts.connection ?? '', ...facts.session, ...facts.activity].join('\n');
  assert.ok(Object.hasOwn(notices, name), `Unknown connection condition ${name}`);
  assert.ok(text.includes(notices[name]), `The ${name} condition did not show "${notices[name]}": ${JSON.stringify(facts)}`);
  for (const [other, marker] of Object.entries(notices)) {
    if (other !== name) assert.ok(!text.includes(marker), `The ${name} condition also showed the ${other} notice "${marker}"`);
  }
  if (name !== 'offline') assert.notEqual(facts.connection, 'Browser reports offline',
    `The ${name} condition also showed the offline notice in the connection heading`);
  return { condition: name, connection: facts.connection, session: facts.session, activity: facts.activity };
}

export async function qualifyRestart({ fixture, origin, makeTarget, cdp, evaluate, ready, waitFor, delay, readOutput, restartApplication,
  captureSafe, sensitiveValues, sessionSemantics }) {
  const basePath = '/nested';
  const runPath = `${basePath}/jobs/${fixture.jobId}/runs/${RUN}`;
  const pinUrl = `${origin}${basePath}/api/v1/jobs/${fixture.jobId}/runs/${RUN}/progress-pin`;
  const statePath = join(fixture.directory, 'workflow-state.json');
  const rows = `Array.from(document.querySelectorAll('ol[aria-label="Activity observations"] li span')).map(row => row.textContent)`;
  const button = label => `[...document.querySelectorAll('button')].find(b => b.textContent === ${JSON.stringify(label)})`;
  const evidence = { phases: [] };
  const serverInstance = tab => evaluate(tab, `fetch('${basePath}/api/v1/bootstrap', { credentials: 'same-origin' }).then(r => r.json()).then(b => b.data.serverInstanceId ?? null)`);
  const track = tab => {
    tab.streams = 0;
    tab.eventStreams = new Map();
    tab.timed = [];
    tab.failed = new Map();
    cdp.on('Network.loadingFailed', event => {
      tab.failed.set(event.requestId, { canceled: event.canceled === true, errorText: event.errorText ?? null });
    }, tab.sessionId);
    cdp.on('Network.requestWillBeSent', event => {
      // Start times of every progress and bootstrap read, from the browser's monotonic network clock (#525).
      const path = new URL(event.request.url).pathname;
      if (isProgressReadUrl(event.request.url) || path.endsWith('/api/v1/bootstrap')) {
        tab.timed.push({ requestId: event.requestId, method: event.request.method, url: event.request.url.split('?')[0], progress: isProgressReadUrl(event.request.url), startMs: event.timestamp * 1000 });
      }
      if (event.type === 'Fetch' && new URL(event.request.url).pathname.endsWith('/events') &&
        (event.request.headers.Accept ?? event.request.headers.accept) === 'text/event-stream') {
        tab.streams++;
        tab.eventStreams.set(event.requestId, { open: true, url: event.request.url });
      }
    }, tab.sessionId);
    for (const eventName of ['Network.loadingFinished', 'Network.loadingFailed']) {
      cdp.on(eventName, event => {
        const stream = tab.eventStreams.get(event.requestId);
        if (stream) {
          stream.open = false;
          stream.endMs = event.timestamp * 1000;
          stream.terminalEvent = eventName;
        }
      }, tab.sessionId);
    }
    return tab;
  };
  const progressReads = tab => tab.requests.filter(r => isProgressReadUrl(r.url)).length;
  const openRun = async (tab, label) => {
    await cdp.call('Page.navigate', { url: origin + runPath }, tab.sessionId);
    await cdp.call('Page.bringToFront', {}, tab.sessionId);
    await ready(tab, `document.querySelector('section[aria-label="Progress retention"]') !== null`, label);
  };
  const follow = async (tab, label) => {
    await evaluate(tab, `${button('Follow activity')}.click()`);
    await ready(tab, `(${rows}).length === 200`, label);
  };
  const continueFollowing = async (tab, label) => {
    await ready(tab, `[...document.querySelectorAll('button')].some(b => b.textContent === 'Continue activity on next page' && !b.disabled)`,
      label + ' continuation control');
    await evaluate(tab, `${button('Continue activity on next page')}.click()`);
    await ready(tab, `(${rows}).length === 5 && document.body.innerText.includes('Following retained activity.')`, label);
  };
  const readPin = async (tab, label, expected = 'Progress history is not pinned.') => {
    await ready(tab, `[...document.querySelectorAll('button')].some(b => b.textContent === 'Read progress pin' && !b.disabled)`, label + ' controls');
    await evaluate(tab, `${button('Read progress pin')}.click()`);
    await ready(tab, `document.body.innerText.includes(${JSON.stringify(expected)})`, label);
  };

  // Phase A: first JVM, one explicit bootstrap, a populated attempt page, and followed activity.
  const first = await waitFor(() => findBootstrap(readOutput(), origin), 'first local bootstrap handoff');
  sensitiveValues.push(first.token);
  const stateBefore = await fs.readFile(statePath);
  assert.equal(await fs.readFile(statePath, 'utf8'), fixture.retained['workflow-state.json']);
  const old = track(await makeTarget());
  if (sessionSemantics) await sessionSemantics.observeDocumentStart(old);
  await cdp.call('Page.navigate', { url: first.url }, old.sessionId);
  await ready(old, `document.body.innerText.includes('Local session connected.')`, 'first-process session');
  const instanceBefore = await serverInstance(old);
  assert.ok(instanceBefore, 'Bootstrap did not report serverInstanceId');
  await openRun(old, 'attempt before restart');
  await readPin(old, 'pin policy before restart');
  await follow(old, 'activity before restart');
  const rowsBefore = await evaluate(old, rows);
  await continueFollowing(old, 'activity following before restart');
  const automaticMutationsBaseline = old.requests.filter(r => !['GET', 'HEAD'].includes(r.method)).length;
  assert.equal(old.requests.filter(r => r.method === 'PUT' && r.url === pinUrl).length, 0,
    'The old tab must not write the pin before the deliberate pin action');
  // Cursor epochs are process-local; compare the durable sequence boundary instead.
  const snapshotBefore = await evaluate(old, `fetch('${basePath}/api/v1/jobs/${fixture.jobId}/runs/${RUN}/snapshot').then(r => r.json()).then(b => b.data.throughSequence)`);
  evidence.phases.push('first-process');

  // #525 offline: the browser's own offline report suspends observation, sends nothing and is its own notice.
  await waitFor(() => hasOpenEventStream(old.eventStreams), 'open activity stream before going offline');
  const offlineStreams = [...old.eventStreams.entries()].filter(([, stream]) => stream.open).map(([id]) => id);
  const network = offline => cdp.call('Network.emulateNetworkConditions',
    { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, old.sessionId).catch(error => {
    // Newer Chrome may retire the deprecated command; only a missing method selects its documented replacement.
    if (!/-32601|wasn't found|not found/i.test(String(error?.message ?? error))) throw error;
    return cdp.call('Network.overrideNetworkState', { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, old.sessionId);
  });
  await network(true);
  try {
    await ready(old, `navigator.onLine === false && document.body.innerText.includes(${JSON.stringify(CONDITION_NOTICES.offline)})`,
      'visible offline condition');
    await waitFor(() => offlineStreams.every(id => old.eventStreams.get(id)?.open === false), 'offline tab closes its activity stream');
    evidence.conditions = [assertDistinctCondition('offline', await evaluate(old, conditionNoticesExpression), CONDITION_NOTICES)];
    const quietFrom = old.requests.length;
    await delay(3000);
    const offlineRequests = old.requests.slice(quietFrom);
    assert.equal(offlineRequests.filter(r => isProgressReadUrl(r.url)).length, 0, 'An offline tab made progress requests');
    assert.equal(summarizeRequests(offlineRequests).mutations.length, 0, 'An offline tab sent a mutation');
    evidence.offline = { progressRequests: 0, mutations: 0, observationMs: 3000, streamsClosed: offlineStreams.length };
  } finally {
    await network(false);
  }
  await ready(old, `navigator.onLine === true && document.body.innerText.includes(${JSON.stringify(CONNECTION_AGAIN)})`,
    'connection-again notice');
  await ready(old, `document.body.innerText.includes('Following retained activity.')`, 'activity resumes after the browser reconnects');
  await waitFor(() => hasOpenEventStream(old.eventStreams), 'activity stream reopened after the browser reconnects');
  evidence.offline.resumedStreaming = true;

  // Graceful SIGTERM-only restart: same installation, data directory and port.
  const mutationsBeforeRestart = old.requests.filter(r => !['GET', 'HEAD'].includes(r.method)).length;
  assert.equal(mutationsBeforeRestart, automaticMutationsBaseline,
    'Unexpected mutation occurred before the restart');
  // Both live paragraphs must already exist empty in this retained document before instance mutation.
  if (sessionSemantics) await sessionSemantics.prepareAnnouncement(old);
  // #525 reconnecting: hold the server stopped long enough to observe the visible reconnect state and the jittered
  // backoff of real failed reads. Only reads are sent; nothing is resubmitted.
  // #525 late response: hold the first process's answer to one explicit pin read across the restart. It is released
  // only after the page has cleared that process's private state, and must never be applied.
  const held = { paused: null, canceledAtObservedPrivateClear: false };
  const stopPaused = cdp.on('Fetch.requestPaused', event => { held.paused ??= event; }, old.sessionId);
  await cdp.call('Fetch.enable', { patterns: [{ urlPattern: '*/progress-pin', requestStage: 'Response' }] }, old.sessionId);
  try {
    await ready(old, `[...document.querySelectorAll('button')].some(b => b.textContent === 'Read progress pin' && !b.disabled)`,
      'pin read control before the held response');
    await evaluate(old, `${button('Read progress pin')}.click()`);
    await waitFor(() => held.paused, 'held first-process progress-pin response');
    assert.equal(held.paused.request.url, pinUrl);
    assert.ok(held.paused.networkId, 'The held response must identify its network request');
    assert.equal(held.paused.request.method, 'GET', 'The held response must answer the explicit pin read');
    assert.equal(held.paused.responseStatusCode, 200, 'The held first-process pin response must be a real 200');
  } catch (error) {
    await cdp.call('Fetch.disable', {}, old.sessionId);
    throw error;
  } finally {
    stopPaused();
  }
  const activeStreams = [...old.eventStreams.values()].filter(stream => stream.open);
  assert.equal(activeStreams.length, 1, 'Restart requires one active foreground stream');
  const stoppedFrom = old.timed.length;
  const stoppedRequestsFrom = old.requests.length;
  const restarted = await restartApplication({ whileStopped: async () => {
    await ready(old, `document.body.innerText.includes(${JSON.stringify(CONDITION_NOTICES.reconnecting)})`,
      'visible reconnecting condition while the server is stopped');
    evidence.conditions.push(assertDistinctCondition('reconnecting', await evaluate(old, conditionNoticesExpression), CONDITION_NOTICES));
    const sessionUnavailable = 'The local session could not be checked.';
    await waitFor(() => evaluate(old, `document.body.innerText.includes(${JSON.stringify(sessionUnavailable)})
      && document.querySelector('section[aria-label="Progress retention"]') === null`),
      'stopped-server session revalidation after activity exhaustion', 21000);
    held.canceledAtObservedPrivateClear = old.failed.get(held.paused.networkId)?.canceled === true;
    await delay(RETRY_QUIET_MS);
    evidence.reconnect = qualifyStoppedReads({ timed: old.timed.slice(stoppedFrom), failed: old.failed,
      requests: old.requests.slice(stoppedRequestsFrom), stream: activeStreams[0],
      snapshotUrl: pinUrl.replace(/progress-pin$/, 'snapshot') });
  } });
  assert.equal(restarted.origin, origin, 'Restart did not preserve the origin');
  evidence.shutdown = restarted.exit;
  evidence.sameOrigin = origin;

  // Exhaustion revalidated against the stopped JVM. Check the old cookie against its successor.
  const signInNotice = 'To access private work, open the sign-in link printed by your local application.';
  const sessionReadFrom = old.requests.length;
  await ready(old, `document.querySelector('section[aria-label="Progress retention"]') === null && ${button('Check session')} !== undefined`,
    'private view cleared after failed session revalidation');
  await evaluate(old, `${button('Check session')}.click()`);
  await ready(old, `document.body.innerText.includes(${JSON.stringify(signInNotice)})`, 'old session rejected by restarted server');
  const sessionReads = old.requests.slice(sessionReadFrom).filter(r => r.method === 'GET' && r.url === origin + basePath + '/api/v1/bootstrap');
  assert.equal(sessionReads.length, 1, 'Expected one explicit session check');
  assert.equal(matchingResponse(sessionReads[0], old.responses)?.status, 401, 'Restarted server must reject the old session');
  const outcome = await releaseHeldPin({ cdp, tab: old, paused: held.paused, waitFor });
  await delay(1000);
  assert.equal(await evaluate(old, `document.querySelector('section[aria-label="Progress retention"]') === null
    && !document.body.innerText.includes('Progress history is not pinned.')
    && document.body.innerText.includes(${JSON.stringify(signInNotice)})`), true,
  'An obsolete first-process pin response was applied after private state was cleared');
  evidence.lateResponse = { heldFrom: 'first-process', heldStatus: 200, releasedAfter: 'private-state-cleared',
    canceledAtObservedPrivateClear: held.canceledAtObservedPrivateClear, ...outcome, applied: false };
  assert.equal(await evaluate(old, `document.querySelector('ol[aria-label="Activity observations"]') === null && document.querySelector('section[aria-label="Progress retention"]') === null`), true,
    'Private attempt state survived restart rejection');
  assert.equal(summarizeRequests(old.requests).mutations.length, mutationsBeforeRestart, 'A mutation was replayed during restart');
  assert.equal(summarizeRequests(old.requests.slice(stoppedRequestsFrom)).mutations.length, 0, 'A mutation was sent while reconnecting');
  assert.equal(await evaluate(old, 'localStorage.length + sessionStorage.length'), 0);
  evidence.privateStateCleared = true;
  evidence.privateClearPath = 'failed-revalidation-then-explicit-bootstrap-401';
  evidence.automaticMutationReplays = 0;

  // The consumed first link stays denied; only a fresh explicit bootstrap authenticates.
  const second = await waitFor(() => findBootstrap(readOutput(), origin), 'fresh local bootstrap handoff');
  assert.notEqual(second.token, first.token, 'Restart reused the previous bootstrap token');
  sensitiveValues.push(second.token);
  // Denial uses a separate target so the original document keeps its session and prior instance identity.
  const denial = track(await makeTarget());
  await cdp.call('Page.navigate', { url: first.url }, denial.sessionId);
  await ready(denial, `document.body.innerText.includes('This sign-in link is no longer available.')`, 'consumed first-process link denial');
  assert.equal(await evaluate(denial, 'location.hash'), '');
  await cdp.call('Target.closeTarget', { targetId: denial.targetId });
  evidence.consumedOldLinkDenied = true;
  // Apply the fresh link to the existing document through its hash-change path.
  await evaluate(old, bootstrapHashExpression(second.token));
  await ready(old, `document.body.innerText.includes('Local session connected.')`, 'fresh explicit session');
  await ready(old, `document.body.innerText.includes('Application instance changed.')`,
    'visible server-restart state after fresh authentication');
  const instanceAfter = await serverInstance(old);
  assert.ok(instanceAfter && instanceAfter !== instanceBefore, 'serverInstanceId did not change across the restart');
  evidence.serverInstanceChanged = true;
  evidence.serverRestartNoticeShown = true;
  evidence.conditions.push(assertDistinctCondition('restarted', await evaluate(old, conditionNoticesExpression), CONDITION_NOTICES));
  // #1895: the real restart is the only packaged path to the application-instance-changed status.
  if (sessionSemantics) {
    await sessionSemantics.verifyAnnouncement(old, { place: 'header', text: 'Application instance changed.' });
    // The earlier offline phase leaves this document's separately scoped connection notice in place (#525).
    await sessionSemantics.checkpoint(old, 'connected-instance-changed', { container: 'connected',
      statusText: 'Application instance changed.', buttons: ['Sign out'], externalStatusText: 'Refresh loaded information' });
    evidence.sessionSemantics = sessionSemantics.results;
  }

  // Reconciliation: durable bytes, pin policy and activity match the pre-restart view.
  assert.deepEqual(await fs.readFile(statePath), stateBefore, 'Restart changed workflow-state bytes');
  evidence.workflowStateSha256 = sha256(stateBefore);
  await openRun(old, 'attempt after restart');
  await readPin(old, 'pin policy after restart');
  await follow(old, 'activity after restart');
  assert.deepEqual(await evaluate(old, rows), rowsBefore, 'Activity rows differ after restart');
  await continueFollowing(old, 'activity following after restart');
  await waitFor(() => hasOpenEventStream(old.eventStreams), 'open foreground activity event stream before backgrounding');
  const streamsBeforeBackground = [...old.eventStreams.entries()].filter(([, stream]) => stream.open).map(([id]) => id);
  assert.ok(streamsBeforeBackground.length > 0, 'Background-tab check requires an already-open activity stream');
  assert.equal(await evaluate(old, `fetch('${basePath}/api/v1/jobs/${fixture.jobId}/runs/${RUN}/snapshot').then(r => r.json()).then(b => b.data.throughSequence)`), snapshotBefore);
  assert.deepEqual(await fs.readFile(statePath), stateBefore, 'Reconciliation reads changed workflow-state bytes');
  await captureSafe(old, 'restart-reconciled.png');
  evidence.activityContinuity = { rows: rowsBefore.length, throughSequence: snapshotBefore };
  evidence.phases.push('restarted-process');

  // Two tabs in one window: only the foreground tab may read; closing it leaves the survivor streaming.
  const peer = track(await makeTarget());
  await openRun(peer, 'second tab attempt');
  await follow(peer, 'second tab activity');
  await continueFollowing(peer, 'second tab following activity');
  await cdp.call('Page.bringToFront', {}, peer.sessionId);
  await ready(old, `document.visibilityState === 'hidden' && document.body.innerText.includes('Background tab: activity reads are suspended.')`,
    'hidden tab suspension (fail closed if the tab is not hidden)');
  const hiddenReads = progressReads(old);
  const peerReadsBefore = progressReads(peer);
  await ready(old, `true`, 'hidden tab stream cancellation observation');
  await delay(100);
  assert.equal(hasOpenEventStream(old.eventStreams), false, 'A hidden tab left its activity event stream open');
  assert.ok(streamsBeforeBackground.every(id => old.eventStreams.get(id)?.open === false),
    'Every activity stream that was open before backgrounding must close');
  await delay(3000);
  assert.equal(progressReads(old), hiddenReads, 'A hidden tab made progress requests');
  assert.equal(hasOpenEventStream(old.eventStreams), false, 'A hidden tab reopened its activity event stream');
  assert.equal(await evaluate(peer, 'document.visibilityState'), 'visible');
  evidence.backgroundTab = { hiddenRequests: 0, hiddenNoticeShown: true, foregroundReadsDuringObservation: progressReads(peer) - peerReadsBefore,
    openStreamsBeforeBackground: streamsBeforeBackground.length, allPreviousStreamsClosed: streamsBeforeBackground.every(id => old.eventStreams.get(id)?.open === false) };

  await cdp.call('Target.closeTarget', { targetId: peer.targetId });
  await cdp.call('Page.bringToFront', {}, old.sessionId);
  await ready(old, `document.visibilityState === 'visible' && document.body.innerText.includes('Following retained activity.')`, 'survivor resumes');
  const streamsBefore = old.streams;
  const deadline = Date.now() + 10000;
  while (old.streams <= streamsBefore && Date.now() < deadline) await delay(50);
  assert.ok(old.streams > streamsBefore, 'Survivor did not reopen its activity stream');
  const original = fixture.progress;
  const appended = JSON.parse(original);
  appended.events.push({ ...appended.events[0], sequence: 205, text: 'Synthetic private streamed content' });
  appended.nextSequence = 206;
  try {
    await publishAtomically(fixture.progressPath, JSON.stringify(appended));
    await ready(old, `(${rows}).includes('Sequence 205')`, 'survivor streamed appended observation');
    assert.equal(await evaluate(old, `document.body.innerText.includes('Synthetic private streamed content')`), false);
    await evaluate(old, `${button('Pause activity')}.click()`);
  } finally {
    await publishAtomically(fixture.progressPath, original);
  }
  assert.equal(await fs.readFile(fixture.progressPath, 'utf8'), original);
  evidence.survivorStreaming = true;

  // Stale control: the second window keeps the pre-mutation policy while the first pins.
  await openRun(old, 'first window attempt');
  const other = track(await makeTarget({ newWindow: true }));
  await openRun(other, 'second window attempt');
  await readPin(old, 'first window policy');
  await readPin(other, 'second window policy');
  for (const tab of [old, other]) assert.equal(await evaluate(tab, 'document.visibilityState'), 'visible',
    'Two visible windows are required for the stale-control scenario (fail closed)');
  const putsBefore = old.requests.filter(r => r.method === 'PUT').length;
  const firstPinRequestIndex = old.requests.length;
  await evaluate(old, `${button('Pin progress history')}.click()`);
  await ready(old, `document.body.innerText.includes('Progress history is pinned.')`, 'first window pin');
  const firstPinRequest = old.requests.slice(firstPinRequestIndex).find(r => r.method === 'PUT' && r.url === pinUrl);
  assert.ok(firstPinRequest, 'First window did not issue the expected pin PUT');
  assert.equal(matchingResponse(firstPinRequest, old.responses)?.status, 200,
    'First window pin PUT did not receive an actual HTTP 200 response');
  const staleBefore = other.requests.length;
  await evaluate(other, `${button('Pin progress history')}.click()`);
  await ready(other, `document.body.innerText.includes('The attempt changed')`, 'stale second window rejection');
  await delay(3000);
  const staleRequests = other.requests.slice(staleBefore);
  assertOnlyPinWrites(staleRequests, pinUrl, 1);
  assert.equal(staleRequests.length, 1, 'Stale rejection triggered an automatic retry or follow-up request');
  const stalePut = staleRequests.find(r => r.method === 'PUT' && r.url === pinUrl);
  assert.equal(matchingResponse(stalePut, other.responses)?.status, 412, 'Expected the stale PUT to receive an actual HTTP 412 response');
  assertOnlyPinWrites(old.requests, pinUrl, putsBefore + 1, `${origin}${basePath}/api/v1/session`, 2);
  assert.deepEqual([...old.exceptions, ...other.exceptions], []);
  await captureSafe(other, 'restart-stale-control.png');
  evidence.staleControl = { first: { puts: 1, status: 200 }, second: { puts: 1, status: 412, retries: 0, crossAttemptWrites: 0 }, mutation: 'progress-pin',
    liveWorkerCancellationOrApprovalCovered: false };
  await cdp.call('Target.closeTarget', { targetId: other.targetId });
  evidence.requests = { restarted: summarizeRequests(old.requests), staleWindow: summarizeRequests(other.requests) };
  return { evidence, requests: { restarted: old.requests, staleWindow: other.requests } };
}
