import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';

/**
 * Named packaged-fixture budgets (#648). Pure evaluation: measurements are compared with a fixed ceiling
 * and, when a previous report is supplied, with its comparable measurement. An exemption converts one
 * exceeded metric into a recorded exception only when it names its scope and a tracked follow-up issue.
 */
export const SCALE_MEASUREMENT_VERSION = 'exact-requests-v1';
const METRIC = /^[a-z][A-Za-z0-9]{0,63}$/;
const FIXTURE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const UNITS = new Set(['bytes', 'milliseconds', 'count']);
const FOLLOW_UP = /^(?:#|https:\/\/github\.com\/minsago-elite\/decomp_thing\/issues\/)[1-9][0-9]{0,6}$/;

export function validateBudgets(document) {
  const fail = (message) => { throw new Error(`Invalid scale budget document: ${message}`); };
  if (!document || document.schemaVersion !== 1 || typeof document.fixtures !== 'object' || !Array.isArray(document.exemptions)) fail('expected schemaVersion 1, fixtures and exemptions');
  if (!(typeof document.regressionTolerance === 'number' && document.regressionTolerance >= 1 && document.regressionTolerance <= 4)) fail('regressionTolerance must be within 1..4');
  if (Object.keys(document).sort().join() !== 'exemptions,fixtures,regressionTolerance,schemaVersion') fail('unknown top-level field');
  for (const [name, fixture] of Object.entries(document.fixtures)) {
    if (!FIXTURE.test(name)) fail(`fixture name ${name}`);
    if (typeof fixture.mode !== 'string' || typeof fixture.description !== 'string' || !fixture.description) fail(`${name} needs mode and description`);
    const budgets = Object.entries(fixture.budgets ?? {});
    if (budgets.length === 0) fail(`${name} declares no budgets`);
    for (const [metric, budget] of budgets) {
      if (!METRIC.test(metric) || !UNITS.has(budget.unit) || !Number.isSafeInteger(budget.max) || budget.max <= 0) fail(`${name}.${metric} needs a positive integer max and a known unit`);
    }
  }
  const seen = new Set();
  for (const exemption of document.exemptions) {
    const key = `${exemption.fixture}/${exemption.metric}`;
    if (!document.fixtures[exemption.fixture]?.budgets?.[exemption.metric]) fail(`exemption ${key} names no declared budget`);
    if (seen.has(key)) fail(`duplicate exemption ${key}`);
    seen.add(key);
    if (typeof exemption.scope !== 'string' || exemption.scope.trim().length < 10 || exemption.scope.length > 500) fail(`exemption ${key} needs a recorded scope`);
    if (typeof exemption.followUp !== 'string' || !FOLLOW_UP.test(exemption.followUp)) fail(`exemption ${key} needs a linked follow-up issue`);
    if (!Number.isSafeInteger(exemption.max) || exemption.max <= document.fixtures[exemption.fixture].budgets[exemption.metric].max) fail(`exemption ${key} needs a higher bounded max`);
  }
  return document;
}

/** Compare one fixture run. A missing measurement is a failure, never an implicit pass. */
export function evaluateBudgets(document, fixture, measurements, baseline = null) {
  validateBudgets(document);
  const declared = document.fixtures[fixture];
  if (!declared) throw new Error(`No scale budgets are declared for fixture ${fixture}`);
  if (baseline !== null && (Object.keys(baseline).length !== Object.keys(declared.budgets).length ||
      !Object.keys(declared.budgets).every(metric => Object.hasOwn(baseline, metric) &&
        Number.isFinite(baseline[metric]) && baseline[metric] >= 0))) {
    throw new Error(`Invalid baseline measurements for ${fixture}`);
  }
  const comparisons = [];
  const used = new Set();
  for (const [metric, budget] of Object.entries(declared.budgets)) {
    const measured = measurements[metric];
    const exemption = document.exemptions.find((item) => item.fixture === fixture && item.metric === metric);
    const previous = baseline?.[metric];
    const row = { metric, unit: budget.unit, max: budget.max, measured: Number.isFinite(measured) && measured >= 0 ? measured : null,
      baseline: Number.isFinite(previous) ? previous : null, status: 'within' };
    if (row.measured === null) row.status = 'missing';
    else if (row.baseline !== null && row.measured > row.baseline * document.regressionTolerance && row.measured > budget.max / 2) row.status = 'regressed';
    else if (row.measured > budget.max) row.status = 'exceeded';
    if (row.status === 'exceeded' && exemption && row.measured <= exemption.max) {
      row.status = 'exempted';
      row.exemption = { scope: exemption.scope, followUp: exemption.followUp, max: exemption.max };
      used.add(metric);
    }
    comparisons.push(row);
  }
  const unexpected = Object.keys(measurements).filter((metric) => !declared.budgets[metric]).sort();
  return { fixture, mode: declared.mode, regressionTolerance: document.regressionTolerance, comparisons,
    violations: comparisons.filter((row) => ['missing', 'exceeded', 'regressed'].includes(row.status)).map((row) => row.metric),
    unusedExemptions: document.exemptions.filter((item) => item.fixture === fixture && !used.has(item.metric)).map((item) => item.metric),
    unbudgetedMeasurements: unexpected };
}

/** Fail with the comparable table so CI output shows measured, ceiling and baseline side by side. */
export function assertBudgets(result) {
  if (result.violations.length === 0) return result;
  const table = result.comparisons.map((row) => `${row.metric}: ${row.status} measured=${row.measured ?? 'missing'} ` +
    `max=${row.max} ${row.unit}${row.baseline === null ? '' : ` baseline=${row.baseline} tolerance=${result.regressionTolerance}x`}`).join('\n');
  throw new Error(`Scale budget regression for ${result.fixture}: ${result.violations.join(', ')}\n${table}`);
}

/** Read a previous driver report's measurements for the same fixture, if it has one. */
export async function readBaseline(path, fixture, document) {
  return parseBaselineReport(JSON.parse(await fs.readFile(path, 'utf8')), fixture, document);
}

export function parseBaselineReport(report, fixture, document) {
  const budgets = report?.budgets;
  const declared = validateBudgets(document).fixtures[fixture];
  if (!declared || budgets?.fixture !== fixture || budgets.mode !== declared.mode || !Array.isArray(budgets.comparisons)) {
    throw new Error(`Baseline report has no comparable ${fixture} budget measurements`);
  }
  const measurements = new Map();
  for (const row of budgets.comparisons) {
    if (!Object.hasOwn(declared.budgets, row?.metric) || measurements.has(row.metric) ||
        row.unit !== declared.budgets[row.metric].unit || !Number.isFinite(row.measured) || row.measured < 0) {
      throw new Error(`Invalid or duplicate baseline measurement for ${fixture}`);
    }
    measurements.set(row.metric, row.measured);
  }
  if (measurements.size !== Object.keys(declared.budgets).length) throw new Error(`Incomplete baseline measurements for ${fixture}`);
  return Object.fromEntries(measurements);
}

/** Derive a reference only from a full passing report produced by the current measurement. */
export function baselineFromPassingReport(bytes, document) {
  const report = JSON.parse(bytes);
  const { budgets } = report;
  if (report.status !== 'passed' || budgets?.measurementVersion !== SCALE_MEASUREMENT_VERSION ||
      !Array.isArray(budgets.violations) || budgets.violations.length ||
      (report.mode === 'scale' && (report.profile !== 'loopback' || report.scaleBudgetGate?.passed !== true)) ||
      report.mode !== budgets.mode || !/^[a-f0-9]{40}$/.test(report.driverCommit ?? '') ||
      !/^[a-f0-9]{64}$/.test(report.archiveSha256 ?? '') || !report.browser?.product || !report.driverNode) {
    throw new Error('A comparable baseline requires a passing current-measurement report and source provenance');
  }
  parseBaselineReport(report, budgets.fixture, document);
  return {
    reference: {
      measurementVersion: SCALE_MEASUREMENT_VERSION,
      reportSha256: createHash('sha256').update(bytes).digest('hex'),
      driverCommit: report.driverCommit,
      driverTree: report.sourceIdentity?.treeSha,
      archiveSha256: report.archiveSha256,
      chrome: report.browser.product,
      node: report.driverNode,
      jvmOptions: budgets.jvmOptions,
      ...(report.profile ? { profile: report.profile } : {}),
    },
    budgets: { fixture: budgets.fixture, mode: budgets.mode,
      comparisons: budgets.comparisons.map(({ metric, unit, measured }) => ({ metric, unit, measured })) },
  };
}

/**
 * Retain per-metric maxima across samples, e.g. several pages and both JVMs of a restart journey.
 * A non-finite sample never lowers or replaces an observed value.
 */
export function createPeakTracker() {
  const peaks = {};
  let samples = 0;
  return {
    observe(measurements) {
      samples += 1;
      for (const [metric, value] of Object.entries(measurements)) {
        if (Number.isFinite(value)) peaks[metric] = Math.max(peaks[metric] ?? value, value);
      }
    },
    peaks: () => ({ ...peaks }),
    samples: () => samples,
  };
}

/** Only a plain HTTP/1 fixed-length response can be reconstructed from exact wire headers and body. */
function parseWireHead(headersText) {
  if (typeof headersText !== 'string' || !/^HTTP\/1\.[01] [1-5][0-9]{2} /.test(headersText) ||
      !headersText.endsWith('\r\n\r\n') || /[^\x09\x0a\x0d\x20-\x7e]/.test(headersText)) return null;
  const headBytes = Buffer.byteLength(headersText);
  if (/\r\n(?:transfer-encoding|content-encoding):/i.test(headersText)) return { headBytes, bodyBytes: null };
  const lengths = headersText.split('\r\n').filter(line => /^content-length:/i.test(line));
  const match = lengths.length === 1 && /^content-length:[ \t]*([0-9]+)[ \t]*$/i.exec(lengths[0]);
  const bodyBytes = match && Number(match[1]);
  return { headBytes, bodyBytes: Number.isSafeInteger(bodyBytes) && bodyBytes > 0 ? bodyBytes : null };
}

/** Exact response totals keyed by the CDP request ID on one browser target. */
export function createTransferLedger(maximumRequests = 20000) {
  const requests = new Map();
  let overflowed = false;
  const entry = (requestId, url) => {
    let item = requests.get(requestId);
    if (!item) {
      if (requests.size >= maximumRequests) overflowed = true;
      else requests.set(requestId, item = { url: url ?? null, bytes: 0, totalBytes: 0, delivered: 0 });
    }
    if (item && item.url === null && url) item.url = url;
    return item;
  };
  const measurement = (requestId, item) => {
    if (!item) return undefined;
    const head = item.head;
    const recovered = item.aborted && head?.bodyBytes &&
      (item.delivered === head.bodyBytes || item.captured === head.bodyBytes) ? head.headBytes + head.bodyBytes : 0;
    const headOnly = item.headRequest && item.delivered === 0 ? head?.headBytes : 0;
    const exact = item.redirected ? 0 : item.totalBytes || headOnly || recovered;
    return { requestId, url: item.url, bytes: Math.max(exact, item.bytes), finished: exact > 0 };
  };
  const entries = () => {
    if (overflowed) throw new Error('Payload transfer ledger overflowed');
    return [...requests].map(([requestId, item]) => measurement(requestId, item));
  };
  return {
    received(requestId, url, encodedBytes, streamedBytes = 0, deliveredBytes = 0) {
      const item = entry(requestId, url);
      if (!item) return;
      const bytes = encodedBytes > 0 ? encodedBytes : streamedBytes;
      if (Number.isSafeInteger(bytes) && bytes > 0) item.bytes += bytes;
      if (Number.isSafeInteger(deliveredBytes) && deliveredBytes > 0) item.delivered += deliveredBytes;
    },
    markHeadRequest(requestId, url) {
      const item = entry(requestId, url);
      if (item) item.headRequest = true;
    },
    headers(requestId, url, headersText) {
      const item = entry(requestId, url);
      if (item) item.head = item.head === undefined ? parseWireHead(headersText) : null;
    },
    redirected(requestId, url) {
      const item = entry(requestId, url);
      if (item) { item.head = null; item.redirected = true; }
    },
    aborted(requestId, url) {
      const item = entry(requestId, url);
      if (item) item.aborted = true;
    },
    capturedBody(requestId, url, bodyBytes) {
      const item = entry(requestId, url);
      if (item) item.captured = bodyBytes;
    },
    finished(requestId, url, totalBytes) {
      const item = entry(requestId, url);
      if (item && Number.isSafeInteger(totalBytes) && totalBytes > 0) item.totalBytes = totalBytes;
    },
    get: requestId => measurement(requestId, requests.get(requestId)),
    entries,
    total: matches => entries().filter(item => item.url !== null && matches(item.url)).reduce((sum, item) => sum + item.bytes, 0),
  };
}

export function measureDashboardTransfers(ledger, pageIds, expectedPages = 50) {
  const listing = ledger.entries().filter(entry => entry.url?.endsWith('/api/v1/jobs'));
  const complete = new Set(listing.filter(entry => entry.finished).map(entry => entry.requestId));
  if (pageIds.size !== expectedPages || [...pageIds].some(id => !complete.has(id))) {
    throw new Error(`Missing payload evidence for one or more of the ${expectedPages} dashboard pages`);
  }
  const bytes = listing.map(entry => entry.bytes);
  return { listingPayloadBytesPerPage: Math.max(...bytes),
    listingPayloadBytesTotal: bytes.reduce((sum, value) => sum + value, 0) };
}

/** Bind a demonstrated journey step to its own target and request IDs, never to a URL timing entry. */
export function recordWorkflowResponses(required, target, requestFrom,
  { label, origin, method, path, status, streaming = false, optional = false }) {
  const candidates = target.requests.slice(requestFrom).filter(request => {
    const url = new URL(request.url);
    return (!origin || url.origin === origin) && url.pathname.startsWith('/nested/api/v1/') &&
      request.method === method && path.test(url.pathname);
  });
  const matched = candidates.filter(request => target.responses.some(response =>
    response.requestId === request.requestId && response.status === status));
  if (!matched.length && (!optional || candidates.length)) throw new Error(`Missing workflow API response for ${label}`);
  for (const { requestId } of matched) required.push({ target, requestId, label, streaming });
}

export function measureWorkflowTransfers(targets, required) {
  const api = new Map(targets.map(target => [target, new Map(target.transfers.entries()
    .filter(entry => entry.url?.includes('/api/v1/')).map(entry => [entry.requestId, entry]))]));
  if (!required.length) throw new Error('Missing required workflow API responses');
  const missing = new Set();
  for (const { target, requestId, label, streaming } of required) {
    const entry = api.get(target)?.get(requestId);
    if (!entry || entry.bytes <= 0 || (!streaming && !entry.finished)) {
      missing.add(label);
    }
  }
  if (missing.size) throw new Error(`Missing workflow API payload evidence for ${[...missing].join(', ')}`);
  return [...api.values()].flatMap(entries => [...entries.values()]).reduce((sum, entry) => sum + entry.bytes, 0);
}

/** Linux /proc resource observation of one owned process; unavailable values stay absent. */
export async function processResources(pid) {
  const status = await fs.readFile(`/proc/${pid}/status`, 'utf8').catch(() => '');
  const field = (name) => {
    const match = status.match(new RegExp(`^${name}:\\s+(\\d+)(?:\\s+kB)?$`, 'm'));
    return match ? Number(match[1]) * (name.startsWith('Vm') ? 1024 : 1) : undefined;
  };
  const descriptors = await fs.readdir(`/proc/${pid}/fd`).then((entries) => entries.length, () => undefined);
  return { serverPeakRssBytes: field('VmHWM'), serverThreads: field('Threads'), serverOpenFiles: descriptors };
}
