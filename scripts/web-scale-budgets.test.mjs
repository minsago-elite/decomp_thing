import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { D0_BUDGETS } from './packaged-browser-scale.mjs';
import { SCALE_MEASUREMENT_VERSION, assertBudgets, baselineFromPassingReport, createPeakTracker, createTransferLedger, evaluateBudgets, measureDashboardTransfers,
  measureWorkflowTransfers, parseBaselineReport, recordWorkflowResponses, validateBudgets } from './web-scale-budgets.mjs';

const checked = JSON.parse(readFileSync(new URL('../contracts/web/scale-budgets-v1.json', import.meta.url)));
const document = () => ({ schemaVersion: 1, regressionTolerance: 1.5, exemptions: [], fixtures: {
  'large-fixture': { mode: 'scale', description: 'Synthetic fixture', budgets: {
    payloadBytes: { max: 1000, unit: 'bytes' }, latencyMs: { max: 100, unit: 'milliseconds' } } } } });

test('a browser heap sample within D0 still fails the stricter named dashboard ceiling', () => {
  const fixture = 'dashboard-10000-jobs';
  const peakBrowserHeapBytes = 70 * 1024 * 1024;
  assert.ok(peakBrowserHeapBytes < D0_BUDGETS.browserHeapBytes);
  const measurements = Object.fromEntries(Object.keys(checked.fixtures[fixture].budgets).map(metric => [metric, 1]));
  const budgets = evaluateBudgets(checked, fixture, { ...measurements, peakBrowserHeapBytes });
  assert.deepEqual(budgets.violations, ['peakBrowserHeapBytes']);
  assert.throws(() => assertBudgets(budgets), /peakBrowserHeapBytes: exceeded/);
});

test('the checked-in budget document names every fixture and metric with bounded ceilings', () => {
  validateBudgets(checked);
  assert.deepEqual(Object.keys(checked.fixtures).sort(), ['dashboard-10000-jobs', 'fake-engine-workflow']);
  for (const fixture of Object.values(checked.fixtures)) {
    assert.ok(['scale', 'workflow'].includes(fixture.mode));
    for (const metric of ['peakBrowserHeapBytes', 'serverPeakRssBytes', 'serverThreads', 'serverOpenFiles']) assert.ok(fixture.budgets[metric], metric);
  }
  assert.ok(checked.fixtures['dashboard-10000-jobs'].budgets.listingPayloadBytesPerPage);
  assert.ok(checked.fixtures['dashboard-10000-jobs'].budgets.maxPageLatencyMs);
});

test('measurements within ceilings pass and report comparable rows', () => {
  const result = assertBudgets(evaluateBudgets(document(), 'large-fixture', { payloadBytes: 900, latencyMs: 20 }));
  assert.deepEqual(result.violations, []);
  assert.deepEqual(result.comparisons.map((row) => [row.metric, row.status, row.measured, row.max]),
    [['payloadBytes', 'within', 900, 1000], ['latencyMs', 'within', 20, 100]]);
});

test('an exceeded or missing metric fails with measured, ceiling and unit in the message', () => {
  const result = evaluateBudgets(document(), 'large-fixture', { payloadBytes: 1001 });
  assert.deepEqual(result.violations, ['payloadBytes', 'latencyMs']);
  assert.throws(() => assertBudgets(result), /payloadBytes: exceeded measured=1001 max=1000 bytes[\s\S]*latencyMs: missing/);
});

test('a baseline regression fails even below the ceiling once it is material', () => {
  const result = evaluateBudgets(document(), 'large-fixture', { payloadBytes: 800, latencyMs: 20 }, { payloadBytes: 500, latencyMs: 19 });
  assert.deepEqual(result.violations, ['payloadBytes']);
  assert.throws(() => assertBudgets(result), /payloadBytes: regressed measured=800 max=1000 bytes baseline=500 tolerance=1.5x/);
  // Small absolute values do not turn noise into regressions.
  assert.deepEqual(evaluateBudgets(document(), 'large-fixture', { payloadBytes: 300, latencyMs: 20 }, { payloadBytes: 100, latencyMs: 19 }).violations, []);
});

test('exemptions require scope, a linked follow-up and a bounded higher ceiling', () => {
  const exempted = document();
  exempted.exemptions.push({ fixture: 'large-fixture', metric: 'payloadBytes', scope: 'Known listing expansion until pagination lands', followUp: '#648', max: 2000 });
  const result = assertBudgets(evaluateBudgets(exempted, 'large-fixture', { payloadBytes: 1500, latencyMs: 20 }));
  assert.equal(result.comparisons[0].status, 'exempted');
  assert.deepEqual(result.comparisons[0].exemption, { scope: 'Known listing expansion until pagination lands', followUp: '#648', max: 2000 });
  assert.deepEqual(evaluateBudgets(exempted, 'large-fixture', { payloadBytes: 2500, latencyMs: 20 }).violations, ['payloadBytes']);
  assert.deepEqual(evaluateBudgets(exempted, 'large-fixture', { payloadBytes: 10, latencyMs: 20 }).unusedExemptions, ['payloadBytes']);
  for (const change of [{ scope: '' }, { followUp: 'later' }, { followUp: 'https://example.invalid/issues/1' }, { max: 1000 }, { metric: 'other' }]) {
    const invalid = document();
    invalid.exemptions.push({ fixture: 'large-fixture', metric: 'payloadBytes', scope: 'Known listing expansion', followUp: '#648', max: 2000, ...change });
    assert.throws(() => validateBudgets(invalid), /Invalid scale budget document/);
  }
});

test('unknown fixtures, units and fields are refused', () => {
  assert.throws(() => evaluateBudgets(document(), 'absent', {}), /No scale budgets/);
  const unit = document(); unit.fixtures['large-fixture'].budgets.latencyMs.unit = 'seconds';
  assert.throws(() => validateBudgets(unit), /known unit/);
  assert.throws(() => validateBudgets({ ...document(), extra: true }), /unknown top-level/);
});

test('peak tracking keeps the maximum of every sample, including an earlier process or page', () => {
  const tracker = createPeakTracker();
  tracker.observe({ serverPeakRssBytes: 900, peakBrowserHeapBytes: 50 });
  // A restarted JVM or a navigated page reports a smaller value; the earlier peak must survive.
  tracker.observe({ serverPeakRssBytes: 200, peakBrowserHeapBytes: 70, serverThreads: undefined });
  tracker.observe({ serverThreads: 40, peakBrowserHeapBytes: Number.NaN });
  assert.deepEqual(tracker.peaks(), { serverPeakRssBytes: 900, peakBrowserHeapBytes: 70, serverThreads: 40 });
  assert.equal(tracker.samples(), 3);
  assert.deepEqual(evaluateBudgets(document(), 'large-fixture', { payloadBytes: tracker.peaks().serverPeakRssBytes, latencyMs: 1 }).violations, []);
});

test('the transfer ledger keeps interrupted and open streams without double-counting completed requests', () => {
  const ledger = createTransferLedger();
  const api = (url) => url.includes('/api/v1/');
  // A completed request: chunks and the final total describe the same bytes.
  ledger.received('done', '/nested/api/v1/jobs', 300); ledger.received('done', null, 200);
  ledger.finished('done', '/nested/api/v1/jobs', 500);
  // A stream disconnected or failed after delivering bytes, and one still open at evaluation.
  ledger.received('failed', '/nested/api/v1/jobs/a/runs/r/events', 700);
  ledger.received('open', '/nested/api/v1/jobs/a/runs/r/events', 0, 900);
  // A finished request whose chunks were not reported still counts its total; assets are filtered out.
  ledger.finished('header-only', '/nested/api/v1/bootstrap', 120);
  ledger.received('asset', '/nested/assets/ui/index.js', 5000);
  assert.equal(ledger.total(api), 500 + 700 + 900 + 120);
  assert.deepEqual(ledger.entries().filter((item) => !item.finished).map((item) => item.bytes), [700, 900, 5000]);
  const bounded = createTransferLedger(1);
  bounded.received('first', '/nested/api/v1/jobs', 10); bounded.received('second', '/nested/api/v1/jobs', 10);
  assert.throws(() => bounded.total(api), /ledger overflowed/);
});

test('dashboard needs distinct exact transfers even when a same-URL retry finished', () => {
  const ledger = createTransferLedger();
  const url = 'http://127.0.0.1:1234/nested/api/v1/jobs';
  const ids = Array.from({ length: 50 }, (_, index) => String(index));
  for (const id of ids.slice(0, -1)) ledger.finished(id, url, 10);
  ledger.finished('retry', url, 21);
  ledger.aborted('49', url);
  assert.throws(() => measureDashboardTransfers(ledger, new Set(ids)), /Missing payload evidence/);
  assert.throws(() => measureDashboardTransfers(ledger, new Set(ids.slice(0, -1))), /Missing payload evidence/);
  ledger.finished('49', url, 24);
  assert.deepEqual(measureDashboardTransfers(ledger, new Set(ids)), { listingPayloadBytesPerPage: 24, listingPayloadBytesTotal: 535 });
});

test('an aborted response needs its own complete body and the real HTTP headers, including oversize headers', () => {
  const ledger = createTransferLedger();
  const url = 'http://127.0.0.1:1234/nested/api/v1/jobs';
  const head = 'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Filler: ' + 'x'.repeat(131072) + '\r\n\r\n';
  ledger.headers('original', url, head);
  ledger.received('retry', url, 0, 0, 3);
  ledger.aborted('original', url);
  assert.equal(ledger.get('original').finished, false);
  ledger.received('original', url, 0, 0, 2);
  assert.equal(ledger.get('original').finished, false);
  ledger.received('original', url, 0, 0, 1);
  const observed = measureDashboardTransfers(ledger, new Set(['original']), 1);
  assert.equal(observed.listingPayloadBytesPerPage, Buffer.byteLength(head) + 3);
  const fixture = 'dashboard-10000-jobs';
  assert.ok(evaluateBudgets(checked, fixture, observed).violations.includes('listingPayloadBytesPerPage'));
  for (const [id, raw] of [['unavailable', undefined], ['compressed', head.replace('X-Filler', 'Content-Encoding')],
    ['duplicate', head.replace('X-Filler:', 'Content-Length: 3\r\nX-Filler:')]]) {
    ledger.headers(id, url, raw);
    ledger.capturedBody(id, url, 3);
    ledger.aborted(id, url);
    assert.equal(ledger.get(id).finished, false);
  }
});

test('a refused dashboard read with no CDP transfer bytes can use the same request’s captured body', () => {
  const ledger = createTransferLedger();
  const url = 'http://127.0.0.1:1234/nested/api/v1/jobs';
  const head = 'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 228\r\n\r\n';
  ledger.headers('refusal', url, head);
  ledger.aborted('refusal', url);
  ledger.capturedBody('other', url, 228);
  assert.equal(ledger.get('refusal').finished, false);
  ledger.capturedBody('refusal', url, 228);
  assert.equal(ledger.get('refusal').finished, true);
  assert.equal(ledger.get('refusal').bytes, Buffer.byteLength(head) + 228);
});

test('a HEAD response can prove exact headers without counting its declared representation length', () => {
  const ledger = createTransferLedger();
  const url = 'http://127.0.0.1:1234/nested/api/v1/source/content';
  const head = 'HTTP/1.1 200 OK\r\nContent-Length: 12345\r\n\r\n';
  ledger.markHeadRequest('head', url);
  assert.equal(ledger.get('head').finished, false);
  ledger.headers('head', url, head);
  assert.deepEqual(ledger.get('head'), { requestId: 'head', url, bytes: Buffer.byteLength(head), finished: true });
  ledger.headers('get', url, head);
  assert.equal(ledger.get('get').finished, false);
});

test('each workflow sign-in and upload needs its own response and transfer', () => {
  const transfers = createTransferLedger();
  const target = { transfers, requests: [], responses: [] };
  const required = [];
  const origin = 'http://127.0.0.1:1234/nested/api/v1/';
  assert.throws(() => measureWorkflowTransfers([target], required), /Missing required workflow/);
  const add = (label, method, route, status, streaming = false) => {
    const from = target.requests.length;
    const url = origin + route;
    target.requests.push({ requestId: label, method, url });
    target.responses.push({ requestId: label, status });
    recordWorkflowResponses(required, target, from, { label, method, path: new RegExp('/' + route + '$'), status, streaming });
    return url;
  };
  transfers.finished('initial sign-in', add('initial sign-in', 'POST', 'session', 200), 10);
  transfers.finished('disk-full upload', add('disk-full upload', 'POST', 'jobs', 503), 10);
  transfers.finished('successful upload', add('successful upload', 'POST', 'jobs', 201), 10);
  transfers.received('stream', add('stream', 'GET', 'jobs/a/runs/r/events', 200, true), 0, 5);
  const session = add('post-restart sign-in', 'POST', 'session', 200);
  assert.throws(() => measureWorkflowTransfers([target], required), /post-restart sign-in/);
  transfers.finished('post-restart sign-in', session, 10);
  assert.equal(measureWorkflowTransfers([target], required), 45);
  const bounded = createTransferLedger(1);
  bounded.finished('first', session, 10);
  bounded.finished('omitted', session, 10);
  assert.throws(() => measureWorkflowTransfers([{ ...target, transfers: bounded }], required), /ledger overflowed/);
});

test('baselines must contain each declared unit and one finite, non-negative value per metric', () => {
  const rows = [{ metric: 'payloadBytes', unit: 'bytes', measured: 500 }, { metric: 'latencyMs', unit: 'milliseconds', measured: 0 }];
  const parse = comparisons => parseBaselineReport({ budgets: { fixture: 'large-fixture', mode: 'scale', comparisons } }, 'large-fixture', document());
  assert.deepEqual(parse(rows), { payloadBytes: 500, latencyMs: 0 });
  for (const invalid of [[], rows.slice(1), [...rows, rows[0]], [rows[0], { ...rows[1], unit: 'bytes' }],
    ...[undefined, Infinity, NaN, -1, '500'].map(measured => [{ ...rows[0], measured }, rows[1]]),
    [rows[0], { ...rows[1], metric: 'unknown' }]]) {
    assert.throws(() => parse(invalid), /baseline measurement/);
  }
  assert.throws(() => evaluateBudgets(document(), 'large-fixture', {}, {}), /Invalid baseline/);
});

test('reference generation pins a passing corrected report and rejects stale or incomplete inputs', () => {
  const report = { status: 'passed', mode: 'scale', profile: 'loopback', driverCommit: 'a'.repeat(40),
    archiveSha256: 'b'.repeat(64), browser: { product: 'Chrome/test' }, driverNode: '24',
    scaleBudgetGate: { passed: true }, budgets: { fixture: 'large-fixture', mode: 'scale',
      violations: [], measurementVersion: SCALE_MEASUREMENT_VERSION, comparisons: [
        { metric: 'payloadBytes', unit: 'bytes', measured: 500 }, { metric: 'latencyMs', unit: 'milliseconds', measured: 0 },
      ] } };
  const source = Buffer.from(JSON.stringify(report));
  const reference = baselineFromPassingReport(source, document());
  assert.equal(reference.reference.reportSha256, createHash('sha256').update(source).digest('hex'));
  assert.equal(reference.reference.measurementVersion, SCALE_MEASUREMENT_VERSION);
  assert.deepEqual(reference.budgets.comparisons, report.budgets.comparisons);
  for (const invalid of [
    { status: 'failed' }, { scaleBudgetGate: { passed: false } }, { profile: 'constrained' },
    { budgets: { ...report.budgets, measurementVersion: 'old' } },
    { budgets: { ...report.budgets, comparisons: [] } },
  ]) assert.throws(() => baselineFromPassingReport(Buffer.from(JSON.stringify({ ...report, ...invalid })), document()));
});

test('both packaged CI budget lanes pass complete checked-in references to the comparator', () => {
  const ci = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  for (const [fixture, { mode, budgets }] of Object.entries(checked.fixtures)) {
    const relative = `contracts/web/scale-baselines/${fixture}.json`;
    const reference = JSON.parse(readFileSync(new URL('../' + relative, import.meta.url)));
    assert.equal(Object.keys(parseBaselineReport(reference, fixture, checked)).length, Object.keys(budgets).length);
    const step = ci.split(/^      - name: /m).find(value => value.includes(`--mode ${mode} --no-sandbox`));
    assert.ok(step?.includes(`--budget-baseline "$GITHUB_WORKSPACE/${relative}"`));
    assert.match(reference.reference.driverCommit, /^[a-f0-9]{40}$/);
    assert.match(reference.reference.archiveSha256, /^[a-f0-9]{64}$/);
  }
});
