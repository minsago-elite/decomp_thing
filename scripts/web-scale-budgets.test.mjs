import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { D0_BUDGETS } from './packaged-browser-scale.mjs';
import { assertBudgets, createPeakTracker, createTransferLedger, evaluateBudgets, measureDashboardTransfers,
  measureWorkflowTransfers, parseBaselineReport, recordWorkflowSessionTransfer, transferTimingExpression, validateBudgets } from './web-scale-budgets.mjs';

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

test('dashboard budgets require a positive completed response for every distinct paginated page', () => {
  const ledger = createTransferLedger();
  const pageIds = Array.from({ length: 50 }, (_, index) => String(index));
  const pageTransfers = new Map(pageIds.map(id => [id, null]));
  for (const id of pageIds.slice(0, -1)) ledger.finished(id, '/nested/api/v1/jobs', 10);
  ledger.received('49', '/nested/api/v1/jobs', 20);
  assert.throws(() => measureDashboardTransfers(ledger, pageTransfers), /Missing payload evidence/);
  assert.throws(() => measureDashboardTransfers(ledger, new Map(pageIds.slice(0, -1).map(id => [id, 10]))), /Missing payload evidence/);
  pageTransfers.set('49', 0);
  assert.throws(() => measureDashboardTransfers(ledger, pageTransfers), /Missing payload evidence/);
  pageTransfers.set('49', 21);
  assert.deepEqual(measureDashboardTransfers(ledger, pageTransfers), { listingPayloadBytesPerPage: 21, listingPayloadBytesTotal: 511 });
  ledger.finished('49', '/nested/api/v1/jobs', 21);
  pageTransfers.set('49', null);
  assert.deepEqual(measureDashboardTransfers(ledger, pageTransfers), { listingPayloadBytesPerPage: 21, listingPayloadBytesTotal: 511 });
});

test('workflow budgets reject empty, incomplete and overflowing API ledgers', () => {
  const transfers = createTransferLedger();
  const requests = [];
  const target = { transfers, requests };
  assert.throws(() => measureWorkflowTransfers([target]), /Missing workflow API payload evidence/);
  const paths = [['POST', 'session'], ['POST', 'jobs'], ['POST', 'jobs/a/runs'], ['GET', 'jobs/a/runs/r/events'],
    ['POST', 'jobs/a/runs/r/revisions/c/archive-verifications']];
  for (const [index, [method, path]] of paths.entries()) {
    requests.push({ requestId: index, method });
    if (index === 3) transfers.received(index, '/nested/api/v1/' + path, 5);
    else if (index < 4) transfers.finished(index, '/nested/api/v1/' + path, 10);
  }
  assert.throws(() => measureWorkflowTransfers([target]), /archive-verifications/);
  transfers.finished(4, '/nested/api/v1/' + paths[4][1], 10);
  assert.equal(measureWorkflowTransfers([target]), 45);
  const bounded = createTransferLedger(1);
  bounded.finished('first', '/nested/api/v1/session', 10);
  bounded.finished('omitted', '/nested/api/v1/jobs', 10);
  assert.throws(() => measureWorkflowTransfers([{ ...target, transfers: bounded }]), /ledger overflowed/);
});

test('a rendered session accounts for its consumed POST response even after a CDP loader abort', () => {
  const url = 'http://127.0.0.1:1234/nested/api/v1/session';
  const transfers = createTransferLedger();
  const responses = [
    { requestId: 'prior', url, status: 200 },
    { requestId: 'get', url, status: 200 },
    { requestId: 'refused', url, status: 503 },
  ];
  const requestMethods = new Map([['prior', 'POST'], ['get', 'GET'], ['refused', 'POST'], ['current', 'POST']]);
  const target = { responses, requestMethods, transfers };
  recordWorkflowSessionTransfer(target, url, 1, 500);
  assert.deepEqual(transfers.entries(), []);
  responses.push({ requestId: 'current', url, status: 200 });
  recordWorkflowSessionTransfer(target, url, 1, 0);
  assert.deepEqual(transfers.entries(), []);
  recordWorkflowSessionTransfer(target, url, 1, 500);
  assert.deepEqual(transfers.entries(), [{ requestId: 'current', url, bytes: 500, finished: true }]);
  transfers.finished('current', url, 520);
  assert.equal(transfers.total(route => route === url), 520);
});

test('response timing must show a positive complete transfer for the exact requested resource', () => {
  const url = 'http://127.0.0.1:1234/nested/api/v1/jobs?limit=50';
  const complete = { encodedBodySize: 228, requestStart: 2, responseEnd: 20, transferSize: 647 };
  const observe = entries => runInNewContext(transferTimingExpression(url), {
    performance: { getEntriesByName: (name, type) => {
      assert.equal(name, url);
      assert.equal(type, 'resource');
      return entries;
    } },
  });
  assert.equal(observe([complete]), 647);
  for (const entry of [{ transferSize: 0 }, { encodedBodySize: 0 }, { requestStart: 0 }, { responseEnd: 2 }]) {
    assert.equal(observe([{ ...complete, ...entry }]), null);
  }
  assert.equal(observe([]), null);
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

test('both packaged CI budget lanes use comparable checked-in reference measurements', () => {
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
