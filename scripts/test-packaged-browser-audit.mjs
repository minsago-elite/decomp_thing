import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { assertAudit, connectedSessionText, connectionAxSummary, connectionNoticeFailures, connectionNoticeNames, connectionNoticeShots, measureConnectionState, qualifyConnectionNotice, auditContentReady, auditFixtures, auditPageNames, auditPageReady, auditTokenKinds, auditViewports, compactJobFilterAuditEvidence, compactTimedAuditEvidence, collectAuditFocusStops, focusTrajectoryFrames, focusTrajectoryMs, fileOpenChunkQuery, fileOpenContract, fileOpenEvidenceContract, fileOpenFailures, fileOpenMetadataPhase, fileOpenPin, fileOpenPreviewPhase, renderedPreviewDigest, sourceResponseIdentity, timedPhaseScript, filterElementVisible, focusFilterSubmitForTiming, jobFilterContract, measureContrast, measureFocus, measurePage, prepareAuditPage, qualifyAudit, applyAuditProfile, auditProfileEvidence, chromiumSupplementalInteractionContexts, engineSupplementalInteractionContexts, preparedFocusInteractionContexts,
  captureOutputSignatureChart, chartCaptureFailures, chartCaptureSets, measureChartCaptureTile, measureOutputSignatureChart, pngDimensions, prepareChartCaptureTile } from './packaged-browser-audit.mjs';

// Controls for the packaged audit's own verdict: each injected defect must be reported, so a
// passing CI audit cannot be a vacuous one.
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const origin = 'http://127.0.0.1:1';
const interactionPages = auditFixtures(repo, 'b'.repeat(64)).pages;
const base = `${origin}/nested/assets/ui/`;
const manifest = { buildId: 'b'.repeat(64), files: [{ path: 'index.html' }, { path: 'assets/index-a.js' }, { path: 'assets/index-a.css' },
  { path: 'assets/Home-a.js' }, { path: 'assets/highlight.worker-a.js' }, { path: 'assets/mark-a.svg' }] };
const responses = ['assets/index-a.js', 'assets/index-a.css', 'assets/Home-a.js'].map((path) => ({ url: base + path, status: 200 }));
const stop = { key: 1, heading: false, target: 'button "Refresh"', focusVisible: true, outlineStyle: 'solid', outlineWidth: 3, contrast: 5.1, inViewport: true, unobscured: true };
function timingEvidence(cold = 400, feedback = 40, data = 90) {
  return { coldLoad: { samples: 20, median: cold, p95: cold }, routeFeedback: { samples: 50, median: feedback, p95: feedback },
    routeData: { samples: 50, median: data, p95: data }, filterFeedback: { samples: 50, median: 35, p95: 35 },
    filterData: { samples: 50, median: 80, p95: 80 },
    fileOpenFeedback: { samples: 50, median: 30, p95: 30 }, fileOpenData: { samples: 50, median: 70, p95: 70 },
    filePreviewFeedback: { samples: 50, median: 32, p95: 32 }, filePreviewData: { samples: 50, median: 90, p95: 90 },
    raw: { cold: Array(20).fill(cold), feedback: Array(50).fill(feedback),
      data: Array(50).fill(data), filterFeedback: Array(50).fill(35), filterData: Array(50).fill(80),
      fileOpenFeedback: Array(50).fill(30), fileOpenData: Array(50).fill(70),
      filePreviewFeedback: Array(50).fill(32), filePreviewData: Array(50).fill(90) } };
}

// A modeled page whose figure (300 x height CSS px) scrolls under a viewport of viewHeight CSS px.
function pngBytes(width, height) {
  const buffer = Buffer.alloc(33);
  Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex').copy(buffer);
  buffer.writeUInt32BE(width, 16); buffer.writeUInt32BE(height, 20);
  return buffer;
}
function tileState({ offset, height = 383, viewHeight = 200, viewWidth = 305, scroll, docTop = 0, left = 2, width = 300 }) {
  const figureTop = docTop - scroll;
  const top = Math.max(0, figureTop + offset), bottom = Math.min(viewHeight, figureTop + height);
  const x0 = Math.max(0, Math.floor(left)), x1 = Math.min(viewWidth, Math.ceil(left + width));
  const y0 = Math.max(0, Math.floor(top)), y1 = Math.min(viewHeight, Math.ceil(bottom));
  const hit = { inFigure: true, hit: 'figure.output-signature-chart' };
  return { figure: { x: left, y: figureTop, width, height }, rootClientWidth: viewWidth, rootClientHeight: viewHeight,
    seriesHeights: [40, 40], activeElement: 'body', skipFocused: false, skipVisible: false,
    segment: { start: top - figureTop, end: bottom - figureTop },
    viewportClip: { x: x0, y: y0, width: x1 - x0, height: y1 - y0 },
    pageClip: { x: x0, y: y0 + scroll, width: x1 - x0, height: y1 - y0 }, hits: [hit, hit, hit, hit].map(value => ({ ...value })) };
}
// This model floors scroll requests; a separate VM control also covers nearest-integer rounding.
async function modeledCapture(set, { height = 383, viewHeight = 200, docTop = 0, left, width, mutate = () => {}, png, shots } = {}) {
  let scroll = 0;
  const documentHeight = docTop + height + 50;
  return captureOutputSignatureChart({ set,
    evaluate: async expression => {
      const offset = Number([...expression.matchAll(/\}\)\((\d+(?:\.\d+)?(?:e-?\d+)?)\)/g)].at(-1)?.[1]);
      if (expression.startsWith('/*chart-capture-tile*/')) scroll = Math.min(Math.floor(docTop + offset), Math.max(0, docTop ? documentHeight - viewHeight : height - viewHeight));
      const state = tileState({ offset, height, viewHeight, scroll, docTop, left, width });
      mutate(state, expression.startsWith('/*chart-capture-tile*/') ? 'before' : 'after', offset);
      return state;
    },
    shoot: async ({ viewportClip, pageClip }) => { shots?.push({ viewportClip, pageClip });
      return png ? png(viewportClip) : pngBytes(viewportClip.width * set.deviceScaleFactor, viewportClip.height * set.deviceScaleFactor); } });
}
async function intactCaptures() {
  return [await modeledCapture(chartCaptureSets[0], { viewHeight: 900 }), await modeledCapture(chartCaptureSets[1])];
}
const fileApi = fileId => `/jobs/${fileOpenContract.jobId}/runs/${fileOpenContract.runId}/revisions/${fileOpenContract.revisionId}/source-files/${fileId}`;
/** Fulfilled metadata/chunk entries built from the real fixture responses, starting at `offset`. */
function fileOpenEvidence(offset) {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const fulfilled = []; const samples = [];
  for (let sample = 0; sample < 50; sample += 1) {
    const file = fileOpenContract.files[sample % 2];
    const read = (path, query) => {
      const response = fixtures.respond('GET', path, 'application/json');
      fulfilled.push({ method: 'GET', path, status: response.status, query, response: sourceResponseIdentity(response.document.data),
        fulfillmentSucceeded: true });
      return offset + fulfilled.length - 1;
    };
    const openIndex = read(fileApi(file.fileId), '');
    const previewIndex = read(`${fileApi(file.fileId)}/chunk`, fileOpenChunkQuery);
    samples.push({ sample, fileId: file.fileId,
      open: { feedbackMs: 30, dataMs: 70, feedbackSignal: 'loading', renderedFileId: file.fileId, pageSearch: fileOpenPin,
        renderedName: file.displayName, renderedSha256: file.sha256, focus: 'main-heading', previewOpen: false,
        requestStartIndex: openIndex, requestEndIndex: openIndex + 1, requestIndex: openIndex },
      preview: { feedbackMs: 32, dataMs: 90, feedbackSignal: 'loading', ariaBusy: 'false', focus: 'source-preview-title',
        renderedRows: file.rows, renderedBytes: Number(file.sizeBytes), renderedTextSha256: file.sha256,
        requestStartIndex: previewIndex, requestEndIndex: previewIndex + 1, requestIndex: previewIndex } });
  }
  return { fulfilled, fileOpen: { contract: fileOpenEvidenceContract(), samples } };
}
function jobFilterEvidence() {
  return { ...jobFilterContract, samples: Array.from({ length: 50 }, (_, sample) => {
    const filtered = sample % 2 === 0;
    const query = filtered ? jobFilterContract.filteredQuery : jobFilterContract.unfilteredQuery;
    const expectedJobId = filtered ? jobFilterContract.filteredJobId : jobFilterContract.unfilteredJobId;
    const pageSearch = filtered ? `?search=${jobFilterContract.value}` : '';
    return { sample, direction: filtered ? 'filtered' : 'cleared', query, pageSearch, feedbackMs: 35, dataMs: 80,
      expectedJobId, renderedJobId: expectedJobId, feedbackSignal: 'loading', requestStartIndex: sample,
      requestEndIndex: sample + 1, requestIndex: sample };
  }) };
}
const fileBinding = () => ({ jobId: fileOpenContract.jobId, runId: fileOpenContract.runId, revisionId: fileOpenContract.revisionId });
function modeledStructureRegions(page) {
  const region = (kind, name, y = 0) => ({ kind, name, named: true, fits: true,
    horizontalOverflow: 0, verticalOverflow: y, horizontalScrollable: false, verticalScrollable: y > 0,
    focusable: y > 0, actionsChecked: 0, offscreenActions: 0, unreachableActions: [] });
  if (page === 'structure functions') return [region('table', 'Functions')];
  if (page === 'structure modules') return [region('table', 'Summary'), region('table', 'Modules')];
  if (page === 'structure module detail') return [region('table', 'Owned functions')];
  if (page === 'structure entity detail') return [region('preview', 'Recorded prototype'), region('preview', 'Recorded decompiler output', 300)];
  return [];
}
function clean(captures = cleanCaptures) {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const matrix = fixtures.pages.flatMap(({ name: page }) => auditViewports.flatMap(viewport =>
    ['light', 'dark'].map(scheme => ({ page, viewport: viewport.name, scheme }))));
  const chart = auditViewports.flatMap(viewport => ['light', 'dark'].map(scheme => ({
    page: 'attempt evidence', viewport: viewport.name, scheme, viewportWidth: viewport.width,
    chartPresent: true, chartRole: 'img', chartVisible: true, figurePresent: true, figureVisible: true, chartName: fixtures.chartExpected.chartName,
    chartBounds: { x: 0, y: 0, width: 300, height: 100, right: 300, bottom: 100 },
    chartSeries: fixtures.chartExpected.labels.map((label, index) => ({ label, bounds: { x: 0, y: 0, width: 300, height: 30, right: 300, bottom: 30 },
      svgBounds: { x: 0, y: 0, width: 300, height: 14, right: 300, bottom: 14 }, barWidth: index === 0 ? '100' : '50' })),
    binding: `${fixtures.chartExpected.reportId} ${fixtures.chartExpected.jobId} ${fixtures.chartExpected.runId} ${fixtures.chartExpected.revisionId}`,
    chartDescription: [`${fixtures.chartExpected.reportId} ${fixtures.chartExpected.jobId} ${fixtures.chartExpected.runId} ${fixtures.chartExpected.revisionId}`,
      `Expanded distinct exit/output signatures: ${fixtures.chartExpected.counts.expanded}. New distinct exit/output signatures: ${fixtures.chartExpected.counts.added}.`,
      fixtures.chartExpected.tableName, fixtures.chartExpected.approximation],
    region: { name: fixtures.chartExpected.tableName, focusable: true, visible: true, bounds: { x: 0, y: 0, width: 300, height: 100, right: 300, bottom: 100 }, clientWidth: 300, scrollWidth: 300 },
    caption: fixtures.chartExpected.tableName, headers: fixtures.chartExpected.headers,
    rows: [[fixtures.chartExpected.labels[0], fixtures.chartExpected.counts.expanded, fixtures.chartExpected.sample],
      [fixtures.chartExpected.labels[1], fixtures.chartExpected.counts.added, fixtures.chartExpected.counts.denominator]],
  })));
  const interactions = auditViewports.flatMap(viewport => fixtures.pages.flatMap(page =>
    (page.preparation ?? []).map((step, stepIndex) => ({ page: page.name, action: step.action, stepIndex,
      elapsedMs: 20, reads: [...step.reads], context: viewport.name }))));
  const timing = timingEvidence();
  const filterRequests = jobFilterEvidence().samples.map(sample => ({ method: 'GET', path: '/jobs', status: 200,
    query: sample.query, responseJobIds: [sample.expectedJobId], fulfillmentSucceeded: true }));
  const opened = fileOpenEvidence(filterRequests.length);
  return {
    chartExpected: fixtures.chartExpected, chart,
    chartCaptures: captures, chartScreenshots: captures.flatMap(capture => capture.tiles.map(tile => tile.file)),
    profile: auditProfileEvidence('reference'),
    layout: matrix.map(identity => ({ ...identity, pageOverflowPx: 0, overflow: [], overflowCount: 0, clippedActions: [], smallTargets: [],
      headingWithinWidth: true, navigation: { narrow: true, toggleShown: true, linksShown: false }, animations: 0,
      scrollRegions: identity.page === 'attempt logs'
        ? [{ kind: 'log', horizontalOverflow: 600, fits: true, scrolls: true, focusable: true, named: true }]
        : [{ fits: true, scrolls: true, focusable: true, named: true }], structureRegions: modeledStructureRegions(identity.page) })),
    contrast: matrix.filter(entry => ['desktop 1440x900', 'reflow 320'].includes(entry.viewport)).map(identity => ({ ...identity,
      measured: 40, minimum: 4.8, failures: [], failureCount: 0, unsupported: [], tokens: Object.fromEntries(auditTokenKinds.map(kind => [kind, 1])) })),
    focus: fixtures.pages.flatMap(({ name: page }) => ['light', 'dark'].map(scheme => ({ page, scheme,
      stops: page === 'structure entity detail'
        ? ['forward', 'backward'].flatMap(direction => {
          const ordered = ['a "core"', 'pre "Recorded decompiler output"', 'a "src/modules/core.c"']
            .map((target, index) => ({ ...stop, key: index + 1, direction, target }));
          return direction === 'forward' ? ordered : ordered.reverse();
        })
        : [{ ...stop }, { ...stop, key: 2 }, { ...stop, key: 3 }] }))),
    interactions,
    unmapped: [],
    fulfilled: [...filterRequests, ...opened.fulfilled],
    jobFilter: jobFilterEvidence(),
    fileOpen: opened.fileOpen,
    workers: { highlightedTokens: 12, targets: [{ url: `${base}assets/highlight.worker-a.js`, responses: [{ url: `${base}assets/highlight.worker-a.js`, status: 200 }] }] },
    timing: { ...timing, interactions: { samples: interactions.length, median: 20, p95: 20 },
      raw: { ...timing.raw, interactions: interactions.map(entry => entry.elapsedMs) } },
    connectionNotice: connectionEvidence(),
  };
}
function connectionEvidence() {
  const phase = (name, requests) => ({ phase: name, screenshot: connectionNoticeShots[name], requestsAtCapture: requests, requests,
    dom: { sections: 1, sectionName: connectionNoticeNames[name], statuses: 1, statusInSection: true, invalidAsides: 0 },
    ax: { regions: [connectionNoticeNames[name]], statuses: [connectionNoticeNames.status] } });
  return {
    events: [{ type: 'offline', isTrusted: true, onLine: false }, { type: 'online', isTrusted: true, onLine: true }],
    phases: [phase('offline', []), phase('reconnected', [{ method: 'GET', path: '/bootstrap', status: 200 }])],
    invariants: { token: true, href: true, history: true, reload: false, storage: true, focus: true, authenticatedSession: true,
      fetchResourceDelta: 1, revalidationDelayMs: 750 },
    restoration: { conditions: { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, offline: false,
      listenersRemoved: true, accessibilityDisabled: true, failed: [] },
  };
}
const cleanCaptures = await intactCaptures();
const verdict = (audit, served = responses) => assertAudit(audit, manifest, served, origin, undefined,
  { interactionPages }).failures;

test('a clean audit with every packaged asset and the worker has no failures', () => {
  const audit = clean();
  assert.deepEqual(auditFixtures(repo, manifest.buildId).pages.map(page => page.name), auditPageNames);
  assert.deepEqual([audit.layout.length, audit.contrast.length, audit.focus.length, audit.chart.length], [190, 76, 38, 10]);
  assert.deepEqual(verdict(audit), []);
});

test('rejects absent, empty, partial, duplicate and unexpected measurement matrices', () => {
  for (const kind of ['layout', 'contrast', 'focus', 'chart']) {
    for (const missing of [undefined, null, []]) {
      const audit = clean(); audit[kind] = missing;
      assert.match(verdict(audit).join('\n'), new RegExp(`${kind}: missing`));
    }
    // Remove each cell in turn, including each page, profile and theme, not just a count.
    for (let index = 0; index < clean()[kind].length; index++) {
      const audit = clean(); audit[kind].splice(index, 1);
      assert.match(verdict(audit).join('\n'), new RegExp(`${kind}: missing 1 coverage`));
    }
    const duplicate = clean(); duplicate[kind][1] = structuredClone(duplicate[kind][0]);
    assert.match(verdict(duplicate).join('\n'), new RegExp(`${kind}: duplicate coverage`));
    assert.match(verdict(duplicate).join('\n'), new RegExp(`${kind}: missing 1 coverage`));
    for (const field of kind === 'focus' ? ['page', 'scheme'] : ['page', 'viewport', 'scheme']) {
      const unexpected = clean(); unexpected[kind][0][field] = 'unqualified';
      assert.match(verdict(unexpected).join('\n'), new RegExp(`${kind}: unexpected coverage`));
    }
  }
  const empty = clean(); empty.layout = []; empty.contrast = []; empty.focus = []; empty.chart = [];
  empty.timing = { coldLoad: { p95: null }, routeFeedback: { p95: null }, routeData: { p95: null } };
  const emptyFailures = verdict(empty).join('\n');
  for (const timing of ['cold dashboard', 'route feedback', 'route data', 'job filter feedback', 'job filter first data'])
    assert.match(emptyFailures, new RegExp(`${timing}: invalid timing evidence`));
  assert.match(emptyFailures, /job filter: feedback: requires 50 finite nonnegative raw samples/);
  assert.match(emptyFailures, /chart: missing/);
  assert.match(emptyFailures, /interaction timing: invalid evidence/);
});

test('requires the rendered chart identity, exact table and geometry at every viewport and theme', () => {
  const audit = clean();
  assert.equal(audit.chart.length, auditViewports.length * 2);
  for (const [field, value, pattern] of [
    ['chartName', 'Unlabeled', /misnamed accessible signature chart/],
    ['binding', 'wrong report', /not bound to the expected report/],
    ['caption', 'Wrong caption', /accessible table does not preserve/],
    ['headers', [], /accessible table does not preserve/],
    ['rows', [], /accessible table does not preserve/],
  ]) {
    const changed = clean(); changed.chart[0][field] = value;
    assert.match(verdict(changed).join('\n'), pattern);
  }
  for (const change of [
    { chartPresent: false }, { chartVisible: false }, { chartRole: 'presentation' },
    { chartBounds: { x: -3, y: 0, width: 20, height: 10, right: 17, bottom: 10 } },
    { chartDescription: [] }, { region: { name: 'Unnamed', focusable: false, bounds: null, clientWidth: 0, scrollWidth: 0 } },
    { chartSeries: [] },
  ]) {
    const changed = clean(); Object.assign(changed.chart[0], change);
    assert.ok(verdict(changed).length > 0, JSON.stringify(change));
  }
  const missing = clean(); missing.chart.pop();
  assert.match(verdict(missing).join('\n'), /chart: missing 1 coverage/);
  const screenshots = clean([]);
  assert.match(verdict(screenshots).join('\n'), /missing desktop or 400% packaged screenshot evidence/);
  const emptyBars = clean();
  for (const series of emptyBars.chart[0].chartSeries) series.barWidth = '0';
  assert.match(verdict(emptyBars).join('\n'), /visual bar widths do not represent the reported counts/);
  const misleadingBars = clean();
  misleadingBars.chart[0].chartSeries[1].barWidth = '100';
  assert.match(verdict(misleadingBars).join('\n'), /visual bar widths do not represent the reported counts/);
});

test('chart capture keeps an intact, unobscured figure in contiguous viewport-only tiles', async () => {
  const [desktop, zoom] = cleanCaptures;
  assert.deepEqual(desktop.tiles.map(tile => tile.file), ['attempt-evidence-output-signature-chart-desktop-tile-1.png']);
  assert.deepEqual(zoom.tiles.map(tile => [tile.file, tile.before.segment, tile.png]), [
    ['attempt-evidence-output-signature-chart-zoom-400-tile-1.png', { start: 0, end: 200 }, { width: 1200, height: 800 }],
    ['attempt-evidence-output-signature-chart-zoom-400-tile-2.png', { start: 200, end: 383 }, { width: 1200, height: 732 }],
  ]);
  for (const [index, capture] of cleanCaptures.entries()) assert.deepEqual(chartCaptureFailures(capture, chartCaptureSets[index]), []);
  assert.deepEqual(verdict(clean()), []);
});

test('chart capture controls reject reflow, overlays, wrong PNG sizes and bad coverage', async () => {
  const set = chartCaptureSets[1];
  const fails = async (options, pattern) => {
    const failures = chartCaptureFailures(await modeledCapture(set, options), set);
    assert.match(failures.join('\n'), pattern, JSON.stringify(failures));
  };
  // Reflow: the second label wraps differently after capture, or the scrollbar disappears.
  await fails({ mutate: (state, phase) => { if (phase === 'after') state.seriesHeights[1] = 62; } }, /series rows reflowed/);
  await fails({ mutate: (state, phase) => { if (phase === 'after') { state.rootClientWidth = 320; state.figure.width = 315; } } },
    /figure width changed|viewport client size changed/);
  await fails({ mutate: (state, phase) => { if (phase === 'after') state.figure.height = 340; } }, /figure height changed/);
  // A focused skip link painted over the heading/top of the figure.
  await fails({ mutate: state => { state.skipFocused = true; state.skipVisible = true; } }, /skip link is focused or visible/);
  await fails({ mutate: state => { state.hits[0] = { inFigure: false, hit: 'a.skip-link' }; } }, /occluded at a clip corner/);
  // Wrong PNG dimensions, including a tight clip that cut off the right edge.
  await fails({ png: clip => pngBytes(Math.round(clip.width * 4) - 60, Math.round(clip.height * 4)) }, /does not match clip\*DPR/);
  await fails({ png: () => Buffer.from('not a png') }, /PNG null/);
  await fails({ mutate: state => { state.viewportClip.width = 273; state.pageClip.width = 273; } }, /does not span the figure width/);
  // Clip escaping the viewport (beyond-viewport capture).
  await fails({ mutate: state => { state.viewportClip.height = 383; state.pageClip.height = 383; } }, /not an integer rectangle inside the rendered viewport/);
  // Missing tiles, gaps and overlaps.
  const missing = await modeledCapture(set); missing.tiles.pop();
  assert.match(chartCaptureFailures(missing, set).join('\n'), /tiles cover 200 of 383/);
  const gap = await modeledCapture(set); gap.tiles[1].before.segment.start = 210;
  assert.match(chartCaptureFailures(gap, set).join('\n'), /gap or overlap/);
  const overlap = await modeledCapture(set); overlap.tiles[1].before.segment.start = 190;
  assert.match(chartCaptureFailures(overlap, set).join('\n'), /gap or overlap/);
  const renamed = await modeledCapture(set); renamed.tiles[0].file = 'chart.png';
  assert.match(chartCaptureFailures(renamed, set).join('\n'), /unexpected file/);
  assert.match(chartCaptureFailures(await modeledCapture(chartCaptureSets[0]), set).join('\n'), /mislabelled capture manifest/);
  // The audit verdict requires both manifests and a matching screenshot list.
  const noZoom = clean([cleanCaptures[0]]);
  assert.match(verdict(noZoom).join('\n'), /missing desktop or 400%/);
  const listed = clean(); listed.chartScreenshots.pop();
  assert.match(verdict(listed).join('\n'), /screenshot list does not match/);
});

test('fractional figure geometry is covered by outward integer clips with exact contiguous segments', async () => {
  const set = chartCaptureSets[1];
  const shots = [];
  const capture = await modeledCapture(set, { docTop: 100.25, viewHeight: 200, height: 383.156, left: 2.4, width: 299.3, shots });
  assert.deepEqual(chartCaptureFailures(capture, set), []);
  assert.equal(capture.tiles.length, 2);
  const [first, second] = capture.tiles;
  // Tile 1: scroll floor(100.25) = 100, figure top at 0.25; clip pads 0.25 CSS px above the figure.
  assert.equal(first.before.figure.y, 0.25);
  assert.deepEqual(first.before.segment, { start: 0, end: 199.75 });
  assert.deepEqual(first.before.viewportClip, { x: 2, y: 0, width: 300, height: 200 });
  assert.deepEqual(first.png, { width: 1200, height: 800 });
  // Tile 2 starts at the actual end of tile 1 and ends at the fractional figure bottom.
  assert.equal(second.offset, 199.75);
  assert.equal(second.before.segment.start, 199.75);
  assert.ok(Math.abs(second.before.segment.end - 383.156) < 1e-9);
  const segBottom = second.before.figure.y + second.before.segment.end;
  assert.ok(second.before.viewportClip.y + second.before.viewportClip.height > segBottom, 'outward padded bottom');
  assert.deepEqual(second.before.viewportClip, { x: 2, y: 0, width: 300, height: Math.ceil(segBottom) });
  assert.deepEqual(second.png, { width: 300 * 4, height: Math.ceil(segBottom) * 4 });
  for (const { viewportClip, pageClip } of shots)
    for (const key of ['x', 'y', 'width', 'height']) { assert.ok(Number.isInteger(viewportClip[key])); assert.ok(Number.isInteger(pageClip[key])); }
  // The former hosted failure: browser-snapped PNGs 3 or 2 device px short are rejected, not tolerated.
  const short = await modeledCapture(set, { docTop: 100.25, height: 383.156, png: clip => pngBytes(clip.width * 4, clip.height * 4 - 2) });
  assert.match(chartCaptureFailures(short, set).join('\n'), /does not match clip\*DPR/);
  // A fractional (snappable) clip, a sub-pixel gap and an inward clip all fail strict coverage.
  const fractional = await modeledCapture(set, { docTop: 100.25, height: 383.156,
    mutate: state => { state.viewportClip.height -= 0.25; state.pageClip.height -= 0.25; } });
  assert.match(chartCaptureFailures(fractional, set).join('\n'), /not an integer rectangle/);
  const gap = await modeledCapture(set, { docTop: 100.25, height: 383.156 }); gap.tiles[1].before.segment.start += 0.1;
  assert.match(chartCaptureFailures(gap, set).join('\n'), /gap or overlap/);
  const inward = await modeledCapture(set, { docTop: 100.25, height: 383.156 });
  inward.tiles[1].before.viewportClip.height -= 1; inward.tiles[1].before.pageClip.height -= 1;
  assert.match(chartCaptureFailures(inward, set).join('\n'), /clip does not match its figure segment/);
  const short2 = await modeledCapture(set, { docTop: 100.25, height: 383.156 }); short2.tiles[1].before.segment.end -= 0.2;
  assert.match(chartCaptureFailures(short2, set).join('\n'), /not the figure\/viewport intersection/);
});

test('in-page capture expressions emit outward integer clips for fractional figure geometry (VM)', async () => {
  const docTop = 100.25, height = 383.156, left = 2.4, width = 299.3;
  let scrollY = 0; const probes = [];
  const series = { getBoundingClientRect: () => ({ height: 40 }) };
  const figure = { tagName: 'FIGURE', id: '', classList: ['output-signature-chart'],
    getBoundingClientRect: () => ({ left, right: left + width, top: docTop - scrollY, bottom: docTop - scrollY + height, width, height }),
    querySelectorAll: () => [series, series], contains: () => true };
  const document = { body: {}, activeElement: null, scrollingElement: { clientWidth: 305, clientHeight: 200 },
    querySelector: selector => selector === '.output-signature-chart' ? figure : null,
    elementFromPoint: (x, y) => { probes.push([x, y]); return figure; } };
  // Browsers land fractional scroll requests on an integer offset; model floor.
  const context = { document, innerHeight: 200, scrollX: 0, get scrollY() { return scrollY; }, visualViewport: undefined,
    scrollTo: ({ top }) => { scrollY = Math.min(Math.floor(top), 1000); }, getComputedStyle: () => ({ visibility: 'visible' }) };
  const set = chartCaptureSets[1];
  const shots = [];
  const capture = await captureOutputSignatureChart({ set, evaluate: async expression => JSON.parse(JSON.stringify(runInNewContext(expression, context))),
    shoot: async ({ viewportClip, pageClip }) => { shots.push({ viewportClip, pageClip });
      return pngBytes(viewportClip.width * set.deviceScaleFactor, viewportClip.height * set.deviceScaleFactor); } });
  assert.deepEqual(chartCaptureFailures(capture, set), []);
  const [first, second, extra] = capture.tiles;
  assert.equal(extra, undefined);
  assert.deepEqual(first.before.segment, { start: 0, end: 199.75 });
  assert.deepEqual(first.before.viewportClip, { x: 2, y: 0, width: 300, height: 200 });
  assert.deepEqual(first.before.pageClip, { x: 2, y: 100, width: 300, height: 200 });
  assert.deepEqual(first.png, { width: 1200, height: 800 });
  assert.equal(second.offset, 199.75);
  assert.equal(second.before.segment.start, 199.75);
  assert.ok(Math.abs(second.before.segment.end - height) < 1e-9);
  // scroll floor(300) = 300, figure bottom at 183.406 viewport px; clip ceil = 184 (0.594 px outward padding).
  assert.deepEqual(second.before.viewportClip, { x: 2, y: 0, width: 300, height: 184 });
  assert.deepEqual(second.before.pageClip, { x: 2, y: 300, width: 300, height: 184 });
  assert.deepEqual(second.png, { width: 1200, height: 736 });
  // Probes stay inside figure/clip intersection: x within [2.4, 301.7], y within the segment.
  for (const [x, y] of probes) { assert.ok(x > left && x < left + width); assert.ok(y >= 0 && y < 200); }
  assert.ok(probes.some(([, y]) => Math.abs(y - (1.25)) < 1e-9), 'tile 1 top probe starts inside the figure, not the padding');
  assert.equal(shots.length, 2);
});

test('chart capture expressions blur focus, scroll within the viewport and probe inside the clip', () => {
  const probes = []; let scrolled = null; let blurred = false;
  const skip = { checkVisibility: () => false, getBoundingClientRect: () => ({ left: 0, top: -40, right: 100, bottom: -10, width: 100, height: 30 }) };
  const active = { blur: () => { blurred = true; }, tagName: 'A', id: '', classList: ['skip-link'] };
  const series = { getBoundingClientRect: () => ({ height: 40 }) };
  const top = () => (scrolled ? 1400 - scrolled.top : 1400) + 0;
  const figure = { tagName: 'FIGURE', id: '', classList: ['output-signature-chart'],
    getBoundingClientRect: () => ({ left: 2, right: 302, top: top(), bottom: top() + 383, width: 300, height: 383 }),
    querySelectorAll: () => [series, series], contains: () => true };
  const document = { body: {}, activeElement: active, scrollingElement: { clientWidth: 305, clientHeight: 200 },
    querySelector: selector => selector === '.output-signature-chart' ? figure : selector === '.skip-link' ? skip : null,
    elementFromPoint: (x, y) => { probes.push([x, y]); return figure; } };
  const context = { document, innerHeight: 200, scrollX: 0, get scrollY() { return scrolled?.top ?? 0; }, visualViewport: undefined,
    scrollTo: options => { scrolled = options; }, getComputedStyle: () => ({ visibility: 'visible' }) };
  const state = runInNewContext(prepareChartCaptureTile(200), context);
  assert.ok(blurred);
  assert.equal(scrolled.top, 1600);
  assert.deepEqual(JSON.parse(JSON.stringify(state.segment)), { start: 200, end: 383 });
  assert.deepEqual(JSON.parse(JSON.stringify(state.viewportClip)), { x: 2, y: 0, width: 300, height: 183 });
  assert.equal(state.skipVisible, false);
  assert.deepEqual(probes, [[3, 1], [301, 1], [3, 182], [301, 182]]);
  const after = runInNewContext(measureChartCaptureTile(200), context);
  assert.deepEqual(JSON.parse(JSON.stringify(after.viewportClip)), JSON.parse(JSON.stringify(state.viewportClip)));
  assert.deepEqual(pngDimensions(pngBytes(7, 9)), { width: 7, height: 9 });
});

test('requires finite, complete timing samples and consistent summaries before budget checks', () => {
  for (const [name, rawName, label] of [['coldLoad', 'cold', 'cold dashboard'], ['routeFeedback', 'feedback', 'route feedback'], ['routeData', 'data', 'route data']]) {
    for (const value of [undefined, null, NaN, Infinity, -Infinity, -1, '40']) {
      for (const field of ['p95', 'median', 'samples']) {
        const audit = clean(); audit.timing[name][field] = value;
        assert.match(verdict(audit).join('\n'), new RegExp(`${label}: invalid timing evidence`));
      }
      const audit = clean(); audit.timing.raw[rawName][0] = value;
      assert.match(verdict(audit).join('\n'), new RegExp(`${label}: invalid timing evidence`));
    }
    for (const count of [0, 1, clean().timing[name].samples - 1, clean().timing[name].samples + 1]) {
      const audit = clean(); audit.timing[name].samples = count;
      audit.timing.raw[rawName] = Array(count).fill(20);
      assert.match(verdict(audit).join('\n'), /invalid timing evidence/);
    }
    for (const field of ['p95', 'median']) {
      const audit = clean(); audit.timing[name][field] = 1;
      assert.match(verdict(audit).join('\n'), /summary does not match raw samples/);
    }
    for (const raw of [undefined, null, [], Array(clean().timing[name].samples)]) {
      const audit = clean(); audit.timing.raw[rawName] = raw;
      assert.match(verdict(audit).join('\n'), /invalid timing evidence/);
    }
    const missing = clean(); delete missing.timing[name];
    assert.match(verdict(missing).join('\n'), /invalid timing evidence/);
  }
  for (const timing of [undefined, null, {}]) {
    const audit = clean(); audit.timing = timing;
    assert.equal(verdict(audit).length, 16);
  }
  const noRaw = clean(); delete noRaw.timing.raw;
  assert.equal(verdict(noRaw).length, 16);
});

test('interaction records match each fixture action and are summarized without a new budget', () => {
  assert.deepEqual(verdict(clean()), []);

  const chromiumAudit = clean();
  const chromiumContexts = chromiumSupplementalInteractionContexts(interactionPages);
  for (const { page: pageName, context } of chromiumContexts) {
    const page = interactionPages.find(entry => entry.name === pageName);
    for (const [stepIndex, step] of page.preparation.entries()) {
      chromiumAudit.interactions.push({ page: page.name, action: step.action, stepIndex,
        elapsedMs: 11, reads: [...step.reads], context });
      chromiumAudit.timing.raw.interactions.push(11);
    }
  }
  chromiumAudit.timing.interactions.samples = chromiumAudit.interactions.length;
  assert.deepEqual(assertAudit(chromiumAudit, manifest, responses, origin, undefined, {
    interactionPages,
    extraInteractionContexts: chromiumContexts,
  }).failures, [], 'Chromium focus and operational preparation records are accepted');
  assert.match(verdict(chromiumAudit).join('\n'), /unexpected action/,
    'the same supplemental records fail closed without the Chromium context contract');

  const missing = clean();
  missing.interactions.pop();
  missing.timing.interactions.samples -= 1;
  missing.timing.raw.interactions.pop();
  assert.match(verdict(missing).join('\n'), /interactions: missing action/);

  for (const elapsedMs of [NaN, Infinity, -1]) {
    const invalid = clean();
    invalid.interactions[0].elapsedMs = elapsedMs;
    invalid.timing.raw.interactions[0] = elapsedMs;
    assert.match(verdict(invalid).join('\n'), /invalid elapsed time/);
  }

  const mismatchedReads = clean();
  mismatchedReads.interactions[0].reads = [];
  assert.match(verdict(mismatchedReads).join('\n'), /reads do not match fixture/);

  for (const field of ['page', 'action', 'context']) {
    const foreign = clean();
    foreign.interactions[0][field] = 'unqualified';
    assert.match(verdict(foreign).join('\n'), /unexpected action/);
  }

  const duplicate = clean();
  duplicate.interactions[1] = structuredClone(duplicate.interactions[0]);
  assert.match(verdict(duplicate).join('\n'), /duplicate action/);

  const mismatchedRaw = clean();
  mismatchedRaw.timing.raw.interactions[0] += 1;
  assert.match(verdict(mismatchedRaw).join('\n'), /raw samples do not match interaction records/);

  const sparseRaw = clean();
  delete sparseRaw.timing.raw.interactions[0];
  assert.match(verdict(sparseRaw).join('\n'), /interaction timing: invalid evidence/);

  const mismatchedSummary = clean();
  mismatchedSummary.timing.interactions.p95 += 1;
  assert.match(verdict(mismatchedSummary).join('\n'), /summary does not match raw samples/);

  const slow = clean();
  for (const interaction of slow.interactions) interaction.elapsedMs = 10_000;
  slow.timing.raw.interactions = slow.interactions.map(entry => entry.elapsedMs);
  slow.timing.interactions = { samples: slow.interactions.length, median: 10_000, p95: 10_000 };
  assert.deepEqual(verdict(slow), [], 'interaction timings are summarized but have no unapproved threshold');

  const engineContexts = engineSupplementalInteractionContexts(interactionPages);
  const crossEngine = clean();
  for (const { page: pageName, context } of engineContexts) {
    const page = interactionPages.find(entry => entry.name === pageName);
    for (const [stepIndex, step] of page.preparation.entries()) {
      crossEngine.interactions.push({ page: page.name, action: step.action, stepIndex,
        elapsedMs: 7, reads: [...step.reads], context });
      crossEngine.timing.raw.interactions.push(7);
    }
  }
  crossEngine.timing.interactions.samples = crossEngine.interactions.length;
  assert.deepEqual(assertAudit(crossEngine, manifest, responses, origin, undefined, {
    interactionPages,
    extraInteractionContexts: engineContexts,
  }).failures, []);
  assert.match(verdict(crossEngine).join('\n'), /unexpected action/);
});

test('Firefox/WebKit focus contexts derive from every prepared fixture page (#1805 hosted 91 vs 89)', () => {
  const engineVerdict = (audit, extra) => assertAudit(audit, manifest, responses, origin, undefined, {
    connectionNotice: false, jobFilter: false, fileOpen: false, interactionPages, extraInteractionContexts: extra }).failures;
  const preparedNames = interactionPages.filter(page => (page.preparation ?? []).length > 0).map(page => page.name);
  assert.ok(preparedNames.includes('structure functions'), 'structure functions declares a Refresh preparation step');
  const focusContexts = preparedFocusInteractionContexts(interactionPages);
  assert.deepEqual(focusContexts, preparedNames.flatMap(page => ['focus light', 'focus dark'].map(context => ({ page, context }))));
  assert.deepEqual(chromiumSupplementalInteractionContexts(interactionPages).filter(entry => entry.context.startsWith('focus ')), focusContexts,
    'Chromium and engine runners share one focus derivation');
  const engineContexts = engineSupplementalInteractionContexts(interactionPages);
  assert.deepEqual(engineContexts.filter(entry => !entry.context.startsWith('focus ')), [
    { page: 'attempt overview', context: 'keyboard commands' },
    { page: 'source file', context: 'keyboard download' },
    { page: 'source file', context: 'worker/CSP qualification' }]);

  // Replay the hosted shape: the Playwright runner prepares every page in each focus scheme.
  const hosted = clean();
  const push = (audit, pageName, context) => {
    const page = interactionPages.find(entry => entry.name === pageName);
    for (const [stepIndex, step] of page.preparation.entries()) {
      audit.interactions.push({ page: page.name, action: step.action, stepIndex, elapsedMs: 5, reads: [...step.reads], context });
      audit.timing.raw.interactions.push(5);
    }
  };
  // Summary values are unchanged by these rows (clean() timings already bracket them); only the count moves.
  const seal = audit => { audit.timing.interactions.samples = audit.interactions.length; return audit; };
  for (const { page, context } of engineContexts) push(hosted, page, context);
  seal(hosted);
  assert.equal(hosted.interactions.filter(entry => entry.page === 'structure functions' && entry.context.startsWith('focus ')).length, 2);
  assert.deepEqual(engineVerdict(hosted, engineContexts), [], 'hosted Firefox/WebKit interaction set is accepted');

  // Regression control: the old hand-kept engine list omitted structure functions.
  const legacy = [...['attempt overview', 'attempt activity', 'attempt evidence', 'source file'].flatMap(page =>
    ['focus light', 'focus dark'].map(context => ({ page, context }))),
  { page: 'attempt overview', context: 'keyboard commands' }, { page: 'source file', context: 'keyboard download' },
  { page: 'source file', context: 'worker/CSP qualification' }];
  const legacyFailures = engineVerdict(hosted, legacy).join('\n');
  assert.match(legacyFailures, /unexpected action \["structure functions",0,"Refresh from the first page","focus light"\]/);
  assert.match(legacyFailures, /requires 124 finite/);

  // Missing focus record for structure functions fails closed.
  const missing = structuredClone(hosted);
  const drop = missing.interactions.findIndex(entry => entry.page === 'structure functions' && entry.context === 'focus dark');
  missing.interactions.splice(drop, 1); missing.timing.raw.interactions.splice(drop, 1); seal(missing);
  assert.match(engineVerdict(missing, engineContexts).join('\n'), /missing action \["structure functions",0,"Refresh from the first page","focus dark"\]/);

  // Duplicate and unexpected rows still fail.
  const duplicated = structuredClone(hosted);
  duplicated.interactions.push(structuredClone(duplicated.interactions.at(-1))); duplicated.timing.raw.interactions.push(5); seal(duplicated);
  assert.match(engineVerdict(duplicated, engineContexts).join('\n'), /duplicate action/);
  const wrongRead = structuredClone(hosted);
  wrongRead.interactions.find(entry => entry.page === 'structure functions' && entry.context === 'focus light').reads = [];
  assert.match(engineVerdict(wrongRead, engineContexts).join('\n'), /structure functions \/ Refresh from the first page \(focus light\) reads do not match fixture/);
  const wrongStep = structuredClone(hosted);
  wrongStep.interactions.find(entry => entry.page === 'structure functions' && entry.context === 'focus light').stepIndex = 1;
  assert.match(engineVerdict(wrongStep, engineContexts).join('\n'), /unexpected action \["structure functions",1,/);

  // Forged or unprepared pages and undeclared contexts are rejected by the derivation and the verdict.
  assert.throws(() => preparedFocusInteractionContexts([...interactionPages, { name: 'forged', preparation: [{ action: 'x', reads: [] }] }]), /undeclared fixture page/);
  assert.throws(() => preparedFocusInteractionContexts([{ name: 'structure functions', preparation: 'Refresh' }]), /invalid preparation/);
  assert.throws(() => preparedFocusInteractionContexts(undefined), /fixture page contract/);
  assert.ok(!preparedFocusInteractionContexts(interactionPages).some(entry => entry.page === 'workspace'), 'unprepared pages get no focus context');
  assert.match(engineVerdict(hosted, [...engineContexts, { page: 'workspace', context: 'focus light' }]).join('\n'), /extra context for unprepared page \["workspace","focus light"\]/);
  assert.match(engineVerdict(hosted, [...engineContexts, { page: 'forged', context: 'focus light' }]).join('\n'), /invalid extra context contract/);
  assert.match(engineVerdict(hosted, [...engineContexts, { page: 'source file', context: 'focus sepia' }]).join('\n'), /undeclared extra context \["source file","focus sepia"\]/);
  assert.match(engineVerdict(hosted, [...engineContexts, engineContexts[0]]).join('\n'), /duplicate extra context/);
  assert.match(engineVerdict(hosted, 'focus light').join('\n'), /invalid extra context contract/);
  const forgedRow = structuredClone(hosted);
  forgedRow.interactions.push({ page: 'workspace', action: 'Refresh from the first page', stepIndex: 0, elapsedMs: 5, reads: [], context: 'focus light' });
  forgedRow.timing.raw.interactions.push(5); seal(forgedRow);
  assert.match(engineVerdict(forgedRow, engineContexts).join('\n'), /unexpected action \["workspace",0/);
});

test('the constrained profile is explicit, matches the documented 4x CPU, 10/2 Mbit/s, 100 ms contract, and does not apply reference budgets', async () => {
  const calls = [];
  const cdp = { call: async (...args) => { calls.push(args); return {}; } };
  assert.deepEqual(await applyAuditProfile(cdp, 'target-session', 'reference'), auditProfileEvidence('reference'));
  assert.deepEqual(calls, [], 'the default reference profile must not alter browser conditions');
  const profile = await applyAuditProfile(cdp, 'target-session', 'constrained');
  assert.deepEqual(profile, auditProfileEvidence('constrained'));
  assert.deepEqual(calls, [
    ['Emulation.setCPUThrottlingRate', { rate: 4 }, 'target-session'],
    ['Network.emulateNetworkConditions', { offline: false, latency: 100,
      downloadThroughput: 1_250_000, uploadThroughput: 250_000 }, 'target-session'],
  ]);
  await assert.rejects(applyAuditProfile(cdp, 'target-session', 'unknown'), /Unknown packaged audit profile/);

  const missingProfile = clean(); delete missingProfile.profile;
  assert.match(verdict(missingProfile).join('\n'), /audit profile: report does not match requested reference profile/);

  const constrained = clean();
  constrained.profile = auditProfileEvidence('constrained');
  const interactions = constrained.timing.interactions;
  const rawInteractions = constrained.timing.raw.interactions;
  constrained.timing = timingEvidence(5000, 500, 501);
  constrained.timing.interactions = interactions;
  constrained.timing.raw.interactions = rawInteractions;
  const verdictForConstrained = assertAudit(constrained, manifest, responses, origin, undefined, {
    interactionPages, profile: 'constrained',
  });
  assert.deepEqual(verdictForConstrained.failures, []);
  const symmetric = structuredClone(constrained);
  Object.assign(symmetric.profile.network, { latency: 0, uploadThroughput: 1_250_000 });
  assert.match(assertAudit(symmetric, manifest, responses, origin, undefined, { interactionPages, profile: 'constrained' })
    .failures.join('\n'), /audit profile: report does not match requested constrained profile/,
  'evidence from the superseded symmetric zero-latency profile must not qualify as constrained');
  assert.equal(verdictForConstrained.profile, 'constrained');
  assert.equal(verdictForConstrained.timingBudgetsEnforced, false);
});

test('reports page-wide horizontal scrolling, clipped actions and small targets', () => {
  const audit = clean();
  Object.assign(audit.layout[0], { pageOverflowPx: 40, overflow: ['table'], clippedActions: ['button "Next"'], smallTargets: ['a "All jobs"'] });
  const failures = verdict(audit);
  assert.equal(failures.length, 3);
  assert.match(failures.join('\n'), /scrolls horizontally by 40px[\s\S]*outside the viewport[\s\S]*below 24x24/);
});

test('reports a disclosure that does not replace narrow navigation, motion and unusable scroll regions', () => {
  const audit = clean();
  Object.assign(audit.layout[0], { navigation: { narrow: true, toggleShown: false, linksShown: true }, animations: 2,
    scrollRegions: [{ fits: true, scrolls: true, focusable: false, named: true }] });
  assert.equal(verdict(audit).length, 3);
});

test('reports insufficient or unmeasurable text contrast and empty measurement', () => {
  for (const change of [{ failureCount: 1, failures: [{ ratio: 3.1 }] }, { unsupported: [{ color: 'rgba(0, 0, 0, 0.5)' }] }, { measured: 0 }]) {
    const audit = clean();
    Object.assign(audit.contrast[0], change);
    assert.equal(verdict(audit).length, 1, JSON.stringify(change));
  }
});

test('reports invisible, low-contrast, off-screen or covered focus and too few stops', () => {
  for (const change of [{ focusVisible: false }, { outlineWidth: 1 }, { contrast: 2.9 }, { inViewport: false }, { unobscured: false }]) {
    const audit = clean();
    audit.focus[0].stops[1] = { ...stop, key: 2, ...change };
    assert.equal(verdict(audit).length, 1, JSON.stringify(change));
  }
  const sparse = clean();
  sparse.focus[0].stops = [stop];
  assert.equal(verdict(sparse).length, 1);
});

test('requires every declared script/style and the worker to resolve under the base path', () => {
  assert.match(verdict(clean(), responses.slice(1)).join('\n'), /not loaded under .*assets\/index-a\.js/);
  assert.match(verdict(clean(), [...responses, { url: `${base}assets/Home-a.js`, status: 404 }]).join('\n'), /asset responses failed/);
  const noWorker = clean();
  noWorker.workers = { highlightedTokens: 0, targets: [] };
  assert.match(verdict(noWorker).join('\n'), /highlight\.worker-a\.js/);
  const foreign = clean();
  foreign.workers.targets[0] = { url: 'blob:http://127.0.0.1:1/x', responses: [] };
  assert.match(verdict(foreign).join('\n'), /worker outside the asset base/);
});

test('enforces the documented loopback timing budgets', () => {
  const audit = clean();
  const interactions = audit.timing.interactions;
  const rawInteractions = audit.timing.raw.interactions;
  audit.timing = timingEvidence(1600, 101, 501);
  audit.timing.interactions = interactions;
  audit.timing.raw.interactions = rawInteractions;
  audit.timing.filterFeedback = { samples: 50, median: 101, p95: 101 };
  audit.timing.filterData = { samples: 50, median: 501, p95: 501 };
  audit.timing.raw.filterFeedback.fill(101);
  audit.timing.raw.filterData.fill(501);
  audit.jobFilter.samples.forEach(sample => { sample.feedbackMs = 101; sample.dataMs = 501; });
  assert.equal(verdict(audit).length, 5);
  const fractionalOver = clean();
  fractionalOver.timing.raw.filterFeedback.fill(100.04);
  fractionalOver.timing.filterFeedback = { samples: 50, median: 100, p95: 100 };
  fractionalOver.timing.raw.filterData.fill(100.05);
  fractionalOver.timing.filterData = { samples: 50, median: 100.1, p95: 100.1 };
  fractionalOver.jobFilter.samples.forEach(sample => { sample.feedbackMs = 100.04; sample.dataMs = 100.05; });
  assert.match(verdict(fractionalOver).join('\n'), /job filter feedback p95 100\.04ms exceeds 100ms/,
    'rounded summaries must not hide raw samples just over the budget');
});

test('job filter evidence binds 50 alternating actions to fulfilled requests and raw summaries', () => {
  const valid = clean();
  assert.deepEqual(verdict(valid), []);
  assert.ok(valid.jobFilter.samples.every(sample => !Object.hasOwn(sample, 'request')),
    'samples must reference the canonical fulfilled-request table by index without duplicating request objects');
  assert.deepEqual(valid.jobFilter.samples.map(sample => valid.fulfilled[sample.requestIndex].query),
    valid.jobFilter.samples.map(sample => sample.query));
  for (const mutate of [
    audit => { audit.jobFilter = undefined; },
    audit => { delete audit.jobFilter.samples; },
    audit => { audit.jobFilter.samples.pop(); },
    audit => { audit.jobFilter.samples.push(structuredClone(audit.jobFilter.samples.at(-1))); },
    audit => { audit.jobFilter.samples[0].direction = 'cleared'; },
    audit => { audit.jobFilter.samples[1].query = jobFilterContract.filteredQuery; },
    audit => { audit.jobFilter.samples[0].pageSearch = '?search=wrong'; },
    audit => { audit.jobFilter.samples[0].feedbackMs = NaN; },
    audit => { audit.jobFilter.samples[0].dataMs = Infinity; },
    audit => { audit.jobFilter.samples[0].dataMs = 20; },
    audit => { audit.jobFilter.samples[0].feedbackSignal = 'unknown'; },
    audit => { audit.jobFilter.samples[0].feedbackSignal = 'data'; },
    audit => { audit.jobFilter.samples[0].renderedJobId = jobFilterContract.unfilteredJobId; },
    audit => { audit.jobFilter.samples[0].expectedJobId = jobFilterContract.unfilteredJobId; },
    audit => { audit.jobFilter.samples[0].requestIndex = 1; },
    audit => { audit.jobFilter.samples[0].requestStartIndex = -1; },
    audit => { audit.jobFilter.samples[0].requestEndIndex = 0; },
    audit => { audit.fulfilled[0].status = 404; },
    audit => { audit.fulfilled[0].query = jobFilterContract.unfilteredQuery; },
    audit => { audit.fulfilled[0].responseJobIds = [jobFilterContract.unfilteredJobId]; },
    audit => { audit.fulfilled[0].fulfillmentSucceeded = false; },
    audit => { audit.timing.raw.filterFeedback[0] = 99; },
    audit => { audit.jobFilter.filteredQuery = 'search=forged&limit=50'; },
  ]) {
    const audit = clean(); mutate(audit);
    assert.match(verdict(audit).join('\n'), /job filter:/);
  }
  for (const [field, value] of [['samples', 49], ['p95', null], ['median', Infinity]]) {
    const audit = clean(); audit.timing.filterData[field] = value;
    assert.match(verdict(audit).join('\n'), /job filter first data: invalid timing evidence/);
  }
  const forgedSummary = clean(); forgedSummary.timing.filterFeedback.p95 = 36;
  assert.match(verdict(forgedSummary).join('\n'), /job filter feedback: timing summary does not match raw samples/);
  const coincidentDataFeedback = clean();
  coincidentDataFeedback.jobFilter.samples[0].feedbackSignal = 'data';
  coincidentDataFeedback.jobFilter.samples[0].feedbackMs = 80;
  coincidentDataFeedback.timing.raw.filterFeedback[0] = 80;
  coincidentDataFeedback.timing.raw.filterData[0] = 80;
  assert.deepEqual(verdict(coincidentDataFeedback), [], 'rendered data can serve as feedback when it arrives in the first observed frame');
  const invalidBudget = assertAudit(clean(), manifest, responses, origin, { filterFeedbackP95: null }).failures.join('\n');
  assert.match(invalidBudget, /job filter feedback: invalid timing budget/);
});

test('retained filter report keeps sampled requests while compacting unrelated route reads', () => {
  const audit = clean();
  const unrelated = Array.from({ length: 17 }, (_, index) => ({ method: 'GET', path: `/route/${index}`, status: 200,
    fixtureRead: { digest: 'a'.repeat(64), details: 'unselected route response'.repeat(4) } }));
  audit.fulfilled = [...unrelated, ...audit.fulfilled];
  for (const sample of audit.jobFilter.samples) {
    sample.requestStartIndex += unrelated.length;
    sample.requestEndIndex += unrelated.length;
    sample.requestIndex += unrelated.length;
  }
  for (const sample of audit.fileOpen.samples) for (const phase of [sample.open, sample.preview]) {
    phase.requestStartIndex += unrelated.length; phase.requestEndIndex += unrelated.length; phase.requestIndex += unrelated.length;
  }
  const compact = compactJobFilterAuditEvidence(audit);
  assert.deepEqual(verdict(compact), []);
  assert.equal(compact.fulfilled.length, 150);
  assert.deepEqual(compact.fulfilledRequestSummary, { observed: 167, retained: 150, scope: 'timed-request-windows' });
  assert.ok(Buffer.byteLength(JSON.stringify(compact), 'utf8') < Buffer.byteLength(JSON.stringify(audit), 'utf8'));
});

test('retained filter report preserves unexpected jobs in a measured request window for rejection', () => {
  const audit = clean();
  audit.fulfilled.splice(1, 0, { method: 'GET', path: '/jobs', status: 200, query: 'search=unexpected',
    responseJobIds: ['job_unexpected'], fulfillmentSucceeded: true });
  for (const [index, sample] of audit.jobFilter.samples.entries()) {
    if (index === 0) sample.requestEndIndex += 1;
    else {
      sample.requestStartIndex += 1;
      sample.requestEndIndex += 1;
      sample.requestIndex += 1;
    }
  }
  for (const sample of audit.fileOpen.samples) for (const phase of [sample.open, sample.preview]) {
    phase.requestStartIndex += 1; phase.requestEndIndex += 1; phase.requestIndex += 1;
  }
  const compact = compactJobFilterAuditEvidence(audit);
  assert.equal(compact.fulfilled.length, 151);
  assert.match(verdict(compact).join('\n'), /not bound to its fulfilled/);
});

const fileOpenVerdict = audit => fileOpenFailures(audit.fileOpen, audit.timing.raw, audit.fulfilled);
const phases = ['open', 'preview'];

test('file open accepts 50 clean paired metadata and preview phases over alternating files', () => {
  const audit = clean();
  assert.deepEqual(verdict(audit), []);
  assert.deepEqual(fileOpenVerdict(audit), []);
  assert.equal(new Set(audit.fileOpen.samples.map(sample => sample.fileId)).size, 2);
  assert.ok(audit.fileOpen.samples.every((sample, index) => sample.fileId === fileOpenContract.files[index % 2].fileId));
  assert.deepEqual(audit.fileOpen.samples[0].open.requestEndIndex - audit.fileOpen.samples[0].open.requestStartIndex, 1);
});

test('file open rejects identity, request, content and state defects', () => {
  const phaseReq = (audit, sample, name) => audit.fulfilled[audit.fileOpen.samples[sample][name].requestIndex];
  const mutations = [
    ['unrotated file', a => { a.fileOpen.samples[1].fileId = fileOpenContract.files[0].fileId; }],
    ['sample count', a => { a.fileOpen.samples.pop(); }],
    ['extra sample', a => { a.fileOpen.samples.push(structuredClone(a.fileOpen.samples.at(-1))); }],
    ['no evidence', a => { a.fileOpen = undefined; }],
    ['forged contract', a => { a.fileOpen.contract.maxBytes = '1'; }],
    ['forged contract files', a => { a.fileOpen.contract.files.pop(); }],
    ['missing metadata request', a => { a.fileOpen.samples[2].open.requestIndex = null; }],
    ['missing chunk request', a => { a.fileOpen.samples[2].preview.requestIndex = null; }],
    ['duplicate metadata request', a => { a.fileOpen.samples[3].open.requestIndex = a.fileOpen.samples[2].open.requestIndex; }],
    ['extra metadata request', a => { const w = a.fileOpen.samples[4].open; a.fulfilled.splice(w.requestEndIndex, 0, structuredClone(a.fulfilled[w.requestIndex])); w.requestEndIndex += 1; }],
    ['extra chunk request', a => { const w = a.fileOpen.samples[4].preview; a.fulfilled.splice(w.requestEndIndex, 0, structuredClone(a.fulfilled[w.requestIndex])); w.requestEndIndex += 1; }],
    ['unrelated request in window', a => { const w = a.fileOpen.samples[4].preview; a.fulfilled.splice(w.requestEndIndex, 0, { method: 'GET', path: '/jobs', status: 200, query: '', fulfillmentSucceeded: true }); w.requestEndIndex += 1; }],
    ['chunk in phase A', a => { const w = a.fileOpen.samples[5].open; const chunk = a.fulfilled[a.fileOpen.samples[5].preview.requestIndex];
      a.fulfilled.splice(w.requestEndIndex, 0, structuredClone(chunk)); w.requestEndIndex += 1; }],
    ['chunk replaces metadata in phase A', a => { Object.assign(phaseReq(a, 5, 'open'), { path: `${fileApi(a.fileOpen.samples[5].fileId)}/chunk` }); }],
    ['wrong job', a => { phaseReq(a, 6, 'open').response.binding.jobId = 'f'.repeat(32); }],
    ['wrong run', a => { phaseReq(a, 6, 'preview').response.binding.runId = 'run_other'; }],
    ['wrong revision', a => { phaseReq(a, 6, 'open').response.binding.revisionId = 'revision_2'; }],
    ['wrong file', a => { phaseReq(a, 6, 'open').response.fileId = fileOpenContract.files[1].fileId; }],
    ['wrong request path file', a => { phaseReq(a, 6, 'preview').path = `${fileApi(fileOpenContract.files[1].fileId)}/chunk`; }],
    ['wrong source digest', a => { phaseReq(a, 7, 'open').response.sourceSha256 = '0'.repeat(64); }],
    ['wrong metadataVersion', a => { phaseReq(a, 7, 'preview').response.metadataVersion = '0'.repeat(64); }],
    ['wrong file digest', a => { phaseReq(a, 7, 'preview').response.sha256 = '0'.repeat(64); }],
    ['wrong response kind', a => { phaseReq(a, 7, 'preview').response.kind = 'file'; }],
    ['incomplete chunk', a => { phaseReq(a, 7, 'preview').response.completeFile = false; }],
    ['wrong chunk offset field', a => { phaseReq(a, 7, 'preview').response.offsetBytes = '10'; }],
    ['missing pin', a => { a.fileOpen.samples[8].open.pageSearch = ''; }],
    ['wrong pin', a => { a.fileOpen.samples[8].open.pageSearch = '?sourceSha256=x&metadataVersion=y'; }],
    ['wrong query offset', a => { phaseReq(a, 8, 'preview').query = new URLSearchParams({ offset: '10', maxBytes: fileOpenContract.maxBytes, metadataVersion: fileOpenContract.metadataVersion }).toString(); }],
    ['wrong maxBytes', a => { phaseReq(a, 8, 'preview').query = new URLSearchParams({ offset: '0', maxBytes: '32768', metadataVersion: fileOpenContract.metadataVersion }).toString(); }],
    ['metadata with query', a => { phaseReq(a, 8, 'open').query = fileOpenChunkQuery; }],
    ['failed fulfillment', a => { phaseReq(a, 9, 'open').fulfillmentSucceeded = false; }],
    ['bad status', a => { phaseReq(a, 9, 'preview').status = 404; }],
    ['wrong rendered file', a => { a.fileOpen.samples[10].open.renderedFileId = fileOpenContract.files[1].fileId; }],
    ['wrong rendered name', a => { a.fileOpen.samples[10].open.renderedName = 'other.c'; }],
    ['wrong rendered sha', a => { a.fileOpen.samples[10].open.renderedSha256 = '0'.repeat(64); }],
    ['wrong preview text digest', a => { a.fileOpen.samples[11].preview.renderedTextSha256 = '0'.repeat(64); }],
    ['null preview text digest', a => { a.fileOpen.samples[11].preview.renderedTextSha256 = null; }],
    ['wrong preview rows', a => { a.fileOpen.samples[11].preview.renderedRows -= 1; }],
    ['wrong preview bytes', a => { a.fileOpen.samples[11].preview.renderedBytes += 1; }],
    ['wrong heading focus', a => { a.fileOpen.samples[12].open.focus = 'body'; }],
    ['wrong preview focus', a => { a.fileOpen.samples[12].preview.focus = 'main-heading'; }],
    ['preview already open', a => { a.fileOpen.samples[12].open.previewOpen = true; }],
    ['missing visible preview', a => { delete a.fileOpen.samples[13].preview.renderedRows; }],
    ['busy preview', a => { a.fileOpen.samples[13].preview.ariaBusy = 'true'; }],
    ['alert state', a => { a.fileOpen.samples[13].preview.ariaBusy = 'alert'; }],
    ['missing busy state', a => { delete a.fileOpen.samples[13].preview.ariaBusy; }],
    ['bad feedback signal', a => { a.fileOpen.samples[14].open.feedbackSignal = 'unknown'; }],
    ['non-coincident data feedback', a => { Object.assign(a.fileOpen.samples[14].preview, { feedbackSignal: 'data', feedbackMs: 40 }); a.timing.raw.filePreviewFeedback[14] = 40; }],
    ['feedback after data', a => { a.fileOpen.samples[14].open.feedbackMs = 71; a.timing.raw.fileOpenFeedback[14] = 71; }],
    ['NaN timing', a => { a.fileOpen.samples[14].open.dataMs = NaN; }],
    ['negative timing', a => { a.fileOpen.samples[14].preview.feedbackMs = -1; }],
    ['over deadline', a => { Object.assign(a.fileOpen.samples[14].preview, { dataMs: 10001 }); a.timing.raw.filePreviewData[14] = 10001; }],
    ['raw/record mismatch open feedback', a => { a.timing.raw.fileOpenFeedback[0] = 29; }],
    ['raw/record mismatch open data', a => { a.timing.raw.fileOpenData[1] = 69; }],
    ['raw/record mismatch preview feedback', a => { a.timing.raw.filePreviewFeedback[2] = 31; }],
    ['raw/record mismatch preview data', a => { a.timing.raw.filePreviewData[3] = 89; }],
    ['short raw', a => { a.timing.raw.filePreviewData.pop(); }],
    ['missing raw', a => { delete a.timing.raw.fileOpenData; }],
    ['window out of range', a => { a.fileOpen.samples[15].open.requestEndIndex = a.fulfilled.length + 1; }],
    ['window before request', a => { a.fileOpen.samples[15].preview.requestIndex = a.fileOpen.samples[15].preview.requestStartIndex - 1; }],
    ['windows out of order', a => { const [x, y] = [a.fileOpen.samples[16], a.fileOpen.samples[17]]; [x.open, y.open] = [y.open, x.open]; }],
    ['overlapping windows', a => { a.fileOpen.samples[18].preview.requestStartIndex = a.fileOpen.samples[18].open.requestStartIndex; }],
  ];
  for (const [name, mutate] of mutations) {
    const audit = clean(); mutate(audit);
    assert.match(verdict(audit).join('\n'), /source (?:file open|preview)|source file open/, `${name} must be rejected`);
    assert.notDeepEqual(fileOpenVerdict(audit).concat(verdict(audit)), [], name);
  }
});

test('file open summaries and p95 budgets use raw samples at exactly 100ms and 500ms', () => {
  const fields = [['fileOpenFeedback', 'open', 'feedbackMs'], ['fileOpenData', 'open', 'dataMs'],
    ['filePreviewFeedback', 'preview', 'feedbackMs'], ['filePreviewData', 'preview', 'dataMs']];
  const set = (audit, name, value) => {
    const [, phase, field] = fields.find(([key]) => key === name);
    audit.timing.raw[name].fill(value);
    audit.timing[name] = { samples: 50, median: value, p95: value };
    audit.fileOpen.samples.forEach(sample => { sample[phase][field] = value; });
  };
  for (const [name, limit, label] of [['fileOpenFeedback', 100, /source file open feedback/], ['fileOpenData', 500, /source file open first data/],
    ['filePreviewFeedback', 100, /source preview feedback/], ['filePreviewData', 500, /source preview first chunk/]]) {
    const atLimit = clean();
    if (name === 'fileOpenFeedback' || name === 'filePreviewFeedback') {
      // keep feedback <= data while moving only the measured field
      set(atLimit, name === 'fileOpenFeedback' ? 'fileOpenData' : 'filePreviewData', 500);
    }
    set(atLimit, name, limit);
    assert.deepEqual(verdict(atLimit), [], `${name} at ${limit}ms passes`);
    const over = clean();
    if (name === 'fileOpenFeedback' || name === 'filePreviewFeedback') set(over, name === 'fileOpenFeedback' ? 'fileOpenData' : 'filePreviewData', 500);
    set(over, name, limit + 0.01);
    assert.match(verdict(over).join('\n'), new RegExp(`${label.source} p95 ${limit + 0.01}ms exceeds ${limit}ms`));
  }
  const tail = clean();
  // 3 slow samples out of 50 moves the exact p95 past the budget even though the median is fine.
  for (const index of [1, 2, 3]) { tail.timing.raw.filePreviewData[index] = 700; tail.fileOpen.samples[index].preview.dataMs = 700; }
  tail.timing.filePreviewData = { samples: 50, median: 90, p95: 700 };
  assert.match(verdict(tail).join('\n'), /source preview first chunk p95 700ms exceeds 500ms/);
  const forged = clean(); forged.timing.fileOpenData.p95 = 71;
  assert.match(verdict(forged).join('\n'), /source file open first data: timing summary does not match raw samples/);
  const forgedMedian = clean(); forgedMedian.timing.filePreviewFeedback.median = 1;
  assert.match(verdict(forgedMedian).join('\n'), /source preview feedback: timing summary does not match raw samples/);
  const short = clean(); short.timing.filePreviewData.samples = 49;
  assert.match(verdict(short).join('\n'), /source preview first chunk: invalid timing evidence/);
  const noBudget = assertAudit(clean(), manifest, responses, origin, { fileOpenDataP95: null }).failures.join('\n');
  assert.match(noBudget, /source file open first data: invalid timing budget/);
});

test('timed compaction retains the union of filter and file-open windows and keeps unexpected requests', () => {
  const unrelated = index => ({ method: 'GET', path: `/route/${index}`, status: 200, fixtureRead: { digest: 'a'.repeat(64) } });
  const audit = clean();
  const shift = 17;
  audit.fulfilled = [...Array.from({ length: shift }, (_, i) => unrelated(i)), ...audit.fulfilled,
    ...Array.from({ length: 9 }, (_, i) => unrelated(100 + i))];
  for (const sample of audit.jobFilter.samples) for (const key of ['requestStartIndex', 'requestEndIndex', 'requestIndex']) sample[key] += shift;
  for (const sample of audit.fileOpen.samples) for (const name of phases) for (const key of ['requestStartIndex', 'requestEndIndex', 'requestIndex']) sample[name][key] += shift;
  const compact = compactTimedAuditEvidence(audit);
  assert.equal(compact.fulfilled.length, 150, '50 filter + 100 file-open requests, no unrelated reads');
  assert.deepEqual(compact.fulfilledRequestSummary, { observed: 176, retained: 150, scope: 'timed-request-windows' });
  assert.deepEqual(verdict(compact), []);
  assert.equal(compactJobFilterAuditEvidence, compactTimedAuditEvidence);
  assert.ok(Buffer.byteLength(JSON.stringify(compact)) < Buffer.byteLength(JSON.stringify(audit)));
  // Unexpected requests inside either kind of window survive compaction and are still rejected.
  const extra = clean();
  const w = extra.fileOpen.samples[3].open;
  extra.fulfilled.splice(w.requestEndIndex, 0, { method: 'GET', path: `${fileApi(extra.fileOpen.samples[3].fileId)}/chunk`, status: 200,
    query: fileOpenChunkQuery, fulfillmentSucceeded: true });
  w.requestEndIndex += 1;
  for (let i = 3; i < 50; i += 1) for (const name of phases) {
    const phase = extra.fileOpen.samples[i][name];
    if (i === 3 && name === 'open') continue;
    for (const key of ['requestStartIndex', 'requestEndIndex', 'requestIndex']) phase[key] += 1;
  }
  extra.fileOpen.samples[3].preview.requestStartIndex -= 0;
  const compactExtra = compactTimedAuditEvidence(extra);
  assert.equal(compactExtra.fulfilled.length, 151);
  assert.match(verdict(compactExtra).join('\n'), /metadata open requested a source chunk/);
  const unexpectedFilter = clean();
  unexpectedFilter.fulfilled.splice(1, 0, { method: 'GET', path: '/jobs', status: 200, query: 'search=x', responseJobIds: ['j'], fulfillmentSucceeded: true });
  unexpectedFilter.jobFilter.samples[0].requestEndIndex += 1;
  unexpectedFilter.jobFilter.samples.slice(1).forEach(sample => { sample.requestStartIndex += 1; sample.requestEndIndex += 1; sample.requestIndex += 1; });
  unexpectedFilter.fileOpen.samples.forEach(sample => phases.forEach(name => ['requestStartIndex', 'requestEndIndex', 'requestIndex'].forEach(key => { sample[name][key] += 1; })));
  assert.match(verdict(compactTimedAuditEvidence(unexpectedFilter)).join('\n'), /not bound to its fulfilled/);
  // Malformed windows leave the report untouched for the validator.
  const malformed = clean(); malformed.fileOpen.samples[0].open.requestEndIndex = 10_000;
  assert.equal(compactTimedAuditEvidence(malformed), malformed);
  // Without file-open evidence the filter-only behaviour is unchanged.
  const filterOnly = clean(); delete filterOnly.fileOpen;
  assert.equal(compactTimedAuditEvidence(filterOnly).fulfilled.length, 50);
});

test('max-like compacted report with source-open evidence stays well under 512 KiB', () => {
  const audit = clean();
  const shift = 400;
  const heavy = index => ({ method: 'GET', path: `/route/${index}`, status: 200, query: 'x=1'.repeat(8),
    fixtureRead: { digest: 'a'.repeat(64), details: 'unselected route response '.repeat(40) },
    response: { binding: fileBinding(), body: 'z'.repeat(2000) } });
  audit.fulfilled = [...Array.from({ length: shift }, (_, i) => heavy(i)), ...audit.fulfilled];
  for (const sample of audit.jobFilter.samples) for (const key of ['requestStartIndex', 'requestEndIndex', 'requestIndex']) sample[key] += shift;
  for (const sample of audit.fileOpen.samples) for (const name of phases) for (const key of ['requestStartIndex', 'requestEndIndex', 'requestIndex']) sample[name][key] += shift;
  const raw = Buffer.byteLength(JSON.stringify(audit));
  const compact = compactTimedAuditEvidence(audit);
  const bytes = Buffer.byteLength(JSON.stringify(compact));
  assert.deepEqual(verdict(compact), []);
  assert.ok(raw > 512 * 1024, `uncompacted report (${raw}) models a report over the limit`);
  assert.ok(bytes < 256 * 1024, `compacted max-like report is ${bytes} bytes; need clear headroom under 512 KiB`);
});

test('filter timing requires a fresh submit focus and a visible rendered box', () => {
  const heading = {};
  const button = { focus() { document.activeElement = button; } };
  const document = { activeElement: heading };
  assert.equal(focusFilterSubmitForTiming(document, button), true);
  assert.equal(document.activeElement, button);
  assert.equal(focusFilterSubmitForTiming(document, { focus() {} }), false,
    'a stale heading focus must not satisfy the next sample');
  assert.equal(focusFilterSubmitForTiming(document, {}), false);

  const parent = {};
  const view = { innerWidth: 100, innerHeight: 100 };
  const ownerDocument = { defaultView: view };
  const element = { ownerDocument, parentElement: parent, getClientRects: () => [{ left: 4, right: 16, top: 5, bottom: 13, width: 12, height: 8 }] };
  const styles = new Map([
    [element, { display: 'block', visibility: 'visible', opacity: '1' }],
    [parent, { display: 'block', visibility: 'visible', opacity: '1' }],
  ]);
  const style = node => styles.get(node);
  assert.equal(filterElementVisible(element, style), true);
  for (const [node, change] of [
    [element, { visibility: 'hidden' }],
    [element, { opacity: '0' }],
    [parent, { display: 'none' }],
    [parent, { opacity: '0' }],
  ]) {
    const original = styles.get(node);
    styles.set(node, { ...original, ...change });
    assert.equal(filterElementVisible(element, style), false, JSON.stringify(change));
    styles.set(node, original);
  }
  assert.equal(filterElementVisible({ ...element, getClientRects: () => [] }, style), false);
  assert.equal(filterElementVisible({ ...element, getClientRects: () => [{ width: 0, height: 8 }] }, style), false);
  assert.equal(filterElementVisible({ ...element, getClientRects: () => [{ left: 110, right: 122, top: 5, bottom: 13, width: 12, height: 8 }] }, style), false,
    'an element outside the viewport is not visible feedback');
  assert.equal(filterElementVisible({ getClientRects: element.getClientRects }, style), false,
    'visibility cannot be inferred without an owning viewport');
});

test('reports API reads the fixture set does not cover', () => {
  const audit = clean();
  audit.unmapped = ['GET /jobs/x/unknown'];
  assert.match(verdict(audit).join('\n'), /unmapped API reads/);
});

test('fixtures bind one job, attempt and revision with long names and a self-consistent source chunk', () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  assert.equal(new Set(fixtures.pages.map((page) => page.path)).size, fixtures.pages.length);
  const job = fixtures.respond('GET', `/jobs/${fixtures.pages[3].path.split('/').at(-1)}`, 'application/json').document;
  assert.equal(job.data.displayFilename.length, 255);
  const allJobs = fixtures.respond('GET', '/jobs', 'application/json', fixtures.jobFilter.unfilteredQuery);
  const filteredJobs = fixtures.respond('GET', '/jobs', 'application/json', fixtures.jobFilter.filteredQuery);
  assert.equal(allJobs.status, 200);
  assert.equal(filteredJobs.status, 200);
  assert.deepEqual(allJobs.document.data.items.map(item => item.displayFilename), [fixtures.jobFilter.unfilteredRendered]);
  assert.deepEqual(filteredJobs.document.data.items.map(item => item.displayFilename), [fixtures.jobFilter.filteredRendered]);
  assert.notEqual(allJobs.document.data.items[0].jobId, filteredJobs.document.data.items[0].jobId);
  assert.equal(filteredJobs.document.data.items[0].jobId, fixtures.jobFilter.filteredJobId);
  assert.notDeepEqual(allJobs.document.data.items, filteredJobs.document.data.items);
  assert.equal(fixtures.respond('GET', '/jobs', 'application/json', 'search=unexpected&limit=50').status, 404);
  const searchForm = fixtures.pages.find((page) => page.name === 'source search form');
  const searchResults = fixtures.pages.find((page) => page.name === 'source search results');
  assert.ok(searchForm && searchResults);
  assert.notEqual(searchForm.path, searchResults.path);
  const searchRoute = searchResults.path.slice('/nested'.length).split('?')[0];
  const search = fixtures.respond('GET', searchRoute, 'application/json').document;
  assert.equal(search.data.query.text, 'needle');
  assert.equal(search.data.items.length, 4);
  const file = fixtures.pages.find((page) => page.name === 'source file');
  const fileRoute = file.path.slice('/nested'.length).split('?')[0];
  const metadata = fixtures.respond('GET', fileRoute, 'application/json').document.data;
  const chunk = fixtures.respond('GET', `${fileRoute}/chunk`, 'application/json').document.data;
  assert.equal(chunk.sha256, createHash('sha256').update(chunk.text).digest('hex'));
  assert.equal(chunk.sha256, metadata.item.sha256);
  assert.equal(chunk.sizeBytes, String(Buffer.byteLength(chunk.text)));
  assert.ok(chunk.text.split('\n').some((line) => line.length > 900), 'The source fixture needs a long unbroken line');
  assert.equal(fixtures.respond('GET', '/jobs/unknown', '').status, 404);
  assert.equal(fixtures.respond('POST', '/bootstrap', '').status, 404);
  assert.equal(fixtures.respond('GET', `${fileRoute.replace('/source-files/', '/x/')}`, '').status, 404);
  const events = `/jobs/${chunk.binding.jobId}/runs/${chunk.binding.runId}/events`;
  assert.equal(fixtures.respond('GET', events, 'text/event-stream').status, 406);
  assert.equal(fixtures.respond('GET', events, 'application/json').status, 200);
});

test('expanded pages expose bound populated fixtures, including a virtualized log and repository panel', () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const page = name => fixtures.pages.find(candidate => candidate.name === name);
  const read = path => fixtures.respond('GET', path, 'application/json');
  for (const [name, kind] of [
    ['source diff', 'sourceDiff'], ['source file diff', 'sourceFileDiff'],
    ['structure modules', 'moduleInventory'], ['structure module detail', 'moduleDetail'],
    ['structure entity detail', 'entityDetail'],
  ]) {
    const selected = page(name);
    const [path] = selected.preparation[0].reads;
    const response = read(path);
    assert.equal(response.status, 200);
    assert.equal(response.document.kind, kind);
    const [, jobId, runId, revisionId] = path.match(/^\/jobs\/([^/]+)\/runs\/([^/]+)\/revisions\/([^/]+)/);
    assert.deepEqual(response.document.data.binding, { jobId, runId, revisionId });
    assert.ok(selected.path.startsWith('/nested' + path));
  }
  const [logPath] = page('attempt logs').preparation[0].reads;
  const log = fixtures.respond('GET', logPath, 'application/json', 'tail=true&limit=200').document.data;
  const earlier = fixtures.respond('GET', logPath, 'application/json', 'beforeLine=41&limit=500').document.data;
  const download = read(logPath + '/content');
  assert.equal(log.runId, fixtures.runId);
  assert.equal(log.lines.length, 200);
  assert.equal(earlier.lines.length, 40);
  assert.equal(log.range.firstLine, '41');
  assert.ok(log.lines.length > 480 / 20 + 20, 'log must exceed the virtualized viewport');
  assert.equal(log.lines.at(-1).number, log.totalLines);
  assert.equal(download.bytes.toString(), [...earlier.lines, ...log.lines].map(line => line.text).join('\n') + '\n');
  assert.equal(createHash('sha256').update(download.bytes).digest('hex'), log.sourceSha256);
  const [repoPath, workspacePath] = page('job detail').preparation[0].reads;
  const listing = read(repoPath).document.data;
  const workspace = read(workspacePath).document.data;
  assert.equal(listing.repositories[0].repositoryId, workspace.repositoryId);
  assert.equal(listing.repositories[0].worktreeId, workspace.worktreeId);
  assert.equal(read('/bootstrap').document.data.capabilities.find(capability => capability.id === 'git').state, 'supported');
});

// Model sequential focus without wrapping through browser chrome (as in Firefox). The
// anchor/focus setup executes the actual driver expressions; only browser input and rendering
// are modeled, and the resulting measured stops go through the real shared verdict.
function focusWalkModel({ prototypeFocusable = false, bodyFocusable = true } = {}) {
  const elements = [];
  const document = {
    activeElement: null,
    body: { append(element) { elements.push(element); } },
    createElement(tagName) {
      return {
        tagName, tabIndex: -1,
        focus() { document.activeElement = this; },
        remove() { elements.splice(elements.indexOf(this), 1); },
      };
    },
    getElementById(id) { return elements.find(element => element.id === id); },
    querySelector(selector) { assert.equal(selector, 'main h1'); return heading; },
  };
  const add = (target, tabIndex = 0) => {
    const node = document.createElement('div');
    Object.assign(node, { tabIndex, sample: { ...stop, key: elements.length + 1, target } });
    document.body.append(node);
    return node;
  };
  add('a "Skip to content"');
  const heading = add('h1 "Structure entity"', -1);
  add('a "core"');
  add('pre "Recorded prototype"', prototypeFocusable ? 0 : -1);
  add('pre "Recorded decompiler output"', bodyFocusable ? 0 : -1);
  add('a "src/modules/core.c"');
  const original = [...elements];
  return {
    async evaluate(expression) {
      if (expression === measureFocus) return document.activeElement?.sample ?? null;
      return runInNewContext(expression, { document });
    },
    async pressTab(backward) {
      const index = elements.indexOf(document.activeElement);
      assert.ok(index >= 0, 'walk must start on a focused document element');
      if (backward && !document.activeElement.sample) {
        assert.equal(elements.at(-1), document.activeElement, 'reverse anchor must follow all page content');
        assert.equal(document.activeElement.tabIndex, -1, 'anchor is not a real Tab stop');
      }
      const candidates = backward ? elements.slice(0, index).reverse() : elements.slice(index + 1);
      document.activeElement = candidates.find(element => element.tabIndex === 0) ?? document.body;
    },
    assertClean() { assert.deepEqual(elements, original, 'temporary reverse anchor must be removed'); },
  };
}

test('non-wrapping keyboard focus walk reaches the overflowing preview in both directions and themes', async () => {
  const page = 'structure entity detail';
  for (const scheme of ['light', 'dark']) {
    for (const options of [{}, { prototypeFocusable: true }, { bodyFocusable: false }]) {
      const model = focusWalkModel(options);
      const stops = await collectAuditFocusStops(model);
      model.assertClean();
      const audit = clean();
      audit.focus.find(record => record.page === page && record.scheme === scheme).stops = stops;
      const failures = verdict(audit);
      if (options.prototypeFocusable) {
        for (const direction of ['forward', 'backward'])
          assert.ok(failures.some(failure => failure.includes(`(${scheme}): expected 0 ${direction} Tab stops for pre "Recorded prototype"`)));
      } else if (options.bodyFocusable === false) {
        for (const direction of ['forward', 'backward'])
          assert.ok(failures.some(failure => failure.includes(`(${scheme}): expected 1 ${direction} Tab stops for pre "Recorded decompiler output"`)));
      } else {
        assert.deepEqual(failures, []);
        assert.deepEqual(stops.filter(entry => entry.direction === 'forward').map(entry => entry.target),
          ['a "core"', 'pre "Recorded decompiler output"', 'a "src/modules/core.c"']);
        assert.deepEqual(stops.filter(entry => entry.direction === 'backward').map(entry => entry.target),
          ['a "src/modules/core.c"', 'pre "Recorded decompiler output"', 'a "core"', 'a "Skip to content"']);
      }
    }
  }
});

// Dependency-free DOM models test the actual measurement/predicate strings. These controls
// are not browser rendering evidence; the packaged CI run supplies that qualification.
function contentModel(page, { omitRead = null, omitContent = null, onRead = () => {} } = {}) {
  const nodes = new Map((page.initialContent ?? []).map(check => [check.selector,
    { textContent: check.text, getClientRects: () => [{}] }]));
  const fulfilled = []; const actions = [];
  let anchor;
  const document = {
    body: { innerText: page.rendered, append(element) { anchor = element; } },
    createElement() { return { focus() { document.activeElement = this; }, remove() { anchor = undefined; } }; },
    getElementById(id) { return anchor?.id === id ? anchor : null; },
    querySelector: selector => selector === 'main h1' ? { focus() {} } : null,
    querySelectorAll(selector) {
      if (selector === 'main button') return (page.preparation ?? []).map(step => ({
        disabled: false, textContent: step.action, getAttribute: () => null,
        click() {
          actions.push(step.action);
          for (const path of step.reads) if (path !== omitRead) {
            fulfilled.push({ method: 'GET', path, status: 200 }); onRead(path);
          }
          for (const check of step.content) if (check.selector !== omitContent) nodes.set(check.selector, {
            textContent: check.text, getClientRects: () => [{}],
          });
        },
      }));
      return nodes.has(selector) ? [nodes.get(selector)] : [];
    },
  };
  const evaluate = async (_, expression) => runInNewContext(expression, { document });
  const ready = async (tab, expression, label) => assert.ok(await evaluate(tab, expression), label);
  return { document, nodes, fulfilled, actions, evaluate, ready };
}
const preparedPages = auditFixtures(repo, manifest.buildId).pages.filter(page => page.preparation);

test('shells are not populated activity, chart/table, validation receipt or highlighted source coverage', async () => {
  for (const page of preparedPages) {
    const model = contentModel(page);
    assert.equal(await model.evaluate(null, auditPageReady(page)), true, 'initial-route metadata is ready');
    assert.equal(await model.evaluate(null, auditPageReady(page, true)), false, `${page.name} is only a shell`);
    await prepareAuditPage({ tab: null, page, ...model });
    assert.equal(await model.evaluate(null, auditPageReady(page, true)), true);
    assert.deepEqual(model.actions, page.preparation.map(step => step.action));
    for (const selector of new Set(page.preparation.flatMap(step => step.content.map(check => check.selector)))) {
      const element = model.nodes.get(selector);
      model.nodes.delete(selector);
      assert.equal(await model.evaluate(null, auditPageReady(page, true)), false, `missing ${selector}`);
      model.nodes.set(selector, element);
    }
  }
});

test('preparation refuses missing rendered content or unused read fixtures', async () => {
  for (const page of preparedPages) {
    const reads = [...new Set(page.preparation.flatMap(step => step.reads))];
    for (const omitRead of reads) {
      const model = contentModel(page, { omitRead });
      await assert.rejects(prepareAuditPage({ tab: null, page, ...model }), /did not read/);
    }
    for (const omitContent of new Set(page.preparation.flatMap(step => step.content.map(check => check.selector)))) {
      const model = contentModel(page, { omitContent });
      await assert.rejects(prepareAuditPage({ tab: null, page, ...model }), /content/);
    }
  }
});

test('qualifyAudit prepares every fresh layout/contrast/focus navigation before measuring', async () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  let current, page, onRequest;
  const calls = [];
  const counts = { layout: 0, contrast: 0, focus: 0, chart: 0, navigations: 0, chartCaptureEvaluations: 0 };
  const screenshots = [];
  const completed = new Error('stop before worker/browser qualification');
  const cdp = {
    on(event, callback) { if (event === 'Fetch.requestPaused') onRequest = callback; },
    async call(method, params) {
      calls.push([method, params]);
      if (method === 'Target.setAutoAttach') throw completed;
      if (method === 'Page.navigate') {
        page = fixtures.pages.find(candidate => origin + candidate.path === params.url);
        assert.ok(page, params.url);
        counts.navigations++;
        current = contentModel(page, { onRead(path) {
          onRequest({ requestId: 'modeled', request: { url: `${origin}/nested/api/v1${path}${path.endsWith('/logs/build') ? '?beforeLine=41&limit=500' : ''}`,
            method: 'GET', headers: { Accept: 'application/json' } } });
        } });
      }
    },
  };
  await assert.rejects(qualifyAudit({ origin, repo, manifest, evidenceDirectory: repo, cdp,
    makeTarget: async () => ({ sessionId: 'modeled' }), delay: async () => {},
    capture: async (_tab, name, phase, expectedSize) => { screenshots.push({ name, phase, expectedSize }); return pngBytes(300, 150); },
    profile: 'constrained',
    ready: async (tab, expression, label) => current.ready(tab, expression, label),
    evaluate: async (tab, expression) => {
      let kind = null;
      if (expression === measurePage) kind = 'layout';
      else if (expression === measureContrast) kind = 'contrast';
      else if (expression === measureFocus) kind = 'focus';
      else if (expression === measureOutputSignatureChart) kind = 'chart';
      else if (expression.startsWith('/*chart-capture-')) {
        counts.chartCaptureEvaluations++;
        return tileState({ offset: 0, height: 150, viewHeight: 200, scroll: 0 });
      }
      if (kind) {
        assert.equal(await current.evaluate(tab, auditPageReady(page, true)), true, `${kind} measured an empty ${page.name}`);
        assert.deepEqual(current.actions, (page.preparation ?? []).map(step => step.action));
        counts[kind]++;
        return kind === 'focus' ? null : {};
      }
      return current.evaluate(tab, expression);
    },
  }), error => error === completed);
  assert.deepEqual(counts, { layout: 190, contrast: 76, focus: 76, chart: 10, navigations: 133, chartCaptureEvaluations: 4 });
  assert.deepEqual(calls.filter(([method]) => ['Emulation.setCPUThrottlingRate', 'Network.emulateNetworkConditions'].includes(method)), [
    ['Emulation.setCPUThrottlingRate', { rate: 4 }],
    ['Network.emulateNetworkConditions', { offline: false, latency: 100,
      downloadThroughput: 1_250_000, uploadThroughput: 250_000 }],
  ], 'the active audit path applies the constrained profile before navigation');
  const expectedPixels = new Map([
    ['desktop 1440x900', { width: 1440, height: 900 }],
    ['narrow 390x844', { width: 390, height: 844 }],
    ['reflow 320', { width: 320, height: 640 }],
    ['zoom 200% of 1280x800', { width: 1280, height: 800 }],
    ['zoom 400% of 1280x800', { width: 1280, height: 800 }],
  ]);
  const expectedScreenshots = auditViewports.flatMap(viewport => fixtures.pages
    .filter(page => (viewport.width === 320 && viewport.deviceScaleFactor === 4)
      || ['workspace', 'job detail', 'source directory', 'source file'].includes(page.name))
    .map(page => ({ name: `audit-${viewport.name.split(' ')[0]}-${viewport.width}-${page.name.replaceAll(' ', '-')}.png`,
      phase: `audit:${viewport.name}:${page.name}`,
      expectedSize: expectedPixels.get(viewport.name) })));
  assert.deepEqual(screenshots.filter(shot => shot.name.startsWith('audit-')), expectedScreenshots,
    'every audit capture carries its exact device-pixel viewport size');
  const chartShots = screenshots.filter(shot => !shot.name.startsWith('audit-'));
  assert.equal(chartShots.length, 2, 'one chart tile per captured chart viewport');
  assert.ok(chartShots.every(shot => shot.phase && typeof shot.phase === 'object' && shot.phase.scale === 1 && shot.expectedSize === undefined),
    'chart captures pass a unit-scale page clip, routed to the clipped capture path');
});

test('content checks require visible, distinctive rows rather than an empty or hidden table', () => {
  const checks = [{ selector: 'tbody', text: 'case_example_1' }];
  for (const [textContent, visible, expected] of [['', true, false], ['other_case', true, false],
    ['case_example_1', false, false], ['case_example_1', true, true]]) {
    const document = { querySelectorAll: () => [{ textContent, getClientRects: () => visible ? [{}] : [] }] };
    assert.equal(runInNewContext(auditContentReady(checks), { document }), expected);
  }
});

test('structure fixture is the bound function-inventory contract fixture behind the lazy Structure route', () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const page = fixtures.pages.find(page => page.name === 'structure functions');
  assert.ok(page && page.path.endsWith('/functions'));
  const [step] = page.preparation;
  assert.deepEqual(step.reads, [page.path.slice('/nested'.length)]);
  const document = fixtures.respond('GET', step.reads[0], 'application/json').document;
  assert.equal(document.kind, 'functionInventory');
  const [, jobId, runId, revisionId] = /^\/jobs\/([^/]+)\/runs\/([^/]+)\/revisions\/([^/]+)\/functions$/.exec(step.reads[0]);
  assert.deepEqual(document.data.binding, { jobId, runId, revisionId });
  assert.equal(runId, fixtures.runId);
  assert.ok(step.content.some(check => check.text === page.rendered));
  assert.ok(step.content.some(check => document.data.items.some(item => item.address === check.text)));
});

test('evidence fixtures preserve attempt identity, validation owner commitments and deployment path', () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const page = fixtures.pages.find(page => page.name === 'attempt evidence');
  const api = page.path.slice('/nested'.length, -'/evidence'.length);
  const read = path => fixtures.respond('GET', api + path, 'application/json').document.data;
  const exploration = read('/reports/exploration');
  assert.equal(exploration.binding.runId, fixtures.runId);
  assert.deepEqual(exploration.sourceArtifact.binding, exploration.binding);
  assert.ok(exploration.sourceArtifact.contentHref.startsWith('/nested/api/v1/'));
  const history = read('/validation-history'), receipt = read('/reports/revision-validation');
  const owner = history.items[0];
  assert.equal(history.binding.runId, fixtures.runId);
  assert.equal(receipt.binding.jobId, history.binding.jobId);
  assert.equal(receipt.binding.runId, fixtures.runId);
  assert.equal(receipt.binding.revisionId, owner.candidateId);
  for (const key of ['ownerId', 'ownerKind', 'corpusSha256', 'sourceSha256', 'normalOutcome'])
    assert.equal(receipt.validationCases[key], owner[key], key);
  assert.equal(receipt.validationCases.graphSha256, history.graphSha256);
});

function geometryModel({ exempt = false, overflow = 'auto', outsideChild = false, visible = true,
  filePicker = false, filePickerOutside = false } = {}) {
  const selectors = '.source-rows, .retained-case-table';
  const node = (name, right = 300, left = 0) => ({
    tagName: name.toUpperCase(), id: '', classList: [], textContent: name, tabIndex: 0,
    clientWidth: 300, scrollWidth: 300,
    closest: () => null, getClientRects: () => [{}], checkVisibility: () => visible, matches: () => false,
    getBoundingClientRect: () => ({ left, right, width: right - left, height: 32 }),
    getAttribute: () => 'Named table',
  });
  const container = node('div');
  container.scrollWidth = 900;
  const child = node('p', outsideChild ? 900 : 300);
  if (exempt) {
    container.closest = selector => selector === selectors ? container : null;
    child.closest = container.closest;
  }
  const picker = filePicker ? node('input', filePickerOutside ? 400 : 257, 63) : null;
  if (picker) {
    picker.id = 'binary-file'; picker.type = 'file'; picker.clientWidth = 194; picker.scrollWidth = 320;
    picker.matches = selector => selector === 'input[type="file"]';
  }
  const heading = node('h1'); const toggle = node('button');
  const document = {
    scrollingElement: { clientWidth: 320, scrollWidth: 320 },
    body: { querySelectorAll: () => picker ? [picker] : [container, child, heading] },
    querySelectorAll(selector) {
      if (selector === selectors && exempt) return [container];
      if (filePicker && selector.includes('input')) return [picker];
      return [];
    },
    querySelector(selector) {
      if (selector === '.navigation-toggle') return toggle;
      if (selector === 'main h1') return heading;
      return null;
    },
    getAnimations: () => [],
  };
  return runInNewContext(measurePage, { document, innerWidth: 320, innerHeight: 640, devicePixelRatio: 1,
    matchMedia: () => ({ matches: true }),
    getComputedStyle: () => ({ visibility: 'visible', display: 'block', overflowX: overflow }),
  });
}

test('measurement and verdict reject bounded non-exempt scrolling and clipping without root overflow', () => {
  for (const overflow of ['auto', 'hidden', 'clip']) {
    const measured = geometryModel({ overflow });
    assert.equal(measured.pageOverflowPx, 0);
    assert.equal(measured.overflowCount, 1);
    const audit = clean();
    Object.assign(audit.layout[0], measured);
    assert.match(verdict(audit).join('\n'), /non-exempt horizontal overflow/);
  }
  // Descendants extending beyond the viewport remain exempt inside a named, focusable
  // source/table region; its outer box and usability still go through the verdict.
  const measured = geometryModel({ exempt: true, outsideChild: true });
  assert.equal(measured.overflowCount, 0);
  const audit = clean(); Object.assign(audit.layout[0], measured);
  assert.deepEqual(verdict(audit), []);
});

// A clipped action is outside its own table viewport even though the page itself fits.
// Model actual scrollLeft movement separately from the CSS overflow declaration.
function structureTableGeometry({ overflowX = 'auto', moves = true, log = false } = {}) {
  const selector = log ? '.log-viewport' : '.structure-table, .structure-preview';
  const rect = (left, right) => ({ left, right, width: right - left, height: 32 });
  const node = (tag, text) => ({ tagName: tag.toUpperCase(), id: '', classList: [], textContent: text,
    tabIndex: 0, clientWidth: 300, scrollWidth: 300, clientHeight: 32, scrollHeight: 32, clientLeft: 0,
    closest: () => null, matches: () => false, checkVisibility: () => true,
    getBoundingClientRect: () => rect(0, 300), getAttribute: () => 'Functions' });
  const table = node('div', 'Functions');
  table.scrollWidth = 900; table.classList = [log ? 'log-viewport' : 'structure-table'];
  let scroll = 0;
  Object.defineProperty(table, 'scrollLeft', { get: () => scroll,
    set: value => { if (moves) scroll = Math.min(600, Math.max(0, value)); } });
  table.matches = query => query === '.structure-table';
  table.closest = query => query === selector ? table : null;
  const link = node(log ? 'span' : 'a', log ? 'long log row' : 'far function'); link.clientWidth = 50; link.scrollWidth = 50;
  link.getBoundingClientRect = () => rect(500 - scroll, 550 - scroll);
  link.closest = table.closest;
  const heading = node('h1', 'Structure'); const toggle = node('button', 'Navigation');
  const document = {
    scrollingElement: { clientWidth: 320, scrollWidth: 320 },
    body: { querySelectorAll: () => [table, link, heading] },
    querySelectorAll(query) {
      if (query === selector) return [table];
      if (query.startsWith('button, a[href]')) return log ? [] : [link];
      return [];
    },
    querySelector(query) {
      return query === 'main h1' ? heading : query === '.navigation-toggle' ? toggle : null;
    },
    getAnimations: () => [],
  };
  const result = runInNewContext(measurePage, { document, innerWidth: 320, innerHeight: 640, devicePixelRatio: 1,
    matchMedia: () => ({ matches: true }),
    getComputedStyle: () => ({ visibility: 'visible', display: 'block', overflowX, overflowY: 'auto' }),
  });
  assert.equal(scroll, 0, 'measurement must restore the original scroll offset');
  return result;
}

test('Structure table exemption requires real horizontal scrolling and reachable actions; clipped link fails the verdict', () => {
  const apply = measured => {
    const audit = clean();
    Object.assign(audit.layout.find(record => record.page === 'structure functions' && record.viewport === 'reflow 320'), measured);
    return verdict(audit);
  };
  const positive = structureTableGeometry();
  assert.equal(positive.overflowCount, 0);
  assert.equal(positive.clippedActions.length, 0);
  assert.equal(positive.structureRegions[0].horizontalScrollable, true);
  assert.equal(positive.structureRegions[0].offscreenActions, 1);
  assert.deepEqual(apply(positive), []);
  for (const options of [{ overflowX: 'hidden' }, { overflowX: 'clip' }, { moves: false }]) {
    const negative = structureTableGeometry(options);
    assert.equal(negative.pageOverflowPx, 0);
    assert.equal(negative.structureRegions[0].horizontalScrollable, false);
    assert.equal(negative.clippedActions.length, 1);
    assert.match(negative.clippedActions[0], /far function/);
    const rejected = apply(negative).join('\n');
    assert.match(rejected, /non-exempt horizontal overflow/);
    assert.match(rejected, /actions outside the viewport:.*far function/);
    assert.match(rejected, /Structure scroll region/);
  }
});

test('log reflow exemption requires real horizontal scroll movement and rejects clipped logs', () => {
  const apply = measured => {
    const audit = clean();
    Object.assign(audit.layout.find(record => record.page === 'attempt logs' && record.viewport === 'reflow 320'), measured);
    return verdict(audit);
  };
  const positive = structureTableGeometry({ log: true });
  assert.equal(positive.pageOverflowPx, 0);
  assert.equal(positive.overflowCount, 0);
  assert.equal(positive.scrollRegions[0].horizontalOverflow, 600);
  assert.equal(positive.scrollRegions[0].scrolls, true);
  assert.deepEqual(apply(positive), []);
  for (const options of [{ overflowX: 'clip', moves: false }, { overflowX: 'hidden' }, { moves: false }]) {
    const negative = structureTableGeometry({ log: true, ...options });
    assert.equal(negative.pageOverflowPx, 0);
    assert.equal(negative.scrollRegions[0].horizontalOverflow, 600);
    assert.equal(negative.scrollRegions[0].scrolls, false);
    assert.ok(negative.overflowCount > 0);
    assert.match(apply(negative).join('\n'), /non-exempt horizontal overflow/);
    assert.match(apply(negative).join('\n'), /scroll region .*"kind":"log"/);
  }
  assert.match(apply({ ...positive, scrollRegions: [] }).join('\n'), /missing or unexpected log scroll-region evidence/);
});

test('Structure evidence rejects extra fitting stops, missing overflowing stops and missing regions', () => {
  const page = 'structure entity detail';
  const modify = mutator => {
    const audit = clean();
    mutator(audit.layout.find(record => record.page === page), audit.focus.find(record => record.page === page));
    return verdict(audit).join('\n');
  };
  assert.match(modify(layout => { layout.structureRegions[0].focusable = true; }), /Structure scroll region/);
  assert.match(modify(layout => { layout.structureRegions[1].focusable = false; }), /Structure scroll region/);
  assert.match(modify(layout => { layout.structureRegions = []; }), /missing or unexpected Structure scroll-region evidence/);
  assert.match(modify((_layout, focus) => { focus.stops.push({ ...stop, direction: 'forward', target: 'pre "Recorded prototype"' }); }),
    /expected 0 forward Tab stops for pre "Recorded prototype"/);
  assert.match(modify((_layout, focus) => { focus.stops = focus.stops.filter(entry => entry.direction !== 'backward'); }),
    /expected 1 backward Tab stops for pre "Recorded decompiler output"/);
});

test('Structure preview order rejects swapped stops with identical directional counts in both themes', () => {
  const page = 'structure entity detail';
  const preview = 'pre "Recorded decompiler output"';
  for (const scheme of ['light', 'dark']) {
    for (const direction of ['forward', 'backward']) {
      for (const neighbor of ['a "core"', 'a "src/modules/core.c"']) {
        const audit = clean();
        const { stops } = audit.focus.find(record => record.page === page && record.scheme === scheme);
        const left = stops.findIndex(entry => entry.direction === direction && entry.target === preview);
        const right = stops.findIndex(entry => entry.direction === direction && entry.target === neighbor);
        assert.ok(left >= 0 && right >= 0);
        [stops[left], stops[right]] = [stops[right], stops[left]];
        const failures = verdict(audit);
        assert.equal(failures.length, 1, JSON.stringify(failures));
        assert.ok(failures[0].includes(`${page} (${scheme}): expected ${direction} Tab order`), failures[0]);
      }
    }
  }
});

test('Git refresh cannot substitute for binary metadata readiness on job detail', async () => {
  const page = interactionPages.find(candidate => candidate.name === 'job detail');
  assert.equal(page.rendered, 'Binary metadata');
  const model = contentModel(page);
  await prepareAuditPage({ tab: null, page, ...model });
  assert.equal(await model.evaluate(null, auditPageReady(page, true)), true);
  model.document.body.innerText = 'Repository state was read from the server.';
  assert.equal(await model.evaluate(null, auditPageReady(page, true)), false);
});

test('clipped native file-picker internals do not masquerade as page overflow or hide an off-screen control', () => {
  const contained = geometryModel({ filePicker: true, overflow: 'clip' });
  assert.equal(contained.overflowCount, 0);
  assert.equal(contained.clippedActions.length, 0);
  const outside = geometryModel({ filePicker: true, filePickerOutside: true, overflow: 'clip' });
  assert.equal(outside.overflowCount, 1);
  assert.equal(outside.clippedActions.length, 1);
});

test('closed disclosure content with client rects is not measured as visible overflow', () => {
  assert.equal(geometryModel({ visible: false, outsideChild: true }).overflowCount, 0);
  assert.equal(geometryModel({ visible: true, outsideChild: true }).overflowCount, 2,
    'Opening a disclosure must restore both local and off-screen overflow checks');
});

test('contrast ignores unrendered disclosure text but measures it when opened', () => {
  for (const visible of [false, true]) {
    const element = { closest: () => null, checkVisibility: () => visible, matches: () => false };
    const text = { parentElement: element, textContent: 'Closed preview' };
    let visited = false;
    const document = { body: {}, createTreeWalker: () => ({ nextNode: () => {
      if (visited) return null;
      visited = true; return text;
    } }) };
    const measured = runInNewContext(measureContrast, { document, NodeFilter: { SHOW_TEXT: 4 },
      getComputedStyle: () => ({ visibility: 'visible', opacity: '1', color: 'rgb(255, 255, 255)',
        backgroundImage: 'none', backgroundColor: 'rgb(255, 255, 255)', fontSize: '16px', fontWeight: '400' }) });
    assert.equal(measured.measured, visible ? 1 : 0);
    assert.equal(measured.failureCount, visible ? 1 : 0, 'Visible white-on-white text must still fail');
  }
});

test('measures every highlighted token kind and rejects insufficient rendered token contrast', () => {
  for (const scheme of ['light', 'dark']) for (const viewport of ['desktop 1440x900', 'reflow 320']) {
    for (const badKind of [null, ...auditTokenKinds]) {
      const nodes = auditTokenKinds.map(kind => ({ textContent: `highlighted ${kind}`, parentElement: {
        kind, closest: () => null, checkVisibility: () => true, matches: selector => selector === `.source-token-${kind}`,
      } }));
      let index = 0;
      const document = { body: {}, createTreeWalker: () => ({ nextNode: () => nodes[index++] ?? null }) };
      const background = scheme === 'light' ? 'rgb(255, 255, 255)' : 'rgb(0, 0, 0)';
      const foreground = scheme === 'light' ? 'rgb(0, 0, 0)' : 'rgb(255, 255, 255)';
      const measured = runInNewContext(measureContrast, { document, NodeFilter: { SHOW_TEXT: 4 },
        getComputedStyle: element => ({ visibility: 'visible', opacity: '1', color: element.kind === badKind ? background : foreground,
          backgroundImage: 'none', backgroundColor: background, fontSize: '16px', fontWeight: '400' }) });
      assert.equal(measured.measured, auditTokenKinds.length);
      assert.deepEqual({ ...measured.tokens }, Object.fromEntries(auditTokenKinds.map(kind => [kind, 1])));
      const audit = clean();
      Object.assign(audit.contrast.find(entry => entry.page === 'source file' && entry.viewport === viewport && entry.scheme === scheme), measured);
      if (badKind) assert.match(verdict(audit).join('\n'), new RegExp(`text contrast.*highlighted ${badKind}.*ratio.*1`));
      else assert.deepEqual(verdict(audit), []);
    }
    for (const kind of auditTokenKinds) {
      const audit = clean();
      const source = audit.contrast.find(entry => entry.page === 'source file' && entry.viewport === viewport && entry.scheme === scheme);
      source.tokens[kind] = 0;
      assert.match(verdict(audit).join('\n'), new RegExp(`no measured highlighted ${kind} tokens`));
    }
  }
});

test('measures visible input values and placeholders and rejects low contrast for either', () => {
  for (const failing of ['value', 'placeholder']) {
    const control = { tagName: 'INPUT', type: 'search', name: 'query', value: failing === 'value' ? 'needle' : '',
      placeholder: failing === 'placeholder' ? 'Search recorded inputs' : '',
      valueColor: failing === 'value' ? 'rgb(255, 255, 255)' : 'rgb(0, 0, 0)',
      placeholderColor: failing === 'placeholder' ? 'rgb(170, 170, 170)' : 'rgb(0, 0, 0)',
      parentElement: null, closest: () => null, checkVisibility: () => true, hasAttribute: name => name === 'placeholder' };
    const document = { body: {}, createTreeWalker: () => ({ nextNode: () => null }), querySelectorAll: () => [control] };
    const measured = runInNewContext(measureContrast, { document, NodeFilter: { SHOW_TEXT: 4 },
      getComputedStyle: (element, pseudo) => ({ visibility: 'visible', opacity: '1',
        color: pseudo === '::placeholder' ? element.placeholderColor : element.valueColor,
        backgroundImage: 'none', backgroundColor: 'rgb(255, 255, 255)', fontSize: '16px', fontWeight: '400' }) });
    assert.equal(measured.measured, 1, 'the visible value or placeholder is measured');
    assert.equal(measured.failureCount, 1, failing);
    assert.match(measured.failures[0].text, new RegExp(failing));
    const audit = clean();
    Object.assign(audit.contrast.find(entry => entry.page === 'source search results' && entry.viewport === 'desktop 1440x900' && entry.scheme === 'light'), measured);
    assert.match(verdict(audit).join('\\n'), /text contrast/);
  }
});

test('covers the documented desktop, narrow, 320px and 200%/400% zoom profiles', () => {
  assert.deepEqual(auditViewports.map(({ width, height, deviceScaleFactor }) => [width, height, deviceScaleFactor]),
    [[1440, 900, 1], [390, 844, 1], [320, 640, 1], [640, 400, 2], [320, 200, 4]]);
});

// Runs the real focus probe against a scripted page. `tops` gives the box top per frame; frames
// past the end keep the last value. `ticks` caps how many frames the page renders.
async function runFocusProbe({ tops, ticks = Infinity, blur = null, text = 'secret-token https://example.invalid/x' }) {
  let frame = 0; let now = 0; let rendered = 0;
  const element = { tagName: 'INPUT', id: '', textContent: text, getAttribute: () => null, parentElement: null,
    matches: selector => selector === ':focus-visible', contains: other => other === element,
    getBoundingClientRect: () => { const top = tops[Math.min(frame, tops.length - 1)]; return { left: 311, right: 328.6, top, bottom: top + 17.6, width: 17.6, height: 17.6 }; } };
  const document = { activeElement: element, body: {}, elementFromPoint: () => element };
  const context = { document, innerWidth: 1440, innerHeight: 900, scrollX: 0, get scrollY() { return 794 - (tops[Math.min(frame, tops.length - 1)] - tops[0]); },
    performance: { now: () => now },
    // A timer fires only after a frame would have rendered, and jumps the clock to the bound.
    setTimeout: (fn) => { const t = { cleared: false }; setImmediate(() => { if (!t.cleared) { now += 1000; fn(); } }); return t; },
    clearTimeout: t => { t.cleared = true; },
    requestAnimationFrame: fn => { if (rendered >= ticks) return; rendered += 1; queueMicrotask(() => { frame += 1; now += 16; if (frame === blur) document.activeElement = {}; fn(); }); },
    getComputedStyle: () => ({ backgroundColor: 'rgb(255, 255, 255)', outlineColor: 'rgb(163, 92, 0)', outlineStyle: 'solid', outlineWidth: '3px' }),
    WeakMap, Number, Math, JSON, Promise };
  context.window = context;
  return runInNewContext(measureFocus, context);
}

test('focus trajectory is failure-only, bounded, numeric and does not change the verdict', async () => {
  // Visible stop: original sample only, no trajectory or extra frames.
  const visible = await runFocusProbe({ tops: [400, 400, 400] });
  assert.equal(visible.inViewport, true); assert.equal('trajectory' in visible, false);
  // Persistent: off-screen in every later frame; bounded by the frame cap.
  const persistent = await runFocusProbe({ tops: [900, 900, 900] });
  assert.equal(persistent.inViewport, false);
  assert.equal(persistent.geometry.top, 900, 'original sample is preserved');
  assert.ok(persistent.trajectory.length > 0 && persistent.trajectory.length <= focusTrajectoryFrames);
  assert.ok(persistent.trajectory.every(entry => entry.top >= entry.viewportHeight && entry.sameTarget === true));
  assert.ok(persistent.trajectory.at(-1).ms <= focusTrajectoryMs + 16);
  // Delayed: comes into view later; the original verdict field still reports the failure.
  const delayed = await runFocusProbe({ tops: [900, 900, 900, 900, 500] });
  assert.equal(delayed.inViewport, false);
  assert.ok(delayed.trajectory.some(entry => entry.top < entry.viewportHeight));
  assert.ok(delayed.trajectory.some(entry => entry.top >= entry.viewportHeight));
  // Focus moving away is recorded only as the fixed flag.
  const moved = await runFocusProbe({ tops: [900], blur: 4 });
  assert.equal(moved.trajectory.find(entry => entry.frame === 2).sameTarget, false);
  // A page that stops rendering frames ends the trajectory through the time bound, not a hang.
  const stalled = await runFocusProbe({ tops: [900], ticks: 4 });
  assert.equal(stalled.trajectory.length, 2);
  // Privacy: trajectory entries carry only fixed numeric/boolean keys, never text, URLs or tokens.
  const keys = ['frame', 'ms', 'top', 'bottom', 'left', 'right', 'viewportWidth', 'viewportHeight', 'scrollX', 'scrollY', 'sameTarget'];
  for (const entry of [...persistent.trajectory, ...delayed.trajectory]) {
    assert.deepEqual(Object.keys(entry), keys);
    assert.ok(Object.values(entry).every(value => typeof value === 'number' || typeof value === 'boolean'));
  }
  assert.doesNotMatch(JSON.stringify(persistent.trajectory), /secret|https?:|example/);
  // Negative control: the verdict still fails a delayed stop and passes a visible one.
  const audit = clean();
  audit.focus[0].stops[0] = { ...audit.focus[0].stops[0], ...delayed };
  assert.match(verdict(audit).join('\n'), /focus/);
  const passing = clean();
  passing.focus[0].stops[0] = { ...passing.focus[0].stops[0], ...visible };
  assert.deepEqual(verdict(passing).filter(line => /focus \{/.test(line)), []);
});


test('connection notice evidence fails closed when missing, misbound, mis-ordered, untrusted, mutating or not restored', () => {
  const fails = (mutate, pattern) => {
    const audit = clean(); mutate(audit.connectionNotice, audit);
    assert.match(verdict(audit).join('\n'), pattern);
  };
  fails((_, audit) => { delete audit.connectionNotice; }, /connection notice: missing evidence/);
  fails(c => { c.phases.pop(); }, /reconnected: missing phase/);
  fails(c => { c.phases.reverse(); }, /connection notice: phases/);
  fails(c => { c.phases.push(structuredClone(c.phases[1])); }, /connection notice: phases/);
  fails(c => { c.phases[0].dom.sections = 2; }, /offline: DOM section/);
  fails(c => { c.phases[0].dom.sectionName = connectionNoticeNames.reconnected; }, /offline: DOM section/);
  fails(c => { c.phases[1].dom.statuses = 0; }, /reconnected: DOM status/);
  fails(c => { c.phases[1].dom.statusInSection = false; }, /reconnected: DOM status/);
  fails(c => { c.phases[0].dom.invalidAsides = 1; }, /aside\[role=status\]/);
  fails(c => { delete c.phases[0].dom; }, /offline: DOM section/);
  fails(c => { c.phases[0].ax.regions = []; }, /offline: accessibility region/);
  fails(c => { c.phases[0].ax.regions.push(connectionNoticeNames.offline); }, /offline: accessibility region/);
  fails(c => { c.phases[1].ax.regions.push(connectionNoticeNames.offline); }, /reconnected: accessibility region/);
  fails(c => { c.phases[1].ax.statuses = ['Status']; }, /reconnected: accessibility status/);
  fails(c => { c.phases[1].ax.statuses.push(connectionNoticeNames.status); }, /reconnected: accessibility status/);
  fails(c => { delete c.phases[1].ax; }, /reconnected: accessibility/);
  fails(c => { c.phases[0].screenshot = null; }, /offline: screenshot/);
  fails(c => { c.events.reverse(); }, /event sequence/);
  fails(c => { c.events.push({ ...c.events[1] }); }, /event sequence/);
  fails(c => { c.events = []; }, /event sequence[\s\S]*not trusted/);
  fails(c => { c.events[0].onLine = true; }, /event sequence/);
  fails(c => { c.events[1].isTrusted = false; }, /not trusted/);
  fails(c => { c.phases[0].requests = [{ method: 'GET', path: '/jobs', status: 200 }]; }, /offline: connectivity made requests/);
  fails(c => { c.phases[1].requests.push({ method: 'GET', path: '/bootstrap', status: 200 }); }, /reconnected: connectivity made requests/);
  fails(c => { c.phases[1].requests = [{ method: 'POST', path: '/bootstrap', status: 200 }]; }, /sent a mutation/);
  fails(c => { delete c.phases[1].requests; }, /missing request evidence/);
  for (const key of ['token', 'href', 'history', 'storage', 'focus']) {
    fails(c => { c.invariants[key] = false; }, new RegExp(`${key} changed`));
    fails(c => { delete c.invariants[key]; }, new RegExp(`${key} changed`));
  }
  fails(c => { c.invariants.reload = true; }, /page reloaded/);
  fails(c => { c.invariants.fetchResourceDelta = 2; }, /unexpected fetch-resource delta/);
  fails(c => { delete c.invariants.fetchResourceDelta; }, /unexpected fetch-resource delta/);
  fails(c => { c.phases[1].requests = []; c.invariants.fetchResourceDelta = 0; }, /reconnected: connectivity made requests/);
  fails(c => { c.phases[1].requests[0].status = 503; }, /reconnected: connectivity made requests/);
  fails(c => { delete c.phases[1].requestsAtCapture; }, /missing screenshot-time request evidence/);
  fails(c => { c.invariants.revalidationDelayMs = 249; }, /session revalidation timing/);
  fails(c => { c.invariants.revalidationDelayMs = 2251; }, /session revalidation timing/);
  fails(c => { c.invariants.revalidationDelayMs = null; }, /session revalidation timing/);
  fails(c => { c.invariants.authenticatedSession = false; }, /authenticatedSession changed/);
  fails(c => { c.restoration.offline = true; }, /cleanup/);
  fails(c => { c.restoration.conditions.latency = 500; }, /cleanup/);
  fails(c => { c.restoration.conditions = null; }, /cleanup/);
  fails(c => { c.restoration.listenersRemoved = false; }, /cleanup/);
  fails(c => { c.restoration.accessibilityDisabled = false; }, /cleanup/);
  fails(c => { c.restoration.failed = ['Accessibility.disable failed']; }, /cleanup/);
  fails(c => { delete c.restoration; }, /cleanup/);
  assert.deepEqual(connectionNoticeFailures(connectionEvidence()), []);
  const engine = clean(); delete engine.connectionNotice; delete engine.jobFilter; delete engine.fileOpen;
  delete engine.timing.raw.fileOpenData; delete engine.timing.filePreviewFeedback;
  assert.deepEqual(assertAudit(engine, manifest, responses, origin, undefined,
    { connectionNotice: false, jobFilter: false, fileOpen: false, interactionPages }).failures, [],
    'cross-engine audits explicitly opt out of Chrome-only connection, filter and source-open evidence');
  assert.match(assertAudit(engine, manifest, responses, origin, undefined, { interactionPages }).failures.join('\n'), /missing evidence/);
  assert.match(assertAudit(engine, manifest, responses, origin, undefined, { connectionNotice: false, jobFilter: false, fileOpen: false }).failures.join('\n'),
    /interactions: missing expected fixture contract/, 'opting out of Chrome-only evidence does not skip the trusted interaction contract');
});

test('connection accessibility summary keeps only exposed region and status names', () => {
  assert.deepEqual(connectionAxSummary([
    { role: { value: 'region' }, name: { value: connectionNoticeNames.offline } },
    { role: { value: 'status' }, name: { value: connectionNoticeNames.status } },
    { ignored: true, role: { value: 'status' }, name: { value: connectionNoticeNames.status } },
    { role: { value: 'complementary' }, name: { value: 'aside' } },
  ]), { regions: [connectionNoticeNames.offline], statuses: [connectionNoticeNames.status] });
  assert.deepEqual(connectionAxSummary(undefined), { regions: [], statuses: [] });
});

test('connection DOM check ignores legacy status asides outside the notice section', () => {
  const status = { getAttribute: name => name === 'aria-label' ? connectionNoticeNames.status : null };
  const section = { getAttribute: () => 'connection-notice-heading', contains: element => element === status,
    querySelectorAll: selector => selector === 'aside[role="status"]' ? [] : [{ tagName: 'ASIDE' }] };
  const connectedSession = { querySelectorAll: () => [{ textContent: connectedSessionText }] };
  const h1 = { tagName: 'H1', id: '', textContent: 'Workspace' };
  const document = {
    activeElement: h1,
    querySelector: selector => selector === '.session-notice.is-connected' ? connectedSession : null,
    querySelectorAll(selector) {
      if (selector === 'section.connection-notice') return [section];
      if (selector === '[role="status"]') return [status];
      if (selector === 'aside[role="status"]') return [{ tagName: 'ASIDE' }]; // unrelated session notice
      if (selector === '.session-notice.is-connected') return [connectedSession];
      throw new Error(`unexpected selector ${selector}`);
    },
    getElementById: () => ({ textContent: connectionNoticeNames.offline }),
  };
  const storage = { length: 0, key: () => null, getItem: () => null };
  const performance = { getEntriesByType: type => type === 'navigation' ? [{}] : [] };
  const state = runInNewContext(measureConnectionState, {
    document, window: { __auditConnection: { token: 't', events: [] } }, navigator: { onLine: false },
    location: { href: 'http://x/nested/' }, history: { length: 1 }, performance, localStorage: storage, sessionStorage: storage,
  });
  assert.equal(state.dom.sections, 1);
  assert.equal(state.dom.statuses, 1);
  assert.equal(state.dom.invalidAsides, 0);
  assert.equal(state.sessionAuthenticated, true);
});

// A modeled browser: emulation toggles navigator.onLine and dispatches trusted events.
function connectionModel({ failAt = null, sideEffect = null, revalidationDelayMs = 750, authenticatedSession = true } = {}) {
  const calls = []; const shots = []; const fulfilled = []; let online = true; let installed = false; let removed = false;
  const events = [];
  const state = () => {
    const name = events.length ? (online ? connectionNoticeNames.reconnected : connectionNoticeNames.offline) : null;
    const onlineAt = events.find(event => event.type === 'online')?.atMs;
    const fetches = onlineAt === undefined ? [] : [{ path: '/nested/api/v1/bootstrap', startTime: onlineAt + revalidationDelayMs }];
    return { token: 't', events: [...events], onLine: online, href: 'http://x/nested/', historyLength: 1, navigations: 1,
      resources: fulfilled.length, fetches, local: sideEffect === 'storage' && events.length ? '{"x":"1"}' : '{}', session: '{}', focus: 'h1 Workspace',
      sessionAuthenticated: authenticatedSession,
      dom: { sections: name ? 1 : 0, sectionName: name, statuses: name ? 1 : 0, statusInSection: !!name, invalidAsides: 0 } };
  };
  const cdp = { async call(method, params) {
    calls.push([method, params]);
    if (method === failAt) throw new Error(`modeled ${method} failure`);
    if (method === 'Network.emulateNetworkConditions' && params.offline === online) {
      online = !params.offline;
      if (installed && !removed) events.push({ type: online ? 'online' : 'offline', isTrusted: true, onLine: online, atMs: calls.length * 10 });
      if (online) fulfilled.push({ method: sideEffect === 'post' ? 'POST' : 'GET', path: '/bootstrap', status: 200 });
    }
    if (method === 'Accessibility.getFullAXTree') return { nodes: [
      { role: { value: 'region' }, name: { value: online ? connectionNoticeNames.reconnected : connectionNoticeNames.offline } },
      { role: { value: 'status' }, name: { value: connectionNoticeNames.status } }] };
    return {};
  } };
  const evaluate = async (_, expression) => {
    if (expression === measureConnectionState) return state();
    if (expression.includes('__auditConnection = {')) { installed = true; return 't'; }
    if (expression.includes('remove()')) { removed = true; return online; }
    throw new Error('unexpected expression');
  };
  const waitForValue = async (check, label) => { for (let i = 0; i < 3; i++) { const value = await check(); if (value) return value; } throw new Error(label); };
  const run = () => qualifyConnectionNotice({ tab: { sessionId: 's' }, cdp, evaluate, fulfilled, waitForValue,
    capture: async (_, name) => { shots.push(name); }, delay: async () => {} });
  return { run, calls, shots, isOnline: () => online, isRemoved: () => removed };
}

test('connection scenario records clean evidence and restores network, listeners and accessibility', async () => {
  const model = connectionModel();
  const evidence = await model.run();
  assert.deepEqual(connectionNoticeFailures(evidence), []);
  assert.deepEqual(model.shots, [connectionNoticeShots.offline, connectionNoticeShots.reconnected]);
  assert.ok(model.isOnline() && model.isRemoved());
  assert.equal(model.calls.filter(([method]) => method === 'Accessibility.disable').length, 1);
  for (const sideEffect of ['post', 'storage']) {
    assert.ok(connectionNoticeFailures(await connectionModel({ sideEffect }).run()).length > 0, sideEffect);
  }
  for (const revalidationDelayMs of [249, 2251]) {
    assert.ok(connectionNoticeFailures(await connectionModel({ revalidationDelayMs }).run()).some(failure => failure.includes('session revalidation timing')),
      `revalidation delay ${revalidationDelayMs} must fail`);
  }
  const signedOut = connectionModel({ authenticatedSession: false });
  await assert.rejects(signedOut.run(), /requires an authenticated local session/);
  assert.ok(signedOut.isOnline() && signedOut.isRemoved(), 'signed-out precondition failure must still clean up');
});

test('connection scenario restores the tab even when a step fails mid-way', async () => {
  for (const failAt of ['Accessibility.getFullAXTree', 'Accessibility.enable']) {
    const model = connectionModel({ failAt });
    await assert.rejects(model.run(), new RegExp(failAt));
    assert.ok(model.isOnline(), `${failAt}: network left offline`);
    assert.ok(model.isRemoved(), `${failAt}: probe listeners left installed`);
    const last = model.calls.filter(([method]) => method === 'Network.emulateNetworkConditions').at(-1);
    if (last) assert.deepEqual(last[1], { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  }
});

test('capture keeps the first figure pixel when the browser rounds fractional scrolls upward (VM)', async () => {
  for (const set of chartCaptureSets) {
    const docTop = 100.6875, height = 383.156, left = 2.4, width = 299.3;
    let scrollY = 0;
    const requested = [];
    const series = { getBoundingClientRect: () => ({ height: 40 }) };
    const figure = { tagName: 'FIGURE', id: '', classList: ['output-signature-chart'],
      getBoundingClientRect: () => ({ left, right: left + width, top: docTop - scrollY,
        bottom: docTop - scrollY + height, width, height }),
      querySelectorAll: () => [series, series], contains: () => true };
    const document = { body: {}, activeElement: null, scrollingElement: { clientWidth: 305, clientHeight: 200 },
      querySelector: selector => selector === '.output-signature-chart' ? figure : null,
      elementFromPoint: () => figure };
    const context = { document, innerHeight: 200, scrollX: 0, get scrollY() { return scrollY; }, visualViewport: undefined,
      scrollTo: ({ top }) => { requested.push(top); scrollY = Math.min(Math.round(top), 1000); },
      getComputedStyle: () => ({ visibility: 'visible' }) };
    const capture = await captureOutputSignatureChart({ set,
      evaluate: async expression => JSON.parse(JSON.stringify(runInNewContext(expression, context))),
      shoot: async ({ viewportClip }) => pngBytes(viewportClip.width * set.deviceScaleFactor, viewportClip.height * set.deviceScaleFactor) });
    assert.deepEqual(chartCaptureFailures(capture, set), []);
    assert.ok(requested.every(Number.isInteger), 'capture chooses integer scroll targets before browser rounding');
    assert.equal(capture.tiles[0].before.figure.y, 0.6875);
    assert.equal(capture.tiles[0].before.segment.start, 0);
    assert.equal(capture.tiles[1].before.segment.start, capture.tiles[0].before.segment.end);
    assert.ok(Math.abs(capture.tiles.at(-1).before.segment.end - height) < 1e-9);
  }
});

test('file open fixtures rotate two distinct files with their own metadata, chunk and bytes', () => {
  const fixtures = auditFixtures(repo, manifest.buildId);
  const bootstrap = fixtures.respond('GET', '/bootstrap', 'application/json').document.data;
  const advertisedMaximum = bootstrap.runtime?.limits?.maxSourceChunkBytes ?? bootstrap.limits?.maxSourceChunkBytes;
  assert.equal(advertisedMaximum, '262144');
  assert.ok(Number(fileOpenContract.maxBytes) <= Number(advertisedMaximum), 'the requested chunk respects the advertised runtime ceiling');
  assert.equal(new Set(fileOpenContract.files.map(file => file.fileId)).size, 2);
  assert.notEqual(fileOpenContract.files[0].sha256, fileOpenContract.files[1].sha256);
  const directoryRoute = fixtures.fileOpen.directoryPath.slice('/nested'.length).replace('/sources/', '/source-directories/');
  const directory = fixtures.respond('GET', directoryRoute, 'application/json').document.data;
  for (const file of fileOpenContract.files) {
    const listed = directory.items.find(item => item.fileId === file.fileId);
    assert.deepEqual([listed.displayName, listed.sha256, listed.sizeBytes, listed.declaredViewable], [file.displayName, file.sha256, file.sizeBytes, true]);
    const metadata = fixtures.respond('GET', fileApi(file.fileId), 'application/json').document.data;
    const chunk = fixtures.respond('GET', `${fileApi(file.fileId)}/chunk`, 'application/json').document.data;
    assert.deepEqual(sourceResponseIdentity(metadata), { kind: 'file', binding: { jobId: fileOpenContract.jobId, runId: fileOpenContract.runId,
      revisionId: fileOpenContract.revisionId }, fileId: file.fileId, sourceSha256: fileOpenContract.sourceSha256,
      metadataVersion: fileOpenContract.metadataVersion, sha256: file.sha256, sizeBytes: file.sizeBytes });
    assert.equal(createHash('sha256').update(chunk.text).digest('hex'), file.sha256);
    assert.equal(chunk.text.split('\n').length - 1, file.rows);
    assert.equal(sourceResponseIdentity(chunk).textSha256, file.sha256);
    assert.ok(!Object.hasOwn(sourceResponseIdentity(chunk), 'text'), 'source text must not enter the report');
    const content = fixtures.respond('GET', `${fileApi(file.fileId)}/content`, '');
    assert.equal(createHash('sha256').update(content.bytes).digest('hex'), file.sha256);
  }
  assert.equal(fixtures.respond('GET', fileApi(`file_9_${'c'.repeat(64)}`), 'application/json').status, 404);
  assert.equal(fixtures.respond('GET', `${fileApi(`file_9_${'c'.repeat(64)}`)}/chunk`, 'application/json').status, 404);
  assert.equal(fixtures.fileOpen.directoryPath, fixtures.pages.find(page => page.name === 'source directory').path);
});

test('file open evidence binds both phases to identity, exact requests, content, focus and pin', () => {
  assert.deepEqual(fileOpenFailures(clean().fileOpen, clean().timing.raw, clean().fulfilled), []);
  const chunkIn = audit => ({ ...structuredClone(audit.fulfilled[audit.fileOpen.samples[0].preview.requestIndex]) });
  const opening = (audit, index = 0) => audit.fulfilled[audit.fileOpen.samples[index].open.requestIndex];
  const previewing = (audit, index = 0) => audit.fulfilled[audit.fileOpen.samples[index].preview.requestIndex];
  const first = fileOpenContract.files[0]; const second = fileOpenContract.files[1];
  for (const [label, mutate, pattern] of [
    ['missing evidence', audit => { audit.fileOpen = undefined; }, /missing workload evidence/],
    ['forged contract', audit => { audit.fileOpen.contract.maxBytes = '32768'; }, /unexpected workload contract/],
    ['forged file digest in contract', audit => { audit.fileOpen.contract.files[0].sha256 = 'c'.repeat(64); }, /unexpected workload contract/],
    ['too few samples', audit => { audit.fileOpen.samples.pop(); }, /requires 50 samples/],
    ['rotation', audit => { audit.fileOpen.samples[1].fileId = first.fileId; }, /rotation binding/],
    ['sample order', audit => { audit.fileOpen.samples[2].sample = 3; }, /rotation binding/],
    ['missing phase', audit => { delete audit.fileOpen.samples[0].preview; }, /missing phase record/],
    ['NaN feedback', audit => { audit.fileOpen.samples[0].open.feedbackMs = NaN; }, /invalid feedback\/data timing/],
    ['feedback after data', audit => { audit.fileOpen.samples[0].preview.feedbackMs = 95; }, /invalid feedback\/data timing/],
    ['beyond deadline', audit => { Object.assign(audit.fileOpen.samples[0].open, { feedbackMs: 10001, dataMs: 10001 }); }, /invalid feedback\/data timing/],
    ['unknown signal', audit => { audit.fileOpen.samples[0].open.feedbackSignal = 'pending'; }, /invalid feedback signal/],
    ['late data feedback', audit => { audit.fileOpen.samples[0].open.feedbackSignal = 'data'; }, /not coincident/],
    ['raw mismatch', audit => { audit.timing.raw.filePreviewData[0] = 91; }, /preview first chunk: raw samples do not match/],
    ['raw missing', audit => { delete audit.timing.raw.fileOpenFeedback; }, /open feedback: requires 50/],
    ['request index outside window', audit => { audit.fileOpen.samples[0].open.requestIndex = audit.fileOpen.samples[0].preview.requestIndex; }, /missing or duplicate fulfilled request index/],
    ['window before previous', audit => { audit.fileOpen.samples[1].open.requestStartIndex = 0; }, /missing or duplicate fulfilled request index/],
    ['window beyond table', audit => { audit.fileOpen.samples[49].preview.requestEndIndex = audit.fulfilled.length + 1; }, /missing or duplicate fulfilled request index/],
    ['metadata status', audit => { opening(audit).status = 404; }, /not bound to its fulfilled metadata request/],
    ['metadata path for other file', audit => { opening(audit).path = fileApi(second.fileId); }, /not bound to its fulfilled metadata request/],
    ['metadata fulfillment', audit => { opening(audit).fulfillmentSucceeded = false; }, /not bound to its fulfilled metadata request/],
    ['metadata response file', audit => { opening(audit).response.fileId = second.fileId; }, /not bound to its fulfilled metadata request/],
    ['metadata job binding', audit => { opening(audit).response.binding.jobId = 'fedcba9876543210fedcba9876543210'; }, /not bound to its fulfilled metadata request/],
    ['metadata run binding', audit => { opening(audit).response.binding.runId = 'run_other'; }, /not bound to its fulfilled metadata request/],
    ['metadata revision binding', audit => { opening(audit).response.binding.revisionId = 'revision_2'; }, /not bound to its fulfilled metadata request/],
    ['metadata source digest', audit => { opening(audit).response.sourceSha256 = 'd'.repeat(64); }, /not bound to its fulfilled metadata request/],
    ['metadata version', audit => { opening(audit).response.metadataVersion = 'd'.repeat(64); }, /not bound to its fulfilled metadata request/],
    ['metadata file digest', audit => { opening(audit).response.sha256 = second.sha256; }, /not bound to its fulfilled metadata request/],
    ['metadata query', audit => { opening(audit).query = 'byte=0'; }, /not bound to its fulfilled metadata request/],
    ['chunk offset query', audit => { previewing(audit).query = fileOpenChunkQuery.replace('offset=0', 'offset=4'); }, /not bound to its fulfilled chunk request/],
    ['chunk maxBytes query', audit => { previewing(audit).query = fileOpenChunkQuery.replace('65536', '32768'); }, /not bound to its fulfilled chunk request/],
    ['chunk response offset', audit => { previewing(audit).response.offsetBytes = '4'; }, /not bound to its fulfilled chunk request/],
    ['chunk partial', audit => { previewing(audit).response.completeFile = false; }, /not bound to its fulfilled chunk request/],
    ['chunk text digest', audit => { previewing(audit).response.textSha256 = second.sha256; }, /not bound to its fulfilled chunk request/],
    ['chunk metadata version', audit => { previewing(audit).response.metadataVersion = 'd'.repeat(64); }, /not bound to its fulfilled chunk request/],
    ['chunk kind', audit => { previewing(audit).response.kind = 'file'; }, /not bound to its fulfilled chunk request/],
    ['rendered file id', audit => { audit.fileOpen.samples[0].open.renderedFileId = second.fileId; }, /rendered metadata does not match/],
    ['rendered name', audit => { audit.fileOpen.samples[0].open.renderedName = second.displayName; }, /rendered metadata does not match/],
    ['rendered digest', audit => { audit.fileOpen.samples[0].open.renderedSha256 = second.sha256; }, /rendered metadata does not match/],
    ['pin', audit => { audit.fileOpen.samples[0].open.pageSearch = ''; }, /snapshot pin/],
    ['forged pin', audit => { audit.fileOpen.samples[0].open.pageSearch = fileOpenPin.replace('e'.repeat(64), 'd'.repeat(64)); }, /snapshot pin/],
    ['open focus', audit => { audit.fileOpen.samples[0].open.focus = 'link'; }, /unexpected focus or preview state/],
    ['preview auto-opened', audit => { audit.fileOpen.samples[0].open.previewOpen = true; }, /unexpected focus or preview state/],
    ['rendered rows', audit => { audit.fileOpen.samples[0].preview.renderedRows -= 1; }, /rendered chunk content/],
    ['rendered bytes', audit => { audit.fileOpen.samples[0].preview.renderedBytes += 1; }, /rendered chunk content/],
    ['rendered text digest', audit => { audit.fileOpen.samples[0].preview.renderedTextSha256 = null; }, /rendered chunk content/],
    ['busy', audit => { audit.fileOpen.samples[0].preview.ariaBusy = 'true'; }, /busy state or focus/],
    ['preview focus', audit => { audit.fileOpen.samples[0].preview.focus = 'main-heading'; }, /busy state or focus/],
  ]) {
    const audit = clean(); mutate(audit);
    assert.match(verdict(audit).join('\n'), pattern, label);
  }
  // A chunk read during the metadata phase, or any extra read, is rejected even when the bound request is correct.
  const chunkDuringOpen = clean();
  chunkDuringOpen.fulfilled.push(chunkIn(chunkDuringOpen));
  const lastOpen = chunkDuringOpen.fileOpen.samples.at(-1);
  const moved = chunkDuringOpen.fulfilled.splice(lastOpen.preview.requestIndex, 1)[0];
  chunkDuringOpen.fulfilled.push(moved);
  lastOpen.open.requestEndIndex += 1; lastOpen.preview.requestStartIndex += 1; lastOpen.preview.requestEndIndex += 1; lastOpen.preview.requestIndex += 1;
  const chunkFailures = verdict(chunkDuringOpen).join('\n');
  assert.match(chunkFailures, /sample 49 open: metadata open requested a source chunk/);
  assert.match(chunkFailures, /sample 49 open: unexpected requests in the measured window/);
  const extra = clean();
  extra.fulfilled.push({ method: 'GET', path: '/bootstrap', status: 200 });
  extra.fileOpen.samples.at(-1).preview.requestEndIndex += 1;
  assert.match(verdict(extra).join('\n'), /sample 49 preview: unexpected requests in the measured window/);
  // Budgets apply to each phase from raw samples.
  const slow = clean();
  slow.timing.raw.filePreviewData.fill(501); slow.timing.filePreviewData = { samples: 50, median: 501, p95: 501 };
  slow.fileOpen.samples.forEach(sample => { sample.preview.dataMs = 501; });
  assert.deepEqual(verdict(slow), ['source preview first chunk p95 501ms exceeds 500ms']);
  const slowFeedback = clean();
  slowFeedback.timing.raw.fileOpenFeedback.fill(100.04); slowFeedback.timing.fileOpenFeedback = { samples: 50, median: 100, p95: 100 };
  slowFeedback.timing.raw.fileOpenData.fill(120); slowFeedback.timing.fileOpenData = { samples: 50, median: 120, p95: 120 };
  slowFeedback.fileOpen.samples.forEach(sample => { sample.open.feedbackMs = 100.04; sample.open.dataMs = 120; });
  assert.deepEqual(verdict(slowFeedback), ['source file open feedback p95 100.04ms exceeds 100ms']);
  // The default verdict requires file-open evidence; only an explicit opt-out omits it.
  const missing = clean(); delete missing.fileOpen; delete missing.timing.fileOpenData;
  assert.match(verdict(missing).join('\n'), /source file open: missing workload evidence/);
  assert.match(verdict(missing).join('\n'), /source file open first data: invalid timing evidence/);
  assert.deepEqual(assertAudit(missing, manifest, responses, origin, undefined, { fileOpen: false, interactionPages }).failures, []);
});

test('compaction keeps both timed windows, remaps safely and preserves unexpected window requests', () => {
  const audit = clean();
  // Unrelated route reads before, between and after the timed windows.
  const unrelated = index => ({ method: 'GET', path: `/route/${index}`, status: 200 });
  const insertAt = (position, entry) => {
    audit.fulfilled.splice(position, 0, entry);
    const shift = record => {
      if (record.requestStartIndex >= position) record.requestStartIndex += 1;
      if (record.requestEndIndex > position || (record.requestEndIndex === position && record.requestStartIndex > position)) record.requestEndIndex += 1;
      if (record.requestIndex >= position) record.requestIndex += 1;
    };
    audit.jobFilter.samples.forEach(shift);
    audit.fileOpen.samples.forEach(sample => { shift(sample.open); shift(sample.preview); });
  };
  insertAt(0, unrelated(0));
  insertAt(51, unrelated(1));
  insertAt(80, unrelated(2));
  audit.fulfilled.push(unrelated(3));
  assert.deepEqual(verdict(audit), []);
  const compact = compactTimedAuditEvidence(audit);
  assert.deepEqual(verdict(compact), []);
  assert.equal(compact.fulfilled.length, 150);
  assert.ok(compact.fulfilled.every(entry => !entry.path?.startsWith('/route/')));
  assert.deepEqual(compact.fileOpen.samples.map(tuple => [compact.fulfilled[tuple[2]].source, compact.fulfilled[tuple[6]].source]),
    Array(50).fill(['file', 'chunk']));
  // An unexpected chunk inside a metadata window survives compaction and is still rejected.
  const leaked = clean();
  const sample = leaked.fileOpen.samples[10];
  leaked.fulfilled.splice(sample.open.requestEndIndex, 0, { ...structuredClone(leaked.fulfilled[sample.preview.requestIndex]) });
  sample.open.requestEndIndex += 1;
  for (const later of leaked.fileOpen.samples.slice(10)) for (const phase of later === sample ? [later.preview] : [later.open, later.preview]) {
    phase.requestStartIndex += 1; phase.requestEndIndex += 1; phase.requestIndex += 1;
  }
  const leakedCompact = compactTimedAuditEvidence(leaked);
  assert.equal(leakedCompact.fulfilled.length, 151);
  assert.match(verdict(leakedCompact).join('\n'), /sample 10 open: metadata open requested a source chunk/);
  // A request index that points outside every retained window becomes null rather than aliasing another entry.
  const dangling = clean();
  dangling.fulfilled.unshift(unrelated(9));
  dangling.jobFilter.samples.forEach(record => { record.requestStartIndex += 1; record.requestEndIndex += 1; record.requestIndex += 1; });
  dangling.fileOpen.samples.forEach(record => { for (const phase of [record.open, record.preview]) {
    phase.requestStartIndex += 1; phase.requestEndIndex += 1; phase.requestIndex += 1; } });
  dangling.fileOpen.samples[0].open.requestIndex = 0;
  const danglingCompact = compactTimedAuditEvidence(dangling);
  assert.equal(danglingCompact.fileOpen.samples[0][2], null);
  assert.match(verdict(danglingCompact).join('\n'), /sample 0 open: missing or duplicate fulfilled request index/);
  // The compact form binds requests and rendered details by contract-derived digests.
  const digested = compactTimedAuditEvidence(clean());
  assert.equal(digested.fileOpen.form, 'compact-v1');
  assert.match(digested.fileOpen.renderedSha256, /^sha256:[0-9a-f]{64}$/);
  for (const [label, mutate, pattern] of [
    ['marker', a => { a.fulfilled[a.fileOpen.samples[0][2]].source = 'chunk'; }, /sample 0 open: not bound to its fulfilled metadata request/],
    ['same-kind marker from another file', a => {
      const first = a.fileOpen.samples[0][2]; const second = a.fileOpen.samples[1][2];
      [a.fulfilled[first].readCommitment, a.fulfilled[second].readCommitment] = [a.fulfilled[second].readCommitment, a.fulfilled[first].readCommitment];
    }, /sample 0 open: not bound to its fulfilled metadata request identity/],
    ['sample window rebound to another file', a => {
      const first = a.fileOpen.samples[0]; const second = a.fileOpen.samples[1];
      first[0] = second[0]; first[1] = second[1]; first[2] = second[2];
    }, /source request windows are not bound to their sample and phase identities/],
    ['signal', a => { a.fileOpen.samples[1][7] = 'idle'; }, /sample 1 preview: invalid feedback signal/],
    ['tuple', a => { a.fileOpen.samples[2] = a.fileOpen.samples[2].slice(0, 4); }, /sample 2: invalid compact record/],
    ['index', a => { a.fileOpen.samples[3][2] = a.fileOpen.samples[3][6]; }, /sample 3 open: missing or duplicate/],
    ['rendered digest', a => { a.fileOpen.renderedSha256 = `sha256:${'0'.repeat(64)}`; }, /rendered metadata, chunk content, focus or pin/],
    ['requests digest', a => { a.fileOpen.sourceRequestsSha256 = `sha256:${'0'.repeat(64)}`; }, /source request windows are not bound/],
    ['raw order', a => { a.timing.raw.fileOpenFeedback[0] = 80; }, /sample 0 open: invalid feedback\/data timing/],
    ['contract', a => { a.fileOpen.contract.offset = '4'; }, /unexpected workload contract/],
  ]) { const audit = structuredClone(digested); mutate(audit); assert.match(verdict(audit).join('\n'), pattern, label); }
  for (const [label, mutate, pattern] of [
    ['chunk offset', a => { a.fulfilled[a.fileOpen.samples[4].preview.requestIndex].response.offsetBytes = '4'; }, /not bound to its fulfilled chunk request identity/],
    ['chunk query', a => { a.fulfilled[a.fileOpen.samples[4].preview.requestIndex].query = 'offset=0'; }, /not bound to its fulfilled chunk request identity/],
    ['rendered rows', a => { a.fileOpen.samples[5].preview.renderedRows = 1; }, /rendered metadata, chunk content/],
    ['pin', a => { a.fileOpen.samples[5].open.pageSearch = ''; }, /rendered metadata, chunk content, focus or pin/],
    ['focus', a => { a.fileOpen.samples[5].preview.focus = 'body'; }, /rendered metadata, chunk content, focus or pin/],
  ]) { const audit = clean(); mutate(audit); assert.match(verdict(compactTimedAuditEvidence(audit)).join('\n'), pattern, label); }
  // A malformed window leaves the full report for the validator instead of guessing.
  const malformed = clean(); malformed.fileOpen.samples[3].preview.requestEndIndex = -1;
  assert.equal(compactTimedAuditEvidence(malformed), malformed);
  assert.equal(compactJobFilterAuditEvidence, compactTimedAuditEvidence);
});

test('a max-like compact report with 50 file-open samples stays within 512 KiB without source text', () => {
  const audit = clean();
  // Thousands of route reads with verbose evidence, as a long qualification run produces.
  const unrelated = Array.from({ length: 6000 }, (_, index) => ({ method: 'GET', path: `/jobs/${'x'.repeat(32)}/route/${index}`, status: 200,
    query: 'q'.repeat(64), response: { digest: 'a'.repeat(64), details: 'unselected route response '.repeat(6) } }));
  audit.fulfilled = [...unrelated, ...audit.fulfilled];
  audit.jobFilter.samples.forEach(record => { record.requestStartIndex += unrelated.length; record.requestEndIndex += unrelated.length; record.requestIndex += unrelated.length; });
  audit.fileOpen.samples.forEach(record => { for (const phase of [record.open, record.preview]) {
    phase.requestStartIndex += unrelated.length; phase.requestEndIndex += unrelated.length; phase.requestIndex += unrelated.length; } });
  assert.ok(Buffer.byteLength(JSON.stringify(audit)) > 512 * 1024, 'the uncompacted control must exceed the bound');
  const compact = compactTimedAuditEvidence(audit);
  assert.deepEqual(verdict(compact), []);
  const report = JSON.stringify({ audit: compact, auditVerdict: assertAudit(compact, manifest, responses, origin, undefined, { interactionPages }) });
  assert.ok(Buffer.byteLength(report) <= 512 * 1024, `compact report is ${Buffer.byteLength(report)} bytes`);
  const fixtures = auditFixtures(repo, manifest.buildId);
  const longText = fixtures.respond('GET', `${fileApi(fileOpenContract.files[0].fileId)}/chunk`, 'application/json').document.data.text;
  assert.ok(!report.includes(longText.slice(100, 400)), 'source text must not leak into the report');
  assert.ok(!report.includes(fileOpenContract.files[0].firstRow), 'row text must not leak into the report');
  const allowed = new Set(['feedbackMs', 'dataMs', 'feedbackSignal', 'requestStartIndex', 'requestEndIndex', 'requestIndex', 'renderedFileId',
    'pageSearch', 'renderedName', 'renderedSha256', 'focus', 'previewOpen', 'ariaBusy', 'renderedRows', 'renderedBytes', 'renderedTextSha256']);
  assert.ok(allowed.size > 0);
  for (const tuple of compact.fileOpen.samples) assert.ok(tuple.length === 8 && tuple.every(value => Number.isInteger(value) || value === 'loading' || value === 'data'));
  const compactWindowBytes = Buffer.byteLength(JSON.stringify(compact.fileOpen)) + Buffer.byteLength(JSON.stringify(compact.fulfilled));
  assert.ok(compactWindowBytes < 20 * 1024,
    `timed request windows use ${compactWindowBytes} bytes; they must fit the headroom left by the existing audit report`);
});

// Minimal frame model for the in-page timing harness: each animation frame advances 5ms.
async function runPhase(script, frames) {
  let now = 0; let frame = 0; const queue = [];
  const context = {
    performance: { now: () => now },
    requestAnimationFrame: callback => { queue.push(callback); },
    URL, JSON, Error, Promise,
    state: { clicked: false, frame: () => frame, frames },
    document: { querySelectorAll: () => [] },
  };
  context.globalThis = context;
  const promise = runInNewContext(script, context);
  for (let step = 0; step < 4000 && queue.length; step += 1) {
    await Promise.resolve();
    now += 5; frame += 1;
    const pending = queue.splice(0);
    for (const callback of pending) callback();
    await Promise.resolve();
  }
  return promise;
}
test('timed phases require the same signal and details on consecutive frames and a hard deadline', async () => {
  const script = (deadlineMs = 10000) => timedPhaseScript({ deadlineMs,
    control: `() => ({ click() { state.clicked = true; } })`,
    observe: `() => state.frames(state.frame())` });
  // A one-frame transient data state is not timed; loading then stable data is.
  const measured = await runPhase(script(), frame => frame === 2 ? { signal: 'data', details: { rows: 1 } }
    : frame >= 3 && frame < 6 ? { signal: 'loading' } : frame >= 6 ? { signal: 'data', details: { rows: 44 } } : { signal: null });
  assert.equal(measured.feedbackSignal, 'loading');
  assert.deepEqual(measured.details, { rows: 44 });
  assert.ok(measured.feedbackMs < measured.dataMs);
  // Details that change between frames are not stable data.
  const flicker = await runPhase(script(), frame => frame < 10 ? { signal: 'data', details: { rows: frame } } : { signal: 'data', details: { rows: 44 } });
  assert.deepEqual(flicker.details, { rows: 44 });
  assert.ok(flicker.dataMs >= 50);
  await assert.rejects(runPhase(script(100), () => ({ signal: 'loading' })), /timed phase deadline/);
  await assert.rejects(runPhase(timedPhaseScript({ control: '() => null', observe: '() => ({ signal: null })' }), () => null), /control is missing/);
  for (const file of fileOpenContract.files) for (const phase of [fileOpenMetadataPhase(file), fileOpenPreviewPhase(file)])
    assert.doesNotThrow(() => new (Object.getPrototypeOf(async function () {}).constructor)(`return ${phase}`));
  assert.doesNotThrow(() => new (Object.getPrototypeOf(async function () {}).constructor)(`return ${renderedPreviewDigest}`));
  const previewProbe = fileOpenPreviewPhase(fileOpenContract.files[0]);
  assert.ok(previewProbe.includes(JSON.stringify(fileOpenContract.files[0].firstRow)));
  assert.ok(!previewProbe.includes(`${JSON.stringify(fileOpenContract.files[0].firstRow)}\\n#include`),
    'the preview probe embeds boundary rows only, not the complete source text');
});
