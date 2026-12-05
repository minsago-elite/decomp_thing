import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { dirname, join } from 'node:path';

// Packaged D0 evidence for lazy source-tree navigation (#188): a persisted 24,999-file revision served by the real JVM,
// opened in pinned Chrome. Budgets are the D0 numbers in docs/web-delivery.md.
export const SOURCE_TREE_BUDGETS = Object.freeze({
  mountedRows: 500,
  feedbackP95Ms: 100,
  firstDataP95Ms: 500,
  appendTaskP95Ms: 50,
  heapBytes: 128 * 1024 * 1024,
  retainedGrowthBytes: 16 * 1024 * 1024,
});
export const SOURCE_TREE_MODULES = 4999;
const PROFILE = { id: 'generated-c-make-v1', sha256: 'a448a139a09f28ad9f2e08bfcebcb9d85765a0a557ebb11db6d7634bc145f28f' };
// GeneratedCMakeReconstructionProfile declarations; every text file also carries archive-payload and viewable.
const ROLES = {
  build: ['archive-payload', 'build-definition', 'build-input', 'editable', 'viewable'],
  shared: ['archive-payload', 'build-input', 'editable', 'public-interface', 'viewable'],
  header: ['archive-payload', 'build-input', 'editable', 'public-interface', 'viewable'],
  internal: ['archive-payload', 'build-input', 'editable', 'private-interface', 'viewable'],
  module: ['archive-payload', 'build-input', 'editable', 'module-implementation', 'viewable'],
  entry: ['archive-payload', 'build-input', 'editable', 'entrypoint-implementation', 'viewable'],
  evidence: ['archive-payload', 'evidence', 'viewable'],
};
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const moduleName = (index) => `module_${String(index).padStart(4, '0')}`;

/** Every recorded path of the seeded revision with its profile role, in UTF-16 (here ASCII) order. */
export function sourceTreePaths(modules = SOURCE_TREE_MODULES) {
  const entries = [['Makefile', 'build'], ['UNRESOLVED.md', 'evidence'], ['include/decomp_types.h', 'shared'], ['src/main.c', 'entry']];
  for (let index = 0; index < modules; index++) {
    const name = moduleName(index);
    entries.push([`include/modules/${name}.h`, 'header'], [`src/modules/${name}.c`, 'module'], [`src/modules/${name}_internal.h`, 'internal'],
      [`reports/modules/${name}.json`, 'evidence'], [`reports/agent-executions/${name}.json`, 'evidence']);
  }
  return entries.sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)).map(([path, role]) => ({ path, roles: ROLES[role] }));
}

/** Test-only persisted revision written before server ownership; no workflow, compiler or model runs. */
export async function seedSourceTree(root) {
  await fs.mkdir(root, { mode: 0o700 });
  const jobId = 'd'.repeat(32), runId = 'run_source_tree_scale', revisionId = 'revision_source_tree_scale';
  const directory = join(root, jobId);
  await fs.mkdir(directory, { mode: 0o700 });
  const input = Buffer.alloc(64);
  input.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  input.writeUInt16LE(2, 16); input.writeUInt16LE(62, 18); input.writeUInt32LE(1, 20); input.writeUInt16LE(64, 52);
  const at = new Date(Date.now() - 300_000).toISOString();
  const job = { id: jobId, filename: 'synthetic-source-tree.elf', status: 'uploaded', created_at: at, updated_at: at,
    size_bytes: 64, binary_path: join(directory, 'input.elf'), metadata: { format: 'ELF64', endianness: 'little',
      elf_version: 1, os_abi: 'System V', object_type: 'executable', machine: 'x86-64', entry_point: 0,
      elf_header_size: 64, program_header_count: 0, section_header_count: 0, section_name_table_index: 0 } };
  const jobBytes = JSON.stringify(job);
  const entries = sourceTreePaths().map(({ path, roles }) => ({ path, roles, bytes: Buffer.from(`/* ${path}: synthetic recorded source */\n`) }));
  const manifest = { schemaVersion: 3, profileId: PROFILE.id, profileSha256: PROFILE.sha256, inputSha256: sha256(input),
    files: entries.map(({ path, bytes, roles }) => ({ path, sha256: sha256(bytes), generator: 'synthetic-source-tree-seed', promptSha256: null,
      acceptedImplementation: roles.includes('module-implementation') ? false : null, contentKind: 'utf8-text', roles, entityIds: [] })),
    unresolvedEntityIds: [], unresolvedImplementationIds: [] };
  const inputs = entries.filter((entry) => entry.roles.includes('build-input'));
  const sourceSha256 = sha256(inputs.map(({ path, bytes }) => `${path.length}:${path}:${bytes.length}:${sha256(bytes)}\n`).join(''));
  const contract = { schemaVersion: 3, sourceRevisionSha256: sourceSha256,
    sourceInputs: inputs.map(({ path, bytes }) => ({ path, bytes: bytes.length, sha256: sha256(bytes) })) };
  const time = new Date(Date.parse(at) + 1000).toISOString();
  const state = { schemaVersion: 1, jobId, version: `version_${'c'.repeat(32)}`,
    legacy: { originalJobSha256: sha256(jobBytes), status: 'uploaded', recoveredInterrupted: false },
    attempts: [{ runId, jobId, workflow: 'reconstruct', state: 'completed', version: `version_${'e'.repeat(32)}`,
      createdAt: time, startedAt: time, endedAt: new Date(Date.parse(time) + 1000).toISOString(),
      previousRunId: null, inputRevisionId: null, harnessCapabilityId: null,
      limits: { wallClockMs: '60000', idleMs: '15000', maxOutputBytes: '1048576', maxToolCalls: '16' },
      terminalReason: 'COMPLETED', usage: null, candidate: { revisionId, sourceSha256 }, acceptedRevision: null }],
    acceptedRevision: null };
  for (const [name, bytes] of Object.entries({ 'input.elf': input, 'job.json': jobBytes, 'workflow-state.json': JSON.stringify(state) })) {
    await fs.writeFile(join(directory, name), bytes, { flag: 'wx', mode: 0o600 });
  }
  const tree = join(directory, 'reports', 'runs', runId, 'source-tree');
  const written = [...entries.map(({ path, bytes }) => [path, bytes]),
    ['source_tree_manifest.json', Buffer.from(JSON.stringify(manifest))], ['reports/build_contract.json', Buffer.from(JSON.stringify(contract))]];
  const made = new Set();
  for (const [path, bytes] of written) {
    const parent = dirname(join(tree, path));
    if (!made.has(parent)) { await fs.mkdir(parent, { recursive: true, mode: 0o700 }); made.add(parent); }
    await fs.writeFile(join(tree, path), bytes, { flag: 'wx', mode: 0o600 });
  }
  return { jobId, runId, revisionId, files: entries.length, modules: SOURCE_TREE_MODULES, sourceSha256 };
}

/** Nearest-rank percentile; every sample counts and nothing is interpolated. */
export function percentile(values, fraction) {
  assert.ok(values.length > 0 && values.every(Number.isFinite), 'percentile needs finite samples');
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil(fraction * sorted.length) - 1)];
}

/** Retain fractional timings in each action sample so the budget verdict uses the measured values. */
export function sourceTreeActionSample(label, result, added, mounted) {
  return { label, feedbackMs: result.feedbackMs, dataMs: result.dataMs, longestTaskMs: result.longestTaskMs,
    longTasks: result.longTasks, directoryReads: added.length, limit: added[0]?.limit ?? null, cursor: added[0]?.cursor ?? null,
    requestId: added[0]?.requestId ?? null, mountedRows: mounted };
}

/** Budget verdicts over the recorded samples; returns failure strings rather than throwing so evidence is kept. */
export function sourceTreeBudgetFailures({ actions, maximumMountedRows, peakHeapBytes, peakRowsHeapBytes, retainedGrowthBytes }, budgets = SOURCE_TREE_BUDGETS) {
  const failures = [];
  if (!Array.isArray(actions) || actions.length < 20) failures.push(`expected at least 20 measured actions, found ${actions?.length}`);
  else {
    for (const action of actions) {
      if (action.directoryReads !== 1) failures.push(`${action.label}: ${action.directoryReads} directory reads instead of exactly one`);
      if (action.limit !== '50') failures.push(`${action.label}: page limit ${action.limit}`);
    }
    const feedback = percentile(actions.map(action => action.feedbackMs), 0.95);
    const data = percentile(actions.map(action => action.dataMs), 0.95);
    const task = percentile(actions.map(action => action.longestTaskMs), 0.95);
    if (feedback > budgets.feedbackP95Ms) failures.push(`feedback p95 ${feedback} ms exceeds ${budgets.feedbackP95Ms} ms`);
    if (data > budgets.firstDataP95Ms) {
      // Name which side used the budget: the JVM's time to first byte or the page's own download, decode and render.
      const split = (key) => actions.every(action => Number.isFinite(action[key])) ? `${percentile(actions.map(action => action[key]), 0.95)} ms` : 'not recorded';
      failures.push(`data p95 ${data} ms exceeds ${budgets.firstDataP95Ms} ms (server time-to-first-byte p95 ${split('serverMs')}, page p95 ${split('pageMs')})`);
    }
    if (task > budgets.appendTaskP95Ms) failures.push(`append task p95 ${task} ms exceeds ${budgets.appendTaskP95Ms} ms`);
  }
  if (!(maximumMountedRows <= budgets.mountedRows)) failures.push(`mounted rows ${maximumMountedRows} exceed ${budgets.mountedRows}`);
  if (!(peakHeapBytes <= budgets.heapBytes)) failures.push(`post-GC heap ${peakHeapBytes} exceeds ${budgets.heapBytes}`);
  if (!(peakRowsHeapBytes <= budgets.heapBytes)) failures.push(`post-GC heap at peak mounted rows ${peakRowsHeapBytes} exceeds ${budgets.heapBytes}`);
  if (!(retainedGrowthBytes <= budgets.retainedGrowthBytes)) failures.push(`retained heap growth ${retainedGrowthBytes} exceeds ${budgets.retainedGrowthBytes}`);
  return failures;
}

/** A deep chain for the layout phase: every level is a valid revisionDirectory the SPA decodes like a server response. */
export function layoutChainPages({ jobId, runId, revisionId, levels = 12 }) {
  const id = (depth) => depth === 0 ? 'root' : `dir_${depth}_${depth}_${createHash('sha256').update(`layout:${depth}`).digest('hex')}`;
  const fileId = (depth) => `file_${depth}_${createHash('sha256').update(`layout-file:${depth}`).digest('hex')}`;
  const label = (depth) => `level ${String(depth).padStart(2, '0')} é space`;
  const pages = new Map();
  for (let depth = 0; depth <= levels; depth++) {
    const names = Array.from({ length: depth }, (_, index) => label(index + 1));
    const crumbs = [{ directoryId: 'root', displayName: null }, ...names.map((name, index) => ({ directoryId: id(index + 1), displayName: name }))];
    const file = { kind: 'file', fileId: fileId(depth), displayName: `unbroken_${'deep_source_name_'.repeat(3)}${depth}.c`, sizeBytes: '12',
      sha256: 'a'.repeat(64), declaredUtf8Text: true, declaredViewable: true, commitment: 'source-input' };
    const items = depth < levels ? [{ kind: 'directory', directoryId: id(depth + 1), displayName: label(depth + 1), sourceFileCount: levels - depth }, file] : [file];
    pages.set(id(depth), { apiVersion: 1, kind: 'revisionDirectory', requestId: `request_layout_${depth}`, data: {
      binding: { jobId, runId, revisionId }, authority: 'source-input-commitments', sourceSha256: 'e'.repeat(64), metadataVersion: 'f'.repeat(64),
      directoryId: id(depth), parentDirectoryId: depth === 0 ? null : id(depth - 1), displayName: depth === 0 ? null : label(depth), depth,
      breadcrumbs: crumbs, omittedAncestors: 0, emptyDirectories: 'not-recorded', sourceFileCount: levels - depth + 1,
      totalChildren: items.length, items, page: { limit: 50, snapshotVersion: 'f'.repeat(64), nextCursor: null } } });
  }
  return { pages, label, levels };
}

const toggleSelector = (name) => `[...document.querySelectorAll('button.source-tree-toggle')].find(b => b.getAttribute('aria-label') === ${JSON.stringify(`Contents of ${name}`)})`;
const rows = `document.querySelectorAll('ul[aria-label="Recorded source inputs"] li').length`;

/**
 * One user action timed in the page: activation, local feedback, then settled data, with every long task in between.
 * The control is activated by a real click event; nothing waits on the network from Node.
 */
function timedAction({ control, feedback, data, deadlineMs = 15_000 }) {
  return `(async () => {
    const control = (${control})();
    if (!control) return { error: 'missing control' };
    const tasks = [];
    const observer = new PerformanceObserver(list => { for (const entry of list.getEntries()) tasks.push(entry); });
    observer.observe({ type: 'longtask', buffered: false });
    const started = performance.now();
    control.click();
    let feedbackMs = null, dataMs = null;
    const deadline = started + ${deadlineMs};
    await new Promise((resolve, reject) => {
      const check = () => {
        const now = performance.now();
        if (feedbackMs === null && (${feedback})()) feedbackMs = now - started;
        if (feedbackMs !== null && (${data})()) { dataMs = now - started; resolve(); return; }
        if (now > deadline) { reject(new Error('timed action deadline')); return; }
        requestAnimationFrame(check);
      };
      check();
    });
    // One more frame lets a long task that ended the action be reported.
    await new Promise(resolve => requestAnimationFrame(() => setTimeout(resolve, 0)));
    observer.disconnect();
    const within = tasks.filter(task => task.startTime + task.duration >= started);
    return { feedbackMs, dataMs, longestTaskMs: within.reduce((max, task) => Math.max(max, task.duration), 0), longTasks: within.length };
  })()`;
}

export async function qualifySourceTree({ fixture, makeTarget, cdp, evaluate, ready, browserOrigin }) {
  const tab = await makeTarget();
  await cdp.call('Performance.enable', {}, tab.sessionId);
  await cdp.call('HeapProfiler.enable', {}, tab.sessionId);
  const reads = [];
  const lengths = new Map();
  cdp.on('Network.requestWillBeSent', (event) => {
    const url = new URL(event.request.url);
    if (/\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/source-directories\/[^/]+$/.test(url.pathname)) {
      reads.push({ requestId: event.requestId, directoryId: url.pathname.split('/').at(-1), limit: url.searchParams.get('limit'),
        cursor: url.searchParams.get('cursor'), revisionId: url.pathname.split('/').at(-3) });
    }
  }, tab.sessionId);
  // Body bytes as received, summed per request; loadingFinished's total is kept when it is larger (it includes headers).
  cdp.on('Network.dataReceived', (event) => {
    lengths.set(event.requestId, (lengths.get(event.requestId) ?? 0) + Math.max(event.encodedDataLength ?? 0, event.dataLength ?? 0));
  }, tab.sessionId);
  // Server time to first byte for each read, so settled-data time can be attributed to the JVM or the page.
  const serverTimes = new Map();
  cdp.on('Network.responseReceived', (event) => {
    const timing = event.response.timing;
    if (timing && timing.receiveHeadersEnd >= 0 && timing.sendEnd >= 0) serverTimes.set(event.requestId, timing.receiveHeadersEnd - timing.sendEnd);
  }, tab.sessionId);
  cdp.on('Network.loadingFinished', (event) => {
    lengths.set(event.requestId, Math.max(lengths.get(event.requestId) ?? 0, event.encodedDataLength ?? 0));
  }, tab.sessionId);
  const heap = async () => {
    await cdp.call('HeapProfiler.collectGarbage', {}, tab.sessionId);
    const metrics = (await cdp.call('Performance.getMetrics', {}, tab.sessionId)).metrics;
    return metrics.find((metric) => metric.name === 'JSHeapUsedSize').value;
  };
  const revision = `/nested/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${fixture.revisionId}`;
  await cdp.call('Page.navigate', { url: `${browserOrigin}${revision}/sources/root` }, tab.sessionId);
  await ready(tab, `${rows} === 5 && document.body.innerText.includes('Showing 5 of 5 immediate entries on this page.')`, 'packaged source-tree root');
  assert.deepEqual(await evaluate(tab, `[...document.querySelectorAll('ul[aria-label="Recorded source inputs"] > li > .source-tree-row > a')].map(a => a.textContent)`),
    ['include', 'reports', 'src', 'Makefile', 'UNRESOLVED.md']);
  const baselineHeap = await heap();

  const actions = [];
  let maximumMountedRows = 5;
  const measure = async (label, control, feedback, data) => {
    const before = reads.length;
    const result = await evaluate(tab, timedAction({ control, feedback, data }));
    assert.ok(!result.error, `${label}: ${result.error}`);
    const added = reads.slice(before);
    const mounted = await evaluate(tab, rows);
    maximumMountedRows = Math.max(maximumMountedRows, mounted);
    assert.ok(mounted <= SOURCE_TREE_BUDGETS.mountedRows, `${label}: ${mounted} mounted rows exceed the D0 budget`);
    actions.push(sourceTreeActionSample(label, result, added, mounted));
  };
  const expand = (name, expectedRows) => measure(`expand ${name}`, `() => ${toggleSelector(name)}`,
    `() => ${toggleSelector(name)}?.getAttribute('aria-expanded') === 'true'`,
    `() => ${rows} === ${expectedRows} && !document.getElementById(${toggleSelector(name)}.getAttribute('aria-controls')).textContent.includes('Loading directory contents…')`);
  const more = (name, expectedRows) => measure(`more ${name} → ${expectedRows}`,
    `() => document.getElementById(${toggleSelector(name)}.getAttribute('aria-controls')).querySelector(':scope > button:not(:disabled)')`,
    `() => !!document.getElementById(${toggleSelector(name)}.getAttribute('aria-controls')).querySelector(':scope > button:disabled')
      || ${rows} === ${expectedRows}`,
    `() => ${rows} === ${expectedRows}`);
  const collapse = async (name) => {
    await evaluate(tab, `${toggleSelector(name)}.click()`);
    await ready(tab, `${toggleSelector(name)}?.getAttribute('aria-expanded') === 'false'`, `collapse ${name}`);
  };
  const ownPageShown = (name) => evaluate(tab, `!!document.getElementById(${toggleSelector(name)}.getAttribute('aria-controls'))
    .querySelector(':scope > p a[href*="/sources/dir_"]')`);

  /** One full browsing pass: each wide directory is expanded and paged to the row budget, then collapsed. */
  // Post-GC heap is sampled with the widest branch set still open, at peak mounted rows, as well as after collapsing.
  const peakRowSamples = [];
  const pass = async () => {
    for (const [top, wide, size] of [['src', 'modules', 2], ['include', 'modules', 2], ['reports', 'modules', 2]]) {
      await expand(top, 5 + size);
      // Each top directory holds one wide "modules" directory plus siblings; its label is unique while only one top is open.
      let mounted = 5 + size + 50;
      await expand(wide, mounted);
      while (mounted + 50 <= SOURCE_TREE_BUDGETS.mountedRows) { mounted += 50; await more(wide, mounted); }
      assert.ok(await ownPageShown(wide), `${top}/${wide}: the row-limit fallback must link to the directory's own page`);
      const heapBytes = await heap();
      peakRowSamples.push({ branch: `${top}/${wide}`, mountedRows: await evaluate(tab, rows), heapBytes });
      await collapse(top);
    }
  };
  await pass();
  const firstPassHeap = await heap();
  const heapCheckpoints = [firstPassHeap];
  for (let cycle = 0; cycle < 2; cycle++) { await pass(); heapCheckpoints.push(await heap()); }
  // Response sizes are final once each request has finished loading; the page budget keeps each one bounded.
  for (const action of actions) {
    action.responseBytes = lengths.get(action.requestId) ?? null;
    const server = serverTimes.get(action.requestId);
    action.serverMs = server === undefined ? null : server;
    action.pageMs = server === undefined ? null : Math.max(0, action.dataMs - server);
    delete action.requestId;
  }
  const unaccounted = actions.filter((action) => !(action.responseBytes > 0)).map((action) => action.label);
  const peakRowsHeapBytes = Math.max(...peakRowSamples.map((sample) => sample.heapBytes));
  assert.ok(peakRowSamples.length === 9 && peakRowSamples.every((sample) => sample.mountedRows === maximumMountedRows),
    `Heap must be sampled at peak mounted rows: ${JSON.stringify(peakRowSamples)}`);
  const peakHeapBytes = Math.max(baselineHeap, peakRowsHeapBytes, ...heapCheckpoints);
  const retainedGrowthBytes = Math.max(0, heapCheckpoints.at(-1) - firstPassHeap);
  assert.ok(reads.every((read) => read.revisionId === fixture.revisionId));
  assert.ok(reads.every((read) => read.limit === '50'), 'Every directory read must request one bounded page');
  const failures = sourceTreeBudgetFailures({ actions, maximumMountedRows, peakHeapBytes, peakRowsHeapBytes, retainedGrowthBytes });
  if (unaccounted.length > 0) failures.push(`response bytes were not reported for: ${unaccounted.join(', ')}`);

  const layout = await qualifyLayout({ fixture, tab, cdp, evaluate, ready, browserOrigin });
  assert.deepEqual(tab.exceptions, []);
  assert.ok(tab.requests.every((request) => ['GET', 'HEAD'].includes(request.method)), 'Source-tree browsing must not mutate');
  const summary = {
    recordedFiles: fixture.files, modules: fixture.modules, measuredActions: actions.length, budgets: SOURCE_TREE_BUDGETS,
    feedbackP95Ms: percentile(actions.map(a => a.feedbackMs), 0.95), dataP95Ms: percentile(actions.map(a => a.dataMs), 0.95),
    appendTaskP95Ms: percentile(actions.map(a => a.longestTaskMs), 0.95), maximumResponseBytes: Math.max(...actions.map(a => a.responseBytes ?? 0)),
    serverP95Ms: actions.every(a => a.serverMs !== null) ? percentile(actions.map(a => a.serverMs), 0.95) : null,
    pageP95Ms: actions.every(a => a.pageMs !== null) ? percentile(actions.map(a => a.pageMs), 0.95) : null,
    dataP50Ms: percentile(actions.map(a => a.dataMs), 0.5), serverP50Ms: actions.every(a => a.serverMs !== null) ? percentile(actions.map(a => a.serverMs), 0.5) : null,
    maximumMountedRows, baselineHeapBytes: baselineHeap, peakRowsHeapBytes, peakRowSamples, heapCheckpoints, peakHeapBytes, retainedGrowthBytes,
    directoryReads: reads.filter(read => read.revisionId === fixture.revisionId).length, actions, layout, failures,
  };
  // A failure carries its measurements, so the report keeps the evidence that failed.
  const { actions: _samples, ...headline } = summary;
  assert.deepEqual(failures, [], `Source-tree D0 budget failures:\n${failures.join('\n')}\n${JSON.stringify(headline).slice(0, 4000)}`);
  return summary;
}

/**
 * Deep nesting at 320 CSS px and 400% zoom (#188 A-J1, G-J7): the deepest toggle, link and focus ring stay inside the
 * viewport and every clipping ancestor, nothing scrolls sideways, and directory and file links align. The chain is a
 * separate synthetic revision whose directory reads alone are fulfilled from contract-shaped pages.
 */
async function qualifyLayout({ fixture, tab, cdp, evaluate, ready, browserOrigin }) {
  const layoutRevision = 'revision_source_tree_layout';
  const chain = layoutChainPages({ jobId: fixture.jobId, runId: fixture.runId, revisionId: layoutRevision });
  const prefix = `${new URL(browserOrigin).origin}/nested/api/v1/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${layoutRevision}/source-directories/`;
  const fulfilled = [];
  cdp.on('Fetch.requestPaused', (event) => {
    const url = new URL(event.request.url);
    const document = chain.pages.get(url.pathname.split('/').at(-1));
    fulfilled.push({ path: url.pathname, status: document ? 200 : 404 });
    const body = Buffer.from(JSON.stringify(document ?? { apiVersion: 1, kind: 'error', requestId: 'request_layout_missing',
      error: { code: 'SOURCE_DIRECTORY_NOT_FOUND', message: 'Layout fixture.', retryable: false, details: [], retryAfterMs: null } }));
    void cdp.call('Fetch.fulfillRequest', { requestId: event.requestId, responseCode: document ? 200 : 404, body: body.toString('base64'),
      responseHeaders: [{ name: 'Content-Type', value: 'application/json; charset=utf-8' },
        { name: 'X-Request-ID', value: document?.requestId ?? 'request_layout_missing' }, { name: 'Cache-Control', value: 'no-store' }] }, tab.sessionId).catch(() => undefined);
  }, tab.sessionId);
  await cdp.call('Fetch.enable', { patterns: [{ urlPattern: `${prefix}*`, requestStage: 'Request' }] }, tab.sessionId);
  const viewports = [
    { name: 'desktop 1280', width: 1280, height: 800, deviceScaleFactor: 1, mobile: false },
    { name: 'reflow 320', width: 320, height: 640, deviceScaleFactor: 1, mobile: true },
    { name: 'zoom 400% of 1280x800', width: 320, height: 200, deviceScaleFactor: 4, mobile: false },
  ];
  const results = [];
  try {
    for (const viewport of viewports) {
      await cdp.call('Emulation.setDeviceMetricsOverride', viewport, tab.sessionId);
      await cdp.call('Page.navigate', { url: `${browserOrigin}/nested/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${layoutRevision}/sources/root` }, tab.sessionId);
      await ready(tab, `${toggleSelector(chain.label(1))} !== undefined`, `layout root at ${viewport.name}`);
      for (let depth = 1; depth <= chain.levels; depth++) {
        await evaluate(tab, `${toggleSelector(chain.label(depth))}.click()`);
        await ready(tab, depth < chain.levels ? `${toggleSelector(chain.label(depth + 1))} !== undefined`
          : `document.querySelectorAll('ul[aria-label="Recorded source inputs"] li').length === ${2 + 2 * chain.levels - 1}`, `layout level ${depth} at ${viewport.name}`);
      }
      // Keyboard focus reaches the deepest toggle from the link before it, so :focus-visible applies as it would for a user.
      assert.ok(await evaluate(tab, `(() => { const toggles = [...document.querySelectorAll('button.source-tree-toggle')];
        const previous = toggles.at(-2).closest('.source-tree-row').querySelector('a');
        previous.focus(); return document.activeElement === previous; })()`), `${viewport.name}: focus before the deepest toggle`);
      await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 }, tab.sessionId);
      await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 }, tab.sessionId);
      const measured = await evaluate(tab, `(() => {
        const width = document.documentElement.clientWidth;
        const deepestToggle = [...document.querySelectorAll('button.source-tree-toggle')].at(-1);
        const deepestLink = deepestToggle.closest('.source-tree-row').querySelector('a');
        const deepestFile = document.getElementById(deepestToggle.getAttribute('aria-controls')).querySelector('ul a');
        const focused = document.activeElement;
        const style = getComputedStyle(focused);
        const ring = parseFloat(style.outlineWidth) + Math.max(0, parseFloat(style.outlineOffset));
        const box = (element, inflate = 0) => { const r = element.getBoundingClientRect(); return { left: r.left - inflate, right: r.right + inflate, top: r.top - inflate, bottom: r.bottom + inflate, width: r.width }; };
        const inside = (inner, outer) => inner.left >= outer.left - 0.5 && inner.right <= outer.right + 0.5;
        const clippers = element => { const found = []; for (let node = element.parentElement; node && node !== document.documentElement; node = node.parentElement) {
          const s = getComputedStyle(node); if (s.overflowX !== 'visible' || s.overflow !== 'visible') found.push(node); } return found; };
        const viewport = { left: 0, right: width, top: -Infinity, bottom: Infinity };
        const visible = (element, inflate) => { const b = box(element, inflate);
          return inside(b, viewport) && clippers(element).every(node => inside(b, box(node))); };
        const rows = [...document.querySelectorAll('ul[aria-label="Recorded source inputs"] > li > .source-tree-row > a')];
        const directoryLeft = rows.find(a => a.closest('li').querySelector(':scope > .source-tree-row > button'))?.getBoundingClientRect().left;
        const fileLeft = rows.find(a => !a.closest('li').querySelector(':scope > .source-tree-row > button'))?.getBoundingClientRect().left;
        const cappedBranches = [...document.querySelectorAll('.source-tree-branch-capped')];
        const capped = cappedBranches.length;
        // Capped levels add no indentation, so each one's closing rule must show where it ends.
        const cappedEndsMarked = cappedBranches.every(node => { const s = getComputedStyle(node);
          return s.borderBottomStyle !== 'none' && parseFloat(s.borderBottomWidth) >= 1 && node.getBoundingClientRect().width > 0; });
        return { width, scrollWidth: document.documentElement.scrollWidth,
          focusIsDeepestToggle: focused === deepestToggle, focusVisible: focused.matches(':focus-visible'), outlineWidth: parseFloat(style.outlineWidth),
          deepestToggleVisible: visible(deepestToggle, 0), deepestLinkVisible: visible(deepestLink, 0) && visible(deepestFile, 0), focusRingVisible: visible(focused, ring),
          deepestLinkWidth: Math.round(Math.min(box(deepestLink).width, box(deepestFile).width)), linkAlignmentPx: Math.abs((directoryLeft ?? 0) - (fileLeft ?? 0)), cappedBranches: capped, cappedEndsMarked,
          deepestDepthLabel: document.querySelector('[data-depth="${chain.levels}"] > .source-tree-depth')?.textContent ?? null };
      })()`);
      results.push({ viewport: viewport.name, ...measured });
      assert.ok(measured.scrollWidth <= measured.width, `${viewport.name}: the expanded tree scrolls sideways (${measured.scrollWidth} > ${measured.width})`);
      assert.ok(measured.focusIsDeepestToggle && measured.focusVisible && measured.outlineWidth >= 2, `${viewport.name}: keyboard focus ring missing on the deepest toggle`);
      assert.ok(measured.deepestToggleVisible && measured.deepestLinkVisible && measured.focusRingVisible, `${viewport.name}: deepest control or focus ring clipped: ${JSON.stringify(measured)}`);
      assert.ok(measured.deepestLinkWidth >= 48, `${viewport.name}: the deepest name has only ${measured.deepestLinkWidth}px`);
      assert.ok(measured.linkAlignmentPx <= 0.5, `${viewport.name}: directory and file links are misaligned by ${measured.linkAlignmentPx}px`);
      assert.ok(measured.cappedBranches > 0 && measured.deepestDepthLabel?.startsWith(`Level ${chain.levels}:`), `${viewport.name}: deep levels must state their depth`);
      assert.ok(measured.cappedEndsMarked, `${viewport.name}: a capped branch has no visible closing rule`);
    }
    // The stroked chevron keeps a visible system-colour mark when forced colours replace author colours.
    await cdp.call('Emulation.setEmulatedMedia', { features: [{ name: 'forced-colors', value: 'active' }] }, tab.sessionId);
    const forced = await evaluate(tab, `(() => { const path = document.querySelector('button.source-tree-toggle svg path');
      const s = getComputedStyle(path); const r = path.getBoundingClientRect(); return { stroke: s.stroke, width: r.width, height: r.height }; })()`);
    assert.ok(forced.width > 0 && forced.height > 0 && forced.stroke !== 'none', `forced colours hide the chevron: ${JSON.stringify(forced)}`);
    results.push({ viewport: 'forced colors', chevron: forced });
  } finally {
    await cdp.call('Emulation.setEmulatedMedia', { features: [] }, tab.sessionId).catch(() => undefined);
    await cdp.call('Emulation.clearDeviceMetricsOverride', {}, tab.sessionId).catch(() => undefined);
    await cdp.call('Fetch.disable', {}, tab.sessionId).catch(() => undefined);
  }
  assert.ok(fulfilled.length > 0 && fulfilled.every((entry) => entry.status === 200), `layout chain reads: ${JSON.stringify(fulfilled)}`);
  return { levels: chain.levels, fulfilledReads: fulfilled.length, viewports: results };
}
