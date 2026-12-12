import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { nativeDownloadByClick } from './packaged-browser-native-download.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function seedAcceptedSources(directory, jobId, input) {
  const runId = 'run_fixture_0';
  const revisionId = 'revision_fixture_0';
  const path = 'Makefile';
  const source = '# Authored browser fixture for accepted source browsing.\n';
  const sourceInput = { path, bytes: Buffer.byteLength(source), sha256: sha256(source) };
  const sourceSha256 = sha256(`${path.length}:${path}:${sourceInput.bytes}:${sourceInput.sha256}\n`);
  // Match the bundled GeneratedCMakeReconstructionProfile and its canonical build-input descriptor.
  const manifest = { schemaVersion: 3, profileId: 'generated-c-make-v1',
    profileSha256: 'a448a139a09f28ad9f2e08bfcebcb9d85765a0a557ebb11db6d7634bc145f28f',
    inputSha256: sha256(input), files: [{ path, sha256: sourceInput.sha256, generator: 'packaged-browser-fixture',
      promptSha256: null, acceptedImplementation: null, contentKind: 'utf8-text',
      roles: ['archive-payload', 'build-definition', 'build-input', 'editable', 'viewable'], entityIds: [] }],
    unresolvedEntityIds: [], unresolvedImplementationIds: [] };
  const descriptor = JSON.stringify({ schemaVersion: 3, sourceRevisionSha256: sourceSha256, sourceInputs: [sourceInput] });
  const sourceTree = join(directory, 'reports', 'runs', runId, 'source-tree');
  const acceptedSources = {
    [join(sourceTree, path)]: source,
    [join(sourceTree, 'source_tree_manifest.json')]: JSON.stringify(manifest),
    [join(sourceTree, 'reports', 'build_contract.json')]: descriptor,
  };
  for (const [fixturePath, bytes] of Object.entries(acceptedSources)) {
    await fs.mkdir(dirname(fixturePath), { recursive: true, mode: 0o700 });
    await fs.writeFile(fixturePath, bytes, { flag: 'wx', mode: 0o600 });
  }
  const acceptedRevision = { jobId, runId, revisionId, sourceSha256, graphNodeId: 'node_fixture_0',
    artifactId: 'artifact_fixture_0', artifactSha256: sha256(descriptor) };
  return { acceptedRevision, acceptedSources };
}

function historyUsage(index, time) {
  const usage = { inputTokens: '18446744073709551615', outputTokens: null, cachedInputTokens: null, toolCalls: '0', wallClockMs: '1000' };
  if (index === 1) return null;
  if (index === 6) return { ...usage, localMeasurement: { source: 'workflow-execution-meter',
    sampledAt: '+10000-01-01T00:00:00Z', fields: ['toolCalls'] } };
  if (index !== 2 && index !== 3) return usage; // Legacy receipt without a local sample.
  const sampledAt = time.slice(0, 19) + '.999999999Z';
  const localMeasurement = { source: 'workflow-execution-meter', sampledAt, fields: ['wallClockMs'] };
  if (index === 2) return { ...usage, inputTokens: null, cachedInputTokens: '0', toolCalls: null, wallClockMs: '0', localMeasurement };
  return { ...usage, outputTokens: '9223372036854775808', localMeasurement: { ...localMeasurement, fields: ['wallClockMs', 'toolCalls'] } };
}

/** Test-only persisted data, written before server ownership; never invokes a workflow. */
export async function seedHistory(root, { includeAccepted = false } = {}) {
  await fs.mkdir(root, { mode: 0o700 }); // Refuse any existing root, including links.
  const jobId = 'd'.repeat(32);
  const directory = join(root, jobId);
  await fs.mkdir(directory, { mode: 0o700 });
  const input = Buffer.alloc(64);
  input.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  input.writeUInt16LE(2, 16); input.writeUInt16LE(62, 18); input.writeUInt32LE(1, 20); input.writeUInt16LE(64, 52);
  // This journey tests replay/pinning, so keep its history inside the real retention window.
  const at = new Date(Date.now() - 300_000).toISOString();
  const job = { id: jobId, filename: 'synthetic-history.elf', status: 'uploaded', created_at: at, updated_at: at,
    size_bytes: 64, binary_path: join(directory, 'input.elf'), metadata: { format: 'ELF64', endianness: 'little',
      elf_version: 1, os_abi: 'System V', object_type: 'executable', machine: 'x86-64', entry_point: 0,
      elf_header_size: 64, program_header_count: 0, section_header_count: 0, section_name_table_index: 0 } };
  const jobBytes = JSON.stringify(job);
  const { acceptedRevision, acceptedSources } = includeAccepted
    ? await seedAcceptedSources(directory, jobId, input)
    : { acceptedRevision: null, acceptedSources: {} };
  const attempts = Array.from({ length: 55 }, (_, index) => {
    const state = ['completed', 'failed', 'interrupted'][index % 3];
    const time = new Date(Date.parse(at) + index * 2000).toISOString();
    const runId = `run_fixture_${index}`;
    const acceptance = acceptedRevision?.runId === runId ? acceptedRevision : null;
    return { runId, jobId, workflow: 'reconstruct', state,
      version: `version_${createHash('sha256').update(`fixture-attempt-${index}`).digest('hex').slice(0, 32)}`,
      createdAt: time, startedAt: time, endedAt: new Date(Date.parse(time) + 1000).toISOString(),
      previousRunId: index ? `run_fixture_${index - 1}` : null, inputRevisionId: null, harnessCapabilityId: index === 5 ? 'evidence-only' : index === 4 ? 'agent-acp' : null,
      limits: { wallClockMs: '60000', idleMs: '15000', maxOutputBytes: '1048576', maxToolCalls: '16' },
      terminalReason: { completed: 'COMPLETED', failed: 'FAILED', interrupted: 'PROCESS_INTERRUPTED' }[state],
      usage: historyUsage(index, time),
      candidate: state === 'completed' ? { revisionId: `revision_fixture_${index}`, sourceSha256: acceptance?.sourceSha256 ?? 'e'.repeat(64) } : null,
      acceptedRevision: acceptance };
  });
  // Durable snapshot versions are validated as version_<32 lowercase hex> (#472).
  const state = { schemaVersion: 1, jobId,
    version: `version_${createHash('sha256').update('fixture-history').digest('hex').slice(0, 32)}`,
    legacy: { originalJobSha256: createHash('sha256').update(jobBytes).digest('hex'), status: 'uploaded', recoveredInterrupted: false },
    attempts, acceptedRevision };
  const retained = { 'input.elf': input, 'job.json': jobBytes, 'workflow-state.json': JSON.stringify(state) };
  for (const [name, bytes] of Object.entries(retained)) await fs.writeFile(join(directory, name), bytes, { flag: 'wx', mode: 0o600 });
  const reportDirectory = join(directory, 'reports', 'runs', 'run_fixture_3');
  await fs.mkdir(reportDirectory, { recursive: true, mode: 0o700 });
  const exploration = JSON.stringify({ candidateCount: 1, coverageIncreased: true, baselineOutputSignatures: 0,
    expandedOutputSignatures: 1, newOutputSignatures: ['synthetic'], angr: null,
    confidence: { score: 0.5, inputCount: 1, sourceCount: 1, outputSignatureCount: 1,
      newOutputSignatureCount: 1, sandboxed: true, networkIsolated: false }, candidates: [{}], observations: [] });
  const reportPath = join(reportDirectory, 'exploration.json');
  await fs.writeFile(reportPath, exploration, { flag: 'wx', mode: 0o600 });
  const progressPath = join(reportDirectory, 'agent-progress.json');
  const progress = JSON.stringify({ schemaVersion: 1, displayOnly: true, nextSequence: 205, queueDropped: 0, historyDropped: 0, truncated: false,
    events: Array.from({ length: 205 }, (_, sequence) => ({ sequence, runId: 'writer_fixture_progress', workflow: 'reconstruct', time: at,
      taskId: sequence % 2 ? 'task_odd' : 'task_even', sessionIdSha256: 'a'.repeat(64), kind: sequence === 1 ? 'plan' : sequence === 2 ? 'file_change' : sequence === 202 ? 'context_usage' : sequence === 203 ? 'agent_finished' : 'workflow_phase',
      ...(sequence === 202 ? { contextUsedTokens: '9007199254740993', contextWindowTokens: '18446744073709551615' } : {}),
      ...(sequence === 203 ? { stopReason: 'limit_exhausted', wallClock: 'PT1H2M3.000000001S' } : {}),
      ...(sequence === 1 ? { entryCount: 1, entriesTruncated: false, entries: [{ idSha256: 'b'.repeat(64), status: 'pending', text: 'Synthetic private plan' }] } : {}),
      ...(sequence === 2 ? { path: '/Synthetic-private-root/input', change: 'modified', afterSha256: 'c'.repeat(64) } : {}),
      ...(sequence !== 1 && sequence !== 2 ? { phase: 'planning', path: '/Synthetic-private-root/input', text: `Synthetic private content ${sequence}` } : {}),
      inputTokens: '18446744073709551615' })) });
  await fs.writeFile(progressPath, progress, { flag: 'wx', mode: 0o600 });
  return { jobId, directory, retained, count: attempts.length, reportPath, exploration, progressPath, progress, acceptedRevision, acceptedSources };
}

/** Read the installed, authenticated run endpoint and its rendered overview for the same persisted attempt. */
async function checkTerminalUsage({ fixture, tab, cdp, evaluate, ready, browserOrigin, path }) {
  const fields = { 'Input tokens': 'inputTokens', 'Output tokens': 'outputTokens', 'Cached input tokens': 'cachedInputTokens',
    'Tool calls': 'toolCalls', 'Wall-clock usage': 'wallClockMs' };
  const attempts = JSON.parse(fixture.retained['workflow-state.json']).attempts.slice(1, 7);
  for (const attempt of attempts) {
    const route = path + '/' + attempt.runId;
    await cdp.call('Page.navigate', { url: browserOrigin + route }, tab.sessionId);
    await ready(tab, `[...document.querySelectorAll('dl.job-facts code')].some(el => el.textContent === '${attempt.runId}')
      && [...document.querySelectorAll('h2')].some(el => el.textContent === 'Reported usage')`, 'terminal usage for ' + attempt.runId);
    const endpoint = '/nested/api/v1/jobs/' + fixture.jobId + '/runs/' + attempt.runId;
    const observed = await evaluate(tab, `(async () => {
      const response = await fetch('${endpoint}');
      const run = (await response.json()).data;
      const heading = [...document.querySelectorAll('h2')].find(el => el.textContent === 'Reported usage');
      const limitHeading = [...document.querySelectorAll('h2')].find(el => el.textContent === 'Recorded limits');
      const limitSource = limitHeading.nextElementSibling;
      const limits = Object.fromEntries([...limitSource.nextElementSibling.querySelectorAll('dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
      const receipt = heading.nextElementSibling;
      const details = receipt.nextElementSibling;
      const rows = Object.fromEntries([...details.querySelectorAll('dt')].map(dt => {
        const cell = dt.nextElementSibling;
        return [dt.textContent, { value: cell.querySelector('span').textContent, source: cell.querySelector('small')?.textContent ?? null,
          sampledAt: cell.querySelector('time')?.dateTime ?? null }];
      }));
      return { status: response.status, jobId: run.jobId, runId: run.runId, usage: run.usage, endedAt: run.endedAt,
        limits, apiLimits: run.limits, limitsAt: limitSource.querySelector('time').dateTime, createdAt: run.createdAt,
        recordedAt: receipt.querySelector('time').dateTime, details: details.textContent, rows };
    })()`);
    assert.equal(observed.status, 200);
    assert.equal(observed.runId, attempt.runId);
    assert.equal(observed.jobId, fixture.jobId);
    const usage = structuredClone(attempt.usage);
    if (['run_fixture_4', 'run_fixture_5'].includes(attempt.runId)) usage.toolCalls = null;
    if (attempt.runId === 'run_fixture_6') delete usage.localMeasurement;
    assert.deepEqual(observed.usage, usage);
    assert.equal(Date.parse(observed.endedAt), Date.parse(attempt.endedAt));
    assert.equal(observed.recordedAt, observed.endedAt);
    assert.deepEqual(observed.apiLimits, attempt.limits);
    assert.equal(observed.limitsAt, observed.createdAt);
    assert.equal(Date.parse(observed.limitsAt), Date.parse(attempt.createdAt));
    assert.deepEqual(observed.limits, {
      'Wall-clock limit': attempt.limits.wallClockMs + ' milliseconds', 'Idle limit': attempt.limits.idleMs + ' milliseconds',
      'Output limit': attempt.limits.maxOutputBytes + ' bytes', 'Tool-call limit': attempt.limits.maxToolCalls + ' calls',
    });
    if (!usage) {
      assert.equal(observed.details, 'Usage was not reported for this attempt.');
      assert.deepEqual(observed.rows, {});
      continue;
    }
    assert.deepEqual(Object.keys(observed.rows), Object.keys(fields));
    for (const [label, field] of Object.entries(fields)) {
      const { value, sampledAt, source } = observed.rows[label];
      const count = usage[field];
      assert.equal(value, count === null ? 'Not reported' : field === 'wallClockMs' ? count + ' milliseconds' : count);
      if (usage.localMeasurement?.fields.includes(field)) {
        assert.equal(sampledAt, usage.localMeasurement.sampledAt);
        const label = field === 'toolCalls'
          ? 'Count from available tool events and tool-count receipts. Invocations without either are excluded. Sampled by the workflow execution meter at '
          : 'Measured locally by the workflow execution meter, sampled at ';
        assert.equal(source, label + sampledAt.replace('T', ' ').replace('Z', ' UTC') + '.');
      } else {
        assert.equal(sampledAt, null);
        if (field === 'wallClockMs' || field === 'toolCalls') {
          assert.equal(source, count === null ? 'Local measurement time unavailable for this counter.' : 'Measurement source and time unavailable.');
        } else {
          const tokenSource = usage.localMeasurement
            ? 'Sum of receipts reporting this token field. Invocations without a value are excluded. Provider measurement time not reported.'
            : 'Receipt value. Provider measurement time not reported.';
          assert.equal(source, count === null ? null : tokenSource);
        }
      }
    }
  }
}

export async function qualifyHistory({ fixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin }) {
  const tab = await makeTarget();
  const path = `/nested/jobs/${fixture.jobId}/runs`;
  await checkTerminalUsage({ fixture, tab, cdp, evaluate, ready, browserOrigin, path });
  const { runId, revisionId, sourceSha256 } = fixture.acceptedRevision;
  const evidencePath = `${path}/${runId}/evidence`;
  const sourcesPath = `${path}/${runId}/revisions/${revisionId}/sources/root`;
  const sourcesEndpoint = `/nested/api/v1/jobs/${fixture.jobId}/runs/${runId}/revisions/${revisionId}/source-directories/root`;
  const acceptedWork = `document.querySelector('section[aria-labelledby="accepted-work-title"]')`;
  const acceptedEvidence = `[...(${acceptedWork}?.querySelectorAll('a') ?? [])].find(a => a.textContent === 'Accepted attempt evidence and report snapshots')`;
  const revisionSourceLink = `[...document.querySelectorAll('a')].find(a => a.textContent === 'Browse recorded source inputs')`;
  const facts = selector => `Object.fromEntries([...document.querySelectorAll(${JSON.stringify(selector)})].map(dt =>
    [dt.textContent.trim(), dt.nextElementSibling.textContent.trim()]))`;
  await cdp.call('Page.navigate', { url: browserOrigin + `/nested/jobs/${fixture.jobId}` }, tab.sessionId);
  await ready(tab, `!!(${acceptedEvidence})`, 'accepted evidence link from the job');
  assert.equal(await evaluate(tab, `(${acceptedEvidence}).getAttribute('href')`), evidencePath);
  assert.equal(await evaluate(tab, `[...${acceptedWork}.querySelectorAll('a')].find(a => a.textContent === 'Latest attempt evidence and reports').getAttribute('href')`),
    `${path}/run_fixture_54/evidence`);
  await evaluate(tab, `(${acceptedEvidence}).click()`);
  await ready(tab, `location.pathname === '${evidencePath}' && document.querySelector('h1')?.textContent === 'Attempt evidence' && !!(${revisionSourceLink})`,
    'accepted attempt evidence with its source link');
  const evidenceFacts = await evaluate(tab, facts('dl.job-facts dt'));
  assert.equal(evidenceFacts['Attempt identity'], runId);
  // The attempt's own acceptance stays a named fact: readable copy beside its exact recorded protocol value (#502).
  assert.equal(evidenceFacts['Recorded acceptance'], 'Accepted (accepted)');
  assert.equal(await evaluate(tab, `[...document.querySelectorAll('dl.job-facts dt')].find(dt => dt.textContent.trim() === 'Recorded acceptance')
    ?.nextElementSibling.querySelector('code')?.textContent ?? null`), 'accepted');
  assert.equal(evidenceFacts['Result revision'], revisionId);
  const beforeSources = tab.requests.length;
  await evaluate(tab, `(${revisionSourceLink}).click()`);
  await ready(tab, `location.pathname === '${sourcesPath}' && document.querySelector('h1')?.textContent === 'Recorded source inputs'
    && document.querySelector('ul[aria-label="Recorded source inputs"] a')?.textContent === 'Makefile'`, 'populated accepted source directory');
  const sourceFacts = await evaluate(tab, facts('dl[aria-label="Source selection"] dt'));
  assert.deepEqual(sourceFacts, { Job: fixture.jobId, Attempt: runId, Revision: revisionId, 'Source commitment': sourceSha256 });
  const sourceReads = tab.requests.slice(beforeSources).filter(request => new URL(request.url).pathname.includes('/source-directories/'));
  assert.ok(sourceReads.length > 0, 'Clicking the evidence source link must read the bound directory');
  assert.ok(sourceReads.every(request => request.method === 'GET' && new URL(request.url).pathname === sourcesEndpoint),
    'Source reads must stay bound to the accepted job, attempt and revision');
  const sourceRequestIds = new Set(sourceReads.map(request => request.requestId));
  assert.ok(tab.responses.some(response => sourceRequestIds.has(response.requestId) && response.status === 200));
  // The first link of each row names the attempt; the row's view and source links follow it.
  const rows = `Array.from(document.querySelectorAll('ul[aria-label="Recorded attempts"] > li > a:first-child')).map(a => a.textContent)`;
  await cdp.call('Page.navigate', { url: browserOrigin + path }, tab.sessionId);
  await ready(tab, `(${rows}).length === 50`, 'first populated attempt page');
  assert.deepEqual(await evaluate(tab, rows), Array.from({ length: 50 }, (_, i) => `reconstruct: run_fixture_${54 - i}`));
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Next attempts').click()`);
  await ready(tab, `(${rows}).length === 5`, 'second populated attempt page');
  assert.deepEqual(await evaluate(tab, rows), Array.from({ length: 5 }, (_, i) => `reconstruct: run_fixture_${4 - i}`));
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `(${rows}).length === 5`, 'saved history cursor after reload');
  await evaluate(tab, `document.querySelector('a[href="${path}/run_fixture_3"]').click()`);
  await ready(tab, `document.querySelector('h1')?.textContent === 'Workflow attempt' && document.body.innerText.includes('18446744073709551615')`, 'earlier populated attempt');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('not-evaluated') && document.body.innerText.includes('revision_fixture_3') && document.body.innerText.includes('Not reported')`));
  assert.equal(await evaluate(tab, 'location.pathname'), `${path}/run_fixture_3`);
  // Browser history restores the saved history page and the earlier attempt's named evidence view.
  const secondPage = Array.from({ length: 5 }, (_, i) => `reconstruct: run_fixture_${4 - i}`);
  await evaluate(tab, 'history.back()');
  await ready(tab, `location.pathname === '${path}' && location.search.startsWith('?cursor=') && (${rows}).length === 5`, 'Back restores the saved attempt-history page');
  assert.deepEqual(await evaluate(tab, rows), secondPage);
  assert.equal(await evaluate(tab, `document.querySelector('a[aria-label="Result revision sources of revision revision_fixture_3 from attempt run_fixture_3"]')?.getAttribute('href')`),
    `${path}/run_fixture_3/revisions/revision_fixture_3/sources/root`);
  const earlierCatalog = `${path}/run_fixture_3/evidence?artifacts=run`;
  const artifactLink = `document.querySelector('ul[aria-label="Recorded attempts"] a[aria-label="Artifacts for attempt run_fixture_3"]')`;
  assert.equal(await evaluate(tab, `(${artifactLink}).getAttribute('href')`), earlierCatalog);
  const catalogEndpoint = `/nested/api/v1/jobs/${fixture.jobId}/artifacts`;
  let catalogReads = 0, matchingCatalogReads = 0;
  // The shared request report omits query strings. Check this page's filter on the live event.
  const stopCatalogCapture = cdp.on('Network.requestWillBeSent', ({ request }) => {
    const url = new URL(request.url);
    if (!url.pathname.endsWith('/artifacts')) return;
    catalogReads++;
    if (request.method === 'GET' && url.origin === browserOrigin && url.pathname === catalogEndpoint &&
        url.searchParams.size === 3 && url.searchParams.get('include') === 'validation-receipt' &&
        url.searchParams.get('runId') === 'run_fixture_3' && url.searchParams.get('limit') === '50') matchingCatalogReads++;
  }, tab.sessionId);
  try {
    await evaluate(tab, `(${artifactLink}).click()`);
    await ready(tab, `location.pathname + location.search === '${earlierCatalog}' &&
      [...document.querySelectorAll('ul[aria-label="Retained artifacts"] h3')].some(h => h.textContent === 'Exploration report')`, 'earlier attempt catalog from its history row');
  } finally { stopCatalogCapture(); }
  assert.equal(catalogReads, 1, 'History should open one catalog page');
  assert.equal(matchingCatalogReads, 1, 'The catalog read should name the selected attempt and page size');
  const standing = `document.querySelector('section[aria-labelledby="attempt-standing-title"]')`;
  const compare = `(${standing}).querySelector('button')`;
  assert.equal(await evaluate(tab, `(${compare}).textContent`), 'Compare with the job record');
  await evaluate(tab, `(${compare}).click()`);
  await ready(tab, `!!(${standing}).querySelector('dl[aria-label="Attempt standing in the job"]')`, 'earlier attempt compared with the job record');
  const comparison = await evaluate(tab, facts('dl[aria-label="Attempt standing in the job"] dt'));
  assert.ok(comparison.Position.includes('Earlier attempt. The latest recorded attempt is run_fixture_54.'));
  assert.ok(comparison['Accepted reconstruction'].includes(`The job’s accepted revision is ${revisionId}, recorded by another attempt.`));
  await evaluate(tab, `(${standing}).querySelector('a[href="/nested/jobs/${fixture.jobId}"]').click()`);
  await ready(tab, `!!(${acceptedEvidence})`, 'accepted job link after comparing the earlier attempt');
  assert.equal(await evaluate(tab, `(${acceptedEvidence}).getAttribute('href')`), evidencePath);
  await evaluate(tab, 'history.back()');
  await ready(tab, `location.pathname + location.search === '${earlierCatalog}' && !!document.getElementById('artifact-catalog-title')`, 'Back to earlier attempt artifacts');
  await evaluate(tab, 'history.back()');
  await ready(tab, `location.pathname === '${path}' && (${rows}).length === 5`, 'Back to the saved history page after comparing');
  assert.deepEqual(await evaluate(tab, rows), secondPage);
  await evaluate(tab, `document.querySelector('a[href="${path}/run_fixture_3/evidence"]').click()`);
  await ready(tab, `location.pathname === '${path}/run_fixture_3/evidence' && document.querySelector('h1')?.textContent === 'Attempt evidence' && document.body.innerText.includes('revision_fixture_3')`, 'earlier attempt evidence view from history');
  await evaluate(tab, 'history.back()');
  await ready(tab, `location.pathname === '${path}' && (${rows}).length === 5`, 'Back from evidence restores the saved attempt-history page');
  assert.deepEqual(await evaluate(tab, rows), secondPage);
  await evaluate(tab, 'history.forward()');
  await ready(tab, `location.pathname === '${path}/run_fixture_3/evidence' && document.querySelector('h1')?.textContent === 'Attempt evidence'`, 'Forward restores the earlier attempt evidence view');
  await evaluate(tab, `document.querySelector('nav[aria-label="Attempt views"] a[href="${path}/run_fixture_3"]').click()`);
  await ready(tab, `location.pathname === '${path}/run_fixture_3' && document.querySelector('h1')?.textContent === 'Workflow attempt' && document.body.innerText.includes('revision_fixture_3')`, 'earlier attempt overview view');
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('revision_fixture_3')`, 'pinned earlier attempt reload');
  const progressEndpoint = `/nested/api/v1/jobs/${fixture.jobId}/runs/run_fixture_3`;
  let activityStreams = 0;
  let lastStreamAfter, lastStreamQuery;
  let activityPolls = 0;
  let lastPollAfter;
  cdp.on('Network.requestWillBeSent', event => {
    const requestUrl = new URL(event.request.url);
    if (event.type !== 'Fetch' || requestUrl.pathname !== progressEndpoint + '/events') return;
    const accept = event.request.headers.Accept ?? event.request.headers.accept ?? '';
    if (accept === 'text/event-stream') {
      activityStreams++;
      lastStreamQuery = ['after', 'cursor'].filter(key => requestUrl.searchParams.has(key));
      lastStreamAfter = Object.entries(event.request.headers).find(([name]) => name.toLowerCase() === 'last-event-id')?.[1];
    }
    if (requestUrl.searchParams.get('transport') === 'poll') {
      activityPolls++;
      lastPollAfter = requestUrl.searchParams.get('after');
    }
  }, tab.sessionId);
  const polling = await evaluate(tab, `(async () => {
    const read = async path => { const response = await fetch(path); if (!response.ok) throw new Error('Progress request failed'); return (await response.json()).data; };
    const snapshot = await read('${progressEndpoint}/snapshot');
    const first = await read('${progressEndpoint}/events?transport=poll&limit=2&after=' + snapshot.oldestCursor);
    const compatibility = await read('${progressEndpoint}/events?limit=2&cursor=' + snapshot.oldestCursor);
    const second = await read('${progressEndpoint}/events?transport=poll&after=' + first.nextCursor);
    const idle = await read('${progressEndpoint}/events?transport=poll&after=' + snapshot.throughCursor);
    return { snapshot, first, compatibility, second, idle };
  })()`);
  assert.deepEqual(polling.first, polling.compatibility);
  const streamed = await evaluate(tab, `new Promise((resolve, reject) => {
    const source = new EventSource('${progressEndpoint}/events?after=' + ${JSON.stringify(polling.snapshot.oldestCursor)});
    const timer = setTimeout(() => { source.close(); reject(new Error('SSE fixture deadline')); }, 5000);
    source.addEventListener('workflow.observation', event => {
      clearTimeout(timer); source.close(); resolve({ id: event.lastEventId, data: JSON.parse(event.data) });
    });
    source.onerror = () => { clearTimeout(timer); source.close(); reject(new Error('SSE fixture unavailable')); };
  })`);
  assert.deepEqual(streamed.data, polling.first.items[0]);
  assert.equal(streamed.id, polling.first.items[0].cursor);
  assert.equal(polling.snapshot.run.runId, 'run_fixture_3');
  assert.equal(polling.snapshot.progress.authority, 'observations');
  assert.equal(polling.snapshot.progress.retainedEventCount, '205');
  assert.deepEqual(polling.first.items.map(event => event.sequence), ['0', '1']);
  assert.deepEqual(polling.second.items.map(event => event.sequence), Array.from({ length: 50 }, (_, index) => String(index + 2)));
  assert.equal(polling.second.hasMore, true);
  assert.equal(polling.first.items[0].payload.fields.inputTokens, '18446744073709551615');
  assert.equal(polling.first.items[0].runId, 'run_fixture_3');
  assert.equal(polling.first.items[0].payload.writerId, 'writer_fixture_progress');
  // The raw taskId is a private label (#472): every fixture event withholds it besides its own private fields.
  for (const event of [...polling.first.items, ...polling.second.items]) {
    assert.equal(event.payload.fields.taskId, undefined);
    assert.equal(event.payload.fields.text, undefined);
    assert.equal(event.payload.fields.entries, undefined);
    assert.equal(event.payload.fields.path, undefined);
    if (event.sequence === '1') {
      assert.equal(event.payload.observationKind, 'plan');
      assert.equal(event.payload.fields.entriesTruncated, false);
      assert.equal(event.payload.fields.entryCount, '1');
      assert.equal(event.payload.fields.textOmitted, undefined);
      assert.equal(event.payload.omittedFieldCount, '2');
    } else if (event.sequence === '2') {
      assert.equal(event.payload.observationKind, 'file_change');
      assert.equal(event.payload.fields.change, 'modified');
      assert.equal(event.payload.fields.afterSha256, 'c'.repeat(64));
      assert.equal(event.payload.fields.textOmitted, undefined);
      assert.equal(event.payload.omittedFieldCount, '2');
    } else {
      assert.equal(event.payload.fields.textOmitted, true);
      assert.equal(event.payload.omittedFieldCount, '3');
    }
  }
  assert.ok(!JSON.stringify(polling).includes('Synthetic private'));
  assert.ok(!JSON.stringify(polling).includes('Synthetic-private-root'));
  assert.deepEqual(polling.idle.items, []);
  assert.equal(await fs.readFile(fixture.progressPath, 'utf8'), fixture.progress);
  // Exercise the rendered UI, not only direct endpoint reads. All data is an inert fixture.
  const activityRows = `Array.from(document.querySelectorAll('ol[aria-label="Activity observations"] li span')).map(row => row.textContent)`;
  const progressRequests = () => tab.requests.filter(request => request.url.endsWith('/events') || request.url.endsWith('/snapshot')).length;
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Follow activity').focus()`);
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
  await ready(tab, `(${activityRows}).length === 200`, 'bounded activity first page');
  assert.deepEqual(await evaluate(tab, activityRows), Array.from({ length: 200 }, (_, index) => `Sequence ${index}`));
  assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Continue activity on next page');
  assert.equal(await evaluate(tab, `document.body.innerText.includes('Synthetic private content')`), false);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Attempt state at snapshot: completed. Acceptance at snapshot: not-evaluated.')`));
  const atBound = progressRequests();
  assert.ok(atBound >= 6, 'Progress request accounting must include endpoint and UI reads');
  await new Promise(resolve => setTimeout(resolve, 3000));
  assert.equal(progressRequests(), atBound, 'Display bound must stop polling');
  await evaluate(tab, `(() => { const control = document.querySelector('.activity-filters select'); control.focus(); control.value = 'plans'; control.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await ready(tab, `(${activityRows}).length === 1`, 'activity category filter');
  assert.deepEqual(await evaluate(tab, activityRows), ['Sequence 1']);
  assert.equal(await evaluate(tab, `document.activeElement.tagName`), 'SELECT');
  assert.equal(await evaluate(tab, `document.querySelector('ol[aria-label="Activity observations"] a').getAttribute('href')`), `${path}/run_fixture_3`);
  await evaluate(tab, `document.querySelector('ol[aria-label="Activity observations"] summary').click()`);
  // Correlation rows render when their disclosure opens, and each reference states why it is or is not linked.
  await ready(tab, `document.body.innerText.includes('${'a'.repeat(64)}') && document.body.innerText.includes('Each one states whether this view links it')
    && document.body.innerText.includes('No session evidence page is published.')`, 'activity correlation details');
  await evaluate(tab, `(() => { const control = document.querySelector('.activity-filters input'); control.value = 'task_even'; control.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await ready(tab, `(${activityRows}).length === 0 && document.body.innerText.includes('Other retained pages have not been searched.')`, 'activity task filter with no match');
  assert.equal(progressRequests(), atBound, 'Local filters must not restart or advance polling');
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Clear activity filters').click()`);
  await ready(tab, `(${activityRows}).length === 200`, 'cleared activity filters preserve page');
  await cdp.call('Emulation.setDeviceMetricsOverride', { width: 320, height: 900, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
  assert.ok(await evaluate(tab, `document.documentElement.scrollWidth <= document.documentElement.clientWidth`), 'Activity must fit the narrow viewport');
  await cdp.call('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
  await evaluate(tab, `(() => { const control = [...document.querySelectorAll('button')].find(b => b.textContent === 'Continue activity on next page'); control.focus(); control.click(); })()`);
  await ready(tab, `(${activityRows}).length === 5`, 'activity continuation after display bound');
  assert.deepEqual(await evaluate(tab, activityRows), Array.from({ length: 5 }, (_, index) => `Sequence ${index + 200}`));
  assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Pause activity');
  await evaluate(tab, `document.activeElement.click()`);
  await ready(tab, `document.activeElement.textContent === 'Resume activity'`, 'paused activity control');
  const atPause = progressRequests();
  const pausedAgeBefore = await evaluate(tab, `(() => {
    const receipt = [...document.querySelectorAll('p')].find(node => node.textContent.startsWith('Last activity received:'));
    return receipt?.textContent.match(/\\(([^()]+ ago) in this tab\\)/)?.[1] ?? null;
  })()`);
  await new Promise(resolve => setTimeout(resolve, 11000));
  assert.equal(progressRequests(), atPause, 'Pause must release the polling timer');
  const pausedAgeAfter = await evaluate(tab, `(() => {
    const receipt = [...document.querySelectorAll('p')].find(node => node.textContent.startsWith('Last activity received:'));
    return receipt?.textContent.match(/\\(([^()]+ ago) in this tab\\)/)?.[1] ?? null;
  })()`);
  assert.ok(pausedAgeBefore && pausedAgeAfter && pausedAgeBefore !== pausedAgeAfter,
    'Paused activity must show a changed receipt-age bucket across the wait');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('not the age of the source observations')`),
    'Receipt age must remain separate from source age');
  await evaluate(tab, `(() => { const control = document.querySelector('.activity-filters select'); control.value = 'usage'; control.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await ready(tab, `(${activityRows}).length === 2`, 'usage observation filter');
  assert.deepEqual(await evaluate(tab, activityRows), ['Sequence 202', 'Sequence 203']);
  await evaluate(tab, `[...document.querySelectorAll('ol[aria-label="Activity observations"] summary')].filter(summary => /^(Context usage|Agent outcome and usage)/.test(summary.textContent)).forEach(summary => summary.click())`);
  const usageText = await evaluate(tab, `document.querySelector('ol[aria-label="Activity observations"]').innerText`);
  for (const expected of ['9007199254740993', '18446744073709551615', '3723.000000001', 'limit_exhausted', 'Provider measurement time: Not reported', 'Wall-clock duration (seconds)', 'Context window (tokens)', 'Cost estimate unavailable']) assert.ok(usageText.includes(expected), 'Missing usage evidence: ' + expected);
  assert.equal(progressRequests(), atPause, 'Inspecting usage must not move the cursor');
  await evaluate(tab, `(() => { const control = document.querySelector('.activity-filters select'); control.value = 'all'; control.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await ready(tab, `(${activityRows}).length === 5`, 'usage filter reset');
  await evaluate(tab, `(() => { const control = [...document.querySelectorAll('button')].find(button => button.textContent === 'Resume activity'); control.focus(); control.click(); })()`);
  await ready(tab, `document.activeElement.textContent === 'Pause activity'`, 'resumed activity control');
  const resumeDeadline = Date.now() + 10000;
  while (progressRequests() < atPause + 2) {
    assert.ok(Date.now() < resumeDeadline, 'Resumed activity did not perform an idle continuation poll');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.deepEqual(await evaluate(tab, activityRows), Array.from({ length: 5 }, (_, index) => `Sequence ${index + 200}`));
  assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Pause activity');
  const snapshotRequests = () => tab.requests.filter(request => request.url.endsWith('/snapshot')).length;
  const beforeHiddenSnapshots = snapshotRequests();
  const otherTab = await makeTarget();
  await cdp.call('Page.bringToFront', {}, otherTab.sessionId);
  await ready(tab, `document.visibilityState === 'hidden' && document.body.innerText.includes('Background tab: activity reads are suspended.')`, 'background activity suspension');
  const whileHidden = progressRequests();
  await new Promise(resolve => setTimeout(resolve, 3000));
  assert.equal(progressRequests(), whileHidden, 'A hidden activity tab must not poll');
  await cdp.call('Page.bringToFront', {}, tab.sessionId);
  await ready(tab, `document.visibilityState === 'visible' && document.body.innerText.includes('Following retained activity.')`, 'foreground activity resumption');
  const foregroundDeadline = Date.now() + 10000;
  while (progressRequests() < whileHidden + 2) {
    assert.ok(Date.now() < foregroundDeadline, 'Foreground activity did not reconcile snapshot and events');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(snapshotRequests(), beforeHiddenSnapshots + 1, 'Foreground resume must read a fresh snapshot');
  const beforeOfflineSnapshots = snapshotRequests();
  await cdp.call('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('Browser reports offline. Activity reads are suspended.')`, 'offline activity suspension');
  const whileOffline = progressRequests();
  await new Promise(resolve => setTimeout(resolve, 3000));
  assert.equal(progressRequests(), whileOffline, 'Offline activity must not poll');
  const streamsBeforeOnline = activityStreams;
  await cdp.call('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('Following retained activity.')`, 'online activity resumption');
  const onlineDeadline = Date.now() + 10000;
  while (progressRequests() < whileOffline + 2) {
    assert.ok(Date.now() < onlineDeadline, 'Online activity did not reconcile snapshot and events');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.deepEqual(await evaluate(tab, activityRows), Array.from({ length: 5 }, (_, index) => `Sequence ${index + 200}`));
  assert.equal(snapshotRequests(), beforeOfflineSnapshots + 1, 'Online resume must read a fresh snapshot');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Last activity received:')`));
  // Publish a private canary and three consecutive usage samples in one journal replacement.
  const streamDeadline = Date.now() + 10000;
  while (activityStreams <= streamsBeforeOnline) {
    assert.ok(Date.now() < streamDeadline, 'Activity did not open its SSE fetch');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  const pollingBeforeAppend = activityPolls;
  const appended = JSON.parse(fixture.progress);
  appended.events.push({ ...appended.events[0], sequence: 205, text: 'Synthetic private streamed content' });
  const usageBurst = ['9007199254740994', '9007199254740995', '9007199254740996'];
  for (const [index, contextUsedTokens] of usageBurst.entries()) {
    appended.events.push({ ...appended.events[202], sequence: 206 + index, contextUsedTokens });
  }
  appended.nextSequence = appended.events.length;
  const published = JSON.stringify(appended);
  const expectedRows = appended.events.slice(200).map(event => `Sequence ${event.sequence}`);
  const publication = fixture.progressPath + '.browser-publication';
  try {
    await fs.writeFile(publication, published, { flag: 'wx', mode: 0o600 });
    await fs.rename(publication, fixture.progressPath);
    try {
      await ready(tab, `(${activityRows}).includes('Sequence 208')`, 'Activity received the final streamed usage sample');
    } catch (error) {
      const diagnostic = await evaluate(tab, `({
        visibility: document.visibilityState, online: navigator.onLine,
        rows: ${activityRows},
        notices: [...document.querySelectorAll('[role="status"], [role="alert"]')].map(node => node.textContent.slice(0, 500))
      })`);
      throw new Error(`Activity append diagnostic: ${JSON.stringify(diagnostic)}; responses: ${JSON.stringify(tab.responses.slice(-8))}`, { cause: error });
    }
    assert.deepEqual(await evaluate(tab, activityRows), expectedRows);
    assert.equal(activityPolls, pollingBeforeAppend,
      'The appended observation must arrive over the existing stream, without another polling request');
    assert.equal(await evaluate(tab, `document.body.innerText.includes('Synthetic private streamed content')`), false);
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Pause activity').click()`);
    await ready(tab, `document.body.innerText.includes('Activity paused.')`, 'pause appended stream');
    assert.deepEqual(await evaluate(tab, activityRows), expectedRows);
    // Snapshot watermarks and individual event cursors are distinct opaque tokens.
    const burstPage = await evaluate(tab, `(async () => {
      const response = await fetch('${progressEndpoint}/events?limit=4&cursor=' + ${JSON.stringify(polling.snapshot.throughCursor)});
      if (!response.ok) throw new Error('Cannot verify appended usage events');
      return (await response.json()).data;
    })()`);
    assert.deepEqual(burstPage.items.map(event => event.sequence), ['205', '206', '207', '208']);
    const finalCursor = burstPage.items.at(-1).cursor;
    assert.ok(finalCursor);
    const beforeResume = activityStreams;
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Resume activity').click()`);
    const burstDeadline = Date.now() + 10000;
    while (activityStreams === beforeResume) {
      assert.ok(Date.now() < burstDeadline, 'Activity did not resume after the usage burst');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.equal(activityPolls, pollingBeforeAppend + 1);
    assert.equal(lastPollAfter, finalCursor, 'Resume must acknowledge the final usage sample');
    assert.deepEqual(lastStreamQuery, [], 'Last-Event-ID must be the only stream cursor');
    assert.equal(lastStreamAfter, finalCursor, 'The next stream must start after the same sample');
    assert.deepEqual(await evaluate(tab, activityRows), expectedRows);
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Pause activity').click()`);
    await ready(tab, `document.body.innerText.includes('Activity paused.')`, 'pause resumed usage stream');
    await evaluate(tab, `[...document.querySelectorAll('ol[aria-label="Activity observations"] details:not([open]) summary')]
      .filter(summary => summary.textContent.startsWith('Context usage')).forEach(summary => summary.click())`);
    const resumedUsage = await evaluate(tab, `document.querySelector('ol[aria-label="Activity observations"]').innerText`);
    for (const value of usageBurst) assert.ok(resumedUsage.includes(value), 'Missing usage sample after resume');
    assert.equal(await fs.readFile(fixture.progressPath, 'utf8'), published);
  } finally {
    await fs.rm(publication, { force: true });
    await fs.writeFile(publication, fixture.progress, { flag: 'wx', mode: 0o600 });
    await fs.rename(publication, fixture.progressPath);
  }
  assert.equal(await fs.readFile(fixture.progressPath, 'utf8'), fixture.progress);
  // The displayed append cursor no longer exists after restoring the original fixture.
  // Resume must expose a gap and preserve rows until explicit fresh-history recovery.
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Resume activity').click()`);
  await ready(tab, `document.querySelector('[role="alert"]')?.textContent.includes('Retained history has a gap')`, 'expired Activity cursor reports EVENT_GAP');
  assert.deepEqual(await evaluate(tab, activityRows), expectedRows);
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Read fresh activity history').click()`);
  await ready(tab, `(${activityRows}).length === 200 && !document.querySelector('[role="alert"]')`, 'explicit Activity gap recovery');
  // Fully evicted history must still supply an acknowledged snapshot watermark.
  const emptyJournal = { ...JSON.parse(fixture.progress), events: [], historyDropped: 205, truncated: true };
  const emptyPublication = fixture.progressPath + '.browser-empty-publication';
  const streamsBeforeEmpty = activityStreams;
  try {
    await fs.writeFile(emptyPublication, JSON.stringify(emptyJournal), { flag: 'wx', mode: 0o600 });
    await fs.rename(emptyPublication, fixture.progressPath);
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Read fresh activity history').click()`);
    await ready(tab, `(${activityRows}).length === 0 && document.body.innerText.includes('Retained at snapshot: 0.') && document.body.innerText.includes('Last activity received:') && !document.querySelector('[role="alert"]')`, 'empty retained snapshot avoids a reset loop');
    const emptySnapshot = await evaluate(tab, `(async () => (await (await fetch('${progressEndpoint}/snapshot', { credentials: 'same-origin' })).json()).data)()`);
    assert.equal(emptySnapshot.oldestCursor, null);
    assert.equal(emptySnapshot.throughSequence, '204');
    assert.ok(emptySnapshot.throughCursor);
    const emptyStreamDeadline = Date.now() + 10000;
    while (activityStreams <= streamsBeforeEmpty) {
      assert.ok(Date.now() < emptyStreamDeadline, 'Empty cutover did not open SSE');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const pollsBeforeEmptyAppend = activityPolls;
    const resumedJournal = { ...emptyJournal, nextSequence: 206,
      events: [{ ...JSON.parse(fixture.progress).events[0], sequence: 205 }] };
    await fs.writeFile(emptyPublication, JSON.stringify(resumedJournal), { flag: 'wx', mode: 0o600 });
    await fs.rename(emptyPublication, fixture.progressPath);
    await ready(tab, `(${activityRows}).length === 1 && (${activityRows})[0] === 'Sequence 205'`, 'SSE resumes after an empty cutover');
    assert.equal(activityPolls, pollsBeforeEmptyAppend);
    assert.equal(await evaluate(tab, `document.body.innerText.includes('Synthetic private content')`), false);
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Pause activity').click()`);
    await ready(tab, `document.body.innerText.includes('Activity paused.')`, 'pause empty-cutover stream');
  } finally {
    await fs.rm(emptyPublication, { force: true });
    await fs.writeFile(emptyPublication, fixture.progress, { flag: 'wx', mode: 0o600 });
    await fs.rename(emptyPublication, fixture.progressPath);
  }
  assert.equal(await fs.readFile(fixture.progressPath, 'utf8'), fixture.progress);
  const accessibility = await cdp.call('Accessibility.getFullAXTree', {}, tab.sessionId);
  assert.ok(accessibility.nodes.some(node => node.role?.value === 'status' && node.properties?.some(property => property.name === 'live' && property.value.value === 'polite')));
  assert.equal(await evaluate(tab, `document.querySelector('ol[aria-label="Activity observations"]').closest('[aria-live], [role="status"], [role="log"]') === null`), true);
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Read exploration evidence').click()`);
  await ready(tab, `document.body.innerText.includes('Report state: available. Authority: observations.') && document.body.innerText.includes('Uncalibrated exploration breadth heuristic')`, 'bound exploration summary');
  // The producer score is an uncalibrated heuristic (f118b1e34), never a calibrated or equivalence claim.
  assert.ok(await evaluate(tab, `document.body.innerText.includes('This producer heuristic has no calibrated probability or recovery accuracy interpretation.')`));
  const chartEvidence = await evaluate(tab, `(() => {
    const section = document.getElementById('output-signature-breadth-title')?.parentElement;
    const chart = section?.querySelector('[role="img"][aria-labelledby="output-signature-chart-title"]');
    const describedBy = (chart?.getAttribute('aria-describedby') ?? '').split(/\\s+/).filter(Boolean);
    const table = section?.querySelector('#output-signature-counts-caption')?.closest('table');
    const rows = table ? [...table.querySelectorAll('tbody tr')].map(row => [...row.cells].map(cell => cell.innerText.trim())) : [];
    const binding = document.getElementById('exploration-report-binding');
    const accessibleIds = ['exploration-report-binding', 'output-signature-chart-counts', 'output-signature-counts-caption', 'output-signature-chart-note'];
    return {
      chartName: document.getElementById(chart?.getAttribute('aria-labelledby') ?? '')?.textContent.trim() ?? null,
      descriptionNames: describedBy,
      descriptionsResolve: describedBy.length === accessibleIds.length && accessibleIds.every(id => describedBy.includes(id) && document.getElementById(id)?.textContent.trim()),
      binding: Object.fromEntries([...(binding?.querySelectorAll('dt') ?? [])].map(term =>
        [term.textContent.trim(), term.nextElementSibling?.textContent.trim()])),
      tableCaption: table?.querySelector('caption')?.innerText.trim() ?? null,
      rows,
      text: section?.innerText ?? '',
    };
  })()`);
  assert.equal(chartEvidence.chartName, 'Observed output signature counts');
  assert.equal(chartEvidence.descriptionsResolve, true);
  const reportDigest = createHash('sha256').update(fixture.exploration).digest('hex').slice(0, 32);
  assert.deepEqual(chartEvidence.binding, {
    'Report identity': `exploration_${reportDigest}`,
    'Report job': fixture.jobId,
    'Report attempt': 'run_fixture_3',
    'Recorded report revision': 'Not recorded',
  });
  assert.equal(chartEvidence.tableCaption, 'Output signature counts reported by the producer');
  assert.deepEqual(chartEvidence.rows, [
    ['Expanded distinct exit/output signatures', '1', 'The producer’s expanded observation sample'],
    ['New distinct exit/output signatures', '1', 'Expanded observed signatures: 1'],
  ]);
  assert.ok(chartEvidence.text.includes('A signature combines the observed exit code')
    && chartEvidence.text.includes('No branch, statement, function or complete-behavior coverage denominator'));
  assert.ok(!/%/.test(chartEvidence.text), 'Observed signature counts must not be presented as program-coverage percentages');
  const chartAccessibility = await cdp.call('Accessibility.getFullAXTree', {}, tab.sessionId);
  assert.ok(chartAccessibility.nodes.some(node => ['img', 'image'].includes(node.role?.value)
    && node.name?.value === 'Observed output signature counts'), 'The chart must have its accessible image name in the browser accessibility tree');
  assert.equal(await fs.readFile(fixture.reportPath, 'utf8'), fixture.exploration);
  const reportLinkText = 'Download observed exploration JSON';
  assert.equal(await evaluate(tab, `document.querySelector('a[download="exploration.json"]')?.textContent`), reportLinkText);
  const reportDownload = await nativeDownloadByClick({
    cdp, tab, evaluate, waitFor, directory: join(fixture.directory, '..', '..', 'browser downloads'),
    text: reportLinkText, expectedFilename: 'exploration.json',
    expected: Buffer.from(fixture.exploration), timeout: 15_000,
  });
  assert.equal(await fs.readFile(fixture.reportPath, 'utf8'), fixture.exploration);
  assert.equal(await evaluate(tab, 'location.pathname'), `${path}/run_fixture_3`);
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Open previous attempt').click()`);
  await ready(tab, `document.body.innerText.includes('PROCESS_INTERRUPTED')`, 'previous interrupted attempt');
  assert.equal(await evaluate(tab, 'location.pathname'), `${path}/run_fixture_2`);
  assert.deepEqual(await evaluate(tab, activityRows), []);
  const afterNavigation = progressRequests();
  await new Promise(resolve => setTimeout(resolve, 3000));
  assert.equal(progressRequests(), afterNavigation, 'Leaving an attempt must stop its activity polling');
  assert.ok(tab.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
  assert.deepEqual(tab.exceptions, []);
  for (const [name, bytes] of Object.entries(fixture.retained)) assert.deepEqual(await fs.readFile(join(fixture.directory, name)), Buffer.from(bytes));
  for (const [path, bytes] of Object.entries(fixture.acceptedSources)) assert.equal(await fs.readFile(path, 'utf8'), bytes);
  assert.deepEqual((await fs.readdir(fixture.directory)).sort(), [...Object.keys(fixture.retained), 'reports'].sort());
  // Exercise policy mutations only after proving the existing read-only history journey.
  await cdp.call('Page.navigate', { url: browserOrigin + path + '/run_fixture_3' }, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('Progress retention')`, 'progress pin controls');
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Read progress pin').click()`);
  await ready(tab, `document.body.innerText.includes('Progress history is not pinned.')`, 'initial unpinned policy');
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Pin progress history').click()`);
  await ready(tab, `document.body.innerText.includes('Progress history is pinned.')`, 'pin saved and reconciled');
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Unpin progress history').click()`);
  await ready(tab, `document.body.innerText.includes('Progress history is not pinned.')`, 'unpin saved and reconciled');
  const mutations = tab.requests.filter(request => !['GET', 'HEAD'].includes(request.method));
  assert.equal(mutations.length, 2);
  assert.ok(mutations.every(request => request.method === 'PUT' && new URL(request.url).pathname === progressEndpoint + '/progress-pin'));
  const changed = JSON.parse(await fs.readFile(join(fixture.directory, 'workflow-state.json'), 'utf8'));
  assert.deepEqual(changed.pinAudit.entries.map(entry => [entry.runId, entry.action, entry.outcome, entry.actor.kind]),
    [['run_fixture_3', 'progress.pin', 'applied', 'browser_session'], ['run_fixture_3', 'progress.unpin', 'applied', 'browser_session']]);
  const normalize = attempt => ({ ...attempt, createdAt: new Date(attempt.createdAt).toISOString(),
    startedAt: new Date(attempt.startedAt).toISOString(), endedAt: new Date(attempt.endedAt).toISOString() });
  const before = JSON.parse(fixture.retained['workflow-state.json']);
  assert.deepEqual(changed.acceptedRevision, before.acceptedRevision);
  changed.attempts.forEach((attempt, index) => {
    const expected = before.attempts[index];
    if (attempt.runId === 'run_fixture_3') { assert.notEqual(attempt.version, expected.version); attempt = { ...attempt, version: expected.version }; }
    assert.deepEqual(normalize(attempt), normalize(expected));
  });
  for (const name of ['input.elf', 'job.json']) assert.deepEqual(await fs.readFile(join(fixture.directory, name)), Buffer.from(fixture.retained[name]));
  assert.deepEqual(tab.exceptions, []);
  return { activityUi: { emptyCutoverSnapshotAndSseResume: true, emptyCutoverFixtureRestored: true, expiredCursorShowsGap: true, explicitGapRecovery: true, appendedObservationViaSseWithoutPolling: true, usageBurstRows: usageBurst.length, usageBurstCursorResumed: true, usageBurstBytesPreserved: true, appendedFixtureRestored: true, pausedReceiptAgeAdvances: true, receiptAgeIsNotSourceAge: true, exactObservedUsage: true, explicitUsageUnitsAndProvenance: true, durationWithoutRounding: true, missingPricingBasis: true, backgroundSuspendsReads: true, offlineSuspendsReads: true, recoveryReconcilesSnapshot: true, recoveryPreservesRows: true, lastReceivedTime: true, categoryAndTaskFilters: true, filtersPreserveCursor: true, exactAttemptLinks: true, correlationReferences: true, narrowViewport: 320, firstPage: 200, continuationPage: 5, keyboardStart: true, focusPreserved: true, pauseStopsPolling: true, resumeWithoutDuplicates: true, navigationStopsPolling: true, privateTextWithheld: true, politeStatusOnly: true }, progressPolling: true, nativeEventSourceMatchesPolling: true, targetPollingQuery: true, cursorAliasPreservesPage: true, privateProseAbsentFromResponses: true, privatePathsAbsentFromResponses: true, presentationOmissionsCounted: true, progressBytesRestoredAfterControlledAppend: true, fixtureAttempts: 55, firstPage: 50, secondPage: 5, exactOrder: true, cursorReload: true, historyPageAndAttemptViewBackForward: true,
    acceptedEvidenceToSources: { jobId: fixture.jobId, runId, revisionId, sourceSha256, sourcesEndpoint, populatedDirectory: true },
    earlierAttemptReload: true, previousInterruptedAttempt: true, exactUnsignedUsage: true, terminalUsageCases: ['absent', 'partial', 'large', 'legacy', 'legacy-evidence-only', 'legacy-expanded-year'],
    earlierAttemptCatalog: { runId: 'run_fixture_3', endpoint: catalogEndpoint, requests: catalogReads },
    earlierAttemptComparison: { latestRunId: 'run_fixture_54', acceptedRevisionId: revisionId, acceptedEvidencePath: evidencePath },
    unacceptedCandidate: true, explorationSummary: true, explorationChart: { accessibleName: true, reportAndRunIdentityDescribed: true,
      measurementAndDenominatorTable: true, noProgramCoverageClaim: true, accessibilityTreeRole: true },
    reportDownload, nativeReportDownload: true, downloadedBytesMatch: true, reportBytesUnchanged: true, readPhaseRetainedBytesUnchanged: true,
    pinUi: { readBeforeChange: true, pinAndUnpinReconciled: true, auditedBrowserActor: true, otherAttemptDataPreserved: true },
    mutationRequests: 2, executionStarted: false };
}
