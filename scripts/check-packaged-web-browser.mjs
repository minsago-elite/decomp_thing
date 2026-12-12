import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { promises as fs, readFileSync, createReadStream } from 'node:fs';
import { join, basename, dirname, isAbsolute, relative, resolve } from 'node:path';
import { createServer as createHttpServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { qualifyUpload, qualifyUploadFailures, qualifyMeasuredUpload } from './packaged-browser-upload.mjs';
import { seedScale, qualifyScale, dashboardFiltersWithSnapshot, evaluateBudgetGate, evaluateApiRequestBudgetGate } from './packaged-browser-scale.mjs';
import { seedStructure, qualifyStructure, structureFailureEvidence } from './packaged-browser-structure.mjs';
import { seedLive, qualifyLive } from './packaged-browser-live.mjs';
import { qualifyLifecycle } from './packaged-browser-lifecycle.mjs';
import { seedHistory, qualifyHistory } from './packaged-browser-history.mjs';
import { artifactHeapBytes, seedArtifacts, qualifyArtifacts } from './packaged-browser-large-download.mjs';
import { seedSources, qualifySources } from './packaged-browser-sources.mjs';
import { seedLogs, qualifyLogs, logsFailureEvidence } from './packaged-browser-logs.mjs';
import { seedLegacy, qualifyLegacy } from './packaged-browser-legacy.mjs';
import { qualifyRestart, assertGracefulShutdown, publishReport } from './packaged-browser-restart.mjs';
import { qualifyUpgrade, qualifyUpgradeCache } from './packaged-browser-upgrade.mjs';
import { qualifyAudit, assertAudit, auditFixtures, chromiumSupplementalInteractionContexts, compactJobFilterAuditEvidence, connectionNoticeNames } from './packaged-browser-audit.mjs';
import { assertAuthenticatedMutations, qualifyGitScale, seedGitScale } from './packaged-browser-git-scale.mjs';
import { TargetLifecycle } from './packaged-browser-target-lifecycle.mjs';
import { PackagedBrowserCdpDiagnostics } from './packaged-browser-cdp-diagnostics.mjs';
import { createServerPhaseCollector, serverPhaseReport } from './packaged-browser-log-server-phases.mjs';
import { CdpProtocol, createCapture, assertCaptureLedger, recordPrimaryError, captureFailureDiagnostic, recordCleanupTruth } from './packaged-browser-capture.mjs';
import { sessionSemanticsGate, statusRecorderSource, assertStatusObservations } from './packaged-browser-session-semantics.mjs';
import { compareArchiveAssets, fetchArchiveAssets } from './packaged-browser-assets.mjs';
import { qualifyWorkflow } from './packaged-browser-workflow.mjs';
import { completeProcessTail, createArtifactSanitizer, createCredentialObserver, libraryLoadDiagnosticExpression, publishCredentialFailure, screenshotGuardExpression } from './packaged-browser-artifacts.mjs';
import { createServerCanaryLatch, observeRawBrowserCanary } from './packaged-browser-canary.mjs';
import { SCALE_MEASUREMENT_VERSION, assertBudgets, createPeakTracker, createTransferLedger, evaluateBudgets, measureWorkflowTransfers, processResources, readBaseline } from './web-scale-budgets.mjs';

// Test driver only: the application is launched with a separate Node-free PATH.
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { values } = parseArgs({ options: {
  archive: { type: 'string' },
  'previous-archive': { type: 'string' },
  'fixture-jar': { type: 'string' },
  'budget-baseline': { type: 'string' },
  mode: { type: 'string', default: 'public' },
  profile: { type: 'string' },
  'work-parent': { type: 'string', default: join(repo, 'build') },
  'keep-workdir': { type: 'boolean', default: false },
  chrome: { type: 'string' },
  'java-home': { type: 'string' },
  python: { type: 'string', default: '/usr/bin/python3' },
  'no-sandbox': { type: 'boolean', default: false },
  help: { type: 'boolean', default: false },
} });
if (values.help) {
  console.log('Usage: node scripts/check-packaged-web-browser.mjs --archive /absolute/distribution.zip --chrome /absolute/chrome --java-home /absolute/jdk [--mode public|session|upload|metadata|history|artifacts|restart|logs|sources|scale|git-scale|structure|live|proxy|upgrade|legacy|audit|workflow|failure] [--fixture-jar /absolute/fixture.jar] [--budget-baseline /absolute/report.json] [--profile loopback|constrained (scale) | reference|constrained (audit)] [--previous-archive /absolute/previous.zip] [--work-parent /absolute/scratch] [--keep-workdir] [--python /absolute/python3] [--no-sandbox]');
  console.log('profile scale: loopback (default) enforces D0 loopback budgets; constrained enforces the constrained-profile budgets.');
  console.log('artifacts: abort two authenticated streams and compare a native Chrome download of a 128 MiB stored ZIP on a 64 MiB JVM.');
  console.log('restart: seeded history on one JVM, graceful SIGTERM-only restart on the same installation/data/port, fresh bootstrap and serverInstanceId, then two tabs with a progress-pin stale If-Match 412. No live worker, no restart-while-running, one Chromium only.');
  console.log('public: packaged home/Runtime/recovery; session: public plus local session journey; upload: session plus inert upload and lost-response retry; history: session plus preseeded inert multi-page attempts; sources: session plus two preseeded retained candidates browsed, previewed, highlighted and compared by keyboard; scale: exactly D0 persisted jobs, full keyboard pagination, 20 fresh-process cold loads and enforced loopback or constrained-profile budgets; structure: session plus a 100,000-function recorded revision; proxy: real Vite HMR and session journey against packaged JVM; upgrade: previous JVM to current JVM on one origin with an old tab.');
  console.log('git-scale: session plus a generated 10,000-commit import, real inert upload and authenticated Git API pagination/diff bounds. It does not qualify the separate unmerged Git SPA focus surface.');
  console.log('legacy: inert legacy HTML/polling with explicit test-owned state edits; no workflow execution.');
  console.log('audit: every route at 1440x900, 390x844, 320px and 200%/400% zoom in light/dark themes with contract-fixture API reads fulfilled in DevTools; measures reflow, text/focus contrast, target size, reduced motion, every packaged asset under CSP, navigation timing budgets, 50 job-filter submissions, and 50 alternating source-file metadata/preview actions (100ms local feedback / 500ms first data).');
  console.log('profile reference preserves browser defaults and enforces the documented navigation budgets; profile constrained applies 4x CPU throttling, 10 Mbit/s download, 2 Mbit/s upload and 100 ms latency to audit targets, records timings without applying those budgets, and does not establish a new threshold.');
  console.log('metadata: session plus one inert header upload/retry, real packaged job metadata, maximum uint64 address, and simulated malformed-response recovery; no workflow execution or upload quota/scale measurement.');
  console.log('live: session plus authored inert job changes and real background listing reads; preserves focused row order and applies new jobs on explicit refresh; then labels, archives and deliberately deletes one inert job with peer-tab, deep-link and focus recovery (#173).');
  console.log('logs: session plus real bounded hostile recordings, deep-scroll filtering, whole-log search/download redaction, atomic replacement and SPA teardown heap/DOM budgets. Inert terminal attempts; does not claim live-worker follow qualification.');
  console.log('workflow: the extracted application JAR plus the test-owned fake-engine JAR (--fixture-jar, from gradle packagedWebFixtureJar); upload, explicit start, slow/disconnected activity, restart, retry, disk-full, sources, archive verification and canary checks. The uploaded binary is never analyzed or executed.');
  console.log('failure: a negative control that fails deliberately after launch and passes only when the failure screenshot, console, sanitized server log, trace and full cleanup are proven.');
  console.log('upgrade requires --previous-archive and distinct manifest builds with the old Runtime chunk absent from --archive. Its previous extraction is always removed before the current extraction, even with --keep-workdir.');
  console.log('Reports/screenshots stay in build/. Owned extraction/profile/socket directories are removed after confirmed shutdown unless --keep-workdir is set. Proxy requires npm ci --ignore-scripts under the pinned Node beforehand.');
  process.exit(0);
}
assert.ok(['public', 'session', 'upload', 'metadata', 'history', 'artifacts', 'restart', 'logs', 'sources', 'scale', 'git-scale', 'structure', 'live', 'proxy', 'upgrade', 'legacy', 'audit', 'workflow', 'failure'].includes(values.mode), '--mode must be public, session, upload, metadata, history, artifacts, restart, logs, sources, scale, git-scale, structure, live, proxy, upgrade, legacy, audit, workflow or failure');
const profileChoices = { scale: ['loopback', 'constrained'], audit: ['reference', 'constrained'] };
if (values.mode in profileChoices) {
  values.profile ??= profileChoices[values.mode][0];
  assert.ok(profileChoices[values.mode].includes(values.profile), `--profile for --mode ${values.mode} must be ${profileChoices[values.mode].join(' or ')}`);
} else assert.equal(values.profile, undefined, '--profile is only supported with --mode scale or audit');
const nodeVersion = process.versions.node;
const expectedNode = readFileSync(join(repo, '.node-version'), 'utf8').trim();
assert.equal(nodeVersion, expectedNode, `Use the pinned test-driver Node ${expectedNode}`);
function gitText(args, maxBuffer = 1024 * 1024) {
  return execFileSync('git', args, { cwd: repo, encoding: 'utf8', maxBuffer }).trim();
}
function identifyQualificationSource() {
  const checkedOutCommit = gitText(['rev-parse', 'HEAD']);
  const driverCommit = process.env.GITHUB_SHA ?? checkedOutCommit;
  assert.equal(driverCommit, checkedOutCommit, 'GITHUB_SHA must identify the checked-out qualification source');
  const treeSha = gitText(['rev-parse', `${driverCommit}^{tree}`]);
  const status = gitText(['status', '--porcelain=v1', '--untracked-files=all']);
  assert.equal(status, '', 'the checkout must be clean before packaged qualification');

  const entries = execFileSync('git', ['ls-tree', '-r', '-z', '--full-tree', driverCommit], {
    cwd: repo,
    encoding: 'buffer',
    maxBuffer: 32 * 1024 * 1024,
  }).toString('utf8').split('\0').filter(Boolean).map((entry) => {
    const tab = entry.indexOf('\t');
    assert.ok(tab > 0, 'Git returned a malformed qualification source tree entry');
    const [mode, type, blob] = entry.slice(0, tab).split(' ');
    return { mode, type, blob, path: entry.slice(tab + 1) };
  }).filter((entry) => entry.type === 'blob' || entry.type === 'commit');
  assert.ok(entries.length > 0, 'the checked-out source tree has no tracked files');
  const sortedEntries = entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const trackedManifest = sortedEntries
    .map(({ mode, type, blob, path }) => `${mode} ${type} ${blob} ${path}\n`)
    .join('');
  const qualificationScripts = sortedEntries.filter((entry) => entry.path.startsWith('scripts/'));
  assert.ok(qualificationScripts.length > 0, 'the checked-out source tree has no tracked qualification scripts');
  const scriptManifest = qualificationScripts
    .sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0)
    .map(({ mode, type, blob, path }) => `${mode} ${type} ${blob} ${path}\n`)
    .join('');

  let pullRequest = null;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (eventPath) {
    const event = JSON.parse(readFileSync(eventPath, 'utf8'));
    if (event.pull_request) {
      const baseSha = event.pull_request.base?.sha;
      const headSha = event.pull_request.head?.sha;
      assert.match(baseSha ?? '', /^[0-9a-f]{40}$/i, 'pull request event must declare its base commit');
      assert.match(headSha ?? '', /^[0-9a-f]{40}$/i, 'pull request event must declare its head commit');
      const commit = gitText(['cat-file', '-p', driverCommit]);
      const parents = commit.split('\n').filter((line) => line.startsWith('parent ')).map((line) => line.slice(7));
      const isHeadCheckout = driverCommit === headSha;
      const isMergeCandidate = parents.length === 2 && parents.includes(baseSha) && parents.includes(headSha);
      assert.ok(isHeadCheckout || isMergeCandidate,
        'checked-out qualification commit must be the requested PR head or its two-parent merge candidate');
      pullRequest = { baseSha, headSha, relation: isHeadCheckout ? 'pull-request-head' : 'pull-request-merge-candidate' };
    }
  }
  return {
    driverCommit,
    treeSha,
    trackedTree: { count: sortedEntries.length, manifestSha256: createHash('sha256').update(trackedManifest).digest('hex'), clean: true },
    qualificationScripts: { count: qualificationScripts.length, manifestSha256: createHash('sha256').update(scriptManifest).digest('hex') },
    pullRequest,
  };
}
const qualificationSource = identifyQualificationSource();
for (const option of ['archive', 'chrome', 'java-home', 'python']) {
  assert.ok(values[option] && isAbsolute(values[option]), `--${option} must name an absolute existing path; see --help`);
  await fs.access(values[option]);
}
if (values.mode === 'workflow') {
  assert.ok(values['fixture-jar'] && isAbsolute(values['fixture-jar']), 'workflow requires --fixture-jar as an absolute existing JAR path');
  await fs.access(values['fixture-jar']);
} else assert.equal(values['fixture-jar'], undefined, '--fixture-jar is only supported with --mode workflow');
const budgetFixture = { scale: 'dashboard-10000-jobs', workflow: 'fake-engine-workflow' }[values.mode];
if (values['budget-baseline'] !== undefined) {
  assert.ok(budgetFixture && isAbsolute(values['budget-baseline']), '--budget-baseline needs scale or workflow mode and an absolute previous report.json');
}
const BUDGET_HEAP = '-Xmx512m';
const peakTracker = createPeakTracker();
const budgetDocument = JSON.parse(readFileSync(join(repo, 'contracts/web/scale-budgets-v1.json'), 'utf8'));
if (values.mode === 'upgrade') {
  assert.ok(values['previous-archive'] && isAbsolute(values['previous-archive']), 'upgrade requires --previous-archive as an absolute existing ZIP path');
  await fs.access(values['previous-archive']);
} else assert.equal(values['previous-archive'], undefined, '--previous-archive is only supported with --mode upgrade');
assert.ok(isAbsolute(values['work-parent']), '--work-parent must be an absolute directory');
const archive = values.archive;
const javaHome = values['java-home'];
const chromeBinary = values.chrome;
await fs.mkdir(join(repo, 'build'), { recursive: true });
assert.ok((await fs.stat(values['work-parent'])).isDirectory(), '--work-parent must already exist');
if (values.mode === 'proxy') await fs.access(join(repo, 'frontend/node_modules/vite/bin/vite.js'));
// Register the fixture secret before preparation/launch can fail, not only after sign-in.
const artifactCanary = ['workflow', 'failure'].includes(values.mode) ? `decomp-canary-${randomUUID()}` : null;
const serverCanary = createServerCanaryLatch(artifactCanary);
const sensitiveValues = artifactCanary ? [artifactCanary] : [];
const { safeDiagnostic, safeEvidence, safeText } = createArtifactSanitizer(sensitiveValues);
const credentials = createCredentialObserver(sensitiveValues, async ({ name, value, url }) => {
  // A canceled response may issue a cookie before Chromium exposes its body.
  // Recover the same immutable CSRF token with one authenticated loopback read.
  const path = new URL(url).pathname.startsWith('/nested/') ? '/nested/api/v1/bootstrap' : '/api/v1/session/csrf';
  const response = await fetch(new URL(path, url), {
    headers: { Accept: 'application/json', Cookie: `${name}=${value}` }, redirect: 'error', signal: AbortSignal.timeout(5_000),
  });
  if (response.ok) return (await response.json()).data.csrfToken;
});
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function fileHash(path) {
  const digest = createHash('sha256');
  for await (const chunk of createReadStream(path)) digest.update(chunk);
  return digest.digest('hex');
}
const root = await fs.mkdtemp(join(repo, 'build/packaged-browser-'));
let application;
let applicationPhases = null;
let browser;
let vite;
let work;
let browserTmp;
let lastTarget;
// Closed-vocabulary setup/loss record of every opened target (#1856); no identifiers, URLs or payloads.
const targetLifecycle = new TargetLifecycle();
const targets = [];
const cdpDiagnostics = new PackagedBrowserCdpDiagnostics();
const profile = join(root, 'browser profile');
const ownerToken = randomUUID();
const installHelper = join(repo, 'scripts/packaged-browser-install.py');
let cdp;
let applicationError = '';
let applicationOutput = '';
let serverLog = '';
let launches = 0;
const ownedProcessIds = new Set();
let browserError = '';
let viteError = '';
const report = { status: 'running', mode: values.mode, ...(values.profile ? { profile: values.profile } : {}), testDirectory: root, driverNode: nodeVersion,
  driverCommit: qualificationSource.driverCommit,
  sourceIdentity: qualificationSource,
  tools: { node: process.execPath, chrome: chromeBinary, javaHome, python: values.python }, requests: {} };
const launchErrors = new WeakMap();
const FAILURE_SENTINEL = 'Deliberate packaged failure-artifact control';
const FAILURE_PROBE = 'packaged failure-artifact console probe';
let failureCredentials = [];
console.log(`Evidence directory: ${root}`);

function startOwned(command, args, options) {
  const child = spawn(command, args, options);
  if (child.pid) ownedProcessIds.add(child.pid);
  child.on('error', (error) => launchErrors.set(child, error));
  return child;
}

// Bounded step timeline retained with every report; a failure names its last awaited step.
const trace = [];
const traceStart = Date.now();
async function waitFor(check, label, timeout = 20000) {
  const step = { label: String(label), startedMs: Date.now() - traceStart, endedMs: null, outcome: 'waiting' };
  if (trace.length < 4000) trace.push(step);
  const deadline = Date.now() + timeout;
  try {
    while (Date.now() < deadline) {
      for (const child of [application, browser, vite]) {
        if (child && launchErrors.has(child)) throw launchErrors.get(child);
      }
      const value = await check();
      if (value) { step.outcome = 'satisfied'; return value; }
      await delay(75);
    }
    step.outcome = 'timed-out';
    throw new Error(`Timed out waiting for ${label}`);
  } catch (error) {
    if (step.outcome === 'waiting') step.outcome = 'failed';
    throw error;
  } finally { step.endedMs = Date.now() - traceStart; }
}

async function snapshot(directory, relative = '') {
  const result = {};
  for (const entry of await fs.readdir(join(directory, relative), { withFileTypes: true })) {
    const name = join(relative, entry.name);
    assert.ok(!entry.isSymbolicLink(), `Unexpected installation symlink: ${name}`);
    const stat = await fs.stat(join(directory, name));
    assert.equal(stat.mode & 0o222, 0, `Installation entry is writable: ${name}`);
    if (entry.isDirectory()) Object.assign(result, await snapshot(directory, name));
    else result[name] = await fileHash(join(directory, name));
  }
  return result;
}

const forcedKill = new WeakSet();
const applicationOutputClosed = new WeakMap();
async function stopApplication(child) {
  await stop(child);
  const closed = child && applicationOutputClosed.get(child);
  if (closed) {
    let timer;
    try {
      await Promise.race([closed, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Owned application output did not close')), 5000);
      })]);
    } finally { clearTimeout(timer); }
  }
}
async function stop(process) {
  if (!process || process.exitCode !== null || process.signalCode !== null) return;
  if (!process.pid && launchErrors.has(process)) return; // Spawn failed before any process existed.
  process.kill('SIGTERM');
  const deadline = Date.now() + 5000;
  while (process.exitCode === null && process.signalCode === null && Date.now() < deadline) await delay(50);
  if (process.exitCode === null && process.signalCode === null) {
    forcedKill.add(process);
    process.kill('SIGKILL');
    const killDeadline = Date.now() + 5000;
    while (process.exitCode === null && process.signalCode === null && Date.now() < killDeadline) await delay(50);
  }
  if (process.exitCode === null && process.signalCode === null) throw new Error('Owned process shutdown could not be confirmed.');
}

async function connectDevTools(url, timeoutMs = 15000) {
  const socket = new WebSocket(url);
  try {
    await new Promise((resolve, reject) => {
      const finish = (error) => {
        clearTimeout(timer);
        socket.removeEventListener('open', opened);
        socket.removeEventListener('error', failed);
        if (error) reject(error);
        else resolve();
      };
      const opened = () => finish();
      const failed = () => finish(new Error('Chrome DevTools connection failed'));
      const timer = setTimeout(() => finish(new Error('Chrome DevTools connection deadline exceeded')), timeoutMs);
      socket.addEventListener('open', opened, { once: true });
      socket.addEventListener('error', failed, { once: true });
    });
    return socket;
  } catch (error) {
    try { socket.close(); } catch { /* Preserve the handshake failure. */ }
    throw error;
  }
}

function responseHeader(response, name) {
  const value = Object.entries(response.headers ?? {}).find(([candidate]) => candidate.toLowerCase() === name)?.[1];
  return value === undefined ? null : String(value);
}

function urlPath(value) {
  try { return new URL(value).pathname; }
  catch { return null; }
}

function responseSummary(response, source) {
  return { responseRoute: urlPath(response.url.split('#')[0].split('?')[0]),
    status: response.status, contentSecurityPolicy: responseHeader(response, 'content-security-policy'), source };
}

function correlateDocumentResponse(state, requestId, response, source) {
  const request = state.pendingDocumentRequests.get(requestId);
  const summary = responseSummary(response, source);
  if (!request) {
    state.orphanDocumentResponses.push(summary);
    return;
  }
  Object.assign(request, summary);
  state.pendingDocumentRequests.delete(requestId);
}

async function makeTarget({ cspProbe = false, cacheEnabled = false, newWindow = false, stage = cspProbe ? 'csp-probe' : 'mode' } = {}) {
  assert.equal(typeof cacheEnabled, 'boolean', 'Browser cache policy must be explicit');
  // Same begin/enter/bind/watch/fail sequence as openLifecycleTarget, inlined because its fixed
  // Target.createTarget cannot carry restart's newWindow or the CDP setup diagnostics. No retry/recreate/close.
  const record = targetLifecycle.begin(stage);
  try {
    targetLifecycle.enter(record, 'create');
    const initialization = cdpDiagnostics.beginTarget();
    const { targetId } = await cdpDiagnostics.command(initialization, 'Target.createTarget', () =>
      cdp.call('Target.createTarget', { url: 'about:blank', ...(newWindow ? { newWindow: true } : {}) }));
    cdpDiagnostics.setTargetIds(initialization, targetId);
    targetLifecycle.bind(record, { targetId });
    targetLifecycle.enter(record, 'attach');
    const { sessionId } = await cdpDiagnostics.command(initialization, 'Target.attachToTarget', () =>
      cdp.call('Target.attachToTarget', { targetId, flatten: true }));
    cdpDiagnostics.setTargetIds(initialization, targetId, sessionId);
    targetLifecycle.bind(record, { sessionId });
    cdp.watchSession(sessionId);
    const step = async (phase, action) => { targetLifecycle.enter(record, phase); return action(); };
    const state = await setupTarget({ targetId, sessionId, step, initialization, cspProbe, cacheEnabled });
    targetLifecycle.enter(record, 'ready');
    return state;
  } catch (error) {
    targetLifecycle.fail(record, error);
    throw error;
  }
}

async function setupTarget({ targetId, sessionId, step, initialization, cspProbe, cacheEnabled }) {
  const state = { targetId, sessionId, cspProbe, cacheEnabled, requests: [], responses: [], exceptions: [], requestUrls: new Map(),
    requestMethods: new Map(), listingRequestUrls: new Map(),
    initializationComplete: false,
    cacheRequests: [], cacheResponses: [], cacheRequestIds: new Set(),
    documentRequests: [], pendingDocumentRequests: new Map(), orphanDocumentResponses: [],
    cspViolations: [], cspLogEntries: [], cspBlockedRequests: [], cspIssues: [], console: [], log: [], transfers: createTransferLedger() };
  targets.push(state);
  if (!cspProbe) lastTarget = state;
  const exchange = id => `${sessionId}/${id}`;
  const extraHeaders = new Map();
  const observeExtraHeaders = event => {
    const { requestId, headers } = event;
    const url = state.requestUrls.get(requestId);
    const key = exchange(requestId);
    if (url) credentials.headers(headers, url, key);
    else {
      const early = extraHeaders.get(requestId) ?? [];
      early.push({ headers, key });
      extraHeaders.set(requestId, early);
    }
  };
  cdp.on('Network.requestWillBeSentExtraInfo', observeExtraHeaders, sessionId);
  cdp.on('Network.responseReceivedExtraInfo', event => {
    observeExtraHeaders(event);
    state.transfers.headers(event.requestId, state.requestUrls.get(event.requestId), event.headersText);
  }, sessionId);
  cdp.on('Network.requestWillBeSent', (event) => {
    const priorDocument = state.pendingDocumentRequests.has(event.requestId);
    if (event.redirectResponse && (event.type === 'Document' || priorDocument)) {
      correlateDocumentResponse(state, event.requestId, event.redirectResponse, 'requestWillBeSent.redirectResponse');
    }
    const type = event.type ?? (priorDocument ? 'Document' : undefined);
    const url = event.request.url.split('#')[0].split('?')[0];
    if (event.redirectResponse) state.transfers.redirected(event.requestId, url);
    if (event.request.method === 'HEAD') state.transfers.markHeadRequest(event.requestId, url);
    state.requestUrls.set(event.requestId, url);
    state.requestMethods.set(event.requestId, event.request.method);
    if (event.request.method === 'GET' && url.endsWith('/api/v1/jobs')) {
      state.listingRequestUrls.set(event.requestId, new URL(event.request.url));
    }
    credentials.headers(event.request.headers, url, exchange(event.requestId));
    for (const early of extraHeaders.get(event.requestId) ?? []) credentials.headers(early.headers, url, early.key);
    extraHeaders.delete(event.requestId);
    state.requests.push({ requestId: event.requestId, method: event.request.method, url, type });
    if (cacheEnabled) state.cacheRequests.push({ requestId: event.requestId, method: event.request.method, url, type });
    if (type === 'Document') {
      const request = { requestId: event.requestId, sequence: state.documentRequests.length,
        route: urlPath(url), method: event.request.method, status: null,
        contentSecurityPolicy: null, source: null, failure: null };
      state.documentRequests.push(request);
      state.pendingDocumentRequests.set(event.requestId, request);
    }
  }, sessionId);
  cdp.on('Network.requestServedFromCache', (event) => {
    if (cacheEnabled) state.cacheRequestIds.add(event.requestId);
  }, sessionId);
  cdp.on('Network.responseReceived', (event) => {
    credentials.response(exchange(event.requestId), event.response, state.requestMethods.get(event.requestId));
    const response = { requestId: event.requestId, url: event.response.url.split('#')[0].split('?')[0], status: event.response.status, type: event.type };
    if (cacheEnabled) state.cacheResponses.push({ requestId: event.requestId, ...response,
      fromDiskCache: event.response.fromDiskCache ?? null, fromServiceWorker: event.response.fromServiceWorker ?? null });
    if (event.type === 'Document' || state.pendingDocumentRequests.has(event.requestId)) {
      response.contentSecurityPolicy = responseHeader(event.response, 'content-security-policy');
      correlateDocumentResponse(state, event.requestId, event.response, 'responseReceived');
    }
    state.responses.push(response);
  }, sessionId);
  // Chromium reports delivered data even when encoded sizes are unavailable for an open stream.
  cdp.on('Network.dataReceived', (event) => {
    const url = state.requestUrls.get(event.requestId);
    state.transfers.received(event.requestId, url, event.encodedDataLength, url?.endsWith('/events') ? event.dataLength : 0, event.dataLength);
  }, sessionId);
  cdp.on('Network.loadingFinished', (event) => {
    state.transfers.finished(event.requestId, state.requestUrls.get(event.requestId), event.encodedDataLength);
    credentials.finished(exchange(event.requestId), () => cdp.call('Network.getResponseBody', { requestId: event.requestId }, sessionId));
  }, sessionId);
  cdp.on('Network.loadingFailed', (event) => {
    if (event.canceled && event.errorText === 'net::ERR_ABORTED') {
      state.transfers.aborted(event.requestId, state.requestUrls.get(event.requestId));
    }
    credentials.failed(exchange(event.requestId), event.canceled);
    if (event.type === 'Document') {
      const request = state.pendingDocumentRequests.get(event.requestId);
      if (request) request.failure = { errorText: event.errorText, blockedReason: event.blockedReason ?? null };
    }
    if (event.blockedReason === 'csp') state.cspBlockedRequests.push({ requestId: event.requestId,
      url: state.requestUrls.get(event.requestId) ?? null, errorText: event.errorText,
      blockedReason: event.blockedReason, type: event.type });
  }, sessionId);
  cdp.on('Runtime.exceptionThrown', (event) => {
    observeRawBrowserCanary(state, artifactCanary, event);
    state.exceptions.push(event.exceptionDetails.text);
  }, sessionId);
  cdp.on('Runtime.consoleAPICalled', (event) => {
    observeRawBrowserCanary(state, artifactCanary, event);
    if (state.console.length >= 500) return;
    const text = (event.args ?? []).map((item) => item.value ?? item.description ?? item.type).join(' ');
    state.console.push({ type: event.type, text, atMs: Date.now() - traceStart });
  }, sessionId);
  cdp.on('Runtime.bindingCalled', (event) => {
    if (event.name !== '__decompRecordCspViolation') return;
    try { state.cspViolations.push(JSON.parse(event.payload)); }
    catch { state.cspViolations.push({ malformedPayload: String(event.payload) }); }
  }, sessionId);
  cdp.on('Log.entryAdded', ({ entry }) => {
    observeRawBrowserCanary(state, artifactCanary, entry);
    if (state.log.length < 500) state.log.push({ source: entry.source, level: entry.level, text: entry.text, url: entry.url ?? null });
    if (/content[- ]security[- ]policy|refused to (?:load|execute|apply|connect|frame)|blocked by[^.]*\bcsp\b/i.test(entry.text)) {
      state.cspLogEntries.push({ source: entry.source, level: entry.level, text: entry.text, url: entry.url ?? null, lineNumber: entry.lineNumber ?? null });
    }
  }, sessionId);
  cdp.on('Audits.issueAdded', ({ issue }) => {
    if (issue.code === 'ContentSecurityPolicyIssue') state.cspIssues.push(issue.details?.contentSecurityPolicyIssueDetails ?? issue);
  }, sessionId);
  const initialize = (phase, method, params = {}) => step(phase, () => cdpDiagnostics.command(initialization, method,
    () => cdp.call(method, params, sessionId)));
  await initialize('page-enable', 'Page.enable');
  await initialize('runtime-enable', 'Runtime.enable');
  await initialize('network-enable', 'Network.enable');
  await initialize('log-enable', 'Log.enable');
  await initialize('audits-enable', 'Audits.enable');
  await initialize('binding', 'Runtime.addBinding', { name: '__decompRecordCspViolation' });
  await initialize('init-script', 'Page.addScriptToEvaluateOnNewDocument', { source: `addEventListener('securitypolicyviolation', event => {
    globalThis.__decompRecordCspViolation(JSON.stringify({
      blockedURI: event.blockedURI, columnNumber: event.columnNumber, disposition: event.disposition,
      documentURI: event.documentURI, effectiveDirective: event.effectiveDirective,
      lineNumber: event.lineNumber, originalPolicy: event.originalPolicy,
      sourceFile: event.sourceFile, statusCode: event.statusCode, violatedDirective: event.violatedDirective,
    }));
  });` });
  await initialize('cache-policy', 'Network.setCacheDisabled', { cacheDisabled: !cacheEnabled });
  await initialize('metrics', 'Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  state.initializationComplete = true;
  return state;
}

function targetCspViolationCount(target) {
  return target.cspViolations.length + target.cspLogEntries.length + target.cspBlockedRequests.length + target.cspIssues.length;
}

function cspEvidence() {
  const productTargets = targets.filter((target) => !target.cspProbe);
  const inspectedTargets = productTargets.map((target) => {
    const documentRequests = target.documentRequests.map(({ requestId: _requestId, ...request }) => request);
    return {
      documentRoutes: [...new Set(documentRequests.map((request) => request.route))],
      documentRequests,
      documentPolicies: documentRequests.filter((request) => request.source !== null),
      unresolvedDocumentRequests: documentRequests.filter((request) => request.source === null),
      orphanDocumentResponses: target.orphanDocumentResponses,
      violationEvents: target.cspViolations,
      securityLogEntries: target.cspLogEntries,
      blockedRequests: target.cspBlockedRequests,
      auditIssues: target.cspIssues,
    };
  });
  const documentRequests = inspectedTargets.flatMap((target) => target.documentRequests);
  const documentPolicies = inspectedTargets.flatMap((target) => target.documentPolicies);
  const unresolvedDocumentRequests = inspectedTargets.flatMap((target, targetIndex) =>
    target.unresolvedDocumentRequests.map((request) => ({ targetIndex, ...request })));
  const orphanDocumentResponses = inspectedTargets.flatMap((target, targetIndex) =>
    target.orphanDocumentResponses.map((response) => ({ targetIndex, ...response })));
  const invalidDocumentUrls = [
    ...documentRequests.filter((request) => request.route === null || request.responseRoute === null)
      .map(({ sequence, route, responseRoute }) => ({ sequence, route, responseRoute })),
    ...orphanDocumentResponses.filter((response) => response.responseRoute === null)
      .map(({ targetIndex, responseRoute }) => ({ targetIndex, responseRoute })),
  ];
  return safeEvidence({
    inspectedTargets,
    attachedTargetCount: inspectedTargets.length,
    inspectedTargetCount: inspectedTargets.filter((target) => target.documentRoutes.length > 0).length,
    documentRequestCount: documentRequests.length,
    documentResponseCount: documentPolicies.length,
    unresolvedDocumentRequestCount: unresolvedDocumentRequests.length,
    unresolvedDocumentRequests,
    orphanDocumentResponseCount: orphanDocumentResponses.length,
    orphanDocumentResponses,
    invalidDocumentUrls,
    missingPolicyDocuments: documentPolicies.filter((response) => !response.contentSecurityPolicy),
    unsafePolicyDocuments: documentPolicies.filter((response) => /'unsafe-(?:inline|eval)'/.test(response.contentSecurityPolicy ?? '')),
    violationCount: productTargets.reduce((count, target) => count + targetCspViolationCount(target), 0),
    signals: ['SecurityPolicyViolationEvent', 'Log.entryAdded', 'Network.loadingFailed', 'Audits.issueAdded'],
  });
}

async function qualifyCspDetector() {
  const probe = await makeTarget({ cspProbe: true });
  const blockedImage = 'http://127.0.0.1/__csp_probe_blocked_image';
  const html = `<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; img-src 'none'"><p id="probe-ready">ready</p><script>globalThis.__cspProbeExecuted=true</script><img src="${blockedImage}">`;
  await cdp.call('Page.navigate', { url: `data:text/html;charset=utf-8,${encodeURIComponent(html)}` }, probe.sessionId);
  await ready(probe, `document.querySelector('#probe-ready')?.textContent === 'ready'`, 'CSP detector positive control');
  await waitFor(() => probe.cspViolations.length > 0 && probe.cspLogEntries.length > 0 &&
    probe.cspBlockedRequests.length > 0 && probe.cspIssues.length > 0, 'all four CSP detector signals');
  assert.ok(await evaluate(probe, `typeof globalThis.__cspProbeExecuted === 'undefined'`), 'CSP detector probe script executed');
  assert.ok(probe.cspBlockedRequests.some((request) => request.url === blockedImage),
    'CSP did not block the positive-control external image');
  return { blockedInlineScript: true, blockedExternalImage: true, observedSignalCount: targetCspViolationCount(probe),
    signals: { violationEvents: probe.cspViolations.length, securityLogEntries: probe.cspLogEntries.length,
      blockedRequests: probe.cspBlockedRequests.length, auditIssues: probe.cspIssues.length } };
}

async function evaluate(target, expression, label) {
  const result = await cdp.call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, target.sessionId, { label });
  if (result.exceptionDetails) {
    const exception = result.exceptionDetails.exception;
    const detail = exception?.description ?? exception?.value ?? result.exceptionDetails.text;
    throw new Error(`Browser expression failed: ${result.exceptionDetails.text}: ${detail}`);
  }
  return result.result.value;
}

async function ready(target, expression, label) {
  return waitFor(async () => {
    try { return await evaluate(target, `document.body !== null && (${expression})`, safeDiagnostic(label)); }
    catch (error) {
      if (/context|navigat|Cannot find/i.test(error.message)) return false;
      throw error;
    }
  }, label);
}

// Loads the pinned axe-core from the exact-source frontend install; fails closed when absent.
async function loadSessionSemanticsGate(captureFn, gateOrigin) {
  const axePath = join(repo, 'frontend/node_modules/axe-core/axe.min.js');
  const axeSource = await fs.readFile(axePath, 'utf8').catch(() => { throw new Error(`Session semantics gate requires ${axePath}`); });
  const axeVersion = JSON.parse(await fs.readFile(join(repo, 'frontend/node_modules/axe-core/package.json'), 'utf8')).version;
  const gate = sessionSemanticsGate({ cdp, evaluate, ready, capture: captureFn, axeSource, origin: gateOrigin });
  gate.results.axe = { version: axeVersion, sha256: createHash('sha256').update(axeSource).digest('hex') };
  return gate;
}

// #1895: every screenshot is foregrounded, labelled, ledgered before CDP, PNG-validated and written exclusively.
report.captures = [];
let captureImpl;
async function capturePageIsSafe(target, { hideFields = true, label } = {}) {
  await credentials.flush();
  return evaluate(target, screenshotGuardExpression(sensitiveValues, { hideFields }), label);
}

async function capture(target, name, phase, expectedSize) {
  captureImpl ??= createCapture({
    cdp: { call: (...args) => cdp.call(...args) }, directory: root, ledger: report.captures,
    targetIndex: (candidate) => targets.indexOf(candidate),
    guard: (candidate, checkpoint) => capturePageIsSafe(candidate, {
      hideFields: checkpoint.phase === 'failure-diagnostic', label: checkpoint.name,
    }),
  });
  // Chart evidence passes a page clip object and needs the PNG bytes back.
  if (phase !== null && typeof phase === 'object') return captureImpl.clipped(target, name, phase);
  return captureImpl(target, name, phase, expectedSize);
}

async function prepareArchive(archivePath) {
  assert.equal(work, undefined, 'Remove the previous owned extraction before preparing another archive');
  const archiveSha256 = await fileHash(archivePath);
  work = await fs.mkdtemp(join(values['work-parent'], 'packaged-browser-work-'));
  report.workDirectory = work;
  let setup;
  try {
    setup = JSON.parse(execFileSync(values.python, [installHelper, 'prepare', '--archive', archivePath,
      '--work', work, '--owner-token', ownerToken], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }));
  } catch (error) {
    throw new Error('Packaged archive preparation failed or returned invalid JSON', { cause: error });
  }
  const before = await snapshot(setup.app);
  const bins = join(work, 'launcher tools');
  const working = join(work, 'unrelated working directory');
  await fs.mkdir(bins);
  await fs.mkdir(working);
  const tmp = join(working, 'tmp');
  await fs.mkdir(tmp);
  // The archive verifier normalizes extracted paths and needs an absolute JVM temporary root.
  // Use a Java argument file so the launcher can consume paths containing spaces.
  const javaTmp = tmp.replaceAll('\\', '\\\\').replaceAll('"', '\\"')
    .replaceAll('\n', '\\n').replaceAll('\r', '\\r').replaceAll('\t', '\\t').replaceAll('\f', '\\f');
  await fs.writeFile(join(working, 'java-options'), `-XX:-UsePerfData\n"-Djava.io.tmpdir=${javaTmp}"\n`, { flag: 'wx' });
  // Git scale is the one packaged mode that exercises the server's real Git
  // import capability. Keep it unavailable to every other mode, but expose
  // the host executable through the same owned, Node-free launcher PATH.
  const launcherTools = ['uname', 'ls', 'xargs', 'sed', 'tr', ...(values.mode === 'git-scale' ? ['git'] : [])];
  for (const name of launcherTools) {
    const executable = execFileSync('/bin/sh', ['-c', `command -v ${name}`], { encoding: 'utf8' }).trim();
    await fs.symlink(executable, join(bins, name));
  }
  // Gradle uses xargs with its default external echo command while parsing JVM options.
  await fs.symlink('/usr/bin/echo', join(bins, 'echo'));
  const environment = { PATH: bins, JAVA_HOME: javaHome, LANG: 'C.UTF-8', TMPDIR: tmp, JDK_JAVA_OPTIONS: '@java-options' };
  let fixture = null;
  if (values.mode === 'workflow') {
    // The fake engine's production build step compiles a fixed generated C tree; Node remains absent.
    for (const name of ['make', 'gcc', 'cc', 'as', 'ld', 'find', 'mkdir', 'rm']) {
      // Resolve from the system directories, not a developer's compiler-cache wrapper PATH.
      const found = spawnSync('/bin/sh', ['-c', `command -v ${name}`], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin' } });
      if (found.status === 0) await fs.symlink(await fs.realpath(found.stdout.trim()), join(bins, name));
    }
    fixture = { jar: values['fixture-jar'], control: join(work, 'fixture control'), canary: artifactCanary };
    await fs.mkdir(fixture.control);
    // A server-side secret: diagnostics and progress redaction must keep it out of every view and log.
    environment.DECOMP_PACKAGED_FIXTURE_SECRET = fixture.canary;
  }
  // Budgeted fixtures run under a fixed heap ceiling so server memory is a property of the application,
  // not of the host's default JVM ergonomics (which size the heap from physical memory).
  if (budgetFixture) environment.JAVA_OPTS = BUDGET_HEAP;
  if (values.mode === 'scale') report.scaleJvmOptions = environment.JAVA_OPTS;
  for (const name of ['node', 'npm']) assert.notEqual(spawnSync('/bin/sh', ['-c', `command -v ${name}`], { env: environment }).status, 0);
  const data = join(working, 'untouched jobs');
  return { ...setup, archivePath, archiveSha256, work, before, working, environment, data, fixture };
}

function installationIdentity(installation) {
  return { archive: basename(installation.archivePath), archivePath: installation.archivePath,
    archiveSha256: installation.archiveSha256, applicationJar: installation.jar,
    applicationJarSha256: installation.jarSha256, buildId: installation.manifest.buildId,
    applicationVersion: installation.manifest.applicationVersion, resourceBudget: installation.resourceBudget };
}

function recordInstallation(installation) {
  Object.assign(report, installationIdentity(installation), {
    workDirectory: installation.work, unrelatedWorkingDirectory: installation.working,
    basePath: values.mode === 'legacy' ? '/' : '/nested/', nodeOnApplicationPath: false, npmOnApplicationPath: false, readOnlyInstallation: true,
  });
}

async function launchApplication(installation, port = '0', frontendOrigin, gitImportRoot) {
  applicationOutput = '';
  applicationError = '';
  const phases = values.mode === 'logs' ? createServerPhaseCollector() : null;
  applicationPhases = phases;
  launches += 1;
  serverLog = (serverLog + `--- application launch ${launches} ---\n`).slice(-2097152);
  // The fake-engine lane runs the same extracted application JAR beside the test-owned fixture JAR.
  const [command, args] = installation.fixture
    ? [join(javaHome, 'bin/java'), [BUDGET_HEAP, '-cp', `${join(installation.app, 'lib')}/*:${installation.fixture.jar}`,
      'decompengine.web.packaged.PackagedFakeEngineKt', '--port', port, '--base-path', '/nested/', '--data-dir', installation.data,
      '--control-dir', installation.fixture.control]]
    : [join(installation.app, 'bin/llm_bin_patch'), ['web', '--ui', values.mode === 'legacy' ? 'legacy' : 'spa', '--host', '127.0.0.1', '--port', port,
      '--base-path', values.mode === 'legacy' ? '/' : '/nested/', '--data-dir', installation.data, ...(frontendOrigin ? ['--dev-frontend-origin', frontendOrigin] : []), ...(gitImportRoot ? ['--git-import-root', gitImportRoot] : [])]];
  application = startOwned(command, args, {
    cwd: installation.working, env: installation.environment, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const applicationClosed = new Promise(resolve => application.once('close', resolve));
  applicationOutputClosed.set(application, applicationClosed);
  const observeStdout = serverCanary.stream();
  const observeStderr = serverCanary.stream();
  application.stdout.on('data', (chunk) => { observeStdout(chunk); applicationOutput = (applicationOutput + chunk).slice(-1048576); serverLog = (serverLog + chunk).slice(-2097152); });
  application.stderr.on('data', (chunk) => { observeStderr(chunk); applicationError = (applicationError + chunk).slice(-1048576); phases?.push(chunk); serverLog = (serverLog + chunk).slice(-2097152); });
  const origin = await waitFor(() => {
    if (application.exitCode !== null || application.signalCode !== null) throw new Error(`Packaged application exited: ${completeProcessTail(applicationError, 1048576)}`);
    return applicationOutput.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
  }, 'packaged application listener');
  const basePath = values.mode === 'legacy' ? '/' : '/nested/';
  credentials.addOrigin(origin, basePath);
  if (frontendOrigin) credentials.addOrigin(frontendOrigin, basePath);
  console.log(`Packaged application ready: ${origin}${basePath}`);
  return origin;
}

async function restartScaleApplication(installation, { forceScan = false } = {}) {
  await stop(application);
  const startupStarted = performance.now();
  const inheritedJavaOptions = installation.environment.JAVA_TOOL_OPTIONS ?? '';
  assert.doesNotMatch(inheritedJavaOptions,
    /-Ddecomp\.web\.(?:dashboardSeedDisabled|diagnosticJobCollectionDeadlineMillis)(?:=|\s|$)/,
    'Packaged installation must not inherit the forced-scan diagnostic configuration');
  const diagnosticDeadlineMillis = 1;
  const environment = forceScan ? { ...installation.environment, JAVA_TOOL_OPTIONS:
    [inheritedJavaOptions, '-Ddecomp.web.dashboardSeedDisabled=true',
      `-Ddecomp.web.diagnosticJobCollectionDeadlineMillis=${diagnosticDeadlineMillis}`].filter(Boolean).join(' ') } : installation.environment;
  const freshOrigin = await launchApplication({ ...installation, environment }, '0');
  if (forceScan) {
    await waitFor(() => applicationError.includes(`Web diagnostic job collection deadline: ${diagnosticDeadlineMillis} ms (default 5000 ms, dashboard seed disabled)`),
      'effective forced-scan deadline diagnostic', 5000);
  }
  const bootstrapUrl = await waitFor(() => applicationOutput.split(/\s+/)
    .find((part) => part.startsWith(freshOrigin + '/nested/#bootstrap=')), 'fresh-process local bootstrap handoff');
  const token = new URL(bootstrapUrl).hash.slice('#bootstrap='.length);
  assert.ok(token, 'Fresh packaged process did not issue a bootstrap token');
  sensitiveValues.push(token);
  const response = await fetch(freshOrigin + '/nested/api/v1/session', {
    method: 'POST',
    headers: { Origin: freshOrigin, Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  });
  assert.equal(response.status, 200, 'Fresh-process benchmark session exchange failed');
  const cookieHeader = response.headers.getSetCookie?.().find((value) => value.startsWith('decomp_session_'));
  assert.ok(cookieHeader, 'Fresh-process session response did not set its HttpOnly cookie');
  const cookiePair = cookieHeader.split(';', 1)[0];
  const separator = cookiePair.indexOf('=');
  assert.ok(separator > 0, 'Fresh-process session cookie is malformed');
  const sessionCookie = { name: cookiePair.slice(0, separator), value: cookiePair.slice(separator + 1),
    path: '/nested/', secure: false, httpOnly: true, sameSite: 'Strict' };
  sensitiveValues.push(sessionCookie.value);
  assert.ok(sessionCookie.value, 'Fresh-process session cookie is empty');
  const csrf = (await response.json()).data?.csrfToken;
  assert.equal(typeof csrf, 'string', 'Fresh-process session omitted the CSRF credential');
  assert.ok(csrf.length, 'Fresh-process session issued an empty CSRF credential');
  sensitiveValues.push(csrf);
  let deadlineConfiguration;
  if (forceScan) {
    const expected = new RegExp(`^Web diagnostic job collection deadline: ${diagnosticDeadlineMillis} ms \\(default 5000 ms, dashboard seed disabled\\)$`, 'm');
    assert.match(applicationError, expected, 'Forced-scan process must report its effective diagnostic deadline configuration');
    deadlineConfiguration = { diagnostic: true, dashboardSeedDisabled: true,
      requestedMillis: diagnosticDeadlineMillis, effectiveMillis: diagnosticDeadlineMillis, productionDefaultMillis: 5000 };
  } else {
    deadlineConfiguration = { diagnostic: false, dashboardSeedDisabled: false,
      requestedMillis: null, effectiveMillis: 5000, productionDefaultMillis: 5000,
      verifiedBy: 'no diagnostic JVM properties inherited; WebJobCollectionDeadline default' };
  }
  const observationPrefix = 'Web job-library startup observation: ';
  const observationLines = applicationError.split(/\r?\n/).filter((line) => line.startsWith(observationPrefix));
  assert.equal(observationLines.length, 1, 'Fresh scale process must emit exactly one successful startup-seed observation');
  const seedDiagnostic = observationLines[0].slice(observationPrefix.length);
  let startupObservation;
  try { startupObservation = JSON.parse(seedDiagnostic); }
  catch (error) { throw new Error('Fresh scale process emitted malformed startup-seed observation JSON', { cause: error }); }
  assert.deepEqual(Object.keys(startupObservation).sort(),
    ['initializationMs', 'schemaVersion', 'seedBytes', 'seedRows', 'seedStatus'].sort(),
    'Startup-seed observation must use the bounded version 1 schema');
  assert.equal(startupObservation.schemaVersion, 1, 'Unsupported startup-seed observation schema');
  assert.ok(['seeded', 'disabled', 'ineligible', 'no-data'].includes(startupObservation.seedStatus),
    'Startup-seed observation has an unknown state');
  for (const field of ['seedRows', 'seedBytes', 'initializationMs']) {
    assert.ok(Number.isSafeInteger(startupObservation[field]) && startupObservation[field] >= 0,
      `Startup-seed observation ${field} must be a nonnegative safe integer`);
  }
  return { serverPid: application.pid, processId: `${application.pid}:${freshOrigin}`, browserOrigin: freshOrigin,
    sessionCookie, startupMs: Math.round(performance.now() - startupStarted), seedDiagnostic, startupObservation,
    forceScan, deadlineConfiguration };
}

async function removeOwnedWork() {
  if (!work) return;
  if (await fs.stat(join(work, '.packaged-browser-owned')).then(() => true, () => false)) {
    execFileSync(values.python, [installHelper, 'cleanup', '--work', work, '--owner-token', ownerToken]);
  } else await fs.rmdir(work); // Only an empty directory if preparation never initialized it.
  work = undefined;
}

// Budget peaks are sampled during a journey: page heaps reset on navigation and a restarted JVM
// starts a new RSS high-water mark, so only maxima retained across samples are comparable.
async function samplePeaks() {
  let peakBrowserHeapBytes;
  for (const target of targets.filter((item) => !item.cspProbe)) {
    const heap = await cdp.call('Runtime.getHeapUsage', {}, target.sessionId).catch(() => null);
    if (heap) peakBrowserHeapBytes = Math.max(peakBrowserHeapBytes ?? 0, heap.usedSize);
  }
  const server = application && application.exitCode === null && application.signalCode === null ? await processResources(application.pid) : {};
  peakTracker.observe({ peakBrowserHeapBytes, ...server });
}

async function qualifyBudgets(measurements) {
  const baseline = values['budget-baseline'] ? await readBaseline(values['budget-baseline'], budgetFixture, budgetDocument) : null;
  report.budgets = { ...evaluateBudgets(budgetDocument, budgetFixture, measurements, baseline), jvmOptions: BUDGET_HEAP, measurementVersion: SCALE_MEASUREMENT_VERSION };
  assertBudgets(report.budgets);
}

async function writeArtifact(name, text) {
  try { await fs.writeFile(join(root, name), text); } catch (error) {
    report.status = 'failed';
    report.artifactErrors = [...(report.artifactErrors ?? []), `${name}: ${safeDiagnostic(error.message)}`];
    process.exitCode = 1;
  }
}

async function retainFailurePages() {
  report.failureScreenshots = [];
  report.failureScreenshotExclusions = [];
  const candidates = [lastTarget, ...targets.filter(target => !target.cspProbe && target !== lastTarget)].filter(Boolean).slice(0, 8);
  for (const [index, target] of candidates.entries()) {
    if (!target.initializationComplete) continue;
    const name = index === 0 ? 'failure.png' : `failure-${index}.png`;
    try {
      if (await capturePageIsSafe(target) !== true) {
        report.failureScreenshotExclusions.push({ name, reason: 'Uncleared fragment, unavailable page or sensitive content' });
        continue;
      }
      if (index === 0) {
        if (report.failureScreenshot !== name) continue;
      } else {
        await capture(target, name, 'failure-diagnostic', null);
      }
      report.failureScreenshots.push(name);
      const textName = name.replace(/\.png$/, '.txt');
      const pageText = await evaluate(target, 'document.body.innerText');
      if (typeof pageText !== 'string') continue;
      await writeArtifact(textName, safeDiagnostic(pageText).slice(0, 262144));
      report.failureScreenshots.push(textName);
    } catch {
      report.failureScreenshotExclusions.push({ name, reason: 'Attached page unavailable within the bounded DevTools request deadline' });
    }
  }
}

async function residualProcesses() {
  const owned = [root, profile, work, browserTmp, report.workDirectory].filter(Boolean);
  const residual = [];
  for (const pid of ownedProcessIds) {
    try { process.kill(pid, 0); residual.push({ pid, reason: 'owned process still exists' }); } catch (error) {
      if (error.code !== 'ESRCH') residual.push({ pid, reason: `owned process state unknown: ${error.code}` });
    }
  }
  let entries = [];
  try { entries = await fs.readdir('/proc'); } catch { return residual; }
  for (const entry of entries) {
    if (!/^\d+$/.test(entry) || Number(entry) === process.pid) continue;
    const [cwd, command] = await Promise.all([fs.readlink(`/proc/${entry}/cwd`).catch(() => ''),
      fs.readFile(`/proc/${entry}/cmdline`).then((bytes) => bytes.toString().replaceAll('\0', ' ')).catch(() => '')]);
    if (owned.some((path) => cwd.startsWith(path) || command.includes(path))) {
      residual.push({ pid: Number(entry), reason: 'process references an owned directory', command: safeDiagnostic(command).slice(0, 300) });
    }
  }
  return residual;
}

/** The control passes only when the deliberate failure produced complete, sanitized, cleaned-up evidence. */
async function verifyFailureControl() {
  const read = (name) => fs.readFile(join(root, name), 'utf8');
  const problems = [];
  const expect = (condition, problem) => { if (!condition) problems.push(problem); };
  expect(report.status === 'failed' && String(report.error).includes(FAILURE_SENTINEL), 'the deliberate failure was not the recorded failure');
  expect(report.failureScreenshot === 'failure.png' && (await fs.stat(join(root, 'failure.png')).then((stat) => stat.size > 0, () => false)), 'no failure screenshot');
  const consoleText = await read('console.json').catch(() => '');
  expect(consoleText.includes(FAILURE_PROBE), 'browser console was not captured');
  const log = await read('server.log').catch(() => '');
  expect(log.includes('Serving decomp_engine') && log.includes('#bootstrap=[redacted]'), 'sanitized server log is missing');
  expect(sensitiveValues.length > 0 && sensitiveValues.every((value) => !log.includes(value) && !consoleText.includes(value)), 'server log or console retained a credential');
  const traceText = await read('trace.json').catch(() => '[]');
  expect(artifactCanary && [log, consoleText, traceText, report.error].every(text => text.includes('[redacted]') && !text.includes(artifactCanary)),
    'the fixture canary was not redacted from every injected failure surface');
  for (const index of [1, 2, 3]) {
    expect(report.failureScreenshotExclusions?.some(entry => entry.name === `failure-${index}.png`) &&
      !(await fs.stat(join(root, `failure-${index}.png`)).then(() => true, () => false)) &&
      !(await fs.stat(join(root, `failure-${index}.txt`)).then(() => true, () => false)), 'a credential or canary page was captured as a failure artifact');
  }
  expect(failureCredentials.length === 2 && failureCredentials.every(value => sensitiveValues.includes(value)), 'session and CSRF credentials were not observed from traffic');
  const steps = JSON.parse(traceText);
  expect(steps.some((step) => step.label === 'failure-control console capture' && step.outcome === 'satisfied'), 'trace omitted the console observation');
  expect(steps.at(-1)?.label === 'failure-control canary page' && steps.at(-1).outcome === 'satisfied', 'trace omitted the excluded page observation');
  expect(report.shutdownConfirmed === true && report.workCleanupConfirmed === true && report.workRetained === false, 'owned work was not removed');
  expect(!(await fs.stat(report.workDirectory).then(() => true, () => false)) && !(await fs.stat(profile).then(() => true, () => false)), 'extraction or profile directory remains');
  expect(report.residualProcesses.length === 0, 'an owned process remains');
  expect(!report.artifactErrors?.length, 'an artifact could not be written');
  report.failureControl = { expectedFailureObserved: problems.length === 0, problems };
  if (problems.length === 0) {
    report.status = 'passed';
    process.exitCode = 0;
    console.log('Deliberate failure produced screenshot, console, sanitized server log and trace, and cleanup was confirmed.');
  } else {
    report.status = 'failed';
    process.exitCode = 1;
  }
}

try {
  report.tools.chromeSha256 = await fileHash(chromeBinary);
  let installation = await prepareArchive(values.mode === 'upgrade' ? values['previous-archive'] : archive);
  recordInstallation(installation);
  const { manifest, data } = installation;
  const legacyFixture = values.mode === 'legacy' ? await seedLegacy(data) : null;
  const logFixture = values.mode === 'logs' ? await seedLogs(data) : null;
  const historyFixture = values.mode === 'history' ? await seedHistory(data, { includeAccepted: true, includeNavigation: true }) : null;
  const artifactFixture = values.mode === 'artifacts' ? await seedArtifacts(data, values.python, fileHash) : null;
  if (artifactFixture) installation.environment.JAVA_OPTS = `-Xmx${artifactHeapBytes} -XX:+PrintCommandLineFlags`;
  const sourcesFixture = values.mode === 'sources' ? await seedSources(data) : null;
  const restartFixture = values.mode === 'restart' ? await seedHistory(data) : null;
  const scaleFixture = values.mode === 'scale' ? await seedScale(data) : null;
  const gitScaleFixture = values.mode === 'git-scale' ? await seedGitScale({ repo, root: installation.work }) : null;
  const structureFixture = values.mode === 'structure' ? await seedStructure(data) : null;
  const liveFixture = values.mode === 'live' ? await seedLive(data) : null;
  const populated = !!(artifactFixture || logFixture || historyFixture || restartFixture || sourcesFixture || scaleFixture || structureFixture || liveFixture);
  const libraryText = (logFixture || historyFixture || restartFixture) ? 'synthetic-history.elf' : (sourcesFixture || artifactFixture) ? 'synthetic-sources.elf' : scaleFixture ? 'synthetic-project-09999.elf'
    : structureFixture ? 'synthetic-structure.elf'
    : liveFixture ? 'live-dashboard-2.elf' : 'No uploaded jobs yet.';
  let developmentPort;
  let browserOrigin;
  if (values.mode === 'proxy') {
    const reservation = createHttpServer();
    await new Promise((resolve, reject) => {
      reservation.once('error', reject);
      reservation.listen(0, '127.0.0.1', resolve);
    });
    developmentPort = reservation.address().port;
    await new Promise((resolve, reject) => reservation.close((error) => error ? reject(error) : resolve()));
    browserOrigin = `http://127.0.0.1:${developmentPort}`;
  }
  const origin = await launchApplication(installation, '0', values.mode === 'proxy' ? browserOrigin : undefined, gitScaleFixture?.importRoot);
  report.origin = origin;
  browserOrigin ??= origin;
  const observeNativeVisibility = values.mode === 'restart';
  if (observeNativeVisibility && !process.env.DISPLAY) {
    throw new Error('restart mode requires a real X display; run it under xvfb-run rather than emulating visibility');
  }
  report.browserDisplayMode = observeNativeVisibility ? 'headful-x11' : 'headless';

  // Chrome places SingletonSocket under TMPDIR. Keep it short enough even on hosted
  // runners whose checkout path is /home/runner/work/<repo>/<repo>.
  browserTmp = await fs.mkdtemp(join(repo, '.ct-'));
  const browserTmpForProcess = relative(repo, browserTmp);
  assert(!isAbsolute(browserTmpForProcess) && browserTmpForProcess !== '..' && !browserTmpForProcess.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`),
    'Browser temporary directory must remain inside the repository');
  report.browserTempDirectory = browserTmp;
  await fs.mkdir(profile);
  browser = startOwned(chromeBinary, [...(observeNativeVisibility ? [] : ['--headless=new']), '--disable-gpu', ...(values['no-sandbox'] ? ['--no-sandbox'] : []), '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-extensions', '--disable-default-apps', '--disable-sync', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1', `--user-data-dir=${profile}`, 'about:blank'], {
    cwd: repo, env: { ...process.env, TMPDIR: browserTmpForProcess }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  browser.stderr.on('data', (chunk) => { browserError = (browserError + chunk).slice(-1048576); });
  const portFile = await waitFor(async () => {
    if (browser.exitCode !== null || browser.signalCode !== null) throw new Error(`Browser exited: ${completeProcessTail(browserError, 1048576)}`);
    try { return await fs.readFile(join(profile, 'DevToolsActivePort'), 'utf8'); } catch { return false; }
  }, 'Chrome DevTools listener');
  const [port, socketPath] = portFile.trim().split('\n');
  const socket = await connectDevTools(`ws://127.0.0.1:${port}${socketPath}`);
  cdp = new CdpProtocol(socket, { lifecycle: targetLifecycle });
  cdp.on('Target.targetCreated', ({ targetInfo }) => cdpDiagnostics.targetEvent('target-created', {
    targetId: targetInfo?.targetId, targetType: targetInfo?.type, attached: targetInfo?.attached,
  }));
  cdp.on('Target.targetDestroyed', ({ targetId }) => cdpDiagnostics.targetEvent('target-destroyed', { targetId }));
  cdp.on('Target.attachedToTarget', ({ sessionId, targetInfo }) => cdpDiagnostics.targetEvent('target-attached', {
    targetId: targetInfo?.targetId, sessionId, targetType: targetInfo?.type, attached: targetInfo?.attached,
  }));
  cdp.on('Target.detachedFromTarget', ({ sessionId, targetId }) => cdpDiagnostics.targetEvent('target-detached', { targetId, sessionId }));
  // Target.targetCrashed is only delivered with discovery on; it records loss events, it opens nothing.
  const discoveryStarted = performance.now();
  try {
    await cdp.call('Target.setDiscoverTargets', { discover: true });
    report.targetDiscoveryMonitoring = { outcome: 'success', elapsedMs: Math.max(0, Math.round(performance.now() - discoveryStarted)) };
  } catch (error) {
    report.targetDiscoveryMonitoring = { outcome: error?.message === 'DevTools deadline: Target.setDiscoverTargets' ? 'deadline' : 'protocol-error',
      elapsedMs: Math.max(0, Math.round(performance.now() - discoveryStarted)) };
    throw error;
  }
  report.browser = await cdp.call('Browser.getVersion');
  report.browserSandboxDisabled = values['no-sandbox'];
  report.cspDetectorProbe = await qualifyCspDetector();
  if (values.mode === 'failure') {
    // Negative control: exercise the real failure path with a credential on screen-adjacent output.
    const bootstrapUrl = await waitFor(() => applicationOutput.split(/\s+/).find((part) => part.startsWith(origin + '/nested/#bootstrap=')), 'failure-control bootstrap handoff');
    sensitiveValues.push(new URL(bootstrapUrl).hash.slice('#bootstrap='.length));
    const tab = await makeTarget();
    await cdp.call('Page.navigate', { url: bootstrapUrl }, tab.sessionId);
    await ready(tab, `document.body.innerText.includes('Local session connected.')`, 'failure-control authenticated home');
    const { cookies } = await cdp.call('Network.getCookies', { urls: [origin + '/nested/'] }, tab.sessionId);
    const cookie = cookies.find(item => item.name.startsWith('decomp_session_'))?.value;
    const csrf = await evaluate(tab, `fetch('/nested/api/v1/bootstrap', { headers: { Accept: 'application/json' } })
      .then(response => response.json()).then(document => document.data.csrfToken)`);
    failureCredentials = [cookie, csrf];
    await waitFor(async () => {
      await credentials.flush();
      return failureCredentials.every(value => value && sensitiveValues.includes(value));
    }, 'failure-control credential observation');
    for (const value of [artifactCanary, ...failureCredentials]) {
      await evaluate(tab, `console.error(${JSON.stringify(FAILURE_PROBE.padEnd(1985, ' ') + value)})`);
    }
    await waitFor(() => [artifactCanary, ...failureCredentials].every(value =>
      tab.console.some(entry => entry.text.startsWith(FAILURE_PROBE) && entry.text.includes(value))), 'failure-control console capture');
    await evaluate(tab, `location.hash = '#main'`);
    // Synthetic leak: raw console/log/error/trace must be detected here but redacted in artifacts.
    const probes = [cookie, csrf, artifactCanary];
    serverLog += `failure-control values: ${probes.join(' ')}\n`;
    for (const value of probes) {
      await waitFor(() => true, 'failure-control artifact'.padEnd(185, ' ') + value);
      const leaked = await makeTarget();
      await cdp.call('Page.navigate', { url: `${origin}/nested/` }, leaked.sessionId);
      await ready(leaked, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'failure-control canary page');
      await evaluate(leaked, `document.body.append(document.createTextNode(${JSON.stringify(value)}))`);
    }
    lastTarget = tab; // A safe #main capture and three separate excluded pages.
    throw new Error(`${FAILURE_SENTINEL}: ${probes.join(' ')}`);
  }
  if (values.mode === 'workflow') {
    const requiredTransfers = [];
    report.workflow = await qualifyWorkflow({ requiredTransfers, installation, makeTarget, cdp, evaluate, ready, waitFor, delay, capture,
      origin, launch: () => launchApplication(installation, new URL(origin).port), stop: () => stopApplication(application),
      bootstrapUrl: () => applicationOutput.split(/\s+/).find((part) => part.startsWith(origin + '/nested/#bootstrap=')),
      sensitiveValues, repo, python: values.python, sample: samplePeaks });
    report.jobDataCreated = true;
    await samplePeaks('journey end');
    const pages = targets.filter((target) => !target.cspProbe);
    report.budgetSamples = peakTracker.samples();
    await qualifyBudgets({ ...peakTracker.peaks(), apiPayloadBytesTotal: measureWorkflowTransfers(pages, requiredTransfers) });
  }
  if (legacyFixture) {
    const tab = await makeTarget({ stage: 'legacy' });
    const bootstrapUrl = await waitFor(() => applicationOutput.split(/\s+/).find(part => part.startsWith(origin + '/login#bootstrap=')), 'legacy local bootstrap handoff');
    sensitiveValues.push(new URL(bootstrapUrl).hash.slice('#bootstrap='.length));
    report.legacy = await qualifyLegacy({ fixture: legacyFixture, origin, bootstrapUrl, tab, cdp, evaluate, ready, makeTarget });
    report.requests.legacy = tab.requests;
  }
  if (values.mode === 'upgrade') {
    const previous = installation;
    report.upgrade = { previous: installationIdentity(previous), phase: 'previous-home', requestInterception: false };
    const previousRuntime = previous.manifest.files.find((entry) => /^assets\/Runtime-.+\.js$/.test(entry.path));
    assert.ok(previousRuntime, 'Previous package must contain a Runtime lazy chunk');
    const previousRuntimeUrl = `${origin}/nested/assets/ui/${previousRuntime.path}`;
    const tab = await makeTarget({ cacheEnabled: true });
    await cdp.call('Page.navigate', { url: `${origin}/nested/` }, tab.sessionId);
    await ready(tab, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'previous packaged home');
    assert.equal(await evaluate(tab, `document.querySelector('meta[name="decomp-ui-build"]')?.content`), previous.manifest.buildId);
    assert.equal(await evaluate(tab, `document.querySelector('meta[name="decomp-application-version"]')?.content`), previous.manifest.applicationVersion);
    assert.equal(tab.requests.filter((entry) => entry.url === previousRuntimeUrl).length, 0, 'Previous Runtime chunk was loaded before replacement');
    // A second target uses the same owned browser profile and real HTTP cache.
    // Keep the original old tab alive with its lazy Runtime still unrequested.
    const cacheProbe = await makeTarget({ cacheEnabled: true });
    await cdp.call('Page.navigate', { url: `${origin}/nested/` }, cacheProbe.sessionId);
    await ready(cacheProbe, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'cached previous packaged home');
    assert.equal(await evaluate(cacheProbe, `document.querySelector('meta[name="decomp-ui-build"]')?.content`), previous.manifest.buildId);
    await delay(100); // Drain already-produced DevTools resource/cache events.
    report.upgrade.cachedBootstrap = qualifyUpgradeCache(previous.manifest, `${origin}/nested/assets/ui/`, {
      cacheEnabled: cacheProbe.cacheEnabled, coldResponses: tab.cacheResponses,
      requests: cacheProbe.cacheRequests, responses: cacheProbe.cacheResponses,
      cacheRequestIds: [...cacheProbe.cacheRequestIds],
    });
    assert.equal(cacheProbe.requests.filter((entry) => entry.url === previousRuntimeUrl).length, 0, 'Cache warm-up loaded the old lazy Runtime');
    await cdp.call('Page.bringToFront', {}, tab.sessionId);
    lastTarget = tab;
    await capture(tab, 'upgrade-previous-home.png', 'upgrade-previous-home');

    // The tab and its old entry module remain alive. Only the owned JVM and its
    // extracted install are replaced; no browser request is intercepted.
    await stop(application);
    report.upgrade.previousShutdownConfirmed = true;
    assert.deepEqual(await snapshot(previous.app), previous.before, 'Previous installation bytes changed');
    assert.equal(await fs.stat(previous.data).then(() => true, () => false), false, 'Previous public browsing created job data');
    report.upgrade.previousInstallationUnchanged = true;
    await removeOwnedWork();
    report.upgrade.previousWorkCleanupConfirmed = true;
    report.upgrade.phase = 'prepare-current';
    installation = await prepareArchive(archive);
    recordInstallation(installation);
    report.upgrade.current = installationIdentity(installation);
    const pair = qualifyUpgrade(previous.manifest, installation.manifest);
    assert.equal(pair.previousRuntime.path, previousRuntime.path);
    report.upgrade.previousLazyChunk = pair.previousRuntime.path;
    report.upgrade.currentLazyChunk = pair.currentRuntime.path;
    const replacementOrigin = await launchApplication(installation, new URL(origin).port);
    assert.equal(replacementOrigin, origin, 'Replacement JVM did not preserve the previous origin');
    report.upgrade.phase = 'old-tab-current-server';
    assert.equal(await evaluate(tab, `document.querySelector('meta[name="decomp-ui-build"]')?.content`), previous.manifest.buildId);
    assert.equal(tab.requests.filter((entry) => entry.type === 'Document').length, 1, 'Old tab reloaded during server replacement');
    assert.equal(tab.requests.filter((entry) => entry.url === previousRuntimeUrl).length, 0, 'Old lazy chunk was requested before navigation');
    await evaluate(tab, `document.querySelector('a[href="/nested/runtime"]').click()`);
    await ready(tab, `document.querySelector('h1')?.textContent === 'This view is unavailable' && document.querySelector('#asset-notice-title')?.textContent === 'The application may have updated'`, 'actual old-tab version notice');
    await delay(5000);
    const warning = await evaluate(tab, `(() => {
      const visibleInViewport = element => {
        if (!element || element.getClientRects().length === 0) return false;
        for (let ancestor = element; ancestor; ancestor = ancestor.parentElement) {
          const style = getComputedStyle(ancestor);
          if (style.display === 'none' || style.visibility !== 'visible' || Number(style.opacity) <= 0) return false;
        }
        const bounds = element.getBoundingClientRect();
        if (bounds.width <= 0 || bounds.height <= 0 || bounds.left < 0 || bounds.top < 0 ||
          bounds.right > document.documentElement.clientWidth || bounds.bottom > window.innerHeight) return false;
        const hit = document.elementFromPoint(bounds.left + bounds.width / 2, bounds.top + bounds.height / 2);
        return hit !== null && element.contains(hit);
      };
      const reload = [...document.querySelectorAll('button')].find(button => button.textContent === 'Reload application');
      return { notices: document.querySelectorAll('[role="alert"]').length, text: document.body.innerText,
        reloadEnabled: !!reload && !reload.matches(':disabled'),
        noticeTitleWithinViewport: visibleInViewport(document.querySelector('#asset-notice-title')),
        reloadControlWithinViewport: visibleInViewport(reload) };
    })()`);
    assert.equal(warning.notices, 1);
    assert.equal(warning.reloadEnabled, true);
    assert.equal(warning.noticeTitleWithinViewport, true);
    assert.equal(warning.reloadControlWithinViewport, true);
    assert.ok(warning.text.includes(previous.manifest.buildId), 'Version notice lost the old tab build identity');
    assert.equal(tab.requests.filter((entry) => entry.url === previousRuntimeUrl).length, 1, 'Old lazy chunk was automatically retried');
    assert.ok(tab.responses.some((entry) => entry.url === previousRuntimeUrl && entry.status === 404), 'Replacement JVM did not return the real missing-asset 404');
    assert.equal(tab.requests.filter((entry) => entry.type === 'Document').length, 1, 'Old tab automatically reloaded');
    assert.ok(tab.requests.every((entry) => ['GET', 'HEAD'].includes(entry.method)), 'Upgrade recovery sent a mutation');
    assert.deepEqual(tab.exceptions, []);
    await capture(tab, 'upgrade-version-notice.png', 'upgrade-version-notice');
    try {
      await evaluate(tab, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Reload application').click()`);
    } catch (error) {
      if (!/context|navigat/i.test(error.message)) throw error;
    }
    const current = installation.manifest;
    await ready(tab, `document.querySelector('h1')?.textContent === 'Runtime status' && document.body.innerText.includes(${JSON.stringify(current.buildId)}) && document.querySelectorAll('[role="alert"]').length === 0`, 'explicit reload into current packaged Runtime');
    await delay(1000);
    assert.equal(await evaluate(tab, `document.querySelector('meta[name="decomp-ui-build"]')?.content`), current.buildId);
    assert.equal(await evaluate(tab, `document.querySelector('meta[name="decomp-application-version"]')?.content`), current.applicationVersion);
    assert.equal(await evaluate(tab, 'location.pathname'), '/nested/runtime');
    assert.ok(await evaluate(tab, `document.body.innerText.includes(${JSON.stringify(current.applicationVersion)})`));
    assert.equal(tab.requests.filter((entry) => entry.type === 'Document').length, 2, 'Explicit upgrade reload was not exactly one document request');
    assert.equal(tab.requests.filter((entry) => entry.url === previousRuntimeUrl).length, 1, 'Reload repeated the stale lazy import');
    assert.ok(tab.responses.some((entry) => entry.url === `${origin}/nested/assets/ui/${pair.currentRuntime.path}` && entry.status === 200), 'Current Runtime chunk did not load successfully');
    assert.ok(tab.requests.every((entry) => ['GET', 'HEAD'].includes(entry.method)), 'Explicit reload sent a mutation');
    assert.ok(tab.requests.every((entry) => entry.url.startsWith(origin + '/')), 'Upgrade fetched an external dependency');
    assert.ok(cacheProbe.requests.every((entry) => ['GET', 'HEAD'].includes(entry.method)), 'Cache warm-up tab sent a later mutation');
    assert.ok(cacheProbe.requests.every((entry) => entry.url.startsWith(origin + '/')), 'Cache warm-up tab fetched an external dependency');
    assert.deepEqual(cacheProbe.exceptions, []);
    assert.deepEqual(tab.exceptions, []);
    assert.equal(await fs.stat(installation.data).then(() => true, () => false), false, 'Current public browsing created job data');
    await capture(tab, 'upgrade-current-runtime.png', 'upgrade-current-runtime');
    Object.assign(report.upgrade, { phase: 'recovered-current', sameOrigin: origin, basePath: '/nested/',
      sameTabPreserved: true, oldLazyResponseStatus: 404, warningCount: 1, observationSeconds: 5,
      automaticReloads: 0, automaticChunkRetries: 0, explicitReloadDocumentRequests: 1,
      recoveredCurrentBuild: true, mutationRequests: 0, noticeTitleWithinViewport: true, reloadControlWithinViewport: true });
    report.requests.upgrade = tab.requests;
    report.requests.upgradeCacheWarm = cacheProbe.requests;
    report.jobDataCreated = false;
  }
  if (restartFixture) {
    const restartApplication = async () => {
      const previous = application;
      const signalsSent = ['SIGTERM'];
      previous.kill('SIGTERM');
      await waitFor(() => previous.exitCode !== null || previous.signalCode !== null, 'graceful SIGTERM exit', 30000);
      const exit = assertGracefulShutdown({ signalsSent, exitCode: previous.exitCode, signalCode: previous.signalCode });
      const restartedOrigin = await launchApplication(installation, new URL(origin).port);
      return { origin: restartedOrigin, exit };
    };
    const captureSafe = async (target, name, phase) => {
      const safe = await capturePageIsSafe(target);
      assert.ok(safe, 'Refusing to capture a page with a bootstrap fragment or visible credential');
      await capture(target, name, phase);
    };
    const restarted = await qualifyRestart({ fixture: restartFixture, origin, makeTarget, cdp, evaluate, ready, waitFor, delay,
      readOutput: () => applicationOutput, restartApplication, captureSafe, sensitiveValues,
      sessionSemantics: await loadSessionSemanticsGate(captureSafe, origin) });
    report.restart = restarted.evidence;
    report.requests.restart = restarted.requests;
    report.jobDataCreated = true;
  }
  if (values.mode === 'audit') {
    const audit = await qualifyAudit({ origin, repo, manifest, evidenceDirectory: root, cdp, makeTarget, evaluate, ready, capture, delay,
      profile: values.profile });
    report.audit = audit;
    await delay(100); // Drain resource events from the last measured target.
    const interactionPages = auditFixtures(repo, manifest.buildId).pages;
    report.auditVerdict = assertAudit(audit, manifest,
      targets.filter((target) => !target.cspProbe).flatMap((target) => target.responses), origin, undefined,
      { interactionPages, extraInteractionContexts: chromiumSupplementalInteractionContexts(interactionPages), profile: values.profile });
    const compact = compactJobFilterAuditEvidence(audit);
    if (compact !== audit) {
      // Keep the original windows and reads alongside their compact timing representation.
      report.auditReadEvidence = { fulfilled: audit.fulfilled, jobFilter: audit.jobFilter, fileOpen: audit.fileOpen };
      report.audit = compact;
    }
    assert.deepEqual(report.auditVerdict.failures, [], `Packaged audit failures:\n${report.auditVerdict.failures.join('\n')}`);
    assert.ok(targets.filter((target) => !target.cspProbe).every((target) => target.requests.every((entry) => entry.url.startsWith(origin + '/') || entry.url.startsWith('data:'))), 'Audit fetched an external dependency');
    assert.equal(await fs.stat(data).then(() => true, () => false), false, 'Fixture-backed audit created job data');
    report.jobDataCreated = false;
  }
  if (values.mode === 'public' || values.mode === 'session' || values.mode === 'upload' || values.mode === 'metadata' || values.mode === 'history' || values.mode === 'logs' || values.mode === 'sources' || values.mode === 'scale' || values.mode === 'structure' || values.mode === 'live') {
    const identityExpression = `(() => ({ buildId: document.querySelector('meta[name="decomp-ui-build"]')?.content, applicationVersion: document.querySelector('meta[name="decomp-application-version"]')?.content, page: location.pathname, text: document.body.innerText }))()`;
    const home = await makeTarget({ stage: 'home' });
    await cdp.call('Page.navigate', { url: `${origin}/nested/` }, home.sessionId);
    await ready(home, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'rendered packaged home');
    await ready(home, `document.activeElement === document.querySelector('main h1')`, 'home heading focus');
    assert.equal(await evaluate(home, `document.querySelectorAll('main').length`), 1, 'Shell must expose one main landmark');
    assert.equal(await evaluate(home, `document.title`), 'Jobs · Decomp Workbench');
    await evaluate(home, `document.querySelector('.skip-link').focus()`);
    const skip = await evaluate(home, `(() => {
      const link = document.querySelector('.skip-link');
      const box = link.getBoundingClientRect();
      return { href: link.getAttribute('href'), visible: box.top >= 0 && box.bottom <= innerHeight,
        outline: getComputedStyle(link).outlineWidth };
    })()`);
    assert.equal(skip.href, '#main');
    assert.equal(skip.visible, true, 'Focused skip link must be visible');
    assert.ok(parseFloat(skip.outline) >= 2, 'Focused skip link must have a visible outline');
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await ready(home, `document.activeElement === document.querySelector('main') && location.hash === '#main'`, 'keyboard skip navigation');
    const homeIdentity = await evaluate(home, identityExpression);
    assert.equal(homeIdentity.buildId, manifest.buildId);
    assert.equal(homeIdentity.applicationVersion, manifest.applicationVersion);
    const presentation = await ready(home, `(() => { const image = document.querySelector('.brand img'); return image?.complete && image.naturalWidth > 0 ? { icon: image.currentSrc, iconWidth: image.naturalWidth, bodyMargin: getComputedStyle(document.body).margin, layout: getComputedStyle(document.querySelector('.app-layout')).display } : false; })()`, 'packaged icon');
    assert.ok(presentation.icon.startsWith(`${origin}/nested/assets/ui/`));
    assert.equal(presentation.bodyMargin, '0px');
    assert.equal(presentation.layout, 'grid');
    report.archiveAssets = compareArchiveAssets(manifest, installation.jarAssets,
      await fetchArchiveAssets(manifest, `${origin}/nested/assets/ui/`));
    await capture(home, 'home.png', 'home');
    await evaluate(home, `document.querySelector('a[href="/nested/upload"]').focus()`);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await ready(home, `document.querySelector('h1')?.textContent === 'Upload a binary' && document.title === 'Upload a binary · Decomp Workbench' && document.activeElement === document.querySelector('main h1')`, 'keyboard upload route navigation and heading focus');
    assert.equal(home.requests.filter((request) => request.type === 'Document').length, 1, 'Upload client navigation reloaded the document');
    await cdp.call('Page.reload', {}, home.sessionId);
    await ready(home, `document.querySelector('h1')?.textContent === 'Upload a binary' && document.querySelector('nav[aria-label="Breadcrumbs"]')?.textContent.includes('All jobs')`, 'upload direct reload');
    await ready(home, `document.activeElement === document.querySelector('main h1')`, 'direct upload heading focus');
    assert.equal(await evaluate(home, 'location.pathname'), '/nested/upload');
    assert.equal(home.requests.filter((request) => request.method !== 'GET').length, 0);
    report.uploadRoute = { clientNavigation: true, directReload: true, pageTitle: true, breadcrumbs: true, mutationRequests: 0 };

    await evaluate(home, `document.querySelector('a[href="/nested/runtime"]').focus()`);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, home.sessionId);
    await ready(home, `document.querySelector('h1')?.textContent === 'Runtime status' && document.body.innerText.includes(${JSON.stringify(manifest.buildId)}) && document.activeElement === document.querySelector('main h1')`, 'lazy packaged Runtime identity and heading focus');
    await evaluate(home, `history.back()`);
    await ready(home, `location.pathname === '/nested/upload' && document.querySelector('main h1')?.textContent === 'Upload a binary' && document.activeElement === document.querySelector('main h1')`, 'browser Back restores upload heading focus');
    await evaluate(home, `history.forward()`);
    await ready(home, `location.pathname === '/nested/runtime' && document.querySelector('main h1')?.textContent === 'Runtime status' && document.activeElement === document.querySelector('main h1')`, 'browser Forward restores Runtime heading focus');
    const runtimeIdentity = await evaluate(home, identityExpression);
    assert.equal(runtimeIdentity.page, '/nested/runtime');
    assert.ok(runtimeIdentity.text.includes(manifest.applicationVersion));
    assert.ok(runtimeIdentity.text.includes(manifest.buildId));
    assert.ok(runtimeIdentity.text.includes('Runtime information is not connected'));
    assert.equal(home.requests.filter((entry) => entry.type === 'Document').length, 2, 'Runtime client navigation added a document load after the explicit upload reload');
    assert.deepEqual(home.exceptions, []);
    await capture(home, 'runtime.png', 'runtime');
    const runtimeAsset = manifest.files.find((entry) => /^assets\/Runtime-.+\.js$/.test(entry.path));
    assert.ok(runtimeAsset, 'Expected the runtime lazy chunk in the packaged manifest');
    const runtimeUrl = `${origin}/nested/assets/ui/${runtimeAsset.path}`;
    assert.ok(home.responses.some((entry) => entry.url === runtimeUrl && entry.status === 200));
    assert.ok(home.responses.some((entry) => entry.type === 'Stylesheet' && entry.status === 200));
    const ax = await cdp.call('Accessibility.getFullAXTree', {}, home.sessionId);
    assert.equal(ax.nodes.filter((node) => !node.ignored && node.role?.value === 'main').length, 1, 'Accessibility tree must expose one main landmark');
    assert.ok(ax.nodes.some((node) => !node.ignored && node.role?.value === 'heading' && node.name?.value === 'Runtime status'), 'Accessibility tree must expose the Runtime heading');
    report.home = { heading: 'Your work, with its evidence', ...presentation, identity: homeIdentity,
      accessibility: { mainLandmarks: 1, skipLinkKeyboard: true, visibleSkipFocus: true,
        headingFocus: ['home', 'upload', 'direct-upload', 'runtime-lazy', 'back', 'forward'], accessibilityTree: true } };
    report.runtime = { identity: runtimeIdentity, lazyChunk: runtimeAsset.path, responseStatus: 200 };
    console.log('Packaged home, CSS/icon, lazy Runtime and exact manifest identities verified.');

    const boundary = await makeTarget({ stage: 'boundary' });
    const missingRoute = '/nested/not-a-packaged-route';
    await cdp.call('Page.navigate', { url: origin + '/nested/' }, boundary.sessionId);
    await ready(boundary, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'not-found fixture home');
    await evaluate(boundary, `history.pushState({}, '', '${missingRoute}'); dispatchEvent(new PopStateEvent('popstate'))`);
    await ready(boundary, `document.querySelector('h1')?.textContent === 'This page could not be found'`, 'packaged client not-found route');
    await cdp.call('Page.reload', {}, boundary.sessionId);
    await ready(boundary, `document.readyState === 'complete' && document.body.innerText.length > 0`, 'inert missing-route reload');
    assert.ok(boundary.responses.some((response) => response.url === origin + missingRoute && response.status === 404));
    const inertRoute = '/nested/api/v1/bootstrap';
    await cdp.call('Page.navigate', { url: origin + inertRoute }, boundary.sessionId);
    await ready(boundary, `document.contentType === 'application/json' && document.body.innerText.length > 0`, 'inert API navigation');
    assert.ok(boundary.responses.some((response) => response.url === origin + inertRoute && response.status === 401));
    assert.deepEqual(boundary.exceptions, []);
    const redirect = await makeTarget({ stage: 'redirect' });
    await cdp.call('Page.navigate', { url: origin + '/nested/runtime/' }, redirect.sessionId);
    await ready(redirect, `location.pathname === '/nested/runtime' && document.querySelector('h1')?.textContent === 'Runtime status'`, 'packaged canonical route redirect');
    const redirectHops = redirect.documentRequests;
    assert.equal(redirectHops.length, 2, 'Canonical route redirect did not produce two Document request hops');
    assert.deepEqual(redirectHops.map((hop) => [hop.route, hop.status, hop.source]), [
      ['/nested/runtime/', 308, 'requestWillBeSent.redirectResponse'],
      ['/nested/runtime', 200, 'responseReceived'],
    ]);
    assert.deepEqual(redirect.exceptions, []);
    report.routeBoundaries = { notFoundClientNavigation: true, missingRouteReloadInert: true,
      inertJsonNavigation: true, canonicalRedirectDocumentHops: 2 };

    const recovery = await makeTarget({ stage: 'recovery' });
    const interceptionErrors = [];
    let intercepted = 0;
    cdp.on('Fetch.requestPaused', (event) => {
      intercepted += 1;
      cdp.call('Fetch.fulfillRequest', { requestId: event.requestId, responseCode: 404, responseHeaders: [{ name: 'Content-Type', value: 'text/plain' }], body: Buffer.from('Unavailable application chunk fixture').toString('base64') }, recovery.sessionId).catch((error) => interceptionErrors.push(error.message));
    }, recovery.sessionId);
    await cdp.call('Fetch.enable', { patterns: [{ urlPattern: runtimeUrl, requestStage: 'Request' }] }, recovery.sessionId);
    await cdp.call('Page.navigate', { url: `${origin}/nested/` }, recovery.sessionId);
    await ready(recovery, `document.querySelector('h1')?.textContent === 'Your work, with its evidence'`, 'second packaged home');
    await evaluate(recovery, `document.querySelector('a[href="/nested/runtime"]').click()`);
    await ready(recovery, `document.querySelector('h1')?.textContent === 'This view is unavailable' && document.querySelector('#asset-notice-title')?.textContent === 'The application may have updated'`, 'missing-chunk recovery notice');
    await delay(5000);
    const warning = await evaluate(recovery, `({ notices: document.querySelectorAll('[role="alert"]').length, buttons: [...document.querySelectorAll('button')].map((button) => ({text:button.textContent,disabled:button.disabled})), text: document.body.innerText })`);
    assert.equal(warning.notices, 1);
    assert.ok(warning.buttons.some((button) => button.text === 'Reload application' && !button.disabled));
    assert.ok(warning.text.includes(manifest.buildId));
    assert.equal(intercepted, 1, 'Lazy chunk was automatically retried');
    assert.equal(recovery.requests.filter((entry) => entry.type === 'Document').length, 1, 'Page reloaded automatically');
    assert.deepEqual(interceptionErrors, []);
    assert.deepEqual(recovery.exceptions, []);
    assert.ok(await evaluate(recovery, `document.querySelector('#asset-notice-title').getBoundingClientRect().top >= 0`), 'Recovery title scrolled above viewport');
    await capture(recovery, 'recovery.png', 'recovery');
    await cdp.call('Fetch.disable', {}, recovery.sessionId);
    try {
      await evaluate(recovery, `[...document.querySelectorAll('button')].find((button) => button.textContent === 'Reload application').click()`);
    } catch (error) {
      if (!/context|navigat/i.test(error.message)) throw error;
    }
    await ready(recovery, `document.querySelector('h1')?.textContent === 'Runtime status' && document.body.innerText.includes(${JSON.stringify(manifest.buildId)}) && document.querySelectorAll('[role="alert"]').length === 0`, 'explicit reload recovery');
    await delay(1000);
    assert.equal(recovery.requests.filter((entry) => entry.type === 'Document').length, 2, 'Explicit reload was not exactly one document request');
    assert.equal(intercepted, 1);
    assert.ok(recovery.responses.some((entry) => entry.url === runtimeUrl && entry.status === 200));
    const allRequests = [...home.requests, ...recovery.requests];
    assert.ok(allRequests.every((entry) => ['GET', 'HEAD'].includes(entry.method)), 'Navigation/recovery sent a mutation');
    assert.ok(allRequests.every((entry) => entry.url.startsWith(origin + '/')), 'Browser fetched an external dependency');
    assert.deepEqual(recovery.exceptions, []);
    assert.equal(await fs.stat(data).then(() => true, () => false), populated, 'Public SPA browsing changed job-root existence');
    report.recovery = { interceptedLazyChunk: runtimeAsset.path, simulatedStatus: 404, warningCount: warning.notices, observationSeconds: 5, automaticReloads: 0, automaticChunkRetries: 0, explicitReloadDocumentRequests: 1, recoveredRuntime: true, mutationRequests: 0, noticeTitleWithinViewport: true };
    report.jobDataCreated = false;
    report.requests = { normal: home.requests, boundary: boundary.requests, redirect: redirect.requests, recovery: recovery.requests };
  }

  if (values.mode === 'proxy') {
    vite = startOwned(process.execPath, [join(repo, 'frontend/node_modules/vite/bin/vite.js'), '--mode', 'backend'], {
      cwd: join(repo, 'frontend'), env: { ...process.env, DECOMP_DEV_BACKEND_ORIGIN: origin,
        DECOMP_DEV_BASE_PATH: '/nested/', DECOMP_DEV_PORT: String(developmentPort) },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    vite.stderr.on('data', (chunk) => { viteError = (viteError + chunk).slice(-1048576); });
    await waitFor(async () => {
      if (vite.exitCode !== null || vite.signalCode !== null) throw new Error(`Vite exited: ${completeProcessTail(viteError, 1048576)}`);
      try { return (await fetch(browserOrigin + '/nested/')).ok; } catch { return false; }
    }, 'explicit Vite backend proxy');
    report.frontendOrigin = browserOrigin;
    report.requests = {};
  }

  if (values.mode === 'session' || values.mode === 'upload' || values.mode === 'metadata' || values.mode === 'history' || values.mode === 'logs' || values.mode === 'sources' || values.mode === 'scale' || values.mode === 'artifacts' || values.mode === 'git-scale' || values.mode === 'structure' || values.mode === 'live' || values.mode === 'proxy') {
    const bootstrapUrl = await waitFor(() => applicationOutput.split(/\s+/).find((part) => part.startsWith(browserOrigin + '/nested/#bootstrap=')), 'local bootstrap handoff');
    const token = new URL(bootstrapUrl).hash.slice('#bootstrap='.length);
    sensitiveValues.push(token);
    const authenticated = await makeTarget({ stage: 'authenticated' });
    let hmrConnected = false;
    cdp.on('Network.webSocketFrameReceived', (event) => {
      if (event.response.payloadData.includes('"type":"connected"')) hmrConnected = true;
    }, authenticated.sessionId);
    await cdp.call('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
      const requests = []; Object.defineProperty(window, '__sessionTestRequests', { value: requests });
      const original = window.fetch;
      window.fetch = function(input, options) {
        requests.push({ path: new URL(typeof input === 'string' ? input : input.url, location.href).pathname, method: options?.method ?? 'GET', fragmentEmpty: location.hash === '' });
        return original.apply(this, arguments);
      };
    })();` }, authenticated.sessionId);
    // #1895: exact-source SessionStatus semantics, axe and trusted keyboard operation (session mode only).
    let semantics = null;
    if (values.mode === 'session') {
      await cdp.call('Page.addScriptToEvaluateOnNewDocument', { source: statusRecorderSource }, authenticated.sessionId);
      semantics = await loadSessionSemanticsGate(capture, browserOrigin);
    }
    await cdp.call('Page.navigate', { url: bootstrapUrl }, authenticated.sessionId);
    await ready(authenticated, `document.body.innerText.includes('Local session connected.')`, 'authenticated packaged session');
    if (values.mode === 'proxy') {
      await waitFor(() => hmrConnected, 'real Vite HMR connection');
      report.hmrConnected = true;
      const apiProof = await evaluate(authenticated, `fetch('/nested/api/v1/bootstrap', { credentials: 'same-origin' }).then(async response => ({ status: response.status, cors: response.headers.get('access-control-allow-origin'), buildId: (await response.json()).data.uiBuildId }))`);
      assert.equal(apiProof.status, 200);
      assert.equal(apiProof.cors, null);
      assert.equal(apiProof.buildId, manifest.buildId);
      report.backendBootstrap = apiProof;
    }
    try {
      await ready(authenticated, `document.body.innerText.includes('${libraryText}')`, 'persistent job library');
    } catch (failure) {
      // Keep the bounded route/status evidence when a seeded library fails to load.
      // Do not retain response bodies, request identifiers, or the bootstrap token.
      const visible = await evaluate(authenticated, libraryLoadDiagnosticExpression(libraryText)).catch(() => null);
      const requests = authenticated.requests.slice(-12).map(({ method, url }) => ({ method, route: urlPath(url) }));
      const responses = authenticated.responses.slice(-12).map(({ url, status }) => ({ route: urlPath(url), status }));
      throw new Error(`Persistent job library diagnostic: ${JSON.stringify({ visible, requests, responses })}`, { cause: failure });
    }
    await evaluate(authenticated, `(() => {
      const field = [...document.querySelectorAll('label')].find(label => label.textContent.startsWith('Filename or label search')).querySelector('input');
      field.value = 'absent fixture'; field.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await evaluate(authenticated, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Apply filters').click()`);
    await ready(authenticated, `document.body.innerText.includes('No jobs match these filters.')`, 'filtered empty job library');
    assert.equal(dashboardFiltersWithSnapshot(await evaluate(authenticated, 'location.search')), '?search=absent+fixture');
    await cdp.call('Page.reload', {}, authenticated.sessionId);
    await ready(authenticated, `document.body.innerText.includes('Local session connected.') && document.body.innerText.includes('No jobs match these filters.')`, 'saved job filters after reload');
    await evaluate(authenticated, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Reset filters').click()`);
    await ready(authenticated, `document.body.innerText.includes('${libraryText}')`, 'reset job library');
    assert.equal(dashboardFiltersWithSnapshot(await evaluate(authenticated, 'location.search')), '');
    report.dashboard = { emptyLibrary: !populated, populatedLibrary: populated, noMatches: true, filtersSurviveReload: true, resetFilters: true };
    // #495: documented dashboard filters through real browser Back/Forward (isolated acceptance addition).
    const searchField = `[...document.querySelectorAll('label')].find(label => label.textContent.startsWith('Filename or label search')).querySelector('input').value`;
    await evaluate(authenticated, 'history.back()');
    await ready(authenticated, `document.body.innerText.includes('No jobs match these filters.') && ${searchField} === 'absent fixture'`, 'Back restores applied dashboard filter');
    assert.equal(dashboardFiltersWithSnapshot(await evaluate(authenticated, 'location.search')), '?search=absent+fixture');
    await evaluate(authenticated, 'history.forward()');
    await ready(authenticated, `document.body.innerText.includes('${libraryText}') && ${searchField} === ''`, 'Forward restores reset dashboard filters');
    assert.equal(dashboardFiltersWithSnapshot(await evaluate(authenticated, 'location.search')), '');
    report.dashboard.filtersBackForward = true;
    if (historyFixture) {
      const row = await evaluate(authenticated, `(() => {
        const row = document.querySelector('ul[aria-label="Uploaded jobs"] li');
        const facts = Object.fromEntries([...row.querySelectorAll('dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
        return { facts, href: row.querySelector('a').getAttribute('href'), count: document.querySelector('ul[aria-label="Uploaded jobs"]').children.length };
      })()`);
      assert.equal(row.count, 1);
      assert.equal(row.href, '/nested/jobs/' + historyFixture.jobId);
      assert.equal(row.facts.Size, '64 bytes');
      assert.equal(Date.parse(row.facts.Created), Date.parse(JSON.parse(historyFixture.retained['job.json']).created_at));
      assert.equal(row.facts['Workflow state'], 'Completed');
      assert.equal(row.facts['Latest attempt'], 'run_fixture_54');
      assert.equal(row.facts['Accepted revision'], historyFixture.acceptedRevision.revisionId);
      assert.ok(row.facts.Updated);
      report.dashboard.exactRowMetadata = true;
      report.dashboard.jobAndRunIdentityDistinct = true;
    }
    const firstRequests = await evaluate(authenticated, 'window.__sessionTestRequests');
    assert.ok(firstRequests.length >= 2);
    assert.ok(firstRequests.every((request) => request.fragmentEmpty));
    assert.equal(authenticated.requests.filter((request) => request.method === 'POST').length, 1);
    assert.equal(await evaluate(authenticated, 'location.hash'), '');
    assert.equal(await evaluate(authenticated, `document.body.innerText.includes(${JSON.stringify(token)})`), false);
    const cookies = (await cdp.call('Network.getCookies', { urls: [browserOrigin + '/nested/'] }, authenticated.sessionId)).cookies;
    const localCookie = cookies.find((cookie) => cookie.path === '/nested/' && cookie.httpOnly);
    assert.ok(localCookie, 'Expected HttpOnly local session cookie');
    assert.equal(localCookie.sameSite, 'Strict');
    assert.equal(localCookie.secure, false);
    assert.equal(await evaluate(authenticated, 'localStorage.length + sessionStorage.length'), 0);
    await evaluate(authenticated, `document.querySelector('a[href="/nested/runtime"]').click()`);
    await ready(authenticated, `document.querySelector('h1')?.textContent === 'Runtime status' && document.querySelector('#server-runtime-title')?.textContent === 'Connected server'`, 'authenticated Runtime');
    assert.equal((await evaluate(authenticated, 'window.__sessionTestRequests')).length, firstRequests.length,
      'Opening Runtime issued a probe or another bootstrap request');
    // The packaged environment configures no agent: agent options report that reason, unimplemented workflows say so.
    assert.ok(await evaluate(authenticated, `(() => { const text = document.body.innerText; return text.includes('workflow-reconstruct-agent: unavailable')
      && text.includes('HARNESS_NOT_CONFIGURED') && text.includes('workflow-build: unsupported') && text.includes('WORKFLOW_NOT_IMPLEMENTED')
      && !text.includes('Workflow actions are unavailable in this preview.') && text.includes('33554432 bytes'); })()`));
    const scheduler = await evaluate(authenticated, `(() => {
      const section = document.querySelector('section[aria-labelledby="scheduler-title"]');
      return { text: section.innerText, values: Array.from(section.querySelectorAll('dd')).map(node => node.textContent), sampledAt: section.querySelector('time')?.dateTime };
    })()`);
    assert.deepEqual(scheduler.values, ['running', '0', '2', '0', '32']);
    assert.ok(scheduler.text.includes('approximate aggregate observations') && scheduler.text.includes('own approximate queue position is shown on its attempt page'));
    assert.ok(Number.isFinite(Date.parse(scheduler.sampledAt)));
    const retention = await evaluate(authenticated, `(() => {
      const section = document.querySelector('section[aria-labelledby="retention-title"]');
      return { text: section.innerText, values: Array.from(section.querySelectorAll('dd')).map(node => node.textContent), sampledAt: section.querySelector('time')?.dateTime };
    })()`);
    assert.ok(retention.text.includes('Periodic progress cleanup is enabled.') && retention.text.includes('reset on restart') && retention.text.includes('does not promise an exact expiry time'));
    assert.ok(retention.values.slice(0, 3).every(value => /^(0|[1-9][0-9]*)$/.test(value)));
    assert.ok(Number.isFinite(Date.parse(retention.sampledAt)));
    report.runtimeSnapshot = { retention: { enabled: true, processLocalCounters: true, sampledAt: retention.sampledAt, boundedScanExplained: true }, connected: true, unavailableCapabilitiesExplained: true, scheduler: { approximate: true, lifecycle: 'running', activeWorkers: 0, workerLimit: 2, queuedTasks: 0, queueCapacity: 32, sampledAt: scheduler.sampledAt, queuePositionUnknown: true }, navigationRequests: 0 };

    await cdp.call('Page.reload', {}, authenticated.sessionId);
    await ready(authenticated, `document.querySelector('h1')?.textContent === 'Runtime status' && document.body.innerText.includes('Local session connected.')`, 'cookie session restored after reload');
    assert.equal(authenticated.requests.filter((request) => request.method === 'POST').length, 1);
    const postReload = await evaluate(authenticated, 'window.__sessionTestRequests');
    assert.ok(postReload.every((request) => request.method === 'GET' && request.fragmentEmpty));
    await capture(authenticated, 'authenticated-runtime.png', 'authenticated-runtime');
    if (semantics) await semantics.checkpoint(authenticated, 'connected', { statusText: null, buttons: ['Sign out'] });
    const jobTab = await makeTarget({ stage: 'job' });
    const absentJobPath = '/nested/jobs/' + 'a'.repeat(32);
    await cdp.call('Page.navigate', { url: browserOrigin + absentJobPath }, jobTab.sessionId);
    await ready(jobTab, `document.querySelector('h1')?.textContent === 'Job overview' && document.body.innerText.includes('This job is unavailable. It may have been removed.')`, 'durable job deep link');
    await cdp.call('Page.reload', {}, jobTab.sessionId);
    await ready(jobTab, `document.querySelector('h1')?.textContent === 'Job overview' && document.body.innerText.includes('This job is unavailable. It may have been removed.')`, 'durable job refresh');
    assert.ok(jobTab.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
    assert.deepEqual(jobTab.exceptions, []);
    report.dashboard.jobDeepLinkAndRefresh = true;
    report.dashboard.missingJobExplained = true;
    report.requests.job = jobTab.requests;
    const runTab = await makeTarget({ stage: 'run' });
    await cdp.call('Page.navigate', { url: browserOrigin + absentJobPath + '/runs/run_missing' }, runTab.sessionId);
    await ready(runTab, `document.querySelector('h1')?.textContent === 'Workflow attempt' && document.body.innerText.includes('This attempt is unavailable for this job.')`, 'pinned attempt deep link');
    await cdp.call('Page.reload', {}, runTab.sessionId);
    await ready(runTab, `document.title === 'Workflow attempt · Decomp Workbench' && document.body.innerText.includes('This attempt is unavailable for this job.')`, 'pinned attempt reload');
    assert.equal(await evaluate(runTab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Return to job overview')?.getAttribute('href')`), absentJobPath);
    assert.ok(runTab.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
    assert.deepEqual(runTab.exceptions, []);
    report.attemptRoute = { directLink: true, reload: true, missingExplained: true, exactJobReturn: true, mutationRequests: 0 };
    report.requests.attempt = runTab.requests;
    await evaluate(runTab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Browse attempt history').click()`);
    await ready(runTab, `document.querySelector('h1')?.textContent === 'Attempt history' && document.body.innerText.includes('Attempt history is unavailable. Check the job and local session.')`, 'attempt history navigation');
    await cdp.call('Page.reload', {}, runTab.sessionId);
    await ready(runTab, `document.title === 'Attempt history · Decomp Workbench' && document.body.innerText.includes('Attempt history is unavailable. Check the job and local session.')`, 'attempt history reload');
    assert.ok(runTab.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
    report.attemptHistory = { navigation: true, directReload: true, missingExplained: true, mutationRequests: 0 };

    if (logFixture) report.logs = await qualifyLogs({ fixture: logFixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin });
    if (structureFixture) report.structure = await qualifyStructure({ fixture: structureFixture, makeTarget, cdp, evaluate, ready, browserOrigin });
    if (liveFixture) {
      report.liveDashboard = await qualifyLive({ fixture: liveFixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin });
      report.jobLifecycle = await qualifyLifecycle({ fixture: liveFixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin });
      report.jobDataCreated = true;
    }
    if (historyFixture) {
      report.populatedHistory = await qualifyHistory({ fixture: historyFixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin });
      report.jobDataCreated = true;
    }
    if (artifactFixture) {
      report.largeDownload = await qualifyArtifacts({ fixture: artifactFixture, pid: application.pid,
        heapBytes: Number(applicationOutput.match(/-XX:MaxHeapSize=(\d+)/)?.[1]), origin, tab: await makeTarget(),
        cdp, evaluate, ready, waitFor, directory: root, cookie: `${localCookie.name}=${localCookie.value}` });
      report.jobDataCreated = true;
    }
    if (sourcesFixture) {
      report.sources = await qualifySources({ fixture: sourcesFixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin, manifest });
      report.jobDataCreated = true;
    }
    if (values.mode === 'metadata') {
      report.upload = await qualifyUpload({ makeTarget, cdp, evaluate, ready, browserOrigin, data });
      report.jobDataCreated = true;
    }
    if (values.mode === 'upload') {
      report.upload = await qualifyUpload({ makeTarget, cdp, evaluate, ready, browserOrigin, data });
      report.uploadFailures = await qualifyUploadFailures({ makeTarget, cdp, evaluate, ready, browserOrigin, data });
      report.measuredUpload = await qualifyMeasuredUpload({ makeTarget, cdp, evaluate, ready, waitFor, browserOrigin, data });
      report.jobDataCreated = true;
    }
    if (gitScaleFixture) {
      report.gitScale = await qualifyGitScale({ evaluate, tab: authenticated, fixture: gitScaleFixture });
      report.jobDataCreated = true;
    }

    // A tab without peer notifications must still reconcile a server rejection.
    let unnotified;
    let unnotifiedState;
    if (historyFixture) {
      unnotified = await makeTarget({ stage: 'unnotified' });
      await cdp.call('Page.addScriptToEvaluateOnNewDocument', {
        source: "Object.defineProperty(globalThis, 'BroadcastChannel', { value: undefined, configurable: true });",
      }, unnotified.sessionId);
      await cdp.call('Page.navigate', { url: browserOrigin + `/nested/jobs/${historyFixture.jobId}/runs/run_fixture_3` }, unnotified.sessionId);
      await cdp.call('Page.bringToFront', {}, unnotified.sessionId);
      await ready(unnotified, `document.querySelector('section[aria-label="Progress retention"]') !== null`, 'unnotified private attempt');
      await evaluate(unnotified, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Read progress pin').click()`);
      await ready(unnotified, `document.body.innerText.includes('Progress history is not pinned.')`, 'unnotified initial policy');
      assert.equal(await evaluate(unnotified, 'typeof BroadcastChannel'), 'undefined');
      unnotifiedState = await fs.readFile(join(historyFixture.directory, 'workflow-state.json'));
    }

    const peer = await makeTarget({ stage: 'peer' });
    await cdp.call('Page.navigate', { url: browserOrigin + '/nested/runtime' }, peer.sessionId);
    await ready(peer, `document.querySelector('#server-runtime-title') !== null`, 'peer private Runtime');
    await evaluate(peer, `(() => {
      window.__sessionInvalidations = [];
      window.__sessionInvalidationChannel = new BroadcastChannel('decomp-session-v1:/nested');
      window.__sessionInvalidationChannel.onmessage = event => window.__sessionInvalidations.push(event.data);
    })()`);
    const peerReads = peer.requests.filter(request => request.url.includes('/api/v1/')).length;
    assert.ok(peerReads > 0);
    let signOutActivation;
    if (semantics) {
      const signOutObserved = (await evaluate(authenticated, 'window.__sessionStatusObservations.length'));
      signOutActivation = await semantics.activate(authenticated, 'Sign out', { allowed: { mutations: ['DELETE /nested/api/v1/session'], reads: [] },
        holdRequest: { method: 'DELETE', pathSuffix: '/nested/api/v1/session', checkpointName: 'signing-out',
          expected: { statusText: 'Signing out…', buttons: [] } },
        settled: `document.body.innerText.includes('You signed out of this browser.')` });
      semantics.results.signingOutObserved = assertStatusObservations(
        (await evaluate(authenticated, 'window.__sessionStatusObservations')).slice(signOutObserved), ['Signing out…']);
      await semantics.checkpoint(authenticated, 'required-signed-out', { statusText: 'You signed out of this browser.', buttons: ['Check session'] });
    } else await evaluate(authenticated, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Sign out').click()`);
    await ready(authenticated, `document.body.innerText.includes('You signed out of this browser.')`, 'explicit logout');
    assert.equal(authenticated.requests.filter((request) => request.method === 'DELETE').length, 1);
    assert.equal(await evaluate(authenticated, `document.querySelector('#server-runtime-title') !== null`), false, 'Logout retained private runtime evidence');
    report.runtimeSnapshot.clearedOnLogout = true;
    await ready(peer, `document.body.innerText.includes('Another tab reported a session change.') && window.__sessionInvalidations.length === 1`, 'cross-tab private data invalidation');
    assert.equal(await evaluate(peer, `document.querySelector('#server-runtime-title') !== null`), false);
    assert.deepEqual(await evaluate(peer, 'window.__sessionInvalidations'), [{ version: 1, type: 'session-invalidated' }]);
    await delay(semantics ? 5000 : 3000);
    if (semantics) semantics.results.signOutAfterQuietWindow = await semantics.verifyActivationQuiet(authenticated, signOutActivation);
    assert.equal(peer.requests.filter(request => request.url.includes('/api/v1/')).length, peerReads, 'Peer invalidation must not initiate requests');
    assert.ok(peer.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
    assert.deepEqual(peer.exceptions, []);
    assert.equal(await evaluate(peer, 'localStorage.length + sessionStorage.length'), 0);
    await evaluate(peer, 'window.__sessionInvalidationChannel.close()');
    report.sessionInvalidation = { privateRuntimeCleared: true, credentialFreeMessage: true, automaticPeerRequests: 0, peerMutationRequests: 0, storageEntries: 0 };

    if (unnotified) {
      assert.equal(await evaluate(unnotified, `document.querySelector('section[aria-label="Progress retention"]') !== null`), true,
        'The test tab unexpectedly received a peer invalidation');
      await cdp.call('Page.bringToFront', {}, unnotified.sessionId);
      await ready(unnotified, `[...document.querySelectorAll('button')].some(button => button.textContent === 'Read progress pin' && !button.disabled)`, 'unnotified tab foreground controls');
      const before = unnotified.requests.length;
      await evaluate(unnotified, `[...document.querySelectorAll('button')].find(button => button.textContent === 'Read progress pin').click()`);
      await ready(unnotified, `document.body.innerText.includes('To access private work, open the sign-in link') && document.body.innerText.includes('Connect a local session to view this attempt.')`, 'server rejection clears shared attempt state');
      assert.equal(await evaluate(unnotified, `document.querySelector('section[aria-label="Progress retention"]') === null && document.querySelector('ol[aria-label="Activity observations"]') === null`), true);
      await delay(3000);
      const requests = unnotified.requests.slice(before);
      assert.equal(requests.length, 1, 'Session rejection must not trigger automatic probes or retries');
      assert.equal(requests[0].method, 'GET');
      assert.equal(requests[0].url, browserOrigin + `/nested/api/v1/jobs/${historyFixture.jobId}/runs/run_fixture_3/progress-pin`);
      assert.ok(unnotified.responses.some(response => response.url === requests[0].url && response.status === 401), 'Expected an actual server HTTP 401');
      assert.ok(unnotified.requests.every(request => ['GET', 'HEAD'].includes(request.method)));
      assert.equal(await evaluate(unnotified, 'localStorage.length + sessionStorage.length'), 0);
      assert.deepEqual(unnotified.exceptions, []);
      assert.deepEqual(await fs.readFile(join(historyFixture.directory, 'workflow-state.json')), unnotifiedState);
      report.unnotifiedSessionRevocation = { peerNotificationsUnavailable: true, privateAttemptRetainedUntilRead: true,
        actualServer401: true, sharedAttemptStateCleared: true, pinControlsRemoved: true, activityRemoved: true,
        privateReadRequests: 1, automaticFollowupRequests: 0, mutationRequests: 0, workflowStateUnchanged: true, storageEntries: 0 };
      report.requests.unnotified = unnotified.requests;
    }

    if (semantics) {
      const observed = (await evaluate(authenticated, 'window.__sessionStatusObservations')).length;
      const checkActivation = await semantics.activate(authenticated, 'Check session', { allowed: { mutations: [], reads: ['GET /nested/api/v1/bootstrap'], requiredReads: ['GET /nested/api/v1/bootstrap'] },
        settled: `document.body.innerText.includes('To access private work, open the sign-in link')` });
      const checking = (await evaluate(authenticated, 'window.__sessionStatusObservations')).slice(observed);
      semantics.results.checkingObserved = { ...assertStatusObservations(checking, ['Checking local session…']), source: 'document-start MutationObserver' };
      await semantics.checkpoint(authenticated, 'required-missing', { statusText: 'To access private work, open the sign-in link', buttons: ['Check session'] });
      await delay(5000);
      semantics.results.checkSessionAfterQuietWindow = await semantics.verifyActivationQuiet(authenticated, checkActivation);

      let reconnectStart;
      // A real browser-side connection failure exercises unavailable/connection without inventing a server response.
      await cdp.call('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0,
        connectionType: 'none' }, authenticated.sessionId);
      try {
        const offlineStart = authenticated.requests.length;
        const offlineStatusStart = (await evaluate(authenticated, 'window.__sessionStatusObservations.length'));
        const offlineActivation = await semantics.activate(authenticated, 'Check session', { allowed: { mutations: [], reads: ['GET /nested/api/v1/bootstrap'], requiredReads: ['GET /nested/api/v1/bootstrap'] },
          settled: `document.querySelector('aside.session-notice [role="status"]')?.textContent.includes('The local session could not be checked')` });
        await semantics.checkpoint(authenticated, 'unavailable-connection', { statusText: 'The local session could not be checked',
          externalStatusText: 'Browser reports offline', buttons: ['Check session'] });
        const offlineReads = authenticated.requests.slice(offlineStart).filter((request) => request.url.includes('/nested/api/v1/bootstrap'));
        assert.equal(offlineReads.length, 1, 'Offline Check session must issue one bootstrap GET');
        assert.equal(offlineReads[0].method, 'GET');
        assert.ok(authenticated.responses.every((response) => response.requestId !== offlineReads[0].requestId || response.status !== 200),
          'Offline Check session unexpectedly received a successful bootstrap response');
        assertStatusObservations((await evaluate(authenticated, 'window.__sessionStatusObservations')).slice(offlineStatusStart),
          ['The local session could not be checked']);
        await delay(5000);
        semantics.results.offlineAfterQuietWindow = await semantics.verifyActivationQuiet(authenticated, offlineActivation);
        semantics.results.unavailableConnection = { browserOffline: true, bootstrapGets: 1, noFabricatedResponse: true };
      } finally {
        reconnectStart = authenticated.requests.length;
        await cdp.call('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
          connectionType: 'wifi' }, authenticated.sessionId);
      }
      // Reconnect schedules a background session read. Its HTTP response and rendered outcome
      // must precede the request window attributed to the explicit keyboard activation.
      const bootstrapEndpoint = browserOrigin + '/nested/api/v1/bootstrap';
      const automaticRead = await waitFor(() => authenticated.requests.slice(reconnectStart)
        .find(request => request.method === 'GET' && request.url === bootstrapEndpoint), 'automatic reconnect bootstrap GET');
      await waitFor(() => authenticated.responses.some(response => response.requestId === automaticRead.requestId
        && response.url === bootstrapEndpoint && response.status === 401), 'automatic reconnect bootstrap 401');
      await ready(authenticated, `navigator.onLine && document.querySelector('aside.session-notice [role="status"]')
        ?.textContent.includes('To access private work, open the sign-in link')`, 'automatic reconnect session state settled');
      const reconnectReads = authenticated.requests.slice(reconnectStart).filter(request => request.url === bootstrapEndpoint);
      assert.deepEqual(reconnectReads.map(request => request.method), ['GET']);
      semantics.results.automaticReconnect = { bootstrapGets: reconnectReads.length, status: 401 };
      const reconnectActivation = await semantics.activate(authenticated, 'Check session', { allowed: { mutations: [], reads: ['GET /nested/api/v1/bootstrap'], requiredReads: ['GET /nested/api/v1/bootstrap'] },
        settled: `document.querySelector('aside.session-notice [role="status"]')?.textContent.includes('To access private work, open the sign-in link')` });
      await semantics.checkpoint(authenticated, 'required-after-reconnect', { statusText: 'To access private work, open the sign-in link',
        externalStatusText: connectionNoticeNames.reconnected, buttons: ['Check session'] });
      await delay(5000);
      semantics.results.reconnectAfterQuietWindow = await semantics.verifyActivationQuiet(authenticated, reconnectActivation);
    }
    const statusHistory = semantics ? [...await evaluate(authenticated, 'window.__sessionStatusObservations')] : [];
    await cdp.call('Page.reload', {}, authenticated.sessionId);
    await ready(authenticated, `document.body.innerText.includes('To access private work, open the sign-in link')`, 'revoked session after reload');
    await cdp.call('Page.navigate', { url: bootstrapUrl }, authenticated.sessionId);
    await ready(authenticated, `document.body.innerText.includes('This sign-in link is no longer available.')`, 'consumed link denial');
    if (semantics) {
      await semantics.checkpoint(authenticated, 'required-bootstrap', { statusText: 'This sign-in link is no longer available.',
        buttons: ['Check session'] });
      statusHistory.push(...await evaluate(authenticated, 'window.__sessionStatusObservations'));
      assert.deepEqual(semantics.results.checkpoints.map((entry) => entry.name), ['connected', 'signing-out', 'required-signed-out', 'required-missing',
        'unavailable-connection', 'required-after-reconnect', 'required-bootstrap']);
      semantics.results.allRecordedStatuses = assertStatusObservations(statusHistory,
        ['Signing out…', 'Checking local session…', 'You signed out of this browser.', 'The local session could not be checked']);
      report.sessionSemantics = { ...semantics.results, issue: 1895,
        notReached: { unavailableReasons: ['configuration', 'removal-failed', 'incompatible', 'logout-unconfirmed'],
          reason: 'connection is exercised through real browser offline emulation' },
        coveredElsewhere: { applicationInstanceChanged: '--mode restart: report.restart.sessionSemantics checkpoint connected-instance-changed' },
        evidenceKind: 'packaged Chrome DOM/axe/trusted keyboard; not screen-reader evidence (#617)' };
    }
    await delay(5000);
    assertAuthenticatedMutations(authenticated.requests, { origin: browserOrigin, gitScaleJobId: gitScaleFixture ? report.gitScale.jobId : null });
    assert.equal(await evaluate(authenticated, 'location.hash'), '');
    assert.deepEqual(authenticated.exceptions, []);
    assert.equal(await evaluate(authenticated, 'localStorage.length + sessionStorage.length'), 0);
    assert.ok(authenticated.requests.every((request) => request.url.startsWith(browserOrigin + '/')));
    assert.equal(await fs.stat(data).then(() => true, () => false), values.mode === 'upload' || values.mode === 'metadata' || values.mode === 'git-scale' || populated);
    report.session = { authenticated: true, cookie: { httpOnly: true, sameSite: 'Strict', path: '/nested/', secure: false }, fragmentRemovedBeforeFetch: true, restoredAfterReload: true, explicitLogoutRequests: 1, successfulExchangeRequests: 1, consumedLinkRequests: 1, automaticMutationRetries: 0, storageEntries: 0, installationUnchanged: true, jobDataCreated: values.mode === 'upload' || values.mode === 'metadata' || values.mode === 'git-scale' || populated };
    report.requests.authenticated = authenticated.requests;
  }

  if (scaleFixture) {
    report.scale = await qualifyScale({ fixture: scaleFixture, makeTarget, cdp, evaluate, ready,
      restartServer: (options) => restartScaleApplication(installation, options),
      profileName: values.profile,
      onProgress: (progress) => { report.scaleProgress = progress; } });
    browserOrigin = report.scale.measurementOrigin;
    report.origin = browserOrigin;
    console.log('D0 resource and API request budget evaluation: ' + JSON.stringify({
      resources: report.scale.budgets, coldRequests: report.scale.cold.requestBudgetGate,
      interactionRequests: report.scale.requestBudgetGate }));
  }

  // Let the final DevTools events drain before taking the evidence snapshot.
  await delay(100);
  report.contentSecurityPolicy = cspEvidence();
  assert.equal(report.contentSecurityPolicy.violationCount, 0,
    `Browser observed CSP violations: ${JSON.stringify(report.contentSecurityPolicy.inspectedTargets)}`);
  assert.ok(report.contentSecurityPolicy.documentRequestCount > 0, 'No packaged Document request was inspected for CSP');
  assert.equal(report.contentSecurityPolicy.documentResponseCount, report.contentSecurityPolicy.documentRequestCount,
    'Not every packaged Document request was correlated to a response');
  assert.deepEqual(report.contentSecurityPolicy.unresolvedDocumentRequests, [],
    'A packaged Document request did not receive a correlated response');
  assert.deepEqual(report.contentSecurityPolicy.orphanDocumentResponses, [],
    'A packaged Document response did not correlate to its request');
  assert.deepEqual(report.contentSecurityPolicy.invalidDocumentUrls, [],
    'A packaged Document request or response had an invalid URL');
  if (values.mode !== 'proxy') assert.deepEqual(report.contentSecurityPolicy.missingPolicyDocuments, [],
    'A packaged production Document response omitted CSP');
  assert.deepEqual(report.contentSecurityPolicy.unsafePolicyDocuments, [],
    'A packaged Document response enabled unsafe-inline or unsafe-eval');
  assert.deepEqual(await snapshot(installation.app), installation.before, 'Read-only installation bytes changed');
  report.installationUnchanged = true;

  if (values.mode === 'session') {
    await assertCaptureLedger(report.captures, root);
    report.captureLedgerVerified = true;
  }
  await credentials.flush();
  if (values.mode === 'scale') {
    const resourceGate = evaluateBudgetGate(report.scale?.budgets, values.profile);
    const coldRequestGate = report.scale?.cold?.requestBudgetGate ?? evaluateApiRequestBudgetGate([]);
    const interactionRequestGate = report.scale?.requestBudgetGate ?? evaluateApiRequestBudgetGate([]);
    report.scaleBudgetGate = { passed: resourceGate.passed && coldRequestGate.passed && interactionRequestGate.passed,
      resources: resourceGate, coldRequests: coldRequestGate, interactionRequests: interactionRequestGate };
    if (!report.scaleBudgetGate.passed) {
      report.status = 'failed';
      process.exitCode = 1;
      console.error('D0 scale budgets failed; full measurements are retained in report.json.');
    } else report.status = 'passed';
    await qualifyBudgets({ ...report.scale.measurements, ...await processResources(application.pid) });
  } else report.status = 'passed';

} catch (error) {
  report.status = 'failed';
  if (values.mode === 'scale') report.scaleBudgetGate ??= { passed: false,
    resources: evaluateBudgetGate(report.scale?.budgets, values.profile),
    coldRequests: report.scale?.cold?.requestBudgetGate ?? evaluateApiRequestBudgetGate([]),
    interactionRequests: report.scale?.requestBudgetGate ?? evaluateApiRequestBudgetGate([]) };
  // Which target setup step ended how (reply, deadline, detach, crash); a classification, not a cause.
  report.targetLifecycle = targetLifecycle.toJSON();
  report.contentSecurityPolicy = cspEvidence();
  recordPrimaryError(report, safeDiagnostic(error.stack));
  // Fixed logs phase labels and bounded counts only, captured in memory before the throw (#1872).
  report.logsFailurePhase = logsFailureEvidence(error);
  // Fixed Structure body-read facts only; observations, not a cause (#1879).
  report.structureFailurePhase = structureFailureEvidence(error);
  report.applicationError = completeProcessTail(applicationError, 1048576);
  report.browserError = completeProcessTail(browserError, 1048576);
  report.viteError = completeProcessTail(viteError, 1048576);
  process.exitCode = 1;
  if (lastTarget && cdp && lastTarget.initializationComplete) {
    // Fail closed if the handoff has not been scrubbed. Hide editable fields
    // before a diagnostic capture, and never capture visible credential text.
    // failure.png is ledgered as failure-diagnostic and never replaces report.error.
    await captureFailureDiagnostic({ report, capture, target: lastTarget,
      isSafe: () => capturePageIsSafe(lastTarget) });
  } else if (lastTarget && !lastTarget.initializationComplete) report.failureScreenshotSkipped = 'Target initialization failed before page commands completed';
  if (cdp) await retainFailurePages();
} finally {
  if (cdp) await cdp.call('Browser.close').catch(() => {});
  const cleanup = await Promise.allSettled([stop(browser), stopApplication(application), stop(vite)]);
  if (values.mode === 'logs') report.serverDownloadPhases = serverPhaseReport(applicationPhases);
  if (values.mode === 'workflow') {
    if (serverCanary.leaked) {
      report.serverCanaryLeak = true;
      report.status = 'failed';
      recordPrimaryError(report, 'The server secret canary escaped through server output');
      delete report.applicationError;
      process.exitCode = 1;
    }
    if (report.workflow?.canary) {
      report.workflow.canary.serverLog = !serverCanary.leaked;
      if (serverCanary.leaked) report.workflow.canary.leaks += 1;
    }
  }
  if (values.mode === 'restart' && application && forcedKill.has(application)) {
    report.status = 'failed'; report.forcedShutdown = true; process.exitCode = 1;
  }
  recordCleanupTruth(report, { cleanup, workCleanup: 'pending' });
  if (!report.shutdownConfirmed) {
    report.status = 'failed';
    report.cleanupErrors = cleanup.filter((result) => result.status === 'rejected').map((result) => safeDiagnostic(result.reason));
    process.exitCode = 1;
  }
  report.cdpTargetDiagnostics = cdpDiagnostics.snapshot();
  report.workRetained = true;
  if (report.shutdownConfirmed && !values['keep-workdir']) {
    try {
      await removeOwnedWork();
      await fs.rm(profile, { recursive: true, force: true });
      if (browserTmp) await fs.rm(browserTmp, { recursive: true, force: true });
      report.workRetained = false;
      recordCleanupTruth(report, { cleanup, workCleanup: 'removed' });
    } catch (error) {
      report.status = 'failed';
      report.workCleanupConfirmed = false;
      report.workCleanupError = safeDiagnostic(error.stack);
      process.exitCode = 1;
    }
  }
  // No owned process, or any descendant still holding an owned directory, may outlive the run.
  report.residualProcesses = await residualProcesses();
  if (report.residualProcesses.length > 0) {
    report.status = 'failed';
    process.exitCode = 1;
  }
  let publication = await publishCredentialFailure(root, report, credentials.flush);
  if (publication) {
    process.exitCode = 1;
  } else {
    const browserText = entries => entries.map(entry => ({ ...entry, text: safeText(entry.text, 2000) }));
    await writeArtifact('console.json', JSON.stringify(safeEvidence(targets.filter(target => !target.cspProbe).map((target, index) =>
      ({ target: index, console: browserText(target.console), log: browserText(target.log), exceptions: target.exceptions }))), null, 2) + '\n');
    await writeArtifact('server.log', values.mode === 'workflow' && serverCanary.leaked
      ? 'Server log withheld after detecting a canary leak.\n' : safeDiagnostic(completeProcessTail(serverLog, 2097152)));
    const safeTrace = trace.map(step => ({ ...step, label: safeText(step.label, 200) }));
    await writeArtifact('trace.json', JSON.stringify(safeTrace, null, 2) + '\n');
    report.artifacts = ['report.json', 'console.json', 'server.log', 'trace.json', ...(report.failureScreenshots ?? [])];
    report.lastTraceStep = safeTrace.at(-1) ?? null;
    if (values.mode === 'workflow' && targets.some(target => target.rawCanarySeen)) {
      report.status = 'failed';
      recordPrimaryError(report, 'The server secret canary escaped through a raw browser event');
      process.exitCode = 1;
    }
    if (report.error) console.error(safeDiagnostic(report.error));
    if (values.mode === 'failure') await verifyFailureControl();
    report.cdpLateSettlements = cdp ? cdp.lateEvidence() : { settlements: [], dropped: 0 };
    // Scrubbed, bounded and lossless (#1882): report.json stays within 512 KiB, with any larger
    // evidence in digest-referenced parts; a failed publication leaves a failure record and throws.
    publication = await publishReport(root, safeEvidence(report), sensitiveValues);
    if (values.mode === 'failure' && failureCredentials.every(Boolean) && failureCredentials.length === 2) {
      const retained = await fs.readdir(root, { withFileTypes: true });
      for (const artifact of retained.filter(entry => entry.isFile())) {
        const path = join(root, artifact.name);
        const bytes = await fs.readFile(path);
        if (failureCredentials.some(value => bytes.includes(value.slice(0, 15)) || bytes.includes(value.slice(-15)))) {
          await fs.rm(path);
          throw new Error('A retained failure artifact contained a session credential or fragment');
        }
      }
    }
  }
  console.log(publication.primaryText.trimEnd());
  console.log(`Shutdown ${report.shutdownConfirmed ? 'confirmed' : 'UNCONFIRMED'}. Report: ${join(root, 'report.json')}`);
}
