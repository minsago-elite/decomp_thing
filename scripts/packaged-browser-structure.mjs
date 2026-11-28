import assert from 'node:assert/strict';
import { promises as fs, readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { isUtf8 } from 'node:buffer';
import { nativeDownloadByClick } from './packaged-browser-native-download.mjs';
import { applyStructureProfile, structureProfile } from './packaged-browser-structure-cold.mjs';

// Kept current by WebProgramStructureTest; the seed writes manifests without the JVM profile registry.
const pins = JSON.parse(readFileSync(new URL('./packaged-browser-structure-profile.json', import.meta.url), 'utf8'));
const FUNCTIONS = 100000;
const PER_MODULE = 24;
const OWNED = FUNCTIONS - 1; // The last function is deliberately owned by no module.
const FIRST_DATA_BUDGET_MS = 500;
const LOCAL_FEEDBACK_BUDGET_MS = 100;
const LOCAL_FEEDBACK_SAMPLE_LIMIT = 51;
const LOCAL_FEEDBACK_SAMPLE_MAX_MS = 60_000;
const LOCAL_FEEDBACK_BINDING = '__decompRecordStructureFeedback';
const JVM_RSS_BUDGET_BYTES = 256 * 1024 * 1024;
const JVM_RSS_SAMPLE_INTERVAL_MS = 25;
const BROWSER_HEAP_SAMPLE_INTERVAL_MS = 50;
const BROWSER_HEAP_MAX_SAMPLE_GAP_MS = 500;
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const hex = (value) => value.toString(16);
const functionAddress = (index) => 0x400000 + index * 16;
const functionId = (index) => `fn_${hex(functionAddress(index)).padStart(16, '0')}`;
const moduleId = (index) => `module_${String(index).padStart(4, '0')}`;
const globalId = (index) => `global_${hex(0x600000 + index * 8).padStart(16, '0')}`;
const typeId = (index) => `type_${sha(`synthetic-type:${index}`)}`;
const RECORD_DOWNLOADS = {
  confidence: { path: 'reports/confidence.json', text: 'Download the confidence report' },
  'program-model': { path: 'reports/program_model.json', text: 'Download the program model record' },
  'module-plan': { path: 'reports/module_plan.json', text: 'Download the module plan record' },
};
const roles = (path) => {
  const template = path.replace(/^src\/modules\/[^/]+\.c$/, 'src/modules/{module}.c').replace(/^include\/modules\/[^/]+\.h$/, 'include/modules/{module}.h');
  const value = pins.declarations[template];
  assert.ok(value, `No pinned profile declaration for ${path}`);
  return value;
};

/** The exact canonical module-plan bytes of ModulePlan.toJson for plain ASCII identities. */
function canonicalPlan(modules) {
  const list = (values) => values.map((value) => JSON.stringify(value)).join(', ');
  const blocks = modules.map((module) => [
    '    {',
    `      "id": ${JSON.stringify(module.id)},`,
    `      "sourcePath": ${JSON.stringify(module.sourcePath)},`,
    `      "headerPath": ${JSON.stringify(module.headerPath)},`,
    `      "functionIds": [${list(module.functionIds)}],`,
    `      "globalIds": [${list(module.globalIds)}],`,
    `      "typeIds": [${list(module.typeIds)}],`,
    `      "boundaryEvidence": [${list(module.boundaryEvidence)}]`,
    '    }'].join('\n'));
  return `{\n  "schemaVersion": 2,\n  "modules": [${blocks.join(',')}\n  ],\n  "dependencyCycles": []\n}\n`;
}

// StructuralRecoveryScore: the mean of extraction-label weights, rendered like Kotlin "%.4f" on the same double.
const WEIGHT = { recovered: 1.0, partial: 0.6, synthetic: 0.25, failed: 0.0 };
const score = (labels) => (labels.length ? labels.reduce((sum, label) => sum + WEIGHT[label], 0) / labels.length : 0).toFixed(4);

/** The producer's schema-2 confidence layout for the seeded model and plan (#541); identity lists are only counted by the reader. */
function confidence(model, modules, inputSha256) {
  const parsed = JSON.parse(model);
  const labels = new Map([...parsed.functions, ...parsed.globals, ...parsed.types].map((entity) => [entity.id, entity.extractionStatus]));
  const accepted = modules.filter((module) => module.sourcePath.endsWith('0.c')).length;
  return JSON.stringify({
    schemaVersion: 2,
    basis: 'recovery evidence only; behavioral equivalence is not implied',
    scoreMeaning: 'structural recovery heuristic; not implementation acceptance or measured behavioral confidence',
    scoreInterpretation: { schemaVersion: 1, kind: 'structural-recovery', calibrationStatus: 'uncalibrated', calibratedProbability: null,
      calibrationArtifactSha256: null, empiricalSampleCount: null },
    recoveryAssessment: { schemaVersion: 1, state: 'unassessed', modelSchemaVersion: 2, modelSha256: sha(model),
      unassessedEntityIds: [...labels.keys()].sort(), assessedEntityIds: [] },
    projectScore: '__PROJECT_SCORE__',
    modules: modules.map((module) => ({ id: module.id,
      score: `__SCORE_${module.id}__`, unresolvedRecoveryEntityIds: [], unresolvedImplementationIds: module.functionIds.includes(functionId(1)) ? [functionId(1)] : [],
      revisionEvidence: { sourcePath: module.sourcePath, inputBinarySha256: inputSha256 } })),
    unresolvedRecoveryEntityIds: [], unresolvedImplementationIds: [functionId(1)], unresolvedEntityIds: [functionId(1)],
    semanticPlanningBudgetEvidence: { schemaVersion: 1 },
    sourceGenerationBudgetEvidence: { schemaVersion: 1, outcome: { plannedModules: modules.length, completedModules: modules.length,
      acceptedModules: accepted, unresolvedModules: modules.length - accepted }, modules: [] },
  }).replace('"__PROJECT_SCORE__"', score([...labels.values()]))
    .replace(/"__SCORE_([^"]+)__"/g, (_, id) => {
      const module = modules.find((item) => item.id === id);
      return score([...module.functionIds, ...module.globalIds, ...module.typeIds].map((entity) => labels.get(entity)));
    });
}

/**
 * Publishes the seeded candidate's structure projection with the packaged application's own encoder
 * (`web-structure-projection`, the trusted backfill path), before the measured JVM starts. The command holds
 * the store's web ownership and exits; its output names the committed format and SHA-256.
 */
export function publishStructureProjection({ launcher, cwd, env, root, jobId, runId, timeoutMs = 300_000 }) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    execFile(launcher, ['web-structure-projection', '--data-dir', root, '--job', jobId, '--run', runId],
      { cwd, env, timeout: timeoutMs, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
        const match = /^structure-projection format=(\d+) sha256=([0-9a-f]{64})$/m.exec(stdout);
        if (error || !match) {
          reject(new Error(`Structure projection publication failed: ${error?.message ?? 'no commitment reported'}\n${String(stderr).slice(-4096)}`));
          return;
        }
        resolve({ formatVersion: Number(match[1]), sha256: match[2], elapsedMs: Date.now() - started });
      });
  });
}

/**
 * Test-only persisted revision written before server ownership; no workflow, compiler or model runs. With an
 * [encoder], the projection is then published through the packaged application's own publication path.
 */
export async function seedStructure(root, encoder = null) {
  await fs.mkdir(root, { mode: 0o700 });
  const jobId = 'f'.repeat(32), runId = 'run_structure_scale', revisionId = 'revision_structure_scale';
  const directory = join(root, jobId);
  await fs.mkdir(directory, { mode: 0o700 });
  const input = Buffer.alloc(64);
  input.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  input.writeUInt16LE(2, 16); input.writeUInt16LE(62, 18); input.writeUInt32LE(1, 20); input.writeUInt16LE(64, 52);
  const at = new Date(Date.now() - 300_000).toISOString();
  const job = { id: jobId, filename: 'synthetic-structure.elf', status: 'uploaded', created_at: at, updated_at: at,
    size_bytes: 64, binary_path: join(directory, 'input.elf'), metadata: { format: 'ELF64', endianness: 'little',
      elf_version: 1, os_abi: 'System V', object_type: 'executable', machine: 'x86-64', entry_point: 0,
      elf_header_size: 64, program_header_count: 0, section_header_count: 0, section_name_table_index: 0 } };
  const jobBytes = JSON.stringify(job);

  const functions = Array.from({ length: FUNCTIONS }, (_, index) => JSON.stringify({
    id: functionId(index), name: `synthetic_function_${index}`, address: `0x${hex(functionAddress(index))}`,
    prototype: `void synthetic_function_${index}(void)`,
    extractionStatus: index % 101 === 0 ? 'failed' : index % 17 === 0 ? 'partial' : 'recovered', recoveryAssessment: 'unassessed',
    calls: [functionId((index + 1) % FUNCTIONS)], referencedGlobals: index % 1000 === 0 ? [globalId(index / 1000 % 100)] : [],
    strings: [], decompiledC: index % 1000 === 0 ? `void synthetic_function_${index}(void) {\n${'  /* synthetic */\n'.repeat(400)}}` : null,
  }));
  const globals = Array.from({ length: 100 }, (_, index) => JSON.stringify({
    id: globalId(index), name: index === 0 ? 'synthetic_function_0' : `synthetic_global_${index}`, address: `0x${hex(0x600000 + index * 8)}`,
    type: 'int', initializer: null, extractionStatus: 'recovered', recoveryAssessment: 'unassessed' }));
  const types = Array.from({ length: 10 }, (_, index) => JSON.stringify({
    id: typeId(index), declaration: `struct synthetic_${index} { int value; };`, sourceAddress: null,
    extractionStatus: 'recovered', recoveryAssessment: 'unassessed' }));
  const model = `{"schemaVersion":2,"inputSha256":"${sha(input)}","functions":[${functions.join(',')}],"globals":[${globals.join(',')}],"types":[${types.join(',')}]}`;
  const modules = Array.from({ length: Math.ceil(OWNED / PER_MODULE) }, (_, index) => ({
    id: moduleId(index), sourcePath: `src/modules/${moduleId(index)}.c`, headerPath: `include/modules/${moduleId(index)}.h`,
    functionIds: Array.from({ length: Math.min(PER_MODULE, OWNED - index * PER_MODULE) }, (_, offset) => functionId(index * PER_MODULE + offset)),
    globalIds: index === 0 ? Array.from({ length: 100 }, (_, offset) => globalId(offset)) : [],
    typeIds: index === 0 ? Array.from({ length: 10 }, (_, offset) => typeId(offset)).sort() : [],
    boundaryEvidence: [],
  }));
  const files = new Map([
    ['Makefile', 'all:\n\t@true\n'],
    ['include/decomp_types.h', '#pragma once\n'],
    ['reports/program_model.json', model],
    ['reports/module_plan.json', canonicalPlan(modules)],
    ['reports/confidence.json', confidence(model, modules, sha(input))],
  ]);
  for (const module of modules) {
    files.set(module.sourcePath, `/* ${module.id}: synthetic recorded source */\n#include "../../include/modules/${module.id}.h"\n`);
    files.set(module.headerPath, `#pragma once\n/* ${module.id} */\n`);
  }
  const entries = [...files.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([path, text]) => ({ path, bytes: Buffer.from(text), roles: roles(path) }));
  const manifest = { schemaVersion: 3, profileId: pins.profileId, profileSha256: pins.profileSha256, inputSha256: sha(input),
    files: entries.map(({ path, bytes, roles: declared }) => ({ path, sha256: sha(bytes), generator: 'synthetic-structure-seed',
      promptSha256: null, acceptedImplementation: declared.includes('module-implementation') ? path.endsWith('0.c') : null,
      contentKind: 'utf8-text', roles: declared, entityIds: [] })),
    unresolvedEntityIds: [], unresolvedImplementationIds: [functionId(1)] };
  const inputs = entries.filter((entry) => entry.roles.includes('build-input'));
  const sourceSha256 = sha(inputs.map(({ path, bytes }) => `${path.length}:${path}:${bytes.length}:${sha(bytes)}\n`).join(''));
  const contract = { schemaVersion: 3, sourceRevisionSha256: sourceSha256,
    sourceInputs: inputs.map(({ path, bytes }) => ({ path, bytes: bytes.length, sha256: sha(bytes) })) };
  const time = new Date(Date.parse(at) + 1000).toISOString();
  const state = { schemaVersion: 1, jobId, version: `version_${'a'.repeat(32)}`,
    legacy: { originalJobSha256: sha(jobBytes), status: 'uploaded', recoveredInterrupted: false },
    attempts: [{ runId, jobId, workflow: 'reconstruct', state: 'completed', version: `version_${'b'.repeat(32)}`,
      createdAt: time, startedAt: time, endedAt: new Date(Date.parse(time) + 1000).toISOString(),
      previousRunId: null, inputRevisionId: null, harnessCapabilityId: null,
      limits: { wallClockMs: '60000', idleMs: '15000', maxOutputBytes: '1048576', maxToolCalls: '16' },
      terminalReason: 'COMPLETED', usage: null, candidate: { revisionId, sourceSha256 }, acceptedRevision: null }],
    acceptedRevision: null };
  for (const [name, bytes] of Object.entries({ 'input.elf': input, 'job.json': jobBytes, 'workflow-state.json': JSON.stringify(state) })) {
    await fs.writeFile(join(directory, name), bytes, { flag: 'wx', mode: 0o600 });
  }
  const tree = join(directory, 'reports', 'runs', runId, 'source-tree');
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const contractBytes = Buffer.from(JSON.stringify(contract));
  const written = [...entries.map(({ path, bytes }) => [path, bytes]),
    ['source_tree_manifest.json', manifestBytes], ['reports/build_contract.json', contractBytes]];
  for (const [path, bytes] of written) {
    await fs.mkdir(dirname(join(tree, path)), { recursive: true, mode: 0o700 });
    await fs.writeFile(join(tree, path), bytes, { flag: 'wx', mode: 0o600 });
  }
  const recordSha256 = Object.fromEntries(manifest.files
    .filter(({ path }) => Object.values(RECORD_DOWNLOADS).some(record => record.path === path))
    .map(({ path, sha256 }) => [path, sha256]));
  // Reproduce the seeded revision's pins from the committed bytes, independent of any browser link.
  const metadataVersion = sha(`revision-source-metadata-v1\n${sha(manifestBytes)}\n${sha(contractBytes)}\n${sourceSha256}\n`);
  const structureVersion = sha(['program-structure-v1', metadataVersion, recordSha256[RECORD_DOWNLOADS['program-model'].path],
    recordSha256[RECORD_DOWNLOADS['module-plan'].path], 'available', 'available'].join('\n'));
  const projection = encoder ? await publishStructureProjection({ ...encoder, root, jobId, runId }) : null;
  return { jobId, runId, revisionId, functions: FUNCTIONS, modules: modules.length, modelBytes: Buffer.byteLength(model),
    functionAddress, functionId, moduleId, records: { tree, downloadParent: dirname(root), recordSha256, structureVersion }, projection };
}

const ROWS = `[...document.querySelectorAll('table[aria-label], table')].filter(table => table.querySelector('caption')?.textContent === 'Recovered functions')
  .flatMap(table => [...table.querySelectorAll('tbody tr')]).map(row => row.querySelector('td code')?.textContent)`;

/** Compare with the originating module response, never with pins read back from the link itself. */
export function assertStructureSourceLink(href, { revision, browserOrigin, snapshot }) {
  assert.equal(typeof href, 'string', 'Missing module implementation link');
  assert.match(snapshot.sourceSha256, /^[a-f0-9]{64}$/);
  assert.match(snapshot.metadataVersion, /^[a-f0-9]{64}$/);
  assert.match(snapshot.module.implementationFileId, /^file_[0-9]+_[a-f0-9]{64}$/);
  const url = new URL(href, browserOrigin);
  assert.equal(url.origin, new URL(browserOrigin).origin);
  assert.equal(url.username, '');
  assert.equal(url.password, '');
  assert.equal(url.hash, '');
  assert.equal(url.pathname, `${revision}/source-files/${snapshot.module.implementationFileId}`);
  assert.deepEqual([...url.searchParams].sort(([a], [b]) => a.localeCompare(b)), [
    ['metadataVersion', snapshot.metadataVersion], ['sourceSha256', snapshot.sourceSha256],
  ], 'Source link must carry exactly the originating source and metadata pins');
}

// Ordinary Structure journey (#1697, #1879): the journey CI always runs, with bounded module-body observations.
// The #536 budgeted journey and cold sample below share its observer and failure evidence.
/** Fixed Structure module-body stages. Observation labels only, never a cause (#1879). */
export const STRUCTURE_BODY_STAGES = Object.freeze(['before-lookup', 'lookup', 'body-call', 'body-decode', 'source-link', 'after-source-link']);
const BODY_OUTCOMES = Object.freeze(['not-called', 'pending', 'resolved', 'rejected']);
const MAX_TRACKED = 64;
const MAX_COUNT = 100_000;
const MAX_MS = 3_600_000;
const MAX_BYTES = 2 ** 31;
const MODULE_DETAIL = /\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/modules\/[^/]+$/;
const structureFailures = new WeakMap();
/** Body-read observations recorded when qualifyStructure threw this error, or null. Never reads the error itself. */
export function structureFailureEvidence(error) {
  return (error !== null && typeof error === 'object' && structureFailures.get(error)) || null;
}

/**
 * In-memory observations of already-emitted module-detail events. Adds no CDP call, wait or retry, and
 * persists no request/session ids, URLs or payloads: only fixed labels, booleans and bounded numbers.
 */
export function moduleBodyObserver() {
  let incomplete = false;
  const started = performance.now();
  const clamp = (value, max) => {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) { incomplete = true; return null; }
    if (value > max) { incomplete = true; return max; }
    return Math.round(value);
  };
  const elapsed = (from, to = performance.now()) => from === null || to === null ? null : clamp(to - from, MAX_MS);
  // Host receipt instant in the same performance.now domain; a clock fault yields null and changes nothing else (#1879).
  const hostNow = () => {
    try { const value = performance.now(); return typeof value === 'number' && Number.isFinite(value) ? value : null; }
    catch { return null; }
  };
  // Ordered host receipt gap only; never marks incomplete and never exports either instant.
  const receiptGap = (from, to) => typeof from === 'number' && typeof to === 'number' && Number.isFinite(from)
    && Number.isFinite(to) && to >= from ? Math.min(Math.floor(to - from), MAX_MS) : null;
  const increment = (value) => { if (value >= MAX_COUNT) { incomplete = true; return MAX_COUNT; } return value + 1; };
  const counts = { moduleRequests: 0, moduleResponses: 0, moduleOkResponses: 0 };
  const entries = new Map();
  const routeResponses = new Map();
  let stage = 'before-lookup', selected = null, origin = null;
  const bump = (name) => { counts[name] = increment(counts[name]); };
  const route = (url) => {
    if (typeof url !== 'string' || url.length > 8192) { incomplete = true; return null; }
    const parsed = new URL(url);
    return parsed.origin === origin && MODULE_DETAIL.test(parsed.pathname) ? parsed.pathname : null;
  };
  const entry = (requestId, create) => {
    if (typeof requestId !== 'string' || requestId.length === 0 || requestId.length > 256) { incomplete = true; return null; }
    if (entries.has(requestId) || !create) return entries.get(requestId) ?? null;
    if (entries.size >= MAX_TRACKED) { incomplete = true; return null; }
    const value = { responseAt: null, status: null, servedFromCache: false, fromDiskCache: false, fromServiceWorker: false,
      finishedAt: null, encodedDataLength: null, failed: false, canceled: false, failedAt: null,
      calledAt: null, settledAt: null, finishedBeforeCall: null, failedBeforeCall: null, responseBeforeCall: null, outcome: 'not-called' };
    entries.set(requestId, value);
    return value;
  };
  const guarded = (listener) => (event) => { try { listener(event); } catch { incomplete = true; } };
  return {
    attach(cdp, sessionId, browserOrigin) {
      origin = new URL(browserOrigin).origin;
      cdp.on('Network.requestWillBeSent', guarded((event) => {
        if (route(event.request.url) !== null) { bump('moduleRequests'); entry(event.requestId, true); }
      }), sessionId);
      cdp.on('Network.responseReceived', guarded((event) => {
        const path = route(event.response.url);
        if (path === null) return;
        bump('moduleResponses');
        const status = event.response.status;
        if (status === 200) bump('moduleOkResponses');
        if (routeResponses.has(path) || routeResponses.size < MAX_TRACKED) routeResponses.set(path, increment(routeResponses.get(path) ?? 0));
        else incomplete = true;
        const value = entry(event.requestId, true);
        if (!value) return;
        value.responseAt = performance.now();
        if (Number.isSafeInteger(status) && status >= 0 && status < 1000) value.status = status;
        else { value.status = null; incomplete = true; }
        value.fromDiskCache = event.response.fromDiskCache === true;
        value.fromServiceWorker = event.response.fromServiceWorker === true;
      }), sessionId);
      cdp.on('Network.requestServedFromCache', guarded((event) => {
        const value = entry(event.requestId, false);
        if (value) value.servedFromCache = true;
      }), sessionId);
      cdp.on('Network.loadingFinished', guarded((event) => {
        const value = entry(event.requestId, false);
        if (!value) return;
        value.finishedAt = performance.now();
        const length = event.encodedDataLength;
        value.encodedDataLength = clamp(length, MAX_BYTES);
      }), sessionId);
      cdp.on('Network.loadingFailed', guarded((event) => {
        const value = entry(event.requestId, false);
        if (!value) return;
        const firstFailure = value.failed !== true;
        value.failed = true;
        value.canceled = event.canceled === true;
        if (firstFailure) value.failedAt = hostNow();
      }), sessionId);
    },
    stage(name) {
      assert.ok(STRUCTURE_BODY_STAGES.includes(name));
      stage = name;
    },
    /** Remembers which already-observed response the qualifier selected; the id and route stay in memory. */
    select(requestId, path) {
      const value = entry(requestId, false);
      if (!value || !routeResponses.has(path)) incomplete = true;
      selected = { value, sameRouteResponses: routeResponses.get(path) ?? 0 };
    },
    /**
     * Observes a response-stage body read of one paused network request (#1879). Ordering flags are sampled from
     * events actually received when the read starts; the same promise outcome and error object propagate.
     */
    bodyCall(networkId, call) {
      const target = entry(networkId, true);
      if (target) {
        target.calledAt = performance.now();
        target.responseBeforeCall = target.responseAt !== null;
        target.finishedBeforeCall = target.finishedAt !== null;
        target.failedBeforeCall = target.failed === true;
        target.outcome = 'pending';
      }
      const record = (outcome) => { if (target) { target.outcome = outcome; target.settledAt = performance.now(); } };
      let pending;
      try { pending = call(); } catch (error) { record('rejected'); throw error; }
      return pending.then((value) => { record('resolved'); return value; }, (error) => { record('rejected'); throw error; });
    },
    snapshot() {
      const value = selected?.value ?? null;
      const totalMs = elapsed(started);
      const called = value?.calledAt != null;
      // Null when the response-stage read began before the response receipt: there is no forward gap to report.
      const responseToBodyCallMs = called && value.responseBeforeCall ? receiptGap(value.responseAt, value.calledAt) : null;
      const bodyCallMs = called ? elapsed(value.calledAt, value.settledAt ?? performance.now()) : null;
      const failedBeforeBodyCall = called ? value.failedBeforeCall : null;
      const responseToFailedMs = failedBeforeBodyCall === null ? null : receiptGap(value.responseAt, value.failedAt);
      const detail = selected && Object.freeze({
        observationAvailable: value !== null,
        sameRouteResponses: selected.sameRouteResponses,
        responseObserved: value?.responseAt != null,
        status: value?.status ?? null,
        servedFromCache: value?.servedFromCache ?? false,
        fromDiskCache: value?.fromDiskCache ?? false,
        fromServiceWorker: value?.fromServiceWorker ?? false,
        loadingFinished: value?.finishedAt != null,
        bodyReadStage: called ? 'fetch-response' : 'not-read',
        responseBeforeBodyCall: called ? value.responseBeforeCall : null,
        finishedBeforeBodyCall: called ? value.finishedBeforeCall : null,
        failedBeforeBodyCall,
        loadingFailed: value?.failed ?? false,
        loadingCanceled: value?.canceled ?? false,
        encodedDataLength: value?.encodedDataLength ?? null,
        responseToBodyCallMs, bodyCallMs, responseToFailedMs,
        bodyOutcome: called && BODY_OUTCOMES.includes(value.outcome) ? value.outcome : 'not-called',
      });
      return Object.freeze({ stage, totalMs, ...counts, trackedRequests: entries.size, trackedRoutes: routeResponses.size, trackedIncomplete: incomplete, selected: detail });
    },
  };
}

export async function qualifyStructure(context) {
  const observer = moduleBodyObserver();
  try {
    return await qualify(context, observer);
  } catch (error) {
    if (error !== null && typeof error === 'object' && !structureFailures.has(error)) {
      try { structureFailures.set(error, observer.snapshot()); }
      catch { /* Evidence never replaces the original failure. */ }
    }
    throw error;
  }
}

const MODULE_CAPTURE_LIMIT = 8;
const decodeBody = (response) => response.base64Encoded ? Buffer.from(response.body, 'base64').toString('utf8') : response.body;

/**
 * Response-stage capture of one module-detail route on one target (#1879). Every paused response is continued
 * unchanged exactly once; the handler never fulfils, fails, retries or refetches. A capture is eligible only for an
 * exact same-origin GET of the route made by Fetch/XHR with a 200 response.
 */
function moduleCapture(cdp, sessionId, browserOrigin, modulePath, observer) {
  const origin = new URL(browserOrigin).origin;
  const captures = new Map();
  const inflight = new Set();
  let active = true, overflow = false;
  cdp.on('Fetch.requestPaused', (event) => {
    const handled = (async () => {
      let value = null;
      try {
        if (!active) return;
        let url = null;
        try { url = new URL(event.request.url); } catch { url = null; }
        if (url === null || url.origin !== origin || url.pathname !== modulePath) return;
        const networkId = event.networkId;
        if (typeof networkId !== 'string' || captures.has(networkId)) {
          if (typeof networkId === 'string') captures.get(networkId).duplicate = true;
          else overflow = true;
          return;
        }
        if (captures.size >= MODULE_CAPTURE_LIMIT) { overflow = true; return; }
        value = { eligible: event.request.method === 'GET' && ['Fetch', 'XHR'].includes(event.resourceType)
          && event.responseStatusCode === 200 && event.responseErrorReason === undefined,
        body: null, text: null, continued: false, duplicate: false };
        captures.set(networkId, value);
        if (!value.eligible) return;
        try { value.body = observer.bodyCall(networkId, () => cdp.call('Fetch.getResponseBody', { requestId: event.requestId }, sessionId)); }
        catch (error) { value.body = Promise.reject(error); }
        value.text = decodeBody(await value.body);
      } catch { /* The bound read keeps its original error in value.body. */ }
      finally {
        try { await cdp.call('Fetch.continueResponse', { requestId: event.requestId }, sessionId); if (value) value.continued = true; }
        catch { /* A failed continuation leaves the capture ineligible. */ }
      }
    })();
    inflight.add(handled);
  }, sessionId);
  return {
    /** Waits for every paused response to be continued and stops interception, including after a failure. */
    async release() {
      active = false;
      await Promise.allSettled(inflight);
      await cdp.call('Fetch.disable', {}, sessionId);
    },
    /**
     * Returns the originating request's body. Another response for the route is explained only when it is a
     * byte-identical refetch or was canceled before any response stage; anything else is ambiguous.
     */
    async bodyFor(requestId) {
      const bound = captures.get(requestId);
      assert.ok(!overflow, 'Module detail capture overflowed');
      assert.ok(bound, 'Missing response-stage capture of the originating module detail request');
      assert.ok(bound.eligible && !bound.duplicate, 'Originating module detail capture is not one exact Fetch/XHR GET 200 response');
      await bound.body;
      assert.ok(bound.continued && typeof bound.text === 'string', 'Originating module detail response was not continued unchanged');
      for (const [id, other] of captures) {
        if (id === requestId) continue;
        assert.ok(other.eligible && !other.duplicate && other.continued && other.text === bound.text,
          'Ambiguous module detail responses: another capture differs from the originating response');
      }
      return bound.text;
    },
  };
}

async function qualify({ fixture, makeTarget, cdp, evaluate, ready, browserOrigin }, observer) {
  const tab = await makeTarget();
  await cdp.call('Performance.enable', {}, tab.sessionId);
  const inventoryReads = [];
  const moduleResponses = new Map();
  cdp.on('Network.responseReceived', (event) => {
    const url = new URL(event.response.url);
    if (url.origin === new URL(browserOrigin).origin && event.response.status === 200
      && /\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/modules\/[^/]+$/.test(url.pathname)) {
      moduleResponses.set(url.pathname, event.requestId);
    }
  }, tab.sessionId);
  cdp.on('Network.requestWillBeSent', (event) => {
    const url = new URL(event.request.url);
    if (/\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/functions$/.test(url.pathname)) inventoryReads.push(url.searchParams.get('limit'));
  }, tab.sessionId);
  observer.attach(cdp, tab.sessionId, browserOrigin);
  let peakBrowserHeapBytes = 0;
  const heap = async () => {
    const metrics = (await cdp.call('Performance.getMetrics', {}, tab.sessionId)).metrics;
    peakBrowserHeapBytes = Math.max(peakBrowserHeapBytes, metrics.find((metric) => metric.name === 'JSHeapUsedSize').value);
  };
  const enter = async () => {
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
  };
  const run = `/nested/jobs/${fixture.jobId}/runs/${fixture.runId}`;
  const revision = `${run}/revisions/${fixture.revisionId}`;
  const address = (index) => `0x${fixture.functionAddress(index).toString(16)}`;
  await cdp.call('Page.navigate', { url: browserOrigin + run }, tab.sessionId);
  await ready(tab, `[...document.querySelectorAll('a')].some(a => a.textContent === 'Browse recovered functions')`, 'structure links on the result revision');
  let started = performance.now();
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Browse recovered functions').click()`);
  await ready(tab, `(${ROWS}).length === 100 && document.body.innerText.includes('of 100000 matching functions (100000 recorded)')`, 'first page of 100000 recorded functions');
  const firstPageMs = performance.now() - started;
  assert.equal(await evaluate(tab, 'location.pathname'), `${revision}/functions`);
  assert.deepEqual(await evaluate(tab, ROWS), Array.from({ length: 100 }, (_, index) => address(index)));
  await heap();
  const pageMs = [];
  for (let page = 1; page <= 20; page++) {
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Next page').focus()`);
    started = performance.now();
    await enter();
    await ready(tab, `(${ROWS})[0] === ${JSON.stringify(address(page * 100))} && document.activeElement?.textContent === 'Function results'`, `function page ${page + 1}`);
    pageMs.push(performance.now() - started);
    assert.equal((await evaluate(tab, ROWS)).length, 100);
    assert.ok(await evaluate(tab, `document.querySelectorAll('tr').length`) <= 500, 'Mounted table rows exceed the D0 DOM budget');
    await heap();
  }
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Showing 2001–2100 of 100000 matching functions')`));
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `(${ROWS})[0] === ${JSON.stringify(address(2000))}`, 'function cursor restored after reload');

  started = performance.now();
  await evaluate(tab, `(() => {
    const field = document.querySelector('input[name="search"]');
    field.value = 'synthetic_function_99999'; field.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Apply filters').click()`);
  await ready(tab, `(${ROWS}).length === 1 && document.body.innerText.includes('Showing 1–1 of 1 matching functions (100000 recorded)')`, 'exact function search across 100000 records');
  const searchMs = performance.now() - started;
  assert.equal(await evaluate(tab, 'location.search'), '?search=synthetic_function_99999');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('No owning module') && document.body.innerText.includes('Excluded')`));
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'synthetic_function_99999').click()`);
  await ready(tab, `document.querySelector('main h2')?.textContent === 'synthetic_function_99999' && document.body.innerText.includes('Excluded: the recorded module plan assigns this entity to no module.')`, 'excluded function facts');
  assert.match(await evaluate(tab, 'location.search'), /^\?structureVersion=[a-f0-9]{64}$/);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Recovery assessment: unassessed')`));
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'synthetic_function_99998').click()`);
  await ready(tab, `document.querySelector('main h2')?.textContent === 'synthetic_function_99998'`, 'caller cross-link within the pinned structure version');
  const module = fixture.moduleId(Math.floor(99998 / 24));
  const modulePath = `/nested/api/v1/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${fixture.revisionId}/modules/${module}`;
  // #1879: the page cancels the module request after consuming it and Chrome then evicts the body, so the body is
  // read at Fetch response stage before delivery. Interception covers only this untimed module navigation.
  const capture = moduleCapture(cdp, tab.sessionId, browserOrigin, modulePath, observer);
  await cdp.call('Fetch.enable', { patterns: ['Fetch', 'XHR'].map((resourceType) =>
    ({ urlPattern: `${new URL(browserOrigin).origin}${modulePath}*`, resourceType, requestStage: 'Response' })) }, tab.sessionId);
  let navigated = false;
  try {
    await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === ${JSON.stringify(module)}).click()`);
    await ready(tab, `document.querySelector('main h2')?.textContent === ${JSON.stringify(module)} && document.querySelector('table caption')?.textContent === 'Functions'`, 'owning module detail');
    navigated = true;
  } finally {
    // Release never replaces an earlier failure.
    await capture.release().catch((error) => { if (navigated) throw error; });
  }
  const owned = Math.min(24, OWNED - Math.floor(99998 / 24) * 24);
  assert.equal(await evaluate(tab, `document.querySelectorAll('table tbody tr').length`), owned);
  const implementation = await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'src/modules/${module}.c')?.getAttribute('href')`);
  observer.stage('lookup');
  const requestId = moduleResponses.get(modulePath);
  assert.ok(requestId, 'Missing originating module detail response');
  observer.select(requestId, modulePath);
  observer.stage('body-call');
  // The originating request's body was captured before the page consumed it; no other read is made.
  const text = await capture.bodyFor(requestId);
  observer.stage('body-decode');
  const snapshot = JSON.parse(text).data;
  assert.equal(snapshot.module.moduleId, module);
  observer.stage('source-link');
  assertStructureSourceLink(implementation, { revision, browserOrigin, snapshot });
  observer.stage('after-source-link');
  await cdp.call('Page.navigate', { url: browserOrigin + `${revision}/modules` }, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('Showing 1–100 of ${fixture.modules} modules.') && document.querySelector('table caption')?.textContent === 'Recorded totals'`, 'module inventory with recorded totals');
  assert.ok(await evaluate(tab, `[...document.querySelectorAll('dt')].find(dt => dt.textContent === 'Names shared by several functions or globals')?.nextElementSibling.textContent === '1'`));
  await heap();
  for (const width of [390, 320]) {
    await cdp.call('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
    const dimensions = await evaluate(tab, `({ available: document.documentElement.clientWidth, document: document.documentElement.scrollWidth })`);
    assert.ok(dimensions.document <= dimensions.available, `Structure view overflows at ${width}px: ${JSON.stringify(dimensions)}`);
  }
  assert.ok(inventoryReads.length >= 22 && inventoryReads.every((limit) => limit === '100'), 'Every inventory read must request one bounded page');
  assert.deepEqual(tab.exceptions, []);
  assert.ok(tab.requests.every((request) => ['GET', 'HEAD'].includes(request.method)));
  assert.ok(peakBrowserHeapBytes <= 128 * 1024 * 1024, `Browser heap ${peakBrowserHeapBytes} exceeds the D0 budget`);
  pageMs.sort((a, b) => a - b);
  return { recordedFunctions: fixture.functions, modules: fixture.modules, modelBytes: fixture.modelBytes, rowsPerPage: 100,
    pagesVisited: 21, maximumMountedRows: 100, firstPageMs: Math.round(firstPageMs), pageMsP50: Math.round(pageMs[10]),
    pageMsP95: Math.round(pageMs[18]), searchMs: Math.round(searchMs), peakBrowserHeapBytes, cursorReload: true,
    pinnedCrossLinks: true, moduleSourceLink: true, narrowReflow: true, boundedInventoryReads: inventoryReads.length, mutationRequests: 0 };
}

export function nearestRankP95(values) {
  if (!Array.isArray(values) || values.length === 0 || values.some(value => !Number.isFinite(value) || value < 0)) {
    throw new TypeError('p95 requires non-empty finite nonnegative samples');
  }
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * 0.95) - 1];
}

/** Node-side evidence only; timestamps use the click clock, never URL values. */
export function createColdEvidenceRecorder(browserOrigin, now = () => performance.now()) {
  const origin = new URL(browserOrigin).origin;
  const pending = new Map(), terminal = new Map(), resources = [], requests = [], functions = [], failedInventoryRequests = [];
  let terminalOverflow = 0, resourceOverflow = 0, invalidTransportEvidence = 0;
  const number = value => Number.isFinite(value) && value >= 0 ? value : null;
  let start = now(), active = false, phaseLabel = 'setup', seq = 0, windowCount = 0, failedCount = 0, pendingOverflow = 0;
  return {
    begin() { start = now(); active = true; phaseLabel = 'first-page'; },
    end() { active = false; },
    phase(value) { phaseLabel = value; },
    requestWillBeSent(event) {
      const url = new URL(event.request.url);
      if (url.origin !== origin || !['GET', 'HEAD'].includes(event.request.method)) return;
      const inventory = /\/functions$/.test(url.pathname);
      const row = { networkIdHash: sha(String(event.requestId)), urlHash: sha(event.request.url),
        requestTimestamp: number(event.timestamp), requestWallTime: number(event.wallTime),
        responseHeaders: {}, dataLength: 0, encodedDataLength: 0, dataReceivedCount: 0,
        loadingFinishedEncodedDataLength: null, lateFinishedAfterFailed: false, resourceEventIndexes: [],
        seq: ++seq, startOffsetMs: now() - start, phaseLabel,
        pathTemplate: url.pathname.replace(/\/(jobs|runs|revisions|functions|modules|globals|types|source-files)\/[^/]+/g, '/$1/{id}'),
        method: event.request.method, headersOffsetMs: null, endOffsetMs: null, status: null, failure: null };
      if (inventory && active && functions.length < 16) functions.push({ seq: row.seq, startOffsetMs: row.startOffsetMs });
      if (active) { windowCount++; if (requests.length < 64) requests.push(row); }
      if (inventory || requests.includes(row)) {
        if (pending.size >= 128) pendingOverflow++;
        else pending.set(event.requestId, { row, inventory });
      }
    },
    responseReceived(event) { const item = pending.get(event.requestId); if (item) {
      item.row.status = event.response.status; item.row.headersOffsetMs = now() - start;
      for (const [key, value] of Object.entries(event.response.headers ?? {})) {
        const name = key.toLowerCase();
        if (!['content-length', 'transfer-encoding', 'content-encoding', 'x-request-id'].includes(name)) continue;
        if (typeof value !== 'string' || value.length > 128 || !/^[A-Za-z0-9 .,;_:/+-]*$/.test(value)) { invalidTransportEvidence++; continue; }
        item.row.responseHeaders[name] = value;
      }
    } },
    dataReceived(event) {
      const item = pending.get(event.requestId) ?? terminal.get(event.requestId); if (!item) return;
      if (![event.dataLength, event.encodedDataLength].every(value => Number.isSafeInteger(value) && value >= 0)) { invalidTransportEvidence++; return; }
      item.row.dataReceivedCount++;
      item.row.dataLength += event.dataLength; item.row.encodedDataLength += event.encodedDataLength;
      if (!Number.isSafeInteger(item.row.dataLength) || !Number.isSafeInteger(item.row.encodedDataLength)) invalidTransportEvidence++;
    },
    resourceTiming(payload) {
      if (typeof payload !== 'string' || payload.length > 8192) { invalidTransportEvidence++; return; }
      let value; try { value = JSON.parse(payload); } catch { invalidTransportEvidence++; return; }
      if (value?.overflow === true) { resourceOverflow++; return; }
      const fields = ['encodedBodySize', 'decodedBodySize', 'transferSize', 'startTime', 'responseStart', 'responseEnd', 'timeOrigin'];
      if (!value || typeof value.name !== 'string' || value.name.length > 4096 || fields.some(key => number(value[key]) === null)) { invalidTransportEvidence++; return; }
      let url; try { url = new URL(value.name); } catch { invalidTransportEvidence++; return; }
      if (url.origin !== origin || !/\/functions$/.test(url.pathname)) return;
      if (resources.length >= 128) { resourceOverflow++; return; }
      resources.push({ urlHash: sha(value.name), ...Object.fromEntries(fields.map(key => [key, value[key]])) });
    },
    finish(event, failed = false) {
      const item = pending.get(event.requestId) ?? terminal.get(event.requestId); if (!item) return;
      if (!failed) {
        item.row.loadingFinishedEncodedDataLength = number(event.encodedDataLength);
        item.row.loadingFinishedTimestamp = number(event.timestamp);
        item.row.lateFinishedAfterFailed ||= item.row.failure !== null;
      }
      if (failed && item.row.failure === null) {
        const failure = { errorText: String(event.errorText ?? '').slice(0, 128), canceled: event.canceled === true,
          blockedReason: String(event.blockedReason ?? '').slice(0, 128) };
        item.row.lateFailedAfterFinished = !pending.has(event.requestId);
        item.row.failure = failure;
        if (item.inventory) { failedCount++; if (failedInventoryRequests.length < 16) failedInventoryRequests.push(item.row); Object.assign(item.row, failure); }
      }
      if (!pending.has(event.requestId)) return;
      if (terminal.size < 128) terminal.set(event.requestId, item); else terminalOverflow++;
      pending.delete(event.requestId); item.row.endOffsetMs = now() - start;
    },
    summary() {
      const rows = [...new Set([...requests, ...failedInventoryRequests, ...[...pending.values(), ...terminal.values()].map(item => item.row)])];
      resources.forEach((resource, index) => {
        resource.candidateRequestSeqs = rows.filter(row => row.urlHash === resource.urlHash).map(row => row.seq);
        for (const row of rows) if (row.urlHash === resource.urlHash && !row.resourceEventIndexes.includes(index)) row.resourceEventIndexes.push(index);
      });
      return { resourceTimings: resources, resourceTimingLimit: 128, resourceTimingOverflow: resourceOverflow,
      terminalEvidenceLimit: 128, terminalEvidenceOverflow: terminalOverflow, invalidTransportEvidence,
      correlationPolicy: 'URL hash candidates only; duplicates retained; clocks and completion semantics not inferred',
      firstPageRequests: requests, firstPageRequestCount: windowCount, firstPageRequestLimit: 64,
      firstPageRequestOverflow: Math.max(0, windowCount - 64), pendingEvidenceRequests: pending.size,
      pendingEvidenceRequestOverflow: pendingOverflow, firstFunctionRequestStartOffsetMs: functions[0]?.startOffsetMs ?? null,
      firstFunctionRequests: functions, failedInventoryRequests, failedInventoryRequestCount: failedCount,
      failedInventoryRequestLimit: 16, failedInventoryRequestOverflow: Math.max(0, failedCount - 16) }; },
  };
}

/**
 * Runs the record downloads, then the budget verdict. A verdict failure carries the download result (or its bounded
 * failure) as `recordDownloads`; with a passing verdict a download failure is thrown as itself.
 */
export async function downloadsThenVerdict(downloads, verdict) {
  let result = null;
  let failure = null;
  try { result = await downloads(); } catch (error) { failure = error; }
  try { verdict(); } catch (error) {
    if (error !== null && typeof error === 'object') {
      error.recordDownloads = result ?? { status: 'failed', error: String(failure?.message ?? failure).slice(0, 4096) };
    }
    throw error;
  }
  if (failure !== null) throw failure;
  return result;
}

export function assertStructureQualification(measurements, evidenceFailures = []) {
  const budgetFailures = evaluateStructureBudgets(measurements);
  if (budgetFailures.length || evidenceFailures.length) {
    const error = new Error(`Structure qualification failed: ${JSON.stringify({ evidenceFailures, budgetFailures, measurements })}`);
    error.failedChecks = [...evidenceFailures, ...budgetFailures];
    throw error;
  }
}

/**
 * A Chromium canceled-after-consumption terminal is acceptable only when the complete inventory-consumption proof
 * authenticates the same request and proves the complete response was read and rendered. All other failures,
 * missing rows, duplicate identities and capture overflow remain unproven failures.
 */
export function classifyFailedInventoryRequests(coldEvidence, inventoryConsumption) {
  const rows = coldEvidence?.failedInventoryRequests;
  const count = coldEvidence?.failedInventoryRequestCount;
  const overflow = coldEvidence?.failedInventoryRequestOverflow;
  const captureComplete = Array.isArray(rows) && Number.isSafeInteger(count) && count >= 0 &&
    rows.length === Math.min(count, 16) && overflow === Math.max(0, count - 16);
  const actions = inventoryConsumption?.actions;
  const proofComplete = inventoryConsumption?.consumptionProven === true &&
    inventoryConsumption?.expectedActions === PROOF_ACTION_LIMIT && inventoryConsumption?.recordedActions === PROOF_ACTION_LIMIT &&
    inventoryConsumption?.provenActions === PROOF_ACTION_LIMIT && Array.isArray(actions) && actions.length === PROOF_ACTION_LIMIT &&
    actions.every(action => action?.validatedConsumption === true);
  const candidates = new Map();
  if (proofComplete) {
    for (const action of actions) {
      const request = action?.request;
      const failure = request?.failure;
      const contentLength = request?.contentLength;
      if (action.validatedConsumption !== true || request?.terminalEvidence !== 'canceled-after-consumption' ||
        !/^[a-f0-9]{64}$/.test(request?.idHash ?? '') || !/^[a-f0-9]{64}$/.test(request?.urlHash ?? '') ||
        request?.status !== 200 || request?.sameOrigin !== true || request?.servedFromCache !== false ||
        request?.fromDiskCache !== false || request?.fromServiceWorker !== false ||
        request?.fromPrefetchCache !== false || failure?.errorText !== 'net::ERR_ABORTED' ||
        failure?.canceled !== true || !Number.isSafeInteger(contentLength) || contentLength < 0 ||
        request?.dataLength !== contentLength || request?.body?.bytes !== contentLength ||
        request?.stream?.problem !== null || request?.stream?.firstSpanOrdinal === null) continue;
      const ids = Array.isArray(action.requestIdHashes) ? action.requestIdHashes : [];
      if (ids.length !== 1 || ids[0] !== request.idHash || typeof request.urlHash !== 'string') continue;
      const key = `${request.idHash}:${request.urlHash}`;
      const matches = candidates.get(key) ?? [];
      matches.push(action);
      candidates.set(key, matches);
    }
  }
  let provenCanceledAfterConsumptionCount = 0;
  const matched = new Set();
  if (captureComplete && proofComplete) {
    for (const row of rows) {
      const key = `${row?.networkIdHash}:${row?.urlHash}`;
      const headerLength = row?.responseHeaders?.['content-length'];
      const contentLength = typeof headerLength === 'string' && /^(?:0|[1-9][0-9]{0,8})$/.test(headerLength)
        ? Number(headerLength) : null;
      const matches = candidates.get(key);
      const eligible = row?.method === 'GET' && row?.pathTemplate === '/nested/api/v1/jobs/{id}/runs/{id}/revisions/{id}/functions' &&
        row?.status === 200 && row?.failure?.errorText === 'net::ERR_ABORTED' && row?.failure?.canceled === true &&
        /^[a-f0-9]{64}$/.test(row?.networkIdHash ?? '') && /^[a-f0-9]{64}$/.test(row?.urlHash ?? '') &&
        row?.lateFailedAfterFinished !== true && row?.loadingFinishedEncodedDataLength === null &&
        Number.isSafeInteger(contentLength) && row?.dataLength === contentLength &&
        matches?.length === 1 && !matched.has(key) &&
        (matches[0].kind !== 'search' || (SERVER_REQUEST_ID.test(matches[0].request.serverRequestId) &&
          matches[0].request.serverRequestId === row.responseHeaders?.['x-request-id']));
      if (eligible) {
        matched.add(key);
        provenCanceledAfterConsumptionCount++;
      }
    }
  }
  const unprovenFailedInventoryRequestCount = captureComplete
    ? count - provenCanceledAfterConsumptionCount
    : Math.max(1, Number.isSafeInteger(count) && count >= 0 ? count - provenCanceledAfterConsumptionCount : 0);
  return { failedInventoryRequestEvidenceComplete: captureComplete,
    provenCanceledAfterConsumptionCount, unprovenFailedInventoryRequestCount };
}

/** Retain bounded, same-origin phase timings without storing request URLs or response bodies. */
export function createStructureTimingRecorder(browserOrigin) {
  const origin = new URL(browserOrigin).origin;
  const pending = new Map();
  const routeChunks = [];
  const functionRequests = [];
  const failedRequests = [];
  function relevant(url) {
    try { return new URL(url).origin === origin; } catch { return false; }
  }
  function requestWillBeSent(event) {
    if (pending.size >= 64 || event.request.method !== 'GET' || !relevant(event.request.url)) return;
    const pathname = new URL(event.request.url).pathname;
    const routeChunk = /\/assets\/ui\/assets\/[^/]*Structure[^/]*\.js$/.test(pathname);
    const functionRequest = /\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/functions$/.test(pathname);
    if (!routeChunk && !functionRequest) return;
    pending.set(event.requestId, { routeChunk, functionRequest, start: event.timestamp, response: null });
  }
  function responseReceived(event) {
    const value = pending.get(event.requestId);
    if (!value) return;
    const timing = event.response.timing;
    value.response = {
      status: event.response.status,
      headersMs: timing && Number.isFinite(timing.requestTime) && Number.isFinite(timing.receiveHeadersEnd)
        ? Math.max(0, (timing.requestTime + timing.receiveHeadersEnd / 1000 - value.start) * 1000) : null,
    };
  }
  function loadingFinished(event) {
    const value = pending.get(event.requestId);
    if (!value) return;
    pending.delete(event.requestId);
    const sample = { durationMs: Math.max(0, (event.timestamp - value.start) * 1000),
      status: value.response?.status ?? null, headersMs: value.response?.headersMs ?? null };
    if (value.routeChunk && routeChunks.length < 16) routeChunks.push(sample);
    if (value.functionRequest && functionRequests.length < 16) functionRequests.push(sample);
  }
  function loadingFailed(event) {
    const value = pending.get(event.requestId);
    if (!value) return;
    pending.delete(event.requestId);
    if (failedRequests.length < 16) failedRequests.push({ phase: value.routeChunk ? 'route-chunk' : 'function-request',
      durationMs: Math.round(Math.max(0, (event.timestamp - value.start) * 1000)),
      status: value.response?.status ?? null, headersMs: value.response?.headersMs ?? null });
  }
  return {
    requestWillBeSent, responseReceived, loadingFinished, loadingFailed,
    summary() {
      return { routeChunkRequests: routeChunks.map(({ durationMs, status }) => ({ durationMs: Math.round(durationMs), status })),
        functionRequests: functionRequests.map(({ durationMs, status, headersMs }) => ({ durationMs: Math.round(durationMs),
          status, headersMs: headersMs === null ? null : Math.round(headersMs) })),
        failedRequests: [...failedRequests],
        pendingRequestCount: pending.size };
    },
  };
}

export function createJvmRssSummary(baselineBytes) {
  if (!Number.isSafeInteger(baselineBytes) || baselineBytes <= 0) throw new TypeError('JVM RSS baseline is invalid');
  return { baselineBytes, peakBytes: baselineBytes, baselineSampleCount: 1, baselineSpreadBytes: 0,
    sampleCount: 0, failedSamples: 0 };
}

export function recordJvmRssSample(summary, valueBytes, tMs = 0, phase = 'setup') {
  if (!Number.isSafeInteger(valueBytes) || valueBytes <= 0) {
    summary.failedSamples++;
    return false;
  }
  summary.timeline ??= [];
  summary.timeline.push({ tMs, bytes: valueBytes, phase });
  if (summary.timeline.length > 256) {
    const peak = Math.max(...summary.timeline.map(row => row.bytes));
    const peakIndex = summary.timeline.findIndex(row => row.bytes === peak);
    const index = summary.timeline.findIndex((row, i, rows) => i > 0 && i < rows.length - 1 && i !== peakIndex && row.phase === rows[i - 1].phase && row.phase === rows[i + 1].phase);
    // Qualification has fewer than 256 phase boundaries. Explicitly report fallback truncation.
    if (index < 0) summary.timelineBoundaryOverflow = (summary.timelineBoundaryOverflow ?? 0) + 1;
    summary.timeline.splice(index >= 0 ? index : summary.timeline.findIndex((row, i, rows) => i > 0 && i < rows.length - 1 && i !== peakIndex), 1);
    summary.timelineDropped = (summary.timelineDropped ?? 0) + 1;
  }
  summary.sampleCount++;
  summary.peakBytes = Math.max(summary.peakBytes, valueBytes);
  return true;
}

export function summarizeJvmRss(summary) {
  return { timeline: summary.timeline ?? [], timelineLimit: 256, timelineBoundaryOverflow: summary.timelineBoundaryOverflow ?? 0, timelineDropped: summary.timelineDropped ?? 0, timelinePolicy: 'retain first, peak and phase boundaries; discard interior samples', processIdentity: summary.processIdentity ?? null, measurement: 'linux-proc-vm-rss', baselineBytes: summary.baselineBytes,
    baselineSamples: summary.baselineSampleCount, baselineMeasurementsBytes: summary.baselineMeasurementsBytes ?? [], baselineSpreadBytes: summary.baselineSpreadBytes,
    sampledPeakBytes: summary.peakBytes, incrementalPeakBytes: Math.max(0, summary.peakBytes - summary.baselineBytes),
    budgetBytes: JVM_RSS_BUDGET_BYTES, sampleIntervalMs: JVM_RSS_SAMPLE_INTERVAL_MS,
    sampleCount: summary.sampleCount, failedSamples: summary.failedSamples,
    coverageComplete: summary.sampleCount > 0 && summary.failedSamples === 0 };
}

export function createBrowserHeapSummary({ intervalMs = BROWSER_HEAP_SAMPLE_INTERVAL_MS,
  maximumGapMs = BROWSER_HEAP_MAX_SAMPLE_GAP_MS } = {}) {
  if (!Number.isSafeInteger(intervalMs) || intervalMs < 10 || intervalMs > 1000 ||
    !Number.isSafeInteger(maximumGapMs) || maximumGapMs < intervalMs || maximumGapMs > 10_000) {
    throw new TypeError('Browser heap sampling bounds are invalid');
  }
  return { intervalMs, maximumGapMs, peakBytes: null, sampleCount: 0, failedSamples: 0,
    skippedTicks: 0, maximumObservedGapMs: 0, previousSampleAtMs: null };
}

export function recordBrowserHeapSample(summary, valueBytes, sampledAtMs) {
  if (!Number.isSafeInteger(valueBytes) || valueBytes < 0 || !Number.isFinite(sampledAtMs) || sampledAtMs < 0) {
    summary.failedSamples++;
    return false;
  }
  if (summary.previousSampleAtMs !== null) {
    summary.maximumObservedGapMs = Math.max(summary.maximumObservedGapMs, sampledAtMs - summary.previousSampleAtMs);
  }
  summary.previousSampleAtMs = sampledAtMs;
  summary.sampleCount++;
  summary.peakBytes = Math.max(summary.peakBytes ?? 0, valueBytes);
  return true;
}

export function summarizeBrowserHeap(summary) {
  return { measurement: 'chrome-performance-js-heap-used-size', sampleIntervalMs: summary.intervalMs,
    maximumAllowedSampleGapMs: summary.maximumGapMs, sampledPeakBytes: summary.peakBytes,
    sampleCount: summary.sampleCount, failedSamples: summary.failedSamples, skippedTicks: summary.skippedTicks,
    maximumObservedGapMs: Math.ceil(summary.maximumObservedGapMs),
    coverageComplete: summary.sampleCount >= 2 && summary.failedSamples === 0 &&
      summary.maximumObservedGapMs <= summary.maximumGapMs };
}

/** Periodic, bounded CDP heap sampling across the complete measured browsing journey. */
export async function startBrowserHeapSampler(readMetrics, { intervalMs = BROWSER_HEAP_SAMPLE_INTERVAL_MS,
  maximumGapMs = BROWSER_HEAP_MAX_SAMPLE_GAP_MS } = {}) {
  if (typeof readMetrics !== 'function') throw new TypeError('Browser heap metrics reader is required');
  const summary = createBrowserHeapSummary({ intervalMs, maximumGapMs });
  const startedAt = performance.now();
  let inFlight = null;
  let stopped = false;
  let stoppedSummary = null;
  const takeSample = () => {
    if (inFlight) {
      summary.skippedTicks++;
      return inFlight;
    }
    inFlight = Promise.resolve().then(readMetrics).then((response) => {
      const value = response?.metrics?.find((metric) => metric?.name === 'JSHeapUsedSize')?.value;
      recordBrowserHeapSample(summary, value, performance.now() - startedAt);
    }, () => {
      summary.failedSamples++;
    }).finally(() => { inFlight = null; });
    return inFlight;
  };
  const timer = setInterval(() => { if (!stopped) void takeSample(); }, intervalMs);
  timer.unref?.();
  await takeSample();
  return {
    async sampleNow() {
      if (stopped) return;
      await takeSample();
    },
    async stop() {
      if (stoppedSummary) return stoppedSummary;
      stopped = true;
      clearInterval(timer);
      if (inFlight) await inFlight;
      await takeSample();
      stoppedSummary = summarizeBrowserHeap(summary);
      return stoppedSummary;
    },
  };
}

async function readJvmRssBytes(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('Packaged JVM process identity is unavailable');
  const [commandLine, status] = await Promise.all([
    fs.readFile(`/proc/${pid}/cmdline`), fs.readFile(`/proc/${pid}/status`, 'utf8'),
  ]);
  if (!commandLine.toString('utf8').split('\0').includes('decompengine.MainKt')) {
    throw new Error('Packaged application process does not identify the expected JVM entry point');
  }
  const match = status.match(/^VmRSS:\s+(\d+)\s+kB$/m);
  if (!match) throw new Error('Packaged JVM RSS sample is unavailable');
  return Number(match[1]) * 1024;
}

async function startJvmRssSampler(pid) {
  const baselineSamples = [await readJvmRssBytes(pid)];
  for (let index = 1; index < 5; index++) {
    await new Promise((resolve) => setTimeout(resolve, 50));
    baselineSamples.push(await readJvmRssBytes(pid));
  }
  const sortedBaseline = [...baselineSamples].sort((left, right) => left - right);
  const summary = createJvmRssSummary(sortedBaseline[Math.floor(sortedBaseline.length / 2)]);
  summary.baselineSampleCount = baselineSamples.length;
  summary.baselineMeasurementsBytes = [...baselineSamples];
  summary.baselineSpreadBytes = sortedBaseline.at(-1) - sortedBaseline[0];
  summary.processIdentity = { pid, entryPoint: 'decompengine.MainKt' };
  const sampleStart = performance.now();
  let phase = 'setup';
  let inFlight = null;
  const sample = async () => {
    if (inFlight) return inFlight;
    inFlight = readJvmRssBytes(pid).then((bytes) => { recordJvmRssSample(summary, bytes, performance.now() - sampleStart, phase); }, () => {
      summary.failedSamples++;
    }).finally(() => { inFlight = null; });
    return inFlight;
  };
  const timer = setInterval(() => { void sample(); }, JVM_RSS_SAMPLE_INTERVAL_MS);
  await sample();
  let stoppedSummary = null;
  return {
    phase(value) { phase = value; },
    async stop() {
      if (stoppedSummary) return stoppedSummary;
      clearInterval(timer);
      await sample();
      stoppedSummary = summarizeJvmRss(summary);
      return stoppedSummary;
    },
  };
}

const MODULE_DETAIL_PATH = /^\/nested\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/modules\/[^/?#]+$/;
const MODULE_CANDIDATE_LIMIT = 16;
const MODULE_BODY_LIMIT_BYTES = 1024 * 1024;
const MODULE_RETAINED_LIMIT_BYTES = 4 * 1024 * 1024;
const safeId = (value) => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(value) ? value : null;

/** Exact Fetch pattern (CDP wildcard syntax, not regex); the handler re-verifies the path. */
export function moduleDetailFetchPattern(browserOrigin) {
  return { urlPattern: `${new URL(browserOrigin).origin}/nested/api/v1/jobs/*/runs/*/revisions/*/modules/*`,
    resourceType: 'Fetch', requestStage: 'Response' };
}

export function isModuleDetailUrl(url, browserOrigin) {
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (parsed.origin !== new URL(browserOrigin).origin || parsed.hash !== '' || parsed.username !== ''
    || parsed.password !== '' || !MODULE_DETAIL_PATH.test(parsed.pathname) || parsed.search.length > 8192) return false;
  const seen = new Set();
  for (const [key, value] of parsed.searchParams) {
    if (seen.has(key)) return false;
    seen.add(key);
    if (key === 'kind' && ['functions', 'globals', 'types'].includes(value)) continue;
    if (key === 'limit' && /^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200)$/.test(value)) continue;
    if (key === 'structureVersion' && /^[a-f0-9]{64}$/.test(value)) continue;
    if (key === 'cursor' && /^[a-f0-9]{64}_(?:0|[1-9][0-9]{0,6})_[a-f0-9]{32}$/.test(value)) continue;
    return false;
  }
  return true;
}

/**
 * Bounded lifetime ledger of every same-origin module-detail request. Bodies are captured at the Fetch
 * response stage (before the page can consume them), so later cancellation or navigation cannot erase them.
 */
export function createStructureResponseRecorder({ candidateLimit = MODULE_CANDIDATE_LIMIT,
  bodyLimitBytes = MODULE_BODY_LIMIT_BYTES, retainedLimitBytes = MODULE_RETAINED_LIMIT_BYTES } = {}) {
  const byNetworkId = new Map();
  const order = [];
  let retainedBytes = 0;
  let overflow = 0;
  const candidate = (networkId, path) => {
    const id = safeId(networkId);
    if (id === null) { overflow++; return null; }
    let value = byNetworkId.get(id);
    if (value) return value;
    if (byNetworkId.size >= candidateLimit) { overflow++; return null; }
    value = { networkId: id, path, resourceType: 'other', initiator: 'other', mainFrame: false, currentMainLoader: false,
      pausedStatus: null, networkStatus: null, fromDiskCache: false, fromServiceWorker: false, responseRequestId: null,
      body: null, bodyBytes: 0, bodySha256: null, capture: 'pending', continuation: 'pending', terminal: 'pending', failure: null };
    byNetworkId.set(id, value);
    order.push(value);
    return value;
  };
  const evict = (keep) => {
    for (const value of order) {
      if (retainedBytes <= retainedLimitBytes) return;
      if (value === keep || value.body === null) continue;
      retainedBytes -= value.bodyBytes;
      value.body = null;
      value.capture = 'evicted';
    }
  };
  return {
    requestWillBeSent(networkId, path, context = {}) {
      const value = candidate(networkId, path);
      if (!value) return;
      value.resourceType = typeof context.resourceType === 'string' && /^[A-Za-z]{1,32}$/.test(context.resourceType) ? context.resourceType : 'other';
      value.initiator = ['parser', 'script', 'preload', 'other', 'preflight', 'signedExchange', 'earlyHints']
        .includes(context.initiator) ? context.initiator : 'other';
      value.mainFrame = context.mainFrame === true;
      value.currentMainLoader = context.currentMainLoader === true;
    },
    bodyCaptured(networkId, path, { status, responseRequestId, body, base64Encoded }) {
      const value = candidate(networkId, path);
      if (!value) return;
      value.pausedStatus = Number.isInteger(status) ? status : null;
      value.responseRequestId = safeId(responseRequestId);
      if (typeof body !== 'string') { value.capture = 'unavailable'; return; }
      // Keep the captured bytes, never only a decoded string: replacement decoding can make different bodies equal
      // (R3). Invalid UTF-8, or a string that cannot be UTF-8, is refused rather than decoded.
      if (body.length > (base64Encoded === true ? Math.ceil(bodyLimitBytes / 3) * 4 : bodyLimitBytes)) {
        value.capture = 'oversize'; value.bodyBytes = null; return;
      }
      if (base64Encoded !== true && !body.isWellFormed()) { value.capture = 'invalid-utf8'; return; }
      const raw = base64Encoded === true ? Buffer.from(body, 'base64') : Buffer.from(body, 'utf8');
      const bytes = raw.length;
      if (bytes > bodyLimitBytes) { value.capture = 'oversize'; value.bodyBytes = bytes; return; }
      if (!isUtf8(raw)) { value.capture = 'invalid-utf8'; value.bodyBytes = bytes; return; }
      value.body = raw.toString('utf8');
      value.bodySha256 = sha(raw);
      value.bodyBytes = bytes;
      value.capture = 'captured';
      retainedBytes += bytes;
      evict(value);
    },
    bodyUnavailable(networkId, path, { status, responseRequestId, reason } = {}) {
      const value = candidate(networkId, path);
      if (!value) return;
      value.pausedStatus = Number.isInteger(status) ? status : null;
      value.responseRequestId = safeId(responseRequestId);
      value.capture = ['not-ok', 'response-error', 'read-failed', 'foreign'].includes(reason) ? reason : 'unavailable';
    },
    /** Ledger network IDs recorded for this module route, in arrival order; for the in-memory observer only. */
    networkIds(path) {
      return order.filter((value) => value.path === path).map((value) => value.networkId);
    },
    continued(networkId, ok) {
      const value = byNetworkId.get(safeId(networkId));
      if (value) value.continuation = ok ? 'continued' : 'continue-failed';
    },
    responseReceived(networkId, response = {}) {
      const value = byNetworkId.get(safeId(networkId));
      if (!value) return;
      value.networkStatus = Number.isInteger(response.status) ? response.status : null;
      value.fromDiskCache = response.fromDiskCache === true;
      value.fromServiceWorker = response.fromServiceWorker === true;
    },
    loadingFinished(networkId) {
      const value = byNetworkId.get(safeId(networkId));
      if (value && value.terminal === 'pending') value.terminal = 'finished';
    },
    loadingFailed(networkId, { errorText, canceled, blockedReason } = {}) {
      const value = byNetworkId.get(safeId(networkId));
      if (!value || value.terminal !== 'pending') return;
      value.terminal = canceled === true ? 'canceled' : 'failed';
      value.failure = {
        error: typeof errorText === 'string' && /^net::ERR_[A-Z0-9_]{1,64}$/.test(errorText) ? errorText : 'other',
        blocked: typeof blockedReason === 'string' && /^[A-Za-z_]{1,32}$/.test(blockedReason) ? blockedReason : null,
      };
    },
    /**
     * Identify the captured response whose recorded identity the rendered page shows. Superseded requests
     * cancelled before any body was captured and byte-identical continued refetches are accounted for; every other
     * candidate must be the consumed one.
     */
    consumedResponse(path, matchesRendered) {
      const captures = order.filter((value) => value.path === path);
      const describe = () => captures.map((value) => `id=${value.networkId},xRequestId=${value.responseRequestId ?? 'none'},`
        + `paused=${value.pausedStatus ?? 'unknown'},status=${value.networkStatus ?? 'unknown'},type=${value.resourceType},`
        + `initiator=${value.initiator},mainFrame=${value.mainFrame},currentMainLoader=${value.currentMainLoader},`
        + `diskCache=${value.fromDiskCache},serviceWorker=${value.fromServiceWorker},capture=${value.capture},`
        + `continuation=${value.continuation},terminal=${value.terminal},error=${value.failure?.error ?? 'none'},`
        + `blocked=${value.failure?.blocked ?? 'none'},role=${value.role ?? 'unaccounted'}`).join('; ');
      const fail = (reason) => { throw new Error(`${reason} for ${path} (overflow=${overflow}): ${describe() || 'no candidates'}`); };
      if (overflow > 0) fail('Module response ledger overflowed');
      if (!captures.length) fail('Missing module response');
      const matches = [];
      for (const value of captures) {
        value.role = undefined;
        if (value.capture !== 'captured') continue;
        let snapshot;
        try { snapshot = JSON.parse(value.body).data; } catch { continue; }
        let matched = false;
        try { matched = matchesRendered(snapshot) === true; } catch { matched = false; }
        if (matched) matches.push({ value, snapshot });
      }
      if (matches.length === 0) fail('No captured module response matches the rendered identity');
      // As on master (#1879), matching captures with byte-identical bodies (equal SHA-256 of the captured bytes)
      // are one response fetched again: a benign refetch. Matching captures whose bytes differ conflict.
      if (matches.some(({ value }) => value.bodySha256 !== matches[0].value.bodySha256)) {
        for (const { value } of matches) value.role = 'conflicting-match';
        fail('Conflicting module responses match the rendered identity');
      }
      const delivered = (value) => value.pausedStatus === 200 && value.networkStatus === 200 && !value.fromDiskCache
        && !value.fromServiceWorker && value.continuation === 'continued' && value.terminal !== 'failed';
      const { value: consumed, snapshot } = matches.find(({ value }) => delivered(value)) ?? matches[0];
      consumed.role = 'consumed';
      // A refetch, like master's other captures, must itself have been continued unchanged.
      for (const { value } of matches) if (value !== consumed && value.continuation === 'continued') value.role = 'identical-refetch';
      for (const value of captures) {
        if (value === consumed) continue;
        if (value.terminal === 'canceled' && value.capture === 'pending') value.role = 'superseded-canceled';
      }
      if (!delivered(consumed)) fail('Consumed module response violates delivery constraints');
      if (captures.some((value) => value.role === undefined)) fail('Unaccounted module response');
      return { snapshot, evidence: { networkId: consumed.networkId, xRequestId: consumed.responseRequestId,
        terminal: consumed.terminal, candidates: captures.length,
        supersededCanceled: captures.filter((value) => value.role === 'superseded-canceled').length,
        identicalRefetches: captures.filter((value) => value.role === 'identical-refetch').length } };
    },
  };
}

/**
 * Fetch.requestPaused handler: reads the body before continuation and always continues the response unchanged.
 * It never fulfils, fails, retries, or refetches a request.
 */
export function createModuleResponseInterceptor({ call, recorder, browserOrigin, observer = null }) {
  return async (event) => {
    const interceptionId = event?.requestId;
    let ok = false;
    try {
      const url = event?.request?.url;
      if (!isModuleDetailUrl(url, browserOrigin)) return;
      const path = new URL(url).pathname;
      const networkId = event.networkId;
      const headerList = Array.isArray(event.responseHeaders) ? event.responseHeaders : [];
      const ids = headerList.filter((header) => typeof header?.name === 'string' && header.name.toLowerCase() === 'x-request-id');
      const responseRequestId = ids.length === 1 ? ids[0].value : null;
      const status = event.responseStatusCode;
      if (event.request.method !== 'GET' || !['Fetch', 'XHR'].includes(event.resourceType)) {
        recorder.bodyUnavailable(networkId, path, { status, responseRequestId, reason: 'foreign' });
        return;
      }
      if (event.responseErrorReason !== undefined) {
        recorder.bodyUnavailable(networkId, path, { status, responseRequestId, reason: 'response-error' });
        return;
      }
      if (status !== 200) {
        recorder.bodyUnavailable(networkId, path, { status, responseRequestId, reason: 'not-ok' });
        return;
      }
      let body;
      // The #1879 observer, when given, records this response-stage read's ordering and outcome (R2).
      const read = () => call('Fetch.getResponseBody', { requestId: interceptionId });
      try { body = await (observer ? observer.bodyCall(networkId, read) : read()); }
      catch {
        recorder.bodyUnavailable(networkId, path, { status, responseRequestId, reason: 'read-failed' });
        return;
      }
      recorder.bodyCaptured(networkId, path, { status, responseRequestId, body: body?.body, base64Encoded: body?.base64Encoded });
    } catch { /* Recorder bounds are reported by consumedResponse; continuation below still runs. */ }
    finally {
      try { await call('Fetch.continueResponse', { requestId: interceptionId }); ok = true; }
      catch { ok = false; }
      try { recorder.continued(event?.networkId, ok); } catch { /* bounded ledger */ }
    }
  };
}

/** Accept only bounded scalar timing samples from the isolated browser target. */
export function appendStructureFeedbackSample(samples, payload) {
  if (!Array.isArray(samples) || samples.length >= LOCAL_FEEDBACK_SAMPLE_LIMIT || typeof payload !== 'string'
    || payload.length > 128) return false;
  let value;
  try { value = JSON.parse(payload); }
  catch { return false; }
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== 1 || !Object.hasOwn(value, 'durationMs')
    || !Number.isFinite(value.durationMs) || value.durationMs < 0 || value.durationMs > LOCAL_FEEDBACK_SAMPLE_MAX_MS) return false;
  samples.push(value.durationMs);
  return true;
}

/** Installed for each document so reloads/navigation cannot erase samples already sent to the parent. */
export function structureFeedbackInstrumentation() {
  return `(() => {
    const install = () => {
      if (!document.body || globalThis.__decompStructureFeedbackInstalled) return;
      globalThis.__decompStructureFeedbackInstalled = true;
      let started = null;
      const observer = new MutationObserver(() => {
        if (started === null) return;
        const loading = [...document.querySelectorAll('[role="status"]')]
          .some(node => node.textContent.includes('Loading recorded structure'));
        if (loading) {
          const durationMs = performance.now() - started;
          started = null;
          try { globalThis.${LOCAL_FEEDBACK_BINDING}(JSON.stringify({ durationMs })); } catch {}
        }
      });
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
      document.addEventListener('click', event => {
        const button = event.target.closest('button');
        if (button && ['Next page', 'Apply filters'].includes(button.textContent.trim())) started = performance.now();
      }, true);
    };
    if (document.readyState === 'loading') addEventListener('DOMContentLoaded', install, { once: true });
    else install();
  })();`;
}

const boundedFailure = (message) => String(message).slice(0, 4096);

/** Evaluate every D0 budget and control; returns all failures instead of stopping at the first. */
export function evaluateStructureBudgets(m) {
  const failures = [];
  const check = (condition, message) => { if (!condition) failures.push(boundedFailure(message)); };
  const firstDataBudgetMs = Number.isSafeInteger(m.firstPageBudgetMs) ? m.firstPageBudgetMs : FIRST_DATA_BUDGET_MS;
  check(m.firstPageMs <= firstDataBudgetMs,
    `First function data page ${m.firstPageMs}ms exceeds the D0 ${firstDataBudgetMs}ms budget; phase timings: ${JSON.stringify(m.structureTiming)}`);
  check(m.pageDataP95Ms <= firstDataBudgetMs, `Paged function data p95 ${m.pageDataP95Ms}ms exceeds the D0 ${firstDataBudgetMs}ms budget`);
  check(m.searchMs <= firstDataBudgetMs, `Function search first data ${m.searchMs}ms exceeds the D0 ${firstDataBudgetMs}ms budget`);
  check(m.requestP95Ms <= firstDataBudgetMs, `Function inventory request p95 ${m.requestP95Ms}ms exceeds the D0 ${firstDataBudgetMs}ms budget`);
  check(m.localFeedbackSamples === 51, 'Every page/filter interaction must expose immediate loading feedback');
  check(m.invalidFeedbackSamples === 0, 'Browser feedback telemetry must be valid, bounded, and complete');
  check(m.localFeedbackP95Ms <= LOCAL_FEEDBACK_BUDGET_MS,
    `Local function-inventory feedback p95 ${m.localFeedbackP95Ms}ms exceeds the D0 ${LOCAL_FEEDBACK_BUDGET_MS}ms budget`);
  check(['terminalEvidenceOverflow', 'resourceTimingOverflow', 'invalidTransportEvidence'].every(key => (m[key] ?? 0) === 0), 'Transport evidence overflow or invalid data');
  check(m.failedInventoryRequestEvidenceComplete === true && Number.isSafeInteger(m.failedInventoryRequestCount) &&
    m.failedInventoryRequestCount === 0,
  'Function inventory requests failed or their terminal evidence is incomplete');
  check((m.firstPageRequestOverflow ?? 0) === 0 && (m.pendingEvidenceRequestOverflow ?? 0) === 0,
    'Cold request evidence exceeded its bounded capture');
  check(m.pendingInventoryRequests === 0, 'Every function inventory request must finish before evidence is retained');
  check(Array.isArray(m.inventoryReads) && m.inventoryReads.length >= 52 && m.inventoryReads.every((limit) => limit === '100'),
    'Every inventory read must request one bounded page');
  check(Array.isArray(m.exceptions) && m.exceptions.length === 0, `Browser exceptions: ${m.exceptions?.length ?? 'unknown'}`);
  check(Array.isArray(m.requestMethods) && m.requestMethods.every((method) => ['GET', 'HEAD'].includes(method)), 'Structure browsing issued a mutation request');
  check(m.browserHeapMemory?.coverageComplete === true,
    `Browser heap sampling was incomplete: ${JSON.stringify(m.browserHeapMemory)}`);
  check(Number.isFinite(m.browserHeapMemory?.sampledPeakBytes) && m.browserHeapMemory.sampledPeakBytes <= 128 * 1024 * 1024,
    `Browser heap ${m.browserHeapMemory?.sampledPeakBytes} exceeds the D0 budget`);
  check(m.jvmMemory?.coverageComplete === true, `JVM RSS sampling was incomplete: ${JSON.stringify(m.jvmMemory)}`);
  check(Number.isFinite(m.jvmMemory?.incrementalPeakBytes) && m.jvmMemory.incrementalPeakBytes <= JVM_RSS_BUDGET_BYTES,
    `JVM incremental RSS ${m.jvmMemory?.incrementalPeakBytes} exceeds the D0 ${JVM_RSS_BUDGET_BYTES}-byte budget`);
  return failures;
}

// ---------------------------------------------------------------------------------------------
// #536 inventory consumption proof (evidence only). It never changes request behaviour, failure
// classification or budgets: it observes which response each inventory action validated and
// consumed (first page, 50 next pages, reload, search), and fails closed as "unproven".
const PROOF_BODY_LIMIT_BYTES = 1024 * 1024;
const PROOF_RAW_LIMIT_BYTES = 4 * 1024 * 1024;
const PROOF_STREAM_PENDING_LIMIT = 16;
const PROOF_DATA_EVENT_LIMIT = 4096;
const PROOF_LEDGER_LIMIT = 128;
const PROOF_ACTION_LIMIT = 53;
const PROOF_PAYLOAD_LIMIT = 16384;
const PROOF_READY_LIMIT = 4;
const PROOF_DOCUMENT_BINDING = '__decompInventoryDocument';
const PROOF_TIMING_BINDING = '__decompInventoryTiming';
const PROOF_READY_BINDING = '__decompInventoryReady';
export const INVENTORY_PROOF_BINDINGS = [PROOF_DOCUMENT_BINDING, PROOF_TIMING_BINDING, PROOF_READY_BINDING];
const INVENTORY_PATH = /\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/functions$/;
const SUMMARY_PATTERN = 'Showing \\d+\\u2013\\d+ of \\d+ matching functions(?: \\(\\d+ recorded\\))?';
const SEARCH_INDEX = FUNCTIONS - 1;
const SEARCH_NAME = 'synthetic_function_99999';
const SEARCH_QUERY = `?search=${SEARCH_NAME}`;
const SERVER_REQUEST_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

/** Installed on every new document: nonce + timeOrigin announcement, nonce-tagged ResourceTiming and a ROWS observer. */
export function inventoryDocumentInstrumentation() {
  return `(() => {
    if (window.__decompInventoryNonce) return;
    const nonce = crypto.randomUUID();
    const timeOrigin = performance.timeOrigin;
    Object.defineProperty(window, '__decompInventoryNonce', { value: nonce });
    const send = (name, value) => { try { window[name](JSON.stringify(value)); } catch {} };
    send(${JSON.stringify(PROOF_DOCUMENT_BINDING)}, { nonce, timeOrigin });
    let timings = 0;
    try {
      new PerformanceObserver(list => {
        for (const e of list.getEntries()) {
          let url; try { url = new URL(e.name); } catch { continue; }
          if (url.origin !== location.origin || !url.pathname.endsWith('/functions')) continue;
          if (++timings > ${PROOF_LEDGER_LIMIT}) { if (timings === ${PROOF_LEDGER_LIMIT + 1}) send(${JSON.stringify(PROOF_TIMING_BINDING)}, { nonce, overflow: true }); continue; }
          send(${JSON.stringify(PROOF_TIMING_BINDING)}, { nonce, timeOrigin, name: e.name, initiatorType: e.initiatorType,
            nextHopProtocol: e.nextHopProtocol, responseStatus: e.responseStatus ?? null, deliveryType: e.deliveryType ?? null,
            encodedBodySize: e.encodedBodySize, decodedBodySize: e.decodedBodySize, transferSize: e.transferSize,
            startTime: e.startTime, responseStart: e.responseStart, responseEnd: e.responseEnd });
        }
      }).observe({ type: 'resource', buffered: true });
    } catch { send(${JSON.stringify(PROOF_TIMING_BINDING)}, { nonce, invalid: true }); }
    const rows = () => ${ROWS};
    const summaryPattern = new RegExp(${JSON.stringify(SUMMARY_PATTERN)});
    let armed = null, emitted = 0, last = null;
    const state = search => {
      const list = rows();
      const summary = (document.body?.innerText ?? '').match(summaryPattern)?.[0] ?? null;
      let result = null;
      if (search && list.length === 1) {
        const table = [...document.querySelectorAll('table')].find(table => table.querySelector('caption')?.textContent === 'Recovered functions');
        const link = table?.querySelector('tbody tr td:nth-child(2) a');
        const id = table?.querySelector('tbody tr td:nth-child(3) code')?.textContent;
        if (link) result = { name: link.textContent, href: link.getAttribute('href'), id, location: location.pathname + location.search };
      }
      return { list, summary, result, key: JSON.stringify([list, summary, result]) };
    };
    const emit = (current, token) => {
      if (++emitted > ${PROOF_LEDGER_LIMIT}) { if (emitted === ${PROOF_LEDGER_LIMIT + 1}) send(${JSON.stringify(PROOF_READY_BINDING)}, { nonce, overflow: true }); return; }
      send(${JSON.stringify(PROOF_READY_BINDING)}, { nonce, token, readyAt: performance.now(), count: current.list.length,
        addresses: current.list, summary: current.summary, result: current.result });
    };
    const check = () => {
      const current = state(armed?.search);
      if (current.list.length !== (armed?.count ?? 100) || current.list.some(value => typeof value !== 'string')) return;
      if (armed) {
        if (current.key === armed.baselineKey && armed.stale !== true) return;
        if (JSON.stringify(current.list) !== armed.addresses || !current.summary?.startsWith(armed.summary)) return;
        if (armed.search && (current.result?.name !== armed.search.name || current.result.id !== armed.search.id
          || current.result.location !== armed.search.location || !current.result.href?.startsWith(armed.search.linkPrefix))) return;
        const token = armed.token; armed = null; last = current.key; emit(current, token);
      } else if (current.key !== last) { last = current.key; emit(current, null); }
    };
    Object.defineProperty(window, '__decompArmInventory', { value: (token, addresses, summary, search) => {
      const current = state(search);
      const baselineMatches = JSON.stringify(current.list) === JSON.stringify(addresses) && current.summary?.startsWith(summary) === true;
      armed = { token: String(token), addresses: JSON.stringify(addresses), summary: String(summary), baselineKey: current.key, stale: baselineMatches,
        count: addresses.length, search };
      last = current.key;
      return { nonce, baselineMatches };
    } });
    const install = () => {
      new MutationObserver(check).observe(document.documentElement, { childList: true, subtree: true, characterData: true });
      check();
    };
    if (document.documentElement) install(); else addEventListener('DOMContentLoaded', install, { once: true });
  })();`;
}

/** Ordered id/address oracle for one inventory page of the seeded fixture. */
export function inventoryPageOracle(fixture, start, count = 100) {
  const ids = [], addresses = [];
  for (let index = start; index < start + count; index++) {
    ids.push(fixture.functionId(index)); addresses.push(`0x${fixture.functionAddress(index).toString(16)}`);
  }
  return { start, ids, addresses, digest: sha(JSON.stringify(ids.map((id, i) => [id, addresses[i]]))),
    addressDigest: sha(JSON.stringify(addresses)), first: addresses[0], last: addresses.at(-1) };
}

export function inventorySummaryPrefix(start, kind) {
  if (kind === 'search') return 'Showing 1–1 of 1 matching functions (100000 recorded)';
  return kind === 'first' ? `Showing 1–100 of 100000 matching functions (100000 recorded)` : `Showing ${start + 1}–${start + 100} of 100000 matching functions`;
}

/** Node-side consumption ledger; all inputs are CDP events/bindings already delivered to this session. */
export function createInventoryConsumptionProof({ browserOrigin, fixture, call, expectedActions = PROOF_ACTION_LIMIT,
  bodyLimitBytes = PROOF_BODY_LIMIT_BYTES, ledgerLimit = PROOF_LEDGER_LIMIT,
  rawLimitBytes = PROOF_RAW_LIMIT_BYTES, pendingLimit = PROOF_STREAM_PENDING_LIMIT, dataEventLimit = PROOF_DATA_EVENT_LIMIT }) {
  for (const [value, max] of [[bodyLimitBytes, PROOF_BODY_LIMIT_BYTES], [ledgerLimit, PROOF_LEDGER_LIMIT],
    [rawLimitBytes, PROOF_RAW_LIMIT_BYTES], [pendingLimit, PROOF_STREAM_PENDING_LIMIT], [dataEventLimit, PROOF_DATA_EVENT_LIMIT]]) {
    if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new Error('Invalid inventory proof bound');
  }
  if (!Number.isSafeInteger(expectedActions) || expectedActions < 1 || expectedActions > PROOF_ACTION_LIMIT) throw new Error('Invalid inventory proof action bound');
  const origin = new URL(browserOrigin).origin;
  let ordinal = 0, mainFrameId = null, mainLoaderId = null, current = null, closed = false;
  const counters = { invalid: 0, requestOverflow: 0, terminalOverflow: 0, bodyQueueOverflow: 0, actionOverflow: 0,
    timingOverflow: 0, readyOverflow: 0, documentOverflow: 0, unattributedRequests: 0, unattributedReadies: 0 };
  const contexts = new Map(); // executionContextId -> { frameId, isDefault }
  const documents = new Map(); // nonce -> document record
  const actions = [], byToken = new Map();
  const requests = new Map(); // requestId -> record (bounded)
  const bodyQueue = [];
  const pendingStreams = new Set();
  let retainedRawBytes = 0, peakRawBytes = 0, peakPendingStreams = 0, streamCommands = 0, drainMs = 0;
  let draining = null;
  const timings = [];
  const tick = () => ++ordinal;
  const finite = value => Number.isFinite(value) && value >= 0;
  const parse = payload => {
    if (typeof payload !== 'string' || payload.length > PROOF_PAYLOAD_LIMIT) { counters.invalid++; return null; }
    try { const value = JSON.parse(payload); if (value && typeof value === 'object') return value; } catch {}
    counters.invalid++; return null;
  };
  const inventoryUrl = raw => { try { const url = new URL(raw); return url.origin === origin && INVENTORY_PATH.test(url.pathname) ? url : null; } catch { return null; } };

  function releaseRaw(record) {
    retainedRawBytes -= record.capture.bytes;
    record.capture = { prefix: null, chunks: [], bytes: 0 };
  }
  function streamProblem(record, reason, error) {
    if (!record.stream.problem) {
      record.stream.problem = reason.slice(0, 128);
      if (error !== undefined) record.stream.error = String(error?.message ?? error).slice(0, 128);
    }
    record.body = { state: record.stream.problem };
    releaseRaw(record);
  }
  // Check the encoded size before allocation and reject Node's permissive base64 decoding.
  function binarySize(encoded) {
    if (typeof encoded !== 'string') throw new Error('invalid-base64');
    if (encoded.length > Math.ceil(bodyLimitBytes / 3) * 4) throw new Error('oversize');
    if (encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) throw new Error('invalid-base64');
    return encoded.length / 4 * 3 - (encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0);
  }
  function reserveRaw(size) {
    if (retainedRawBytes + size > rawLimitBytes) throw new Error('global-overflow');
    retainedRawBytes += size; peakRawBytes = Math.max(peakRawBytes, retainedRawBytes);
  }
  function retainSpan(record, encoded, prefix = false, expectedSize) {
    if (record.stream.problem) return;
    try {
      const size = binarySize(encoded);
      if (record.capture.bytes + size > bodyLimitBytes) throw new Error('oversize');
      if (expectedSize !== undefined && size !== expectedSize) throw new Error('chunk-length');
      reserveRaw(size);
      let bytes;
      try {
        bytes = Buffer.from(encoded, 'base64');
        if (bytes.length !== size || bytes.toString('base64') !== encoded) throw new Error('invalid-base64');
      } catch (error) { retainedRawBytes -= size; throw error; }
      record.capture.bytes += size;
      if (prefix) { record.capture.prefix = bytes; record.stream.bufferedBytes = size; }
      else {
        if (size) record.capture.chunks.push(bytes);
        record.stream.streamedBytes += size;
      }
    } catch (error) { streamProblem(record, `stream-${error.message}`); }
  }
  function startStream(record) {
    if (pendingStreams.size >= pendingLimit) { streamProblem(record, 'stream-pending-overflow'); return; }
    record.stream.issueOrdinal = tick();
    const started = performance.now();
    let result;
    try {
      streamCommands++;
      result = call('Network.streamResourceContent', { requestId: record.requestId });
    } catch (error) { streamProblem(record, 'stream-command-error', error); return; }
    // Chrome 149 revision 3188f8a607ae7e067593be8aab7f02d2451fec07:
    // inspector_network_agent.cc:1697-1756 snapshots raw Data synchronously before future spans.
    // Never await in CDP dispatch. Replies can follow streamed events; the injected CDP call
    // supplies its existing 15-second command deadline. No retry or fallback read is issued.
    const handler = Promise.resolve(result).then(reply => {
      record.stream.ackOrdinal = tick();
      record.stream.commandMs = performance.now() - started;
      if (!record.stream.problem) retainSpan(record, reply?.bufferedData, true);
    }, error => {
      record.stream.ackOrdinal = tick();
      record.stream.commandMs = performance.now() - started;
      streamProblem(record, 'stream-command-error', error);
    }).finally(() => pendingStreams.delete(handler));
    pendingStreams.add(handler);
    peakPendingStreams = Math.max(peakPendingStreams, pendingStreams.size);
  }

  function frameNavigated(event) {
    tick();
    if (!event?.frame?.parentId) { mainFrameId = event?.frame?.id ?? null; mainLoaderId = event?.frame?.loaderId ?? null; }
  }
  function executionContextCreated(event) {
    tick();
    const context = event?.context;
    if (!context || !Number.isSafeInteger(context.id)) return;
    if (contexts.size >= ledgerLimit) { counters.documentOverflow++; return; }
    contexts.set(context.id, { frameId: context.auxData?.frameId ?? null, isDefault: context.auxData?.isDefault === true });
  }
  function documentAnnounced(event, value) {
    if (typeof value.nonce !== 'string' || !/^[0-9a-f-]{36}$/.test(value.nonce) || !finite(value.timeOrigin) || documents.has(value.nonce)) { counters.invalid++; return; }
    if (documents.size >= ledgerLimit) { counters.documentOverflow++; return; }
    const context = contexts.get(event.executionContextId);
    documents.set(value.nonce, { nonce: value.nonce, timeOrigin: value.timeOrigin, ordinal: ordinal,
      contextId: event.executionContextId ?? null, frameId: context?.frameId ?? null, loaderId: mainLoaderId,
      boundToMain: context !== undefined && context.isDefault && context.frameId !== null && context.frameId === mainFrameId });
  }
  function timingReported(value) {
    if (value.overflow === true) { counters.timingOverflow++; return; }
    if (value.invalid === true) { counters.invalid++; return; }
    const fields = ['encodedBodySize', 'decodedBodySize', 'transferSize', 'startTime', 'responseStart', 'responseEnd', 'timeOrigin'];
    if (typeof value.nonce !== 'string' || typeof value.name !== 'string' || fields.some(key => !finite(value[key]))) { counters.invalid++; return; }
    if (!inventoryUrl(value.name)) return;
    if (timings.length >= ledgerLimit) { counters.timingOverflow++; return; }
    timings.push({ nonce: value.nonce, urlHash: sha(value.name), ordinal, ...Object.fromEntries(fields.map(key => [key, value[key]])),
      initiatorType: String(value.initiatorType ?? '').slice(0, 32), nextHopProtocol: String(value.nextHopProtocol ?? '').slice(0, 32),
      responseStatus: Number.isSafeInteger(value.responseStatus) ? value.responseStatus : null,
      deliveryType: value.deliveryType === null || value.deliveryType === undefined ? null : String(value.deliveryType).slice(0, 32) });
  }
  function readyReported(value) {
    if (value.overflow === true) { counters.readyOverflow++; return; }
    if (typeof value.nonce !== 'string' || !finite(value.readyAt) || !Array.isArray(value.addresses) || value.addresses.length > 100
      || value.addresses.some(address => typeof address !== 'string' || address.length > 32)) { counters.invalid++; return; }
    const ready = { nonce: value.nonce, token: typeof value.token === 'string' ? value.token : null, readyAt: value.readyAt, ordinal,
      count: value.count, addressDigest: sha(JSON.stringify(value.addresses)), first: value.addresses[0] ?? null, last: value.addresses.at(-1) ?? null,
      summary: typeof value.summary === 'string' ? value.summary.slice(0, 128) : null, loaderAtReady: mainLoaderId };
    const action = ready.token !== null ? byToken.get(ready.token) : current;
    if (!action || closed) { counters.unattributedReadies++; return; }
    if (action.search) {
      const fields = ['name', 'href', 'id', 'location'];
      if (fields.some(key => typeof value.result?.[key] !== 'string' || value.result[key].length > 1024)) { counters.invalid++; return; }
      ready.result = Object.fromEntries(fields.map(key => [key, value.result[key]]));
    }
    if (action.readies.length >= PROOF_READY_LIMIT) { action.readyOverflow++; return; }
    action.readies.push(ready);
  }
  function bindingCalled(event) {
    if (!INVENTORY_PROOF_BINDINGS.includes(event?.name)) return;
    tick();
    const value = parse(event.payload); if (!value) return;
    if (event.name === PROOF_DOCUMENT_BINDING) documentAnnounced(event, value);
    else {
      const document = documents.get(value.nonce);
      if (!document || document.contextId !== event.executionContextId || !document.boundToMain) { counters.invalid++; return; }
      if (event.name === PROOF_TIMING_BINDING) timingReported(value);
      else readyReported(value);
    }
  }
  function requestWillBeSent(event) {
    tick();
    const url = event?.request?.method === 'GET' ? inventoryUrl(event.request.url) : null;
    if (!url) return;
    if (!current || closed) { counters.unattributedRequests++; return; }
    if (requests.size >= ledgerLimit) { counters.requestOverflow++; current.requestOverflow++; return; }
    const record = { requestId: String(event.requestId), idHash: sha(String(event.requestId)), urlHash: sha(event.request.url), action: current,
      requestOrdinal: ordinal, frameId: event.frameId ?? null, loaderId: event.loaderId ?? null, type: event.type ?? null,
      initiator: typeof event.initiator?.type === 'string' ? event.initiator.type.slice(0, 32) : null,
      mainFrameAtRequest: mainFrameId, mainLoaderAtRequest: mainLoaderId, response: null, dataLength: 0, dataEvents: 0,
      finished: null, failure: null, servedFromCache: false, body: { state: 'pending' }, bodyCross: { state: 'pending' },
      stream: { issueOrdinal: null, ackOrdinal: null, bufferedBytes: 0, streamedBytes: 0, prefixEventBytes: 0,
        firstSpanOrdinal: null, terminalBeforeAck: false, problem: null },
      capture: { prefix: null, chunks: [], bytes: 0 } };
    if (requests.has(record.requestId)) { counters.invalid++; return; }
    requests.set(record.requestId, record); current.requests.push(record);
    startStream(record);
  }
  function responseReceived(event) {
    tick();
    const record = requests.get(String(event?.requestId)); if (!record) return;
    if (record.response) { counters.invalid++; return; }
    const response = event.response ?? {};
    let sameOrigin = false; try { sameOrigin = new URL(response.url).origin === origin; } catch {}
    const headers = Object.fromEntries(Object.entries(response.headers ?? {}).map(([key, value]) => [key.toLowerCase(), value]));
    const contentLength = /^\d{1,9}$/.test(String(headers['content-length'] ?? '')) ? Number(headers['content-length']) : null;
    record.response = { ordinal, status: response.status, sameOrigin, fromDiskCache: response.fromDiskCache === true,
      fromServiceWorker: response.fromServiceWorker === true, fromPrefetchCache: response.fromPrefetchCache === true,
      fromEarlyHints: response.fromEarlyHints === true, serviceWorkerResponseSource: response.serviceWorkerResponseSource ?? null,
      protocol: typeof response.protocol === 'string' ? response.protocol.slice(0, 32) : null, contentLength,
      contentEncoding: typeof headers['content-encoding'] === 'string' ? headers['content-encoding'].slice(0, 32) : null,
      type: event.type ?? null, frameId: event.frameId ?? null, loaderId: event.loaderId ?? null };
    if (record.action.search) {
      record.response.urlHash = sameOrigin ? sha(response.url) : null;
      record.response.serverRequestId = SERVER_REQUEST_ID.test(headers['x-request-id']) ? headers['x-request-id'] : null;
    }
  }
  function dataReceived(event) {
    tick();
    const record = requests.get(String(event?.requestId)); if (!record) return;
    if (record.finished || record.failure) { streamProblem(record, 'stream-after-terminal'); return; }
    if (!Number.isSafeInteger(event.dataLength) || event.dataLength < 0
      || !Number.isSafeInteger(record.dataLength + event.dataLength)) {
      counters.invalid++; streamProblem(record, 'stream-invalid-count'); return;
    }
    record.dataLength += event.dataLength; record.dataEvents++;
    if (record.dataEvents > dataEventLimit) { streamProblem(record, 'stream-event-overflow'); return; }
    if (record.dataLength > bodyLimitBytes) { streamProblem(record, 'stream-oversize'); return; }
    if (record.stream.problem) return;
    if (event.data !== undefined) {
      if (event.dataLength > 0) record.stream.firstSpanOrdinal ??= ordinal;
      retainSpan(record, event.data, false, event.dataLength);
    } else if (event.dataLength > 0) {
      // Before the first streamed span, only the exact buffered prefix can cover a missing data field.
      // A zero-dataLength finish flush carries encoded length only, never invented body bytes.
      if (record.stream.firstSpanOrdinal !== null) streamProblem(record, 'stream-gap');
      else record.stream.prefixEventBytes += event.dataLength;
    }
  }
  function requestServedFromCache(event) {
    tick();
    const record = requests.get(String(event?.requestId));
    if (record) record.servedFromCache = true;
  }
  function terminal(event, failed) {
    tick();
    const record = requests.get(String(event?.requestId)); if (!record) return;
    const hadTerminal = record.finished || record.failure;
    if (failed) {
      if (record.failure) { counters.invalid++; return; }
      record.failure = { ordinal, errorText: String(event.errorText ?? '').slice(0, 128), canceled: event.canceled === true };
    } else {
      if (record.finished) { counters.invalid++; return; }
      record.finished = { ordinal, encodedDataLength: finite(event.encodedDataLength) ? event.encodedDataLength : null };
    }
    if (hadTerminal) { counters.invalid++; streamProblem(record, 'stream-terminal-conflict'); return; }
    if (record.stream.ackOrdinal === null) {
      record.stream.terminalBeforeAck = true;
      streamProblem(record, 'stream-ambiguous-terminal-before-ack');
    }
    if (!record.stream.problem) {
      if (record.stream.bufferedBytes !== record.stream.prefixEventBytes) streamProblem(record, 'stream-prefix-coverage');
      else if (record.capture.bytes !== record.dataLength || record.capture.bytes !== record.response?.contentLength) streamProblem(record, 'stream-byte-count-mismatch');
    }
    if (record.queued) return;
    if (bodyQueue.length >= ledgerLimit) { counters.bodyQueueOverflow++; streamProblem(record, 'queue-overflow'); return; }
    record.queued = true; bodyQueue.push(record);
  }
  function validateBody(record, text) {
    const reasons = [];
    let doc; try { doc = JSON.parse(text); } catch { return { reasons: ['body-invalid-json'] }; }
    const data = doc?.data;
    const oracle = record.action.oracle;
    if (doc?.apiVersion !== 1 || doc?.kind !== 'functionInventory' || !data) reasons.push('body-envelope');
    if (data?.state !== 'available') reasons.push('body-state');
    if (data?.binding?.jobId !== fixture.jobId || data?.binding?.runId !== fixture.runId || data?.binding?.revisionId !== fixture.revisionId) reasons.push('body-revision');
    if (data?.totalFunctions !== fixture.functions || data?.matchedFunctions !== (record.action.search ? 1 : fixture.functions)) reasons.push('body-total');
    if (data?.page?.limit !== 100) reasons.push('body-limit');
    if (!/^[a-f0-9]{64}$/.test(String(data?.structureVersion))) reasons.push('body-structure-version');
    const items = Array.isArray(data?.items) ? data.items : [];
    if (items.length !== oracle.ids.length) reasons.push('body-count');
    if (items.some(item => item?.kind !== 'function' || item?.recorded !== true)) reasons.push('body-recorded');
    const ids = items.map(item => item?.entityId), addresses = items.map(item => item?.address);
    const digest = sha(JSON.stringify(ids.map((id, i) => [id, addresses[i]])));
    if (digest !== oracle.digest) reasons.push('body-oracle-mismatch');
    if (record.action.search) {
      if (!record.response?.serverRequestId || doc?.requestId !== record.response.serverRequestId) reasons.push('body-request-id');
      if (items[0]?.name !== record.action.search.name || items[0]?.selector !== oracle.ids[0]) reasons.push('body-search-entity');
      if (data?.page?.nextCursor !== null || data?.page?.snapshotVersion !== data?.structureVersion) reasons.push('body-search-page');
    }
    return { reasons, digest, first: addresses[0] ?? null, last: addresses.at(-1) ?? null,
      binding: Object.fromEntries(['jobId', 'runId', 'revisionId'].map(key => [key, String(data?.binding?.[key] ?? '').slice(0, 128)])),
      total: Number.isSafeInteger(data?.totalFunctions) ? data.totalFunctions : null,
      matched: Number.isSafeInteger(data?.matchedFunctions) ? data.matchedFunctions : null,
      limit: Number.isSafeInteger(data?.page?.limit) ? data.page.limit : null,
      count: items.length, recordedCount: items.filter(item => item?.recorded === true).length,
      structureVersion: String(data?.structureVersion ?? '').slice(0, 64),
      snapshotVersion: String(data?.page?.snapshotVersion ?? '').slice(0, 128) };
  }
  function attestStream(record) {
    if (record.stream.problem) return;
    const size = record.capture.bytes;
    let reserved = false;
    try {
      // Charge the assembly scratch buffer as well as retained spans to the global raw-byte cap.
      reserveRaw(size); reserved = true;
      const bytes = Buffer.concat([record.capture.prefix, ...record.capture.chunks], size);
      releaseRaw(record);
      const text = bytes.toString('utf8');
      record.body = { state: 'parsed', bytes: bytes.length, sha256: sha(bytes),
        validUtf8: isUtf8(bytes), ...validateBody(record, text) };
    } catch (error) { streamProblem(record, 'stream-' + error.message); }
    finally { if (reserved) retainedRawBytes -= size; releaseRaw(record); }
  }
  async function crossCheck(record, read) {
    if (!record.finished) { record.bodyCross = { state: 'not-required-failed-terminal' }; return; }
    let size = 0, reserved = false;
    try {
      const result = await read('Network.getResponseBody', { requestId: record.requestId });
      if (typeof result?.body !== 'string' || typeof result.base64Encoded !== 'boolean') throw new Error('invalid');
      if (result.body.length > Math.ceil(bodyLimitBytes / 3) * 4) throw new Error('oversize');
      size = result.base64Encoded ? binarySize(result.body) : Buffer.byteLength(result.body, 'utf8');
      if (size > bodyLimitBytes) throw new Error('oversize');
      reserveRaw(size); reserved = true;
      const bytes = Buffer.from(result.body, result.base64Encoded ? 'base64' : 'utf8');
      if (result.base64Encoded && bytes.toString('base64') !== result.body) throw new Error('invalid-base64');
      const digest = sha(bytes);
      record.bodyCross = { state: record.body.state !== 'parsed' ? 'uncompared'
        : size === record.body.bytes && digest === record.body.sha256 ? 'matched' : 'mismatch', bytes: size, sha256: digest };
    } catch (error) { record.bodyCross = { state: 'unavailable', error: String(error?.message ?? error).slice(0, 128) }; }
    finally { if (reserved) retainedRawBytes -= size; }
  }
  /** Drain commands/attestation outside ready windows; getResponseBody is a required finished-response cross-check. */
  function drain(read = call) {
    if (draining) return draining;
    draining = (async () => {
      const started = performance.now();
      try {
        do {
          await Promise.all([...pendingStreams]);
          while (bodyQueue.length) {
            const record = bodyQueue.shift();
            attestStream(record);
            await crossCheck(record, read);
          }
        } while (pendingStreams.size || bodyQueue.length);
      } finally { drainMs += performance.now() - started; }
    })().finally(() => { draining = null; });
    return draining;
  }
  function beginAction({ label, kind, start }) {
    tick();
    if (actions.length >= expectedActions) { counters.actionOverflow++; current = null; return null; }
    const token = `${label}:${crypto.randomUUID()}`;
    const priorDocument = [...documents.values()].at(-1) ?? null;
    const oracle = inventoryPageOracle(fixture, start, kind === 'search' ? 1 : 100);
    const revision = `/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${fixture.revisionId}`;
    const search = kind === 'search' ? { name: SEARCH_NAME, id: oracle.ids[0], location: `/nested${revision}/functions${SEARCH_QUERY}`,
      linkPrefix: `/nested${revision}/functions/${oracle.ids[0]}?structureVersion=` } : null;
    current = { label, kind, token, start, oracle, search, summaryPrefix: inventorySummaryPrefix(start, kind),
      searchUrlHash: search ? sha(`${origin}/nested/api/v1${revision}/functions${SEARCH_QUERY}&limit=100`) : null,
      startOrdinal: ordinal, priorNonce: priorDocument?.nonce ?? null, priorLoader: mainLoaderId, arm: null,
      requests: [], readies: [], readyOverflow: 0, requestOverflow: 0 };
    actions.push(current); byToken.set(token, current);
    return { token, addresses: current.oracle.addresses, summary: current.summaryPrefix, search };
  }
  function armResult(result) {
    if (!current) return;
    current.arm = result && typeof result.nonce === 'string' ? { nonce: result.nonce, baselineMatches: result.baselineMatches === true, ordinal: tick() } : { invalid: true };
  }
  function freshReady(label) {
    const action = actions.find(item => item.label === label);
    return Boolean(action?.readies.some(ready => ready.nonce !== action.priorNonce && documents.get(ready.nonce)?.ordinal > action.startOrdinal));
  }
  function verdict(action, global) {
    const reasons = [...global];
    if (action.requestOverflow) reasons.push('request-overflow');
    if (action.readyOverflow) reasons.push('ready-overflow');
    if (action.requests.length !== 1) reasons.push(`request-count:${action.requests.length}`);
    const request = action.requests.length === 1 ? action.requests[0] : null;
    const readies = action.readies.filter(ready => action.kind !== 'reload' || (ready.nonce !== action.priorNonce && documents.get(ready.nonce)?.ordinal > action.startOrdinal));
    if (readies.length !== 1) reasons.push(`ready-count:${readies.length}`);
    const ready = readies.length === 1 ? readies[0] : null;
    const doc = ready ? documents.get(ready.nonce) : null;
    if (action.kind !== 'reload') {
      if (!action.arm || action.arm.invalid) reasons.push('arm-missing');
      else {
        if (action.arm.baselineMatches) reasons.push('arm-stale-baseline');
        if (ready && ready.token !== action.token) reasons.push('ready-token');
        if (ready && action.arm.nonce !== ready.nonce) reasons.push('ready-document-changed');
      }
    } else if (doc && (doc.loaderId === action.priorLoader || doc.ordinal <= action.startOrdinal)) reasons.push('reload-prior-document');
    if (ready) {
      if (!doc) reasons.push('ready-unknown-document');
      else if (!doc.boundToMain) reasons.push('ready-document-not-main-context');
      if (ready.count !== action.oracle.ids.length || ready.addressDigest !== action.oracle.addressDigest) reasons.push('ready-dom-mismatch');
      if (!ready.summary?.startsWith(action.summaryPrefix)) reasons.push('ready-summary-mismatch');
      if (doc && ready.loaderAtReady !== doc.loaderId) reasons.push('ready-loader-changed');
      if (action.search && (ready.result?.name !== action.search.name || ready.result?.id !== action.search.id
        || ready.result?.location !== action.search.location
        || ready.result?.href !== action.search.linkPrefix + request?.body?.structureVersion)) reasons.push('ready-search-entity');
    }
    let timing = null;
    if (request) {
      const response = request.response;
      if (request.frameId === null || request.frameId !== request.mainFrameAtRequest) reasons.push('request-not-main-frame');
      if (request.loaderId === null || request.loaderId !== request.mainLoaderAtRequest) reasons.push('request-not-current-loader');
      if (doc && request.loaderId !== doc.loaderId) reasons.push('request-loader-not-ready-document');
      if (!['Fetch', 'XHR'].includes(request.type)) reasons.push('request-type');
      if (action.search) {
        if (request.urlHash !== action.searchUrlHash || response?.urlHash !== action.searchUrlHash) reasons.push('search-request-url');
        if (!(request.requestOrdinal > action.arm?.ordinal)) reasons.push('search-request-before-arm');
      }
      if (!response) reasons.push('response-missing');
      else {
        if (response.status !== 200) reasons.push('response-status');
        if (!response.sameOrigin) reasons.push('response-cross-origin');
        if (request.servedFromCache || response.fromDiskCache || response.fromPrefetchCache) reasons.push('response-cache');
        if (response.fromServiceWorker || response.serviceWorkerResponseSource) reasons.push('response-service-worker');
        if (response.contentLength === null) reasons.push('content-length-missing');
        if (ready && !(ready.ordinal > response.ordinal)) reasons.push('ready-before-response');
      }
      if (!request.finished && !request.failure) reasons.push('terminal-pending');
      if (request.finished && request.bodyCross.state !== 'matched') reasons.push(request.bodyCross.state === 'mismatch'
        ? 'body-capture-mismatch' : 'body-cross-' + request.bodyCross.state);
      if (request.body.state !== 'parsed') reasons.push(`body-${request.body.state}`);
      else {
        reasons.push(...request.body.reasons);
        if (!request.body.validUtf8) reasons.push('body-utf8');
        if (response && !(request.dataLength === response.contentLength && response.contentLength === request.body.bytes)) reasons.push('byte-count-mismatch');
      }
      const matches = timings.filter(entry => entry.urlHash === request.urlHash && ready && entry.nonce === ready.nonce);
      if (matches.length !== 1) reasons.push(`timing-count:${matches.length}`);
      else {
        timing = matches[0];
        if (doc && timing.timeOrigin !== doc.timeOrigin) reasons.push('timing-time-origin');
        if (!response || timing.encodedBodySize !== response.contentLength) reasons.push('timing-encoded-length');
        if (request.body.state === 'parsed' && timing.decodedBodySize !== request.body.bytes) reasons.push('timing-decoded-length');
        if (timing.responseStatus !== null && timing.responseStatus !== 200) reasons.push('timing-status');
        if (timing.deliveryType) reasons.push('timing-delivery-cache');
        if (!(timing.responseEnd <= ready.readyAt)) reasons.push('ready-before-response-end');
      }
      const canceledAfterConsumption = Boolean(request.failure && !request.finished &&
        request.failure.canceled === true && request.failure.errorText === 'net::ERR_ABORTED' &&
        response?.status === 200 && response.sameOrigin && !request.servedFromCache &&
        !response.fromDiskCache && !response.fromPrefetchCache && !response.fromServiceWorker &&
        !response.serviceWorkerResponseSource &&
        response.contentLength !== null && request.dataLength === response.contentLength &&
        request.stream.problem === null && request.stream.firstSpanOrdinal !== null &&
        request.failure.ordinal > request.stream.firstSpanOrdinal &&
        request.body.state === 'parsed' && request.body.validUtf8 === true && request.body.reasons.length === 0 &&
        request.body.bytes === response.contentLength && ready && ready.ordinal > request.failure.ordinal &&
        matches.length === 1 && timing.responseStatus === 200 &&
        timing.encodedBodySize === response.contentLength && timing.decodedBodySize === response.contentLength &&
        timing.responseEnd <= ready.readyAt && (!action.search || reasons.length === 0));
      if (request.failure && !canceledAfterConsumption) reasons.push('loading-failed');
      request.terminalEvidence = canceledAfterConsumption ? 'canceled-after-consumption'
        : request.failure ? 'unproven-loading-failure' : request.finished ? 'finished' : 'pending';
    }
    const unique = [...new Set(reasons)];
    return { label: action.label, kind: action.kind, validatedConsumption: unique.length === 0, reasons: unique.slice(0, 32),
      expected: { start: action.oracle.start, first: action.oracle.first, last: action.oracle.last, digest: action.oracle.digest },
      request: request && { idHash: request.idHash, urlHash: request.urlHash, type: request.type, initiator: request.initiator,
        frameIdHash: request.frameId === null ? null : sha(request.frameId), loaderIdHash: request.loaderId === null ? null : sha(request.loaderId),
        mainFrameAtRequestHash: request.mainFrameAtRequest === null ? null : sha(request.mainFrameAtRequest),
        mainLoaderAtRequestHash: request.mainLoaderAtRequest === null ? null : sha(request.mainLoaderAtRequest),
        ordinals: { request: request.requestOrdinal, response: request.response?.ordinal ?? null, finished: request.finished?.ordinal ?? null, failed: request.failure?.ordinal ?? null },
        status: request.response?.status ?? null, protocol: request.response?.protocol ?? null, sameOrigin: request.response?.sameOrigin ?? null,
        ...(action.search && { serverRequestId: request.response?.serverRequestId ?? null, responseUrlHash: request.response?.urlHash ?? null }),
        fromDiskCache: request.response?.fromDiskCache ?? null, fromServiceWorker: request.response?.fromServiceWorker ?? null,
        fromPrefetchCache: request.response?.fromPrefetchCache ?? null, contentLength: request.response?.contentLength ?? null,
        servedFromCache: request.servedFromCache, stream: { ...request.stream, dataEvents: request.dataEvents }, bodyCross: { ...request.bodyCross },
        contentEncoding: request.response?.contentEncoding ?? null, dataLength: request.dataLength, failure: request.failure,
        terminalEvidence: request.terminalEvidence,
        body: request.body.state === 'parsed' ? { bytes: request.body.bytes, sha256: request.body.sha256, digest: request.body.digest,
          first: request.body.first, last: request.body.last, structureVersion: request.body.structureVersion,
          snapshotVersion: request.body.snapshotVersion, binding: request.body.binding, total: request.body.total,
          matched: request.body.matched, count: request.body.count, recordedCount: request.body.recordedCount, limit: request.body.limit } : request.body },
      requestIdHashes: action.requests.slice(0, 4).map(item => item.idHash),
      timing: timing && { encodedBodySize: timing.encodedBodySize, decodedBodySize: timing.decodedBodySize, responseEnd: timing.responseEnd,
        nextHopProtocol: timing.nextHopProtocol, initiatorType: timing.initiatorType, deliveryType: timing.deliveryType, responseStatus: timing.responseStatus },
      ready: ready && { ordinal: ready.ordinal, readyAt: ready.readyAt, addressDigest: ready.addressDigest, first: ready.first, last: ready.last,
        documentNonceHash: sha(ready.nonce), freshDocument: action.kind === 'reload' ? ready.nonce !== action.priorNonce : null,
        ...(action.search && { result: ready.result }) } };
  }
  function summary({ exceptions = 0 } = {}) {
    const global = [];
    if (counters.invalid) global.push('invalid-evidence');
    for (const key of ['requestOverflow', 'terminalOverflow', 'bodyQueueOverflow', 'actionOverflow', 'timingOverflow', 'readyOverflow', 'documentOverflow']) if (counters[key]) global.push(`overflow:${key}`);
    if (exceptions !== 0) global.push('js-exceptions');
    if ([...requests.values()].some(record => record.body.state === 'pending')) global.push('body-pending');
    const proofs = actions.map(action => verdict(action, global));
    const versions = new Set(proofs.map(proof => proof.request?.body?.structureVersion).filter(Boolean));
    if (versions.size > 1) for (const proof of proofs) { proof.validatedConsumption = false; proof.reasons.push('structure-version-inconsistent'); }
    const proven = proofs.filter(proof => proof.validatedConsumption).length;
    return { policy: 'evidence-only; unproven means FAIL; does not change request handling, failure classification or budgets',
      clockPolicy: 'CDP event ordinals give same-session event order only; responseEnd/readyAt compared only within one document clock',
      structureVersionOracle: 'consistency across actions only; the fixture does not expose an absolute structureVersion',
      expectedActions, recordedActions: actions.length, provenActions: proven,
      consumptionProven: actions.length === expectedActions && proven === expectedActions,
      counters: { ...counters }, documents: documents.size,
      captureBounds: { bodyLimitBytes, rawLimitBytes, ledgerLimit, pendingLimit, dataEventLimit },
      captureStats: { streamCommands, pendingStreams: pendingStreams.size, peakPendingStreams, retainedRawBytes, peakRawBytes, drainMs },
      documentBindings: [...documents.values()].map(document => ({ nonceHash: sha(document.nonce), timeOrigin: document.timeOrigin,
        announcedOrdinal: document.ordinal, executionContextId: document.contextId,
        frameIdHash: document.frameId === null ? null : sha(document.frameId),
        loaderIdHash: document.loaderId === null ? null : sha(document.loaderId), boundToMain: document.boundToMain })),
      actions: proofs };
  }
  return { frameNavigated, executionContextCreated, bindingCalled, requestWillBeSent, responseReceived, dataReceived, requestServedFromCache,
    loadingFinished: event => terminal(event, false), loadingFailed: event => terminal(event, true),
    beginAction, armResult, drain, freshReady, close() {
      closed = true; current = null;
      for (const record of requests.values()) if (!record.finished && !record.failure) streamProblem(record, 'stream-incomplete');
    }, summary };
}

/** Reports archived before this proof existed (no bodies or nonces) can never be proven. */
export function assessArchivedConsumption(measurements) {
  const proof = measurements?.inventoryConsumption;
  const valid = proof?.consumptionProven === true && Array.isArray(proof.actions) && proof.actions.length === PROOF_ACTION_LIMIT
    && proof.actions.every(action => action.validatedConsumption === true && action.request?.body?.sha256 && action.ready?.documentNonceHash);
  return valid ? { validatedConsumption: true } : { validatedConsumption: false, status: 'FAIL', reason: 'unproven: report lacks response-body and document-nonce consumption evidence' };
}

/**
 * The driver's error for a cold sample that returned failed. It is created outside the qualifier's observer, so it
 * takes the bounded snapshot the sample carried and structureFailureEvidence reports it like any other failure (R2).
 */
export function structureColdSampleFailure(result) {
  const error = new Error(`Cold structure sample failed: ${JSON.stringify(result?.failures ?? null)}`);
  const phase = result?.structureFailurePhase;
  if (phase !== null && typeof phase === 'object' && Object.isFrozen(phase)) structureFailures.set(error, phase);
  return error;
}

/** Attaches the #1879 observer's bounded snapshot to a budgeted or cold failure, as qualifyStructure does (R2). */
async function observeStructureFailure(run) {
  const observer = moduleBodyObserver();
  try {
    return await run(observer);
  } catch (error) {
    if (error !== null && typeof error === 'object' && !structureFailures.has(error)) {
      try { structureFailures.set(error, observer.snapshot()); }
      catch { /* Evidence never replaces the original failure. */ }
    }
    throw error;
  }
}

export async function qualifyStructureBudgets(options) {
  return observeStructureFailure(async (observer) => {
    const jvmRssSampler = await startJvmRssSampler(options.applicationPid);
    try { return await qualifyStructureWithRssSampler(options, jvmRssSampler, observer); }
    finally { await jvmRssSampler.stop(); }
  });
}

export async function qualifyStructureColdSample(options) {
  return observeStructureFailure(async (observer) => {
    const jvmRssSampler = await startJvmRssSampler(options.applicationPid);
    try { return await qualifyStructureWithRssSampler({ ...options, coldSample: true }, jvmRssSampler, observer); }
    finally { await jvmRssSampler.stop(); }
  });
}

export async function qualifyStructureRecordDownloads({ fixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin,
  profile = 'loopback' }) {
  const tab = await makeTarget();
  await applyStructureProfile(cdp, tab.sessionId, structureProfile(profile));
  const relativeRevision = `jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${fixture.revisionId}`;
  const revision = `${browserOrigin}/nested/${relativeRevision}`;
  const api = `${browserOrigin}/nested/api/v1/${relativeRevision}`;
  const { tree, downloadParent, recordSha256, structureVersion } = fixture.records;
  const sessionCookie = async () => {
    const { cookies } = await cdp.call('Network.getCookies', { urls: [revision] }, tab.sessionId);
    const session = cookies.find(cookie => cookie.path === '/nested/' && cookie.httpOnly && cookie.sameSite === 'Strict');
    assert.ok(session?.value, 'Record downloads require the authenticated workbench read session');
    return session.value;
  };
  const originalSession = await sessionCookie();
  const downloads = {};
  const download = async (id, viewUrl) => {
    const { path, text } = RECORD_DOWNLOADS[id];
    const expected = await fs.readFile(join(tree, path));
    assert.equal(sha(expected), recordSha256[path], `Seeded ${id} bytes must match their manifest commitment`);
    const anchor = `[...document.querySelectorAll('main a')].find(a => a.textContent === ${JSON.stringify(text)})`;
    const before = await evaluate(tab, `(() => {
      const link = ${anchor};
      const citation = link?.closest('li, p');
      return { url: location.href, timeOrigin: performance.timeOrigin, href: link?.href,
        enabled: !!link?.download && link.getAttribute('aria-disabled') !== 'true',
        recordPath: citation?.querySelector('bdi')?.textContent, sha256: citation?.querySelector('code')?.textContent };
    })()`);
    assert.equal(before.url, viewUrl, `${id} must download from its workbench view`);
    assert.equal(before.href, `${api}/records/${id}?structureVersion=${structureVersion}`);
    assert.equal(before.enabled, true, `${id} must have an enabled native download link`);
    assert.equal(before.recordPath, path);
    assert.equal(before.sha256, recordSha256[path], `${id} must cite the seeded commitment`);
    const result = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, text, expected,
      directory: join(downloadParent, `structure-download-${id}`), timeout: 60_000 });
    assert.equal(result.suggestedFilename, basename(path));
    assert.equal(result.sha256, recordSha256[path]);
    assert.equal(await evaluate(tab, 'performance.timeOrigin'), before.timeOrigin, `${id} must keep the same workbench document`);
    downloads[id] = { ...result, structureVersion, committedSha256: recordSha256[path] };
  };

  const scorecardUrl = `${revision}/scorecard`;
  await cdp.call('Page.navigate', { url: scorecardUrl }, tab.sessionId);
  await ready(tab, `[...document.querySelectorAll('table caption')].some(caption => caption.textContent === 'Measures')`, 'scorecard for the confidence download');
  await download('confidence', scorecardUrl);

  const module = fixture.moduleId(0);
  const graphUrl = `${revision}/graph?view=modules&focus=${module}&depth=2&nodeLimit=200&edgeLimit=400`;
  await cdp.call('Page.navigate', { url: graphUrl }, tab.sessionId);
  await ready(tab, `(() => {
    const inspect = [...document.querySelectorAll('table button')].find(button => button.textContent === ${JSON.stringify(`Inspect ${module}`)});
    if (!inspect) return false;
    inspect.focus();
    return document.activeElement === inspect;
  })()`, 'module graph inspection control');
  for (const type of ['keyDown', 'keyUp']) {
    await cdp.call('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13,
      ...(type === 'keyDown' ? { text: '\r' } : {}) }, tab.sessionId);
  }
  // The drawing sits above the links and can move their pointer targets while layout completes.
  await ready(tab, `document.body.innerText.includes(${JSON.stringify(`Selected node ${module}.`)})
    && document.querySelector('svg[role="img"] .graph-node') !== null`, 'selected module graph record links');
  await download('program-model', graphUrl);
  await download('module-plan', graphUrl);
  assert.ok(await sessionCookie() === originalSession, 'Record downloads must keep the authenticated read session');
  assert.ok(tab.requests.every(request => ['GET', 'HEAD'].includes(request.method) && new URL(request.url).origin === browserOrigin),
    'Record qualification must read only from the packaged workbench');
  assert.deepEqual(tab.exceptions, []);
  return downloads;
}

async function qualifyStructureWithRssSampler({ fixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin,
  profile: profileName = 'loopback', coldSample = false }, jvmRssSampler, observer = moduleBodyObserver()) {
  const tab = await makeTarget();
  observer.attach(cdp, tab.sessionId, browserOrigin);
  const profile = structureProfile(profileName);
  await applyStructureProfile(cdp, tab.sessionId, profile);
  const localFeedbackMs = [];
  let invalidFeedbackSamples = 0;
  await tab.initialize('Runtime.addBinding', { name: LOCAL_FEEDBACK_BINDING });
  cdp.on('Runtime.bindingCalled', (event) => {
    if (event.name !== LOCAL_FEEDBACK_BINDING) return;
    if (!appendStructureFeedbackSample(localFeedbackMs, event.payload)) invalidFeedbackSamples++;
  }, tab.sessionId);
  await tab.initialize('Page.addScriptToEvaluateOnNewDocument', { source: structureFeedbackInstrumentation() });
  await cdp.call('Performance.enable', {}, tab.sessionId);
  const inventoryReads = [];
  const graphReads = [];
  const inventoryRequests = new Map();
  const coldEvidence = createColdEvidenceRecorder(browserOrigin);
  await tab.initialize('Runtime.addBinding', { name: '__decompResourceTiming' });
  cdp.on('Runtime.bindingCalled', event => {
    if (event.name === '__decompResourceTiming') coldEvidence.resourceTiming(event.payload);
  }, tab.sessionId);
  await tab.initialize('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
    let count = 0;
    new PerformanceObserver(list => {
      for (const entry of list.getEntries()) {
        const url = new URL(entry.name);
        if (url.origin !== location.origin || !url.pathname.endsWith('/functions')) continue;
        if (++count > 128) { if (count === 129) __decompResourceTiming(JSON.stringify({overflow:true})); continue; }
        __decompResourceTiming(JSON.stringify({name:entry.name, timeOrigin:performance.timeOrigin,
          encodedBodySize:entry.encodedBodySize, decodedBodySize:entry.decodedBodySize, transferSize:entry.transferSize,
          startTime:entry.startTime, responseStart:entry.responseStart, responseEnd:entry.responseEnd}));
      }
    }).observe({type:'resource', buffered:true});
  })();` });
  cdp.on('Network.dataReceived', coldEvidence.dataReceived, tab.sessionId);
  const proofCall = (method, params) => cdp.call(method, params, tab.sessionId);
  const proof = createInventoryConsumptionProof({ browserOrigin, fixture, call: proofCall, expectedActions: coldSample ? 1 : PROOF_ACTION_LIMIT });
  for (const name of INVENTORY_PROOF_BINDINGS) await tab.initialize('Runtime.addBinding', { name });
  cdp.on('Runtime.bindingCalled', proof.bindingCalled, tab.sessionId);
  cdp.on('Runtime.executionContextCreated', proof.executionContextCreated, tab.sessionId);
  cdp.on('Page.frameNavigated', proof.frameNavigated, tab.sessionId);
  cdp.on('Network.requestWillBeSent', proof.requestWillBeSent, tab.sessionId);
  cdp.on('Network.responseReceived', proof.responseReceived, tab.sessionId);
  cdp.on('Network.dataReceived', proof.dataReceived, tab.sessionId);
  cdp.on('Network.requestServedFromCache', proof.requestServedFromCache, tab.sessionId);
  cdp.on('Network.loadingFinished', proof.loadingFinished, tab.sessionId);
  cdp.on('Network.loadingFailed', proof.loadingFailed, tab.sessionId);
  await tab.initialize('Page.addScriptToEvaluateOnNewDocument', { source: inventoryDocumentInstrumentation() });
  const armProof = async (expectation) => {
    if (!expectation) return;
    try { proof.armResult(await evaluate(tab, `window.__decompArmInventory?.(${JSON.stringify(expectation.token)}, ${JSON.stringify(expectation.addresses)}, ${JSON.stringify(expectation.summary)}, ${JSON.stringify(expectation.search)}) ?? null`)); }
    catch { proof.armResult(null); }
  };
  const phase = value => { coldEvidence.phase(value); jvmRssSampler.phase(value); };
  cdp.on('Network.requestWillBeSent', coldEvidence.requestWillBeSent, tab.sessionId);
  cdp.on('Network.responseReceived', coldEvidence.responseReceived, tab.sessionId);
  cdp.on('Network.loadingFinished', event => coldEvidence.finish(event), tab.sessionId);
  cdp.on('Network.loadingFailed', event => { coldEvidence.finish(event, true); inventoryRequests.delete(event.requestId); }, tab.sessionId);
  const inventoryRequestDurationsMs = [];
  const structureTiming = createStructureTimingRecorder(browserOrigin);
  cdp.on('Network.requestWillBeSent', structureTiming.requestWillBeSent, tab.sessionId);
  cdp.on('Network.responseReceived', structureTiming.responseReceived, tab.sessionId);
  cdp.on('Network.loadingFinished', structureTiming.loadingFinished, tab.sessionId);
  cdp.on('Network.loadingFailed', structureTiming.loadingFailed, tab.sessionId);
  const moduleResponses = createStructureResponseRecorder();
  let mainFrameId = null;
  let mainLoaderId = null;
  cdp.on('Page.frameNavigated', (event) => {
    if (!event.frame.parentId) {
      mainFrameId = event.frame.id;
      mainLoaderId = event.frame.loaderId;
    }
  }, tab.sessionId);
  cdp.on('Network.requestWillBeSent', (event) => {
    if (event.request.method === 'GET' && isModuleDetailUrl(event.request.url, browserOrigin)) {
      moduleResponses.requestWillBeSent(event.requestId, new URL(event.request.url).pathname, {
        resourceType: event.type,
        initiator: event.initiator?.type,
        mainFrame: event.frameId === mainFrameId,
        currentMainLoader: mainLoaderId !== null && event.loaderId === mainLoaderId,
      });
    }
  }, tab.sessionId);
  cdp.on('Network.responseReceived', (event) => moduleResponses.responseReceived(event.requestId, event.response), tab.sessionId);
  cdp.on('Network.loadingFinished', (event) => moduleResponses.loadingFinished(event.requestId), tab.sessionId);
  cdp.on('Network.loadingFailed', (event) => moduleResponses.loadingFailed(event.requestId, event), tab.sessionId);
  cdp.on('Fetch.requestPaused', createModuleResponseInterceptor({
    call: (method, params) => cdp.call(method, params, tab.sessionId), recorder: moduleResponses, browserOrigin, observer,
  }), tab.sessionId);
  await cdp.call('Fetch.enable', { patterns: [moduleDetailFetchPattern(browserOrigin)] }, tab.sessionId);
  cdp.on('Network.requestWillBeSent', (event) => {
    const url = new URL(event.request.url);
    if (/\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/functions$/.test(url.pathname)) {
      inventoryReads.push(url.searchParams.get('limit'));
      inventoryRequests.set(event.requestId, event.timestamp);
    }
    if (/\/api\/v1\/jobs\/[^/]+\/runs\/[^/]+\/revisions\/[^/]+\/graph$/.test(url.pathname)) graphReads.push(url.search);
  }, tab.sessionId);
  cdp.on('Network.loadingFinished', (event) => {
    const started = inventoryRequests.get(event.requestId);
    if (started === undefined) return;
    inventoryRequests.delete(event.requestId);
    inventoryRequestDurationsMs.push((event.timestamp - started) * 1000);
  }, tab.sessionId);
  const enter = async () => {
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
  };
  const run = `/nested/jobs/${fixture.jobId}/runs/${fixture.runId}`;
  const revision = `${run}/revisions/${fixture.revisionId}`;
  const address = (index) => `0x${fixture.functionAddress(index).toString(16)}`;
  await cdp.call('Page.navigate', { url: browserOrigin + run }, tab.sessionId);
  await ready(tab, `[...document.querySelectorAll('a')].some(a => a.textContent === 'Browse recovered functions')`, 'structure links on the result revision');
  const browserHeapSampler = await startBrowserHeapSampler(
    () => cdp.call('Performance.getMetrics', {}, tab.sessionId));
  const heap = () => browserHeapSampler.sampleNow();
  await armProof(proof.beginAction({ label: 'first', kind: 'first', start: 0 }));
  const beforeMetrics = (await cdp.call('Performance.getMetrics', {}, tab.sessionId)).metrics;
  phase('first-page');
  coldEvidence.begin();
  const requestsBeforeFirstPage = tab.requests.length;
  let started = performance.now();
  let firstPageMs = null, firstPageError = null, firstPagePerformance = null;
  try {
    await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Browse recovered functions').click()`);
    await ready(tab, `(${ROWS}).length === 100 && document.body.innerText.includes('of 100000 matching functions (100000 recorded)')`, 'first page of 100000 recorded functions');
    firstPageMs = performance.now() - started;
    assert.equal(await evaluate(tab, 'location.pathname'), `${revision}/functions`);
    assert.deepEqual(await evaluate(tab, ROWS), Array.from({ length: 100 }, (_, index) => address(index)));
    await heap();
    if (!coldSample) {
      const afterMetrics = (await cdp.call('Performance.getMetrics', {}, tab.sessionId)).metrics;
      firstPagePerformance = Object.fromEntries(['ScriptDuration', 'LayoutDuration', 'TaskDuration'].map(name => [name, { before: beforeMetrics.find(m => m.name === name)?.value, after: afterMetrics.find(m => m.name === name)?.value, delta: afterMetrics.find(m => m.name === name)?.value - beforeMetrics.find(m => m.name === name)?.value }]));
    }
  } catch (error) {
    if (!coldSample) throw error;
    firstPageError = String(error?.message ?? error).slice(0, 1024);
  } finally { coldEvidence.end(); }
  let proofDrainError = null;
  try { await proof.drain(proofCall); }
  catch (error) {
    if (!coldSample) throw error;
    proofDrainError = String(error?.message ?? error).slice(0, 1024);
  }
  if (coldSample) {
    proof.close();
    const inventoryConsumption = proof.summary({ exceptions: tab.exceptions?.length ?? 1 });
    const coldEvidenceSummary = coldEvidence.summary();
    const inventoryFailureClassification = classifyFailedInventoryRequests(coldEvidenceSummary, inventoryConsumption);
    const browserHeapMemory = await browserHeapSampler.stop();
    const jvmMemory = await jvmRssSampler.stop();
    const firstPageRequestMs = inventoryRequestDurationsMs.length === 1 ? inventoryRequestDurationsMs[0] : null;
    const failures = [];
    if (firstPageError) failures.push(`First-page action failed: ${firstPageError}`);
    if (proofDrainError) failures.push(`Inventory proof drain failed: ${proofDrainError}`);
    if (inventoryConsumption.consumptionProven !== true) failures.push(`Inventory response consumption was not proven: ${JSON.stringify(inventoryConsumption.actions)}`);
    if (inventoryFailureClassification.failedInventoryRequestEvidenceComplete !== true || coldEvidenceSummary.failedInventoryRequestCount !== 0) {
      failures.push(`Raw inventory loading failures must be zero: ${coldEvidenceSummary.failedInventoryRequestCount ?? 'unknown'}`);
    }
    if (coldEvidenceSummary.firstPageRequestOverflow !== 0 || coldEvidenceSummary.terminalEvidenceOverflow !== 0
      || coldEvidenceSummary.invalidTransportEvidence !== 0 || coldEvidenceSummary.pendingEvidenceRequests !== 0) failures.push('Bounded transport evidence was incomplete or overflowed');
    if (inventoryReads.length !== 1 || inventoryReads[0] !== '100' || inventoryRequests.size !== 0) failures.push('Cold sample must contain exactly one completed limit=100 inventory read');
    if (firstPageRequestMs === null) failures.push('Cold sample did not complete exactly one inventory request');
    if (tab.exceptions.length !== 0) failures.push(`Browser exceptions: ${tab.exceptions.length}`);
    const firstPageRequestMethods = tab.requests.slice(requestsBeforeFirstPage).map(request => request.method);
    if (firstPageRequestMethods.some(method => !['GET', 'HEAD'].includes(method))) failures.push('Structure browsing issued a mutation request');
    if (browserHeapMemory.coverageComplete !== true || !Number.isFinite(browserHeapMemory.sampledPeakBytes)
      || browserHeapMemory.sampledPeakBytes > 128 * 1024 * 1024) failures.push('Initial-browser heap measurement was incomplete or exceeded 128 MiB');
    if (jvmMemory.coverageComplete !== true || !Number.isFinite(jvmMemory.incrementalPeakBytes)
      || jvmMemory.incrementalPeakBytes > JVM_RSS_BUDGET_BYTES) failures.push('JVM RSS measurement was incomplete or exceeded 256 MiB');
    if (coldEvidenceSummary.resourceTimingOverflow !== 0) failures.push('Resource Timing evidence overflowed');
    const result = { profile: profile.name, profileLimits: { firstPageMs: profile.firstPageLimitMs, browserHeapBytes: 128 * 1024 * 1024,
      jvmRssIncrementBytes: JVM_RSS_BUDGET_BYTES }, firstPageMs, firstPageRequestMs, inventoryReads,
      failedInventoryRequestCount: coldEvidenceSummary.failedInventoryRequestCount,
      failedInventoryRequestEvidenceComplete: inventoryFailureClassification.failedInventoryRequestEvidenceComplete,
      inventoryConsumption, resourceEvidence: { resourceTimingCount: coldEvidenceSummary.resourceTimings?.length ?? 0,
        resourceTimingOverflow: coldEvidenceSummary.resourceTimingOverflow ?? null, firstPageRequestCount: coldEvidenceSummary.firstPageRequestCount,
        terminalEvidenceOverflow: coldEvidenceSummary.terminalEvidenceOverflow, invalidTransportEvidence: coldEvidenceSummary.invalidTransportEvidence,
        pendingEvidenceRequests: coldEvidenceSummary.pendingEvidenceRequests },
      browserHeapMemory, jvmMemory, exceptions: tab.exceptions, requestMethods: firstPageRequestMethods,
      recordedFunctions: fixture.functions, profileApplied: profile.name, failures,
      latencyWithinBudget: Number.isFinite(firstPageMs) && firstPageMs <= profile.firstPageLimitMs, passed: failures.length === 0,
      // A failed sample returns rather than throws, so it carries the #1879 snapshot for the driver's error (R2).
      structureFailurePhase: failures.length === 0 ? null : observer.snapshot() };
    return result;
  }
  assert.ok(Number.isFinite(firstPageMs));
  const pageMs = [];
  for (let page = 1; page <= 50; page++) {
    phase(`page${page + 1}`);
    await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Next page').focus()`);
    await armProof(proof.beginAction({ label: `page${page + 1}`, kind: 'page', start: page * 100 }));
    started = performance.now();
    await enter();
    await ready(tab, `(${ROWS})[0] === ${JSON.stringify(address(page * 100))} && document.activeElement?.textContent === 'Function results'`, `function page ${page + 1}`);
    pageMs.push(performance.now() - started);
    await proof.drain(proofCall);
    assert.equal((await evaluate(tab, ROWS)).length, 100);
    assert.ok(await evaluate(tab, `document.querySelectorAll('tr').length`) <= 500, 'Mounted table rows exceed the D0 DOM budget');
    await heap();
  }
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Showing 5001–5100 of 100000 matching functions')`));
  phase('reload');
  proof.beginAction({ label: 'reload', kind: 'reload', start: 5000 });
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `(${ROWS})[0] === ${JSON.stringify(address(5000))}`, 'function cursor restored after reload');
  // Handshake: the fresh document (new nonce/loader) must itself report the restored rows; bounded observation only.
  for (let waited = 0; waited < 2000 && !proof.freshReady('reload'); waited += 25) await new Promise(resolve => setTimeout(resolve, 25));
  await proof.drain(proofCall);

  phase('search');
  await armProof(proof.beginAction({ label: 'search', kind: 'search', start: SEARCH_INDEX }));
  started = performance.now();
  await evaluate(tab, `(() => {
    const field = document.querySelector('input[name="search"]');
    field.value = 'synthetic_function_99999'; field.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Apply filters').click()`);
  await ready(tab, `(${ROWS}).length === 1 && document.body.innerText.includes('Showing 1–1 of 1 matching functions (100000 recorded)')`, 'exact function search across 100000 records');
  const searchMs = performance.now() - started;
  assert.equal(await evaluate(tab, 'location.search'), '?search=synthetic_function_99999');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('No owning module') && document.body.innerText.includes('Excluded')`));
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'synthetic_function_99999').click()`);
  await ready(tab, `document.querySelector('main h2')?.textContent === 'synthetic_function_99999' && document.body.innerText.includes('Excluded: the recorded module plan assigns this entity to no module.')`, 'excluded function facts');
  proof.close();
  await proof.drain(proofCall);
  assert.match(await evaluate(tab, 'location.search'), /^\?structureVersion=[a-f0-9]{64}$/);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Recovery assessment: unassessed')`));
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'synthetic_function_99998').click()`);
  await ready(tab, `document.querySelector('main h2')?.textContent === 'synthetic_function_99998'`, 'caller cross-link within the pinned structure version');
  phase('graph');
  // Bounded call neighborhood (#537, #538): explicit limits on the wire, a worker-drawn layout and equivalent keyboard tables.
  started = performance.now();
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Explore its recorded call neighborhood').click()`);
  await ready(tab, `document.querySelector('table caption')?.textContent === 'Nodes' && [...document.querySelectorAll('table')].some(table => table.querySelector('caption')?.textContent === 'Relationships')`, 'call neighborhood tables');
  const graphTablesMs = performance.now() - started;
  await ready(tab, `document.querySelector('svg[role="img"] .graph-node') !== null`, 'call neighborhood drawing');
  const graphDrawnMs = performance.now() - started;
  assert.match(graphReads.at(-1), /^\?view=calls&focus=fn_[0-9a-f]{16}&direction=both&depth=1&nodeLimit=60&edgeLimit=150&unresolved=show&structureVersion=[a-f0-9]{64}$/);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Complete within the requested depth')`));
  await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Inspect synthetic_function_99999').focus()`);
  await enter();
  await ready(tab, `document.activeElement?.textContent === 'Selected' && document.body.innerText.includes('Selected node synthetic_function_99999.')`, 'keyboard inspection of a neighborhood node');
  assert.match(await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent.startsWith('Open the recorded function'))?.getAttribute('href')`),
    new RegExp(`^${revision}/functions/fn_[0-9a-f]{16}\\?structureVersion=[a-f0-9]{64}$`));
  assert.match(await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Download the program model record')?.getAttribute('href')`),
    /\/records\/program-model\?structureVersion=[a-f0-9]{64}$/);
  assert.ok(await evaluate(tab, `document.querySelectorAll('tr').length`) <= 500, 'Mounted neighborhood rows exceed the D0 DOM budget');
  await heap();
  await cdp.call('Page.navigate', { url: browserOrigin + `${revision}/graph?view=modules&focus=${fixture.moduleId(0)}&depth=2&nodeLimit=200&edgeLimit=400` }, tab.sessionId);
  // Module 0 owns every global, so a hundred modules depend on it: the node table pages its 200 rows.
  await ready(tab, `document.body.innerText.includes('Module dependencies') && document.querySelector('table caption')?.textContent === 'Nodes (Rows 1–100 of 200)'`, 'module dependency neighborhood');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Truncated: this is not the complete neighborhood. the node limit was reached.')`));
  assert.ok(await evaluate(tab, `document.querySelectorAll('tr').length`) <= 500, 'Mounted module neighborhood rows exceed the D0 DOM budget');
  await ready(tab, `document.querySelector('svg[role="img"] .graph-node') !== null`, 'module dependency drawing');
  await heap();
  phase('scorecard');
  // Recorded scorecard (#541): measured, unmeasured and reconciled values from the committed confidence report.
  started = performance.now();
  await cdp.call('Page.navigate', { url: browserOrigin + `${revision}/scorecard` }, tab.sessionId);
  await ready(tab, `[...document.querySelectorAll('table caption')].some(caption => caption.textContent === 'Measures') && document.body.innerText.includes('Showing 1–50 of ${fixture.modules} modules.')`, 'recorded scorecard');
  const scorecardMs = performance.now() - started;
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Not measured: the score is uncalibrated, so no probability is recorded')`));
  const projectScoreCells = await evaluate(tab, `(() => {
    const table = [...document.querySelectorAll('table')].find(item => item.caption?.textContent === 'Measures');
    const row = [...(table?.tBodies[0]?.rows ?? [])].find(item => item.cells[0]?.textContent === 'Structural recovery score (heuristic)');
    return row ? [...row.cells].map(cell => cell.textContent) : [];
  })()`);
  assert.deepEqual(projectScoreCells.slice(1, 6), ['Ratio', 'Measured', '0.9668', '96789.4 of 100110', '0.9668'],
    'The seeded project score must reproduce from its recorded labels');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('The module sums plus excluded entities, less shared memberships, equal the project numerator and denominator.')`));
  assert.ok(await evaluate(tab, `document.querySelector('svg[role="img"][aria-label^="Bar chart"]') !== null`));
  await ready(tab, `document.body.innerText.includes('No other attempt of this job has a result revision to compare.')`, 'scorecard baseline listing');
  assert.match(await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'Download the confidence report')?.getAttribute('href')`),
    /\/records\/confidence\?structureVersion=[a-f0-9]{64}$/);
  await heap();
  await cdp.call('Page.navigate', { url: browserOrigin + `${revision}/functions/${fixture.functionId(99998)}` }, tab.sessionId);
  await ready(tab, `document.querySelector('main h2')?.textContent === 'synthetic_function_99998'`, 'function detail before module navigation');
  phase('module');
  const module = fixture.moduleId(Math.floor(99998 / 24));
  await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === ${JSON.stringify(module)}).click()`);
  await ready(tab, `document.querySelector('main h2')?.textContent === ${JSON.stringify(module)} && document.querySelector('table caption')?.textContent === 'Functions'`, 'owning module detail');
  const owned = Math.min(24, OWNED - Math.floor(99998 / 24) * 24);
  assert.equal(await evaluate(tab, `document.querySelectorAll('table tbody tr').length`), owned);
  const implementation = await evaluate(tab, `[...document.querySelectorAll('a')].find(a => a.textContent === 'src/modules/${module}.c')?.getAttribute('href')`);
  const evidenceFailures = [];
  let moduleResponseEvidence = null;
  const moduleApiPath = `/nested/api/v1/jobs/${fixture.jobId}/runs/${fixture.runId}/revisions/${fixture.revisionId}/modules/${module}`;
  // #1879 stages: a readiness failure above stays at before-lookup; a lone candidate is selected before matching.
  observer.stage('lookup');
  const moduleCandidates = moduleResponses.networkIds(moduleApiPath);
  if (moduleCandidates.length === 1) observer.select(moduleCandidates[0], moduleApiPath);
  observer.stage('body-decode');
  try {
    const consumed = moduleResponses.consumedResponse(moduleApiPath,
      (snapshot) => {
        assert.equal(snapshot?.module?.moduleId, module);
        assertStructureSourceLink(implementation, { revision, browserOrigin, snapshot });
        return true;
      });
    if (moduleCandidates.length !== 1) observer.select(consumed.evidence.networkId, moduleApiPath);
    observer.stage('after-source-link');
    moduleResponseEvidence = consumed.evidence;
  } catch (failure) {
    let rendered = { path: false, moduleHeading: false, ownedTable: false };
    try {
      rendered = await evaluate(tab, `({
        path: location.pathname === ${JSON.stringify(`${revision}/modules/${module}`)},
        moduleHeading: [...document.querySelectorAll('h2 bdi')].some(node => node.textContent === ${JSON.stringify(module)}),
        ownedTable: [...document.querySelectorAll('table caption')].some(node => node.textContent === 'Functions'),
      })`);
    } catch { /* Preserve the original response failure if the document is already detached. */ }
    evidenceFailures.push(boundedFailure(`${failure instanceof Error ? failure.message : 'Module response failed'}; renderedModule=${JSON.stringify(rendered)}`));
  }
  await cdp.call('Fetch.disable', {}, tab.sessionId);
  await cdp.call('Page.navigate', { url: browserOrigin + `${revision}/modules` }, tab.sessionId);
  await ready(tab, `document.body.innerText.includes('Showing 1–100 of ${fixture.modules} modules.') && document.querySelector('table caption')?.textContent === 'Recorded totals'`, 'module inventory with recorded totals');
  assert.ok(await evaluate(tab, `[...document.querySelectorAll('dt')].find(dt => dt.textContent === 'Names shared by several functions or globals')?.nextElementSibling.textContent === '1'`));
  await heap();
  for (const width of [390, 320]) {
    await cdp.call('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
    const dimensions = await evaluate(tab, `({ available: document.documentElement.clientWidth, document: document.documentElement.scrollWidth })`);
    assert.ok(dimensions.document <= dimensions.available, `Structure view overflows at ${width}px: ${JSON.stringify(dimensions)}`);
  }
  const pageDataP95Ms = nearestRankP95(pageMs);
  const requestP95Ms = nearestRankP95(inventoryRequestDurationsMs);
  const localFeedbackP95Ms = nearestRankP95(localFeedbackMs);
  const jvmMemory = await jvmRssSampler.stop();
  const browserHeapMemory = await browserHeapSampler.stop();
  const peakBrowserHeapBytes = browserHeapMemory.sampledPeakBytes;
  const structureTimingSummary = structureTiming.summary();
  const inventoryConsumption = proof.summary({ exceptions: tab.exceptions?.length ?? 1 });
  const coldEvidenceSummary = coldEvidence.summary();
  const inventoryFailureClassification = classifyFailedInventoryRequests(coldEvidenceSummary, inventoryConsumption);
  if (!inventoryConsumption.consumptionProven) {
    evidenceFailures.push(boundedFailure(`Inventory consumption unproven: ${inventoryConsumption.provenActions}/${inventoryConsumption.expectedActions} actions; ${JSON.stringify(inventoryConsumption.actions.filter(a => !a.validatedConsumption).slice(0, 4).map(a => [a.label, a.reasons.slice(0, 6)]))}`));
  }
  const measurements = { firstPageMs, firstPageBudgetMs: profile.firstPageLimitMs, pageDataP95Ms, searchMs, requestP95Ms,
    localFeedbackSamples: localFeedbackMs.length, invalidFeedbackSamples, localFeedbackP95Ms,
    pendingInventoryRequests: inventoryRequests.size, inventoryReads, exceptions: tab.exceptions,
    requestMethods: tab.requests.map(request => request.method), peakBrowserHeapBytes, browserHeapMemory, jvmMemory,
    moduleResponse: moduleResponseEvidence, structureTiming: structureTimingSummary, firstPagePerformance,
    ...coldEvidenceSummary, ...inventoryFailureClassification, inventoryConsumption };
  // Attachment transfer is outside the structure navigation latency and memory measurements. It runs before the budget
  // verdict, so a budget failure keeps the download evidence and a download failure never hides that verdict.
  const recordDownloads = await downloadsThenVerdict(() => qualifyStructureRecordDownloads({ fixture, makeTarget, cdp, evaluate,
    ready, waitFor, browserOrigin, profile: profileName }), () => assertStructureQualification(measurements, evidenceFailures));
  pageMs.sort((a, b) => a - b);
  return { ...measurements, recordedFunctions: fixture.functions, modules: fixture.modules, modelBytes: fixture.modelBytes, rowsPerPage: 100,
    pagesVisited: 51, measuredInteractions: localFeedbackMs.length, maximumMountedRows: 100,
    firstPageMs: Math.round(firstPageMs), structureTiming: structureTimingSummary,
    pageMsP50: Math.round(pageMs[Math.ceil(pageMs.length * 0.5) - 1]), pageMsP95: Math.round(pageDataP95Ms),
    functionRequestP95Ms: Math.round(requestP95Ms), localFeedbackP95Ms: Math.round(localFeedbackP95Ms),
    firstPageBudgetMs: profile.firstPageLimitMs, localFeedbackBudgetMs: LOCAL_FEEDBACK_BUDGET_MS, jvmMemory,
    searchMs: Math.round(searchMs), peakBrowserHeapBytes, cursorReload: true,
    pinnedCrossLinks: true, moduleSourceLink: true, moduleResponse: moduleResponseEvidence, narrowReflow: true, boundedInventoryReads: inventoryReads.length, mutationRequests: 0,
    graphTablesMs: Math.round(graphTablesMs), graphDrawnMs: Math.round(graphDrawnMs), boundedGraphReads: graphReads.length,
    scorecardMs: Math.round(scorecardMs), recordDownloads };
}
