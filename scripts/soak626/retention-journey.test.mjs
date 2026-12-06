import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as waitTimer } from 'node:timers/promises';
import { qualifySoak, seedSoak } from '../packaged-browser-soak.mjs';

const processSample = { rootPid: 7, rootStartTime: 11, jvmTreeRssBytes: 1024 * 1024, fdCount: 5,
  processIdentities: [{ pid: 7, startTime: 11 }] };

for (const scenario of ['late-headers', 'sampler-failure', 'new-request-during-heap', 'recovery-during-heap']) {
  const failDuringHeap = scenario === 'sampler-failure';
  const newRequestDuringHeap = scenario === 'new-request-during-heap';
  const titles = {
    'late-headers': 'dashboard retention waits for delayed recovery cleanup and late Activity terminal events',
    'sampler-failure': 'sampler failure during dashboard heap read retains one navigation and zero completed samples',
    'recovery-during-heap': 'dashboard retention rejects a recovery request that begins and terminates during the heap read',
    'new-request-during-heap': 'dashboard retention rejects an Activity request even if it begins and terminates during the heap read',
  };
  test(titles[scenario], { timeout: 5000 }, async t => {
    const root = join(process.cwd(), `.soak626-retention-journey-${process.pid}-${scenario}`);
    const fixture = await seedSoak(root);
    t.after(() => fs.rm(root, { recursive: true, force: true }));
    const injected = new Error('injected resource sampler failure');
    let releaseSampler;
    const resumeSampler = new Promise(resolve => { releaseSampler = resolve; });
    let processReads = 0;
    let path = '/nested/';
    let slot = 0;
    let continued = false;
    let dashboardArrived = false;
    let dashboardSettled = false;
    let recoveryState = 'not-started';
    let recoveryCleanup = false;
    let streamState = 'not-started';
    let probes = 0;
    let heapReads = 0;
    let gcCalls = 0;
    let partial;
    const listeners = new Map();
    const emit = (event, payload) => {
      for (const listener of listeners.get(event) ?? []) listener(payload);
    };
    const cdp = {
      on(event, handler) {
        const entries = listeners.get(event) ?? [];
        entries.push(handler);
        listeners.set(event, entries);
      },
      async call(method) {
        if (method === 'Performance.getMetrics') {
          return { metrics: [{ name: 'JSHeapUsedSize', value: 1024 * 1024 }] };
        }
        if (method === 'HeapProfiler.collectGarbage' && ++gcCalls > 1) {
          assert.equal(recoveryCleanup, true, 'retention GC must follow recovery cleanup');
          assert.equal(streamState, 'finished', 'retention GC must follow stream drain');
        }
        if (method === 'Runtime.getHeapUsage') {
          heapReads++;
          assert.equal(streamState, 'finished', 'heap read must follow the terminal event');
          assert.equal(recoveryCleanup, true, 'heap read must follow recovery cleanup');
          if (scenario === 'recovery-during-heap') {
            const url = 'http://localhost/nested/api/v1/recovery';
            emit('Network.requestWillBeSent', { requestId: 'late-recovery', request: { url, method: 'GET', headers: {} } });
            emit('Network.responseReceived', { requestId: 'late-recovery', response: { url, status: 200 } });
            emit('Network.loadingFinished', { requestId: 'late-recovery' });
          }
          if (newRequestDuringHeap) {
            emit('Network.requestWillBeSent', { requestId: 'new-during-heap', request: {
              url: 'http://localhost/nested/api/v1/jobs/inert/events', headers: { Accept: 'text/event-stream' },
            } });
            emit('Network.loadingFailed', { requestId: 'new-during-heap' });
          }
          if (failDuringHeap) {
            releaseSampler();
            await waitTimer(0);
          }
          return { usedSize: 8_000_000, backingStorageSize: 4_000_000 };
        }
        return {};
      },
    };
    try {
      await assert.rejects(qualifySoak({
        fixture, tab: { sessionId: 'test-session', documentRequests: [], responses: [] },
        cdp, origin: 'http://localhost', applicationPid: 7, durationMs: 50_000,
        sampleProcess: async () => {
          if (++processReads === 3) throw injected;
          return processSample;
        },
        delay: async (ms, signal) => {
          // A test regression before the release point must not strand qualifySoak's
          // finally block waiting forever for its resource sampler.
          if (!signal) return Promise.race([resumeSampler, waitTimer(2500)]);
          if (ms > 1000) return; // Travel through the five nominal slots without a real 50s wait.
          if (ms === 100 && dashboardSettled && streamState === 'pending') {
            streamState = 'headers';
            emit('Network.responseReceived', { requestId: 'late-stream', response: { status: 200 } });
          } else if (ms === 100 && dashboardSettled && streamState === 'headers') {
            streamState = 'finished';
            emit('Network.loadingFinished', { requestId: 'late-stream' });
          } else if (ms <= 25) {
            if (recoveryState === 'headers') {
              recoveryState = 'body-finished';
              emit('Network.loadingFinished', { requestId: 'recovery' });
            }
            await waitTimer(ms, undefined, { signal });
          }
        },
        evaluate: async (_tab, expression) => {
          if (expression === 'window.__workbenchListenerRetention?.version ?? null') return 1;
          if (expression.includes('__workbenchListenerRetention')) {
            probes++;
            assert.ok(dashboardArrived, 'no destructive snapshot before slot five');
            assert.equal(streamState, 'finished', 'no snapshot before a pending stream terminates');
            assert.equal(recoveryState, 'body-finished', 'no snapshot before the recovery body terminates');
            assert.equal(recoveryCleanup, true, 'no snapshot before recovery UI and request cleanup');
            return { version: 1, activeListeners: 12, activeTargets: 6, activeByType: { click: 12 },
              registrations: 100, explicitRemovals: 88, automaticRemovals: 0,
              collectedTargets: 0, collectedListeners: 0, gcPrunedTargets: 0, gcPrunedListeners: 0, trackingOverflow: false };
          }
          if (expression === 'location.pathname') return path;
          const measured = expression.match(/const expected = (\{[^\n]+\});/);
          const clicked = expression.match(/const link = links\.find\(a => a\.getAttribute\('href'\) === ("[^"]+")\)/);
          if (measured || clicked) {
            path = measured ? JSON.parse(measured[1]).href : JSON.parse(clicked[1]);
            if (clicked && path === '/nested/') {
              const url = 'http://localhost/nested/api/v1/jobs';
              emit('Network.requestWillBeSent', { requestId: 'listing', request: { url, method: 'GET', headers: {} } });
              emit('Network.responseReceived', { requestId: 'listing', response: { url, status: 200 } });
              emit('Network.loadingFinished', { requestId: 'listing' });
              const recovery = 'http://localhost/nested/api/v1/recovery';
              emit('Network.requestWillBeSent', { requestId: 'recovery', request: { url: recovery, method: 'GET', headers: {} } });
              emit('Network.responseReceived', { requestId: 'recovery', response: { url: recovery, status: 200 } });
              recoveryState = 'headers';
            }
            return { found: true, address: path, settled: true, settledAddress: path, elapsedMs: 1 };
          }
          if (expression.includes("link.textContent.includes('Makefile')")) {
            return path.replace('/sources/root', '/source-files/inert');
          }
          if (expression.includes("b.textContent === 'Follow activity'")) {
            continued = false;
            slot++;
            if (slot === 5) {
              streamState = 'pending';
              emit('Network.requestWillBeSent', { requestId: 'late-stream', request: {
                url: 'http://localhost/nested/api/v1/jobs/inert/events', headers: { Accept: 'text/event-stream' },
              } });
            }
            return true;
          }
          if (expression.includes("b.textContent === 'Continue activity on next page'")) return 'Continue activity on next page';
          if (expression.includes("button.textContent === 'Continue activity on next page'")) {
            continued = true;
            return true;
          }
          if (expression.endsWith('.map(node => node.textContent)')) {
            return Array.from({ length: continued ? 5 : 200 }, (_, i) => `Sequence ${i + (continued ? 200 : 0)}`);
          }
          return true;
        },
        ready: async (_tab, _expression, label) => {
          if (label === 'dashboard for retention sample 5') {
            assert.equal(streamState, 'pending', 'headers must arrive only after dashboard navigation');
            dashboardArrived = true;
          }
          if (label === 'dashboard fixture job visible for retention sample 5') {
            assert.match(_expression, /workspace-title/);
            assert.match(_expression, /Uploaded jobs/);
          }
          if (label === 'dashboard reads settled before retention sample 5') {
            assert.match(_expression, /Refresh jobs/);
            assert.match(_expression, /recovery-summary-title/);
            assert.equal(recoveryState, 'body-finished', 'network barrier must wait for recovery body');
            assert.equal(probes, 0);
            // Simulate the browser committing recovery only after request finally handlers.
            await waitTimer(10);
            recoveryCleanup = true;
            dashboardSettled = true;
          }
        },
        makeTarget: async () => assert.fail('unexpected companion target'),
        onPartial: observation => {
          partial = observation;
          if (scenario === 'late-headers' && observation.coverage.listenerRetentionSamples === 1) releaseSampler();

        },
      }), newRequestDuringHeap ? /Activity request began during retention sampling/ :
        scenario === 'recovery-during-heap' ? /Dashboard read activity changed after the settle barrier/ : error => error === injected);
    } finally {
      releaseSampler();
    }
    assert.equal(probes, 1, 'first probe snapshot belongs to slot five');
    assert.equal(heapReads, 1);
    assert.equal(gcCalls, 2, 'one startup GC and one retention GC');
    assert.equal(partial.incomplete, true);
    assert.equal(partial.retention.complete, false);
    assert.equal(partial.coverage.retentionNavigations, 1);
    assert.equal(partial.coverage.listenerRetentionSamples, scenario === 'late-headers' ? 1 : 0);
    assert.equal(partial.retention.samples.length, scenario === 'late-headers' ? 1 : 0);
    if (scenario === 'late-headers') {
      assert.equal(partial.retention.samples[0].pendingStreamCount, 0);
      assert.equal(partial.retention.samples[0].openStreamCount, 0);
      assert.deepEqual(partial.retention.samples[0].dashboardRecovery.responseStatuses, [200]);
    }
  });
}
