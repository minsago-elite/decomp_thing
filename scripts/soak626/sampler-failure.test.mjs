import test from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as waitTimer } from 'node:timers/promises';
import { qualifySoak } from '../packaged-browser-soak.mjs';

const processSample = { rootPid: 7, rootStartTime: 11, jvmTreeRssBytes: 1024 * 1024, fdCount: 5,
  processIdentities: [{ pid: 7, startTime: 11 }] };

for (const failurePoint of ['process', 'CDP']) {
  test(`sampler ${failurePoint} failure aborts the active slot and publishes partial evidence with the original error`, { timeout: 2000 }, async () => {
    const injected = new Error(`injected ${failurePoint} sampler error`);
    let releaseSampler;
    const readinessStarted = new Promise(resolve => { releaseSampler = resolve; });
    let processReads = 0;
    let metricReads = 0;
    let evaluations = 0;
    let readinessStopped = false;
    const partials = [];
    const cdp = {
      on() {},
      async call(method) {
        if (method !== 'Performance.getMetrics') return {};
        metricReads++;
        if (failurePoint === 'CDP' && metricReads === 3) throw injected;
        return { metrics: [{ name: 'JSHeapUsedSize', value: 1024 * 1024 }] };
      },
    };
    const promise = qualifySoak({
      fixture: { jobs: Array.from({ length: 4 }, (_, i) => ({ jobId: `job${i}` })) },
      tab: { sessionId: 'test-session', documentRequests: [] },
      cdp, origin: 'http://localhost', applicationPid: 7,
      durationMs: 10_000,
      sampleProcess: async () => {
        processReads++;
        if (failurePoint === 'process' && processReads === 2) {
          await readinessStarted;
          throw injected;
        }
        return processSample;
      },
      // In the CDP case allow the first sample, then trigger another only while
      // the workload is in a cancellable readiness wait.
      delay: (ms, signal) => signal ? waitTimer(ms, undefined, { signal }) : readinessStarted,
      evaluate: async (_tab, expression) => {
        if (expression === 'window.__workbenchListenerRetention?.snapshot()?.version ?? null') return 1;
        evaluations++;
        return '/nested/';
      },
      ready: async (_tab, _expression, label, _timeout, signal) => {
        if (label !== 'dashboard before slot 0') {
          assert.equal(signal, undefined, 'workload must not advance beyond the interrupted slot');
          return;
        }
        assert.ok(signal);
        releaseSampler();
        try { await waitTimer(60_000, undefined, { signal }); }
        finally { readinessStopped = true; }
      },
      makeTarget: async () => assert.fail('must not create another target after sampler failure'),
      onPartial: partial => partials.push(partial),
    });
    await assert.rejects(promise, error => error === injected);
    assert.equal(readinessStopped, true, 'readiness must unwind before the driver can clean up');
    assert.equal(evaluations, 1, 'no further route work after failure');
    assert.ok(partials.length >= 1);
    const partial = partials.at(-1);
    assert.equal(partial.incomplete, true);
    assert.equal(partial.stage, 'slot-0-dashboard');
    assert.equal(partial.samples.length, failurePoint === 'CDP' ? 1 : 0);
    assert.equal(partial.coverage.slots, 0);
    assert.equal(partial.fdPeak, 5);
    assert.deepEqual(partial.retention, { version: 1, sampleEverySlots: 5, samples: [], complete: false });
  });
}
