import assert from 'node:assert/strict';
import test from 'node:test';
import { createDashboardReadTracker } from './dashboard-reads.mjs';

function protocol() {
  const listeners = new Map();
  return {
    on(method, listener, sessionId) {
      const entries = listeners.get(method) ?? [];
      entries.push({ listener, sessionId });
      listeners.set(method, entries);
    },
    emit(method, params, sessionId = 'tab') {
      for (const entry of listeners.get(method) ?? []) if (entry.sessionId === sessionId) entry.listener(params);
    },
  };
}

function request(cdp, requestId, url, method = 'GET', sessionId = 'tab') {
  cdp.emit('Network.requestWillBeSent', { requestId, request: { url, method } }, sessionId);
}

function response(cdp, requestId, url, status, sessionId = 'tab') {
  cdp.emit('Network.responseReceived', { requestId, response: { url, status } }, sessionId);
}

test('requires new matching dashboard listing and recovery bodies to finish before resolving', async () => {
  const cdp = protocol();
  const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
  const token = tracker.begin();
  const recoveryUrl = 'http://127.0.0.1:8123/nested/api/v1/recovery';
  request(cdp, 'other-origin', 'http://127.0.0.2:8123/nested/api/v1/jobs');
  request(cdp, 'other-route', 'http://127.0.0.1:8123/nested/api/v1/jobs/one');
  request(cdp, 'other-method', 'http://127.0.0.1:8123/nested/api/v1/jobs', 'POST');
  request(cdp, 'listing', 'http://127.0.0.1:8123/nested/api/v1/jobs?limit=50');
  response(cdp, 'listing', 'http://127.0.0.1:8123/nested/api/v1/jobs?limit=50', 200);
  let settled = false;
  const waiting = tracker.waitForCompletion(token, { timeoutMs: 500, quietMs: 5, pollMs: 1 }).then(value => { settled = true; return value; });
  await new Promise(resolve => setTimeout(resolve, 15));
  assert.equal(settled, false, 'responseReceived alone must not be treated as a completed body');
  cdp.emit('Network.loadingFinished', { requestId: 'listing' });
  await new Promise(resolve => setTimeout(resolve, 15));
  assert.equal(settled, false, 'listing completion alone cannot settle the dashboard');
  request(cdp, 'recovery', recoveryUrl);
  response(cdp, 'recovery', recoveryUrl, 200);
  await new Promise(resolve => setTimeout(resolve, 15));
  assert.equal(settled, false, 'recovery headers alone cannot settle the dashboard');
  cdp.emit('Network.loadingFinished', { requestId: 'recovery' });
  const result = await waiting;
  for (const evidence of [result.jobs, result.recovery]) {
    assert.deepEqual(evidence.responseStatuses, [200]);
    assert.equal(evidence.requestCount, 1);
    assert.equal(evidence.completedCount, 1);
    assert.ok(evidence.durationMs >= 0);
  }
  tracker.finish(token);
  assert.ok(tracker.begin(), 'completion releases the observation');
});

test('correlates every matching dashboard read and rejects non-success or failed requests', async () => {
  for (const completion of ['not-found', 'loading-failed']) {
    const cdp = protocol();
    const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
    const token = tracker.begin();
    request(cdp, 'recovery', 'http://127.0.0.1:8123/nested/api/v1/recovery');
    response(cdp, 'recovery', 'http://127.0.0.1:8123/nested/api/v1/recovery', 200);
    cdp.emit('Network.loadingFinished', { requestId: 'recovery' });
    request(cdp, 'first', 'http://127.0.0.1:8123/nested/api/v1/jobs');
    response(cdp, 'first', 'http://127.0.0.1:8123/nested/api/v1/jobs', 200);
    cdp.emit('Network.loadingFinished', { requestId: 'first' });
    request(cdp, 'second', 'http://127.0.0.1:8123/nested/api/v1/jobs?limit=50');
    if (completion === 'not-found') {
      response(cdp, 'second', 'http://127.0.0.1:8123/nested/api/v1/jobs?limit=50', 404);
      cdp.emit('Network.loadingFinished', { requestId: 'second' });
    } else {
      cdp.emit('Network.loadingFailed', { requestId: 'second' });
    }
    await assert.rejects(tracker.waitForCompletion(token, { timeoutMs: 200, quietMs: 1, pollMs: 1 }), /did not complete successfully/);
  }
});

test('fails closed when either required dashboard read is missing before the deadline', async () => {
  for (const observed of ['jobs', 'recovery']) {
    const cdp = protocol();
    const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
    const token = tracker.begin();
    const url = `http://127.0.0.1:8123/nested/api/v1/${observed}`;
    request(cdp, observed, url);
    response(cdp, observed, url, 200);
    cdp.emit('Network.loadingFinished', { requestId: observed });
    await assert.rejects(tracker.waitForCompletion(token, { timeoutMs: 10, quietMs: 0, pollMs: 1 }), /did not settle before the deadline/);
  }
});

test('bounds correlated listing evidence instead of retaining an unbounded request stream', async () => {
  const cdp = protocol();
  const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
  const token = tracker.begin();
  for (let index = 0; index < 17; index++) {
    request(cdp, `request-${index}`, 'http://127.0.0.1:8123/nested/api/v1/jobs');
  }
  await assert.rejects(tracker.waitForCompletion(token, { timeoutMs: 100, quietMs: 1, pollMs: 1 }), /exceeded 16 requests/);
});

test('rejects unsuccessful and failed recovery reads even with a successful listing', async () => {
  for (const status of [503, null]) {
    const cdp = protocol();
    const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
    const token = tracker.begin();
    const jobs = 'http://127.0.0.1:8123/nested/api/v1/jobs';
    const recovery = 'http://127.0.0.1:8123/nested/api/v1/recovery';
    request(cdp, 'jobs', jobs);
    response(cdp, 'jobs', jobs, 200);
    cdp.emit('Network.loadingFinished', { requestId: 'jobs' });
    request(cdp, 'recovery', recovery);
    if (status === null) cdp.emit('Network.loadingFailed', { requestId: 'recovery' });
    else {
      response(cdp, 'recovery', recovery, status);
      cdp.emit('Network.loadingFinished', { requestId: 'recovery' });
    }
    await assert.rejects(tracker.waitForCompletion(token, { timeoutMs: 200, quietMs: 0, pollMs: 1 }), /did not complete successfully/);
  }
});

test('keeps watching both reads through sampling, rejecting even a new completed request', async () => {
  for (const lateRead of ['jobs', 'recovery']) {
    const cdp = protocol();
    const tracker = createDashboardReadTracker({ cdp, sessionId: 'tab', origin: 'http://127.0.0.1:8123' });
    const token = tracker.begin();
    const complete = (id, read) => {
      const url = `http://127.0.0.1:8123/nested/api/v1/${read}`;
      request(cdp, id, url);
      response(cdp, id, url, 200);
      cdp.emit('Network.loadingFinished', { requestId: id });
    };
    complete('jobs', 'jobs');
    complete('recovery', 'recovery');
    await tracker.waitForCompletion(token, { timeoutMs: 200, quietMs: 0, pollMs: 1 });
    tracker.assertUnchanged(token);
    complete('late', lateRead);
    assert.throws(() => tracker.finish(token), /activity changed after the settle barrier/);
  }
});
