import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import { checkForegroundPinRejection } from './packaged-browser-history.mjs';

const { JSDOM } = createRequire(new URL('../frontend/package.json', import.meta.url))('jsdom');

function fixture(t, { hidden = true, disabled = true, enableWhileHidden = false, rejectForeground = false,
  rejectCleanup = false, deferPinResponse = false } = {}) {
  const dom = new JSDOM('<section aria-label="Progress retention"><button>Read progress pin</button></section>',
    { runScripts: 'outside-only' });
  t.after(() => dom.window.close());
  const { window } = dom;
  const { document } = window;
  Object.defineProperty(document, 'visibilityState', { get: () => hidden ? 'hidden' : 'visible' });
  Object.defineProperty(document.body, 'innerText', { get: () => document.body.textContent });
  const button = document.querySelector('button');
  button.disabled = disabled;
  const result = { clicks: 0, foregrounds: 0, trace: {} };
  const listeners = new Map();
  const browserStopped = new AbortController();
  result.stopBrowser = () => browserStopped.abort();
  result.listenerCount = () => listeners.size;
  const requestId = 'pin-read';
  result.finishPin = () => {
    listeners.get('Network.responseReceived')?.({ requestId, response: { status: 401 } });
    listeners.get('Network.loadingFinished')?.({ requestId });
    document.body.textContent = 'To access private work, open the sign-in link. Connect a local session to view this attempt.';
  };
  button.onclick = () => {
    result.clicks++;
    listeners.get('Network.requestWillBeSent')?.({ requestId, request: { method: 'GET', url: '/pin' } });
    if (!deferPinResponse) result.finishPin();
  };
  const cdp = {
    on(method, listener) {
      listeners.set(method, listener);
      return () => listeners.delete(method);
    },
    async call(method) {
      assert.equal(method, 'Page.bringToFront');
      result.foregrounds++;
      if (rejectForeground) throw new Error('foreground command failed');
      if (enableWhileHidden) {
        button.disabled = false;
        await Promise.resolve(); // Deliver the ineligible mutation while still hidden.
      }
      hidden = false;
      if (!enableWhileHidden) button.disabled = false;
      await Promise.resolve();
    },
  };
  result.run = () => checkForegroundPinRejection({
    cdp, tab: { exceptions: [] }, pinUrl: '/pin', trace: result.trace, browserStopped: browserStopped.signal,
    evaluate: async (_, expression) => {
      if (rejectCleanup && expression.includes('delete window.__foregroundPinObserver')) {
        throw new Error('DevTools deadline: Runtime.evaluate');
      }
      return window.eval(expression);
    },
    ready: (_, expression, label) => {
      const value = window.eval(expression);
      assert.ok(value, label);
      return value;
    },
  });
  result.foregroundAfterReturn = async () => {
    hidden = false;
    button.disabled = true;
    button.disabled = false;
    await Promise.resolve();
  };
  return result;
}

for (const missing of [{ hidden: false }, { disabled: false }]) {
  test(`rejects a missing background precondition ${JSON.stringify(missing)}`, async t => {
    const run = fixture(t, missing);
    await assert.rejects(run.run(), /requires a hidden tab with the read control disabled/);
    assert.equal(run.foregrounds, 0);
    assert.equal(run.clicks, 0);
    assert.equal(run.trace.activationSource, null);
  });
}

test('an enabled button without a foreground disabled-attribute mutation cannot activate the read', async t => {
  const run = fixture(t, { enableWhileHidden: true });
  await assert.rejects(run.run(), /unnotified tab foreground controls/);
  assert.equal(run.foregrounds, 1);
  assert.equal(run.clicks, 0);
  assert.equal(run.trace.activationSource, null);
});

for (const [options, error] of [
  [{ rejectForeground: true }, /foreground command failed/],
  [{ enableWhileHidden: true }, /unnotified tab foreground controls/],
]) {
  test(`a late enable after ${error.source} cannot issue a pin read`, async t => {
    const run = fixture(t, options);
    await assert.rejects(run.run(), error);
    await run.foregroundAfterReturn();
    assert.equal(run.clicks, 0);
    assert.equal(run.trace.activationSource, null);
  });
}

test('the first eligible disabled-attribute mutation activates exactly once', async t => {
  const run = fixture(t);
  await run.run();
  assert.equal(run.clicks, 1);
  assert.equal(run.trace.activationSource, 'disabled-attribute-observer');
  assert.equal(run.trace.beforeClick.visible, true);
  assert.equal(run.trace.beforeClick.pinControl, 'enabled');
  assert.equal(run.trace.settledAtCleanup, true);
  assert.equal(run.listenerCount(), 0);
});

test('a cleanup evaluation deadline keeps a late foreground read traceable until browser shutdown', async t => {
  const run = fixture(t, { rejectForeground: true, rejectCleanup: true });
  await assert.rejects(run.run(), /foreground command failed/);
  assert.equal(run.trace.after, null);
  await run.foregroundAfterReturn();
  assert.equal(run.clicks, 1);
  assert.equal(run.trace.pinGets, 1);
  assert.equal(run.trace.status, 401);
  assert.equal(run.trace.completed, true);
  assert.equal(run.listenerCount(), 4);
  run.stopBrowser();
  assert.equal(run.listenerCount(), 0);
});

test('a confirmed observer disconnect preserves the pending GET after the rejection assertion expires', async t => {
  const run = fixture(t, { deferPinResponse: true });
  await assert.rejects(run.run(), /server rejection clears shared attempt state/);
  assert.ok(run.trace.after);
  assert.equal(run.trace.pinGets, 1);
  assert.equal(run.trace.completed, false);
  run.finishPin();
  assert.equal(run.trace.status, 401);
  assert.equal(run.trace.completed, true);
  assert.equal(run.trace.settledAtCleanup, false);
  run.stopBrowser();
  assert.equal(run.listenerCount(), 0);
});
