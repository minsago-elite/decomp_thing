import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import { checkForegroundPinRejection } from './packaged-browser-history.mjs';

const { JSDOM } = createRequire(new URL('../frontend/package.json', import.meta.url))('jsdom');

function fixture(t, { hidden = true, disabled = true, enableWhileHidden = false, rejectForeground = false } = {}) {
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
  button.onclick = () => {
    result.clicks++;
    document.body.textContent = 'To access private work, open the sign-in link. Connect a local session to view this attempt.';
  };
  const cdp = {
    on: () => () => {},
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
    cdp, tab: { exceptions: [] }, pinUrl: '/pin', trace: result.trace,
    evaluate: (_, expression) => Promise.resolve(window.eval(expression)),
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
});
