import assert from 'node:assert/strict';

// Each view names its own resource and the control that reads it again, in the shared notice markup.
export const STALE_COPY = {
  dashboard: 'Previously loaded jobs may be outdated. Use Refresh jobs to read current details.',
  job: 'Previously loaded job metadata may be outdated. Use Refresh job to read current details.',
  run: 'Previously loaded attempt metadata may be outdated. Use Refresh attempt to read current details; independent evidence panels retain their own read state.',
  runHistory: 'Previously loaded attempts may be outdated. Use Refresh history to read current details.',
  runtime: 'Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.',
};
const ENTER = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 };

/** Real keyboard activation of the focused control: Chrome then blurs a control the read disables. */
export async function pressEnter(cdp, tab) {
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', ...ENTER, text: '\r' }, tab.sessionId);
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', ...ENTER }, tab.sessionId);
}

/** Focuses the button named `label` and reports whether it now holds focus. */
export function focusButtonExpression(label) {
  return `(() => { const button = [...document.querySelectorAll('button')].find(candidate => candidate.textContent.trim() === ${JSON.stringify(label)});
    button?.focus(); return Boolean(button) && document.activeElement === button; })()`;
}

/**
 * Keyboard cases on controls a read disables (#527 O-J1, G-J3). A failed read must leave focus somewhere usable (the
 * Dashboard alert; the Runtime control once re-enabled) and a successful one must not drop it to the document.
 */
export const KEYBOARD_CASES = [
  { name: 'dashboard', route: '/nested/', control: 'Refresh jobs', apiPath: '/nested/api/v1/jobs',
    failedFocus: `document.activeElement?.matches('p[role="alert"]') === true`,
    recoveredFocus: `document.activeElement?.tagName === 'H3' && document.activeElement.textContent === 'Job results'` },
  { name: 'runtime', route: '/nested/runtime', control: 'Refresh runtime report', apiPath: '/nested/api/v1/bootstrap',
    failedFocus: `document.activeElement?.textContent.trim() === 'Refresh runtime report' && !document.activeElement.disabled`,
    recoveredFocus: `document.activeElement?.textContent.trim() === 'Refresh runtime report' && !document.activeElement.disabled` },
];
// Every view renders its retained-snapshot warning through the shared StaleMetadataNotice markup.
export function staleNoticeExpression(copy) {
  return `[...document.querySelectorAll('p.metadata-stale')].some(notice => notice.textContent === ${JSON.stringify(copy)})`;
}

export function assertRetainedObservation(before, after, label, expectedStaleNotice = true, sameReceipt = true) {
  assert.equal(after.identityMarker, before.identityMarker, `${label}: the retained DOM node was replaced`);
  assert.equal(after.focusedTarget, true, `${label}: focus left the selected metadata row`);
  assert.equal(after.selectionLength, before.selectionLength, `${label}: selected text changed`);
  assert.ok(before.scrollY > 0 && after.scrollY > 0, `${label}: the viewport returned to the top`);
  assert.equal(before.targetVisible, true, `${label}: selected target was not visible before the read`);
  assert.equal(after.targetVisible, true, `${label}: selected target left the viewport`);
  assert.ok(Number.isFinite(before.targetTop) && Number.isFinite(after.targetTop), `${label}: selected target position is missing`);
  assert.ok(Math.abs(after.targetTop - before.targetTop) <= 1,
    `${label}: selected target moved in the viewport (${before.targetTop} -> ${after.targetTop})`);
  assert.equal(after.visibilityState, 'visible', `${label}: page was hidden during visible receipt-age qualification`);
  assert.ok(after.receiptAt, `${label}: receipt is missing`);
  if (sameReceipt) assert.equal(after.receiptAt, before.receiptAt, `${label}: retained receipt was replaced`);
  assert.equal(after.selectionLength > 0, true, `${label}: no selected text was retained`);
  assert.equal(after.staleNotice, expectedStaleNotice, `${label}: stale metadata notice state differs`);
  assert.ok(after.age.length > 0, `${label}: receipt age is missing`);
}

export function countRequestsForPath(requests, method, path, origin) {
  return requests.filter(request => {
    if (request.method !== method) return false;
    try { return new URL(request.url, origin).pathname === path; } catch { return false; }
  }).length;
}

export function hasSuccessfulResponseAfter(responses, firstNewIndex, path, origin) {
  return responses.slice(firstNewIndex).some(response => {
    if (response.status !== 200) return false;
    try { return new URL(response.url, origin).pathname === path; } catch { return false; }
  });
}

export async function requireVisibleTarget(tab, cdp, ready, label) {
  await cdp.call('Page.bringToFront', {}, tab.sessionId);
  await ready(tab, `document.visibilityState === 'visible'`, label);
}

/** The history response with one attempt removed, as the next page of a delayed refresh would return it. */
export function dropAttemptFromHistory(bodyText, runId) {
  const envelope = JSON.parse(bodyText);
  const items = envelope?.data?.items;
  assert.ok(Array.isArray(items), 'history response has no attempt list');
  const kept = items.filter(item => item.runId !== runId);
  assert.equal(kept.length, items.length - 1, `history response did not contain ${runId}`);
  return JSON.stringify({ ...envelope, data: { ...envelope.data, items: kept } });
}

/** Response headers for a fulfilled body: length and encoding describe the original bytes, so they are dropped. */
export function fulfilledHeaders(headers = []) {
  return headers.filter(({ name }) => !['content-length', 'content-encoding'].includes(name.toLowerCase()));
}

/** A point on a non-focusable heading: a real click there moves focus to the document. */
export function blankPointExpression(selector) {
  return `(() => { const rect = document.querySelector(${JSON.stringify(selector)})?.getBoundingClientRect();
    return rect && rect.width > 0 ? { x: Math.round(rect.left + Math.min(rect.width / 2, 40)), y: Math.round(rect.top + rect.height / 2) } : null; })()`;
}

export async function qualifyStaleContext({ fixture, tab, cdp, evaluate, ready, waitFor, browserOrigin, capture }) {
  let armedPath = null;
  let failedPath = null;
  let resolveFailure = null;
  // A held history response (R3-J1): paused at the Response stage until the reader has moved focus, then fulfilled
  // unchanged or with one attempt removed.
  let heldPath = null;
  let resolveHeld = null;
  async function release(event, dropRunId) {
    const { body, base64Encoded } = await cdp.call('Fetch.getResponseBody', { requestId: event.requestId }, tab.sessionId);
    const text = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body;
    const next = dropRunId ? dropAttemptFromHistory(text, dropRunId) : text;
    await cdp.call('Fetch.fulfillRequest', { requestId: event.requestId, responseCode: event.responseStatusCode,
      responseHeaders: fulfilledHeaders(event.responseHeaders), body: Buffer.from(next, 'utf8').toString('base64') }, tab.sessionId);
  }
  cdp.on('Fetch.requestPaused', async event => {
    const path = new URL(event.request.url).pathname;
    if (event.responseStatusCode !== undefined || event.responseErrorReason !== undefined) {
      if (heldPath && path === heldPath && event.request.method === 'GET') { heldPath = null; resolveHeld?.(event); return; }
      await release(event, null);
      return;
    }
    if (armedPath && path === armedPath && event.request.method === 'GET') {
      armedPath = null;
      failedPath = path;
      await cdp.call('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' }, tab.sessionId);
      resolveFailure?.(path);
      return;
    }
    await cdp.call('Fetch.continueRequest', { requestId: event.requestId }, tab.sessionId);
  }, tab.sessionId);
  await cdp.call('Fetch.enable', { patterns: [{ urlPattern: `${browserOrigin}/nested/api/v1/*`, requestStage: 'Request' }] }, tab.sessionId);

  const views = [
    { name: 'dashboard', route: '/nested/', ready: `document.querySelector('ul[aria-label="Uploaded jobs"] a[href="/nested/jobs/${fixture.jobId}"]')`,
      apiPath: '/nested/api/v1/jobs', receipt: 'Displayed job library', target: 'ul[aria-label="Uploaded jobs"] li a[href="/nested/jobs/' + fixture.jobId + '"]',
      retry: 'Refresh jobs' },
    { name: 'job', route: `/nested/jobs/${fixture.jobId}`, ready: `document.querySelector('section[aria-labelledby="job-title"] h2')?.textContent === 'synthetic-history.elf'`,
      apiPath: `/nested/api/v1/jobs/${fixture.jobId}`, receipt: 'Job metadata', target: 'section[aria-labelledby="job-title"] h2', retry: 'Refresh job' },
    { name: 'run', route: `/nested/jobs/${fixture.jobId}/runs/run_fixture_3`, ready: `document.body.innerText.includes('run_fixture_3')`,
      apiPath: `/nested/api/v1/jobs/${fixture.jobId}/runs/run_fixture_3`, receipt: 'Attempt metadata', target: 'dl.job-facts dd', retry: 'Refresh attempt' },
    { name: 'runHistory', route: `/nested/jobs/${fixture.jobId}/runs`, ready: `document.querySelector('ul[aria-label="Recorded attempts"] a[href$="/run_fixture_54"]')`,
      apiPath: `/nested/api/v1/jobs/${fixture.jobId}/runs`, receipt: 'Attempt history', target: 'ul[aria-label="Recorded attempts"] li a', retry: 'Refresh history' },
    { name: 'runtime', route: '/nested/runtime', ready: `document.querySelector('#server-runtime-title')`,
      // The target sits below the stale notice, so the inserted notice must not move it.
      apiPath: '/nested/api/v1/bootstrap', receipt: 'Runtime report', target: 'section[aria-labelledby="server-runtime-title"] dl dd',
      retry: 'Refresh runtime report' },
  ];
  const records = {};
  for (const view of views) {
    const staleNotice = staleNoticeExpression(STALE_COPY[view.name]);
    await cdp.call('Page.navigate', { url: browserOrigin + view.route }, tab.sessionId);
    await ready(tab, view.ready, `${view.name} stale-context fixture`);
    await requireVisibleTarget(tab, cdp, ready, `${view.name} visible receipt-age fixture`);
    const setup = await evaluate(tab, `(() => {
      const node = document.querySelector(${JSON.stringify(view.target)});
      const receipt = document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)});
      if (!node || !receipt) return false;
      node.dataset.staleContextIdentity = 'retained-fixture';
      node.tabIndex = node.tabIndex < 0 ? 0 : node.tabIndex;
      node.focus();
      const range = document.createRange(); range.selectNodeContents(node);
      getSelection()?.removeAllRanges(); getSelection()?.addRange(range);
      const maxScroll = Math.max(0, document.documentElement.scrollHeight - innerHeight);
      if (maxScroll < 80) return false;
      scrollTo(0, Math.min(160, maxScroll));
      node.scrollIntoView({ block: 'nearest' });
      const targetTop = node.getBoundingClientRect().top;
      const targetVisible = targetTop >= 0 && node.getBoundingClientRect().bottom <= innerHeight;
      return { receiptAt: receipt.dataset.receivedAt, visibilityState: document.visibilityState,
        scrollY, targetTop, targetVisible, selectionLength: getSelection()?.toString().length ?? 0 };
    })()`);
    assert.ok(setup && setup.receiptAt && setup.visibilityState === 'visible' && setup.scrollY > 0 && setup.targetVisible && setup.selectionLength > 0,
      `${view.name}: fixture must support a visible retained receipt, selection and scroll`);
    const before = await evaluate(tab, `(() => {
      const node = document.querySelector(${JSON.stringify(view.target)});
      const receipt = document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)});
      const age = receipt?.parentElement?.textContent.match(/\\(([^()]+)\\)/)?.[1] ?? '';
      const rect = node?.getBoundingClientRect();
      const targetTop = rect?.top ?? null;
      const targetVisible = Boolean(rect && rect.top >= 0 && rect.bottom <= innerHeight);
      return { identityMarker: node?.dataset.staleContextIdentity ?? null,
        focusedTarget: document.activeElement === node, selectionLength: getSelection()?.toString().length ?? 0,
        scrollY, targetTop, targetVisible, visibilityState: document.visibilityState, receiptAt: receipt?.dataset.receivedAt ?? null, age };
    })()`);
    assert.equal(before.focusedTarget, true, `${view.name}: target did not receive focus`);
    const readCount = () => countRequestsForPath(tab.requests, 'GET', view.apiPath, browserOrigin);
    const initialReads = readCount();
    armedPath = view.apiPath;
    failedPath = null;
    const failureSeen = new Promise(resolve => { resolveFailure = resolve; });
    await evaluate(tab, `(() => [...document.querySelectorAll('button')].find(button => button.textContent.trim() === ${JSON.stringify(view.retry)})?.click())()`);
    let failureTimer;
    try {
      assert.equal(await Promise.race([failureSeen, new Promise((_, reject) => { failureTimer = setTimeout(() => reject(new Error(`${view.name}: bounded read fault was not observed`)), 10000); })]), view.apiPath);
    } finally { clearTimeout(failureTimer); resolveFailure = null; }
    assert.equal(failedPath, view.apiPath);
    await ready(tab, staleNotice, `${view.name} stale-data notice`);
    const failed = await evaluate(tab, `(() => {
      const node = document.querySelector(${JSON.stringify(view.target)});
      const receipt = document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)});
      const age = receipt?.parentElement?.textContent.match(/\\(([^()]+)\\)/)?.[1] ?? '';
      const rect = node?.getBoundingClientRect();
      const targetTop = rect?.top ?? null;
      const targetVisible = Boolean(rect && rect.top >= 0 && rect.bottom <= innerHeight);
      return { identityMarker: node?.dataset.staleContextIdentity ?? null,
        focusedTarget: document.activeElement === node, selectionLength: getSelection()?.toString().length ?? 0,
        scrollY, targetTop, targetVisible, visibilityState: document.visibilityState, receiptAt: receipt?.dataset.receivedAt ?? null, age,
        staleNotice: ${staleNotice} };
    })()`);
    assertRetainedObservation(before, failed, view.name + ' failed read');
    assert.equal(readCount(), initialReads + 1, `${view.name}: expected exactly one failed metadata request`);
    await capture(tab, `stale-context-${view.name}.png`);
    // Cross the shared ten-second receipt display tick while the page is in its
    // failed state; only the local age label may change, never its API snapshot.
    await new Promise(resolve => setTimeout(resolve, 10_200));
    assert.equal(readCount(), initialReads + 1, `${view.name}: receipt age started another metadata read`);
    const aged = await evaluate(tab, `(() => document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)})?.parentElement?.textContent.match(/\\(([^()]+)\\)/)?.[1] ?? '')()`);
    assert.ok(aged && aged !== before.age, `${view.name}: receipt age did not advance from its local clock`);
    const readsBeforeRecovery = readCount();
    const responsesBeforeRecovery = tab.responses.length;
    await evaluate(tab, `(() => [...document.querySelectorAll('button')].find(button => button.textContent.trim() === ${JSON.stringify(view.retry)})?.click())()`);
    await waitFor(() => hasSuccessfulResponseAfter(tab.responses, responsesBeforeRecovery, view.apiPath, browserOrigin),
      `${view.name}: new recovery request did not receive HTTP 200`);
    await ready(tab, `!(${staleNotice}) && ${view.ready} &&
      document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)})?.dataset.receivedAt !== ${JSON.stringify(before.receiptAt)}`,
      `${view.name} recovered receipt`);
    assert.equal(readCount(), readsBeforeRecovery + 1, `${view.name}: recovery did not make exactly one metadata read`);
    const recovered = await evaluate(tab, `(() => {
      const node = document.querySelector(${JSON.stringify(view.target)});
      const receipt = document.querySelector(${JSON.stringify(`[aria-label="${view.receipt}"] [data-received-at]`)});
      const age = receipt?.parentElement?.textContent.match(/\\(([^()]+)\\)/)?.[1] ?? '';
      const rect = node?.getBoundingClientRect();
      const targetTop = rect?.top ?? null;
      const targetVisible = Boolean(rect && rect.top >= 0 && rect.bottom <= innerHeight);
      return { identityMarker: node?.dataset.staleContextIdentity ?? null,
        focusedTarget: document.activeElement === node, selectionLength: getSelection()?.toString().length ?? 0,
        scrollY, targetTop, targetVisible, visibilityState: document.visibilityState, receiptAt: receipt?.dataset.receivedAt ?? null, age,
        staleNotice: ${staleNotice} };
    })()`);
    assertRetainedObservation(before, recovered, view.name + ' recovered read', false, false);
    await capture(tab, `stale-context-${view.name}-recovered.png`);
    records[view.name] = { retainedNode: true, focusRetained: true, selectionLength: recovered.selectionLength,
      scrollY: recovered.scrollY, staleNoticeDuringFailure: true, staleNoticeClearedAfterRecovery: true,
      receiptAgeAdvanced: aged, receiptClockRequests: 0, recoveryRead: true };
  }
  const keyboard = {};
  for (const keyCase of KEYBOARD_CASES) {
    const staleNotice = staleNoticeExpression(STALE_COPY[keyCase.name]);
    await cdp.call('Page.navigate', { url: browserOrigin + keyCase.route }, tab.sessionId);
    await requireVisibleTarget(tab, cdp, ready, `${keyCase.name} keyboard fixture`);
    await ready(tab, focusButtonExpression(keyCase.control), `${keyCase.name}: ${keyCase.control} takes keyboard focus`);
    armedPath = keyCase.apiPath;
    failedPath = null;
    const failureSeen = new Promise(resolve => { resolveFailure = resolve; });
    await pressEnter(cdp, tab);
    let failureTimer;
    try {
      assert.equal(await Promise.race([failureSeen, new Promise((_, reject) => { failureTimer = setTimeout(() => reject(new Error(`${keyCase.name}: keyboard read fault was not observed`)), 10000); })]), keyCase.apiPath);
    } finally { clearTimeout(failureTimer); resolveFailure = null; }
    await ready(tab, `${staleNotice} && ${keyCase.failedFocus}`, `${keyCase.name}: focus after a keyboard-started failed read`);
    await ready(tab, focusButtonExpression(keyCase.control), `${keyCase.name}: ${keyCase.control} takes keyboard focus for recovery`);
    const responsesBeforeRecovery = tab.responses.length;
    await pressEnter(cdp, tab);
    await waitFor(() => hasSuccessfulResponseAfter(tab.responses, responsesBeforeRecovery, keyCase.apiPath, browserOrigin),
      `${keyCase.name}: keyboard recovery request did not receive HTTP 200`);
    await ready(tab, `!(${staleNotice}) && ${keyCase.recoveredFocus}`, `${keyCase.name}: focus after a keyboard-started recovery`);
    await capture(tab, `stale-context-keyboard-${keyCase.name}.png`);
    keyboard[keyCase.name] = { control: keyCase.control, failedFocusUsable: true, recoveredFocusUsable: true };
  }
  records.keyboard = keyboard;

  // R3-J1: Chromium reports a focused row's removal as a focusout while the row is still connected. A delayed refresh
  // that drops the focused attempt must hand focus to the history heading; a reader who clicked away must keep the document.
  const historyPath = `/nested/api/v1/jobs/${fixture.jobId}/runs`;
  const historyRoute = `/nested/jobs/${fixture.jobId}/runs`;
  const firstAttempt = 'ul[aria-label="Recorded attempts"] li a';
  await cdp.call('Fetch.enable', { patterns: [{ urlPattern: `${browserOrigin}/nested/api/v1/*`, requestStage: 'Request' },
    { urlPattern: `${browserOrigin}${historyPath}*`, requestStage: 'Response' }] }, tab.sessionId);
  const holdHistory = () => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { heldPath = null; reject(new Error('held history response was not observed')); }, 10000);
    heldPath = historyPath;
    resolveHeld = event => { clearTimeout(timer); resolveHeld = null; resolve(event); };
  });
  const historyFocus = {};

  // Removal: real Enter on Refresh history, the reader moves to the newest attempt while the response is held, and
  // the returned page no longer contains it.
  await cdp.call('Page.navigate', { url: browserOrigin + historyRoute }, tab.sessionId);
  await requireVisibleTarget(tab, cdp, ready, 'history removal fixture');
  await ready(tab, `document.querySelector(${JSON.stringify(firstAttempt)})`, 'history removal rows');
  const removedHref = await evaluate(tab, `document.querySelector(${JSON.stringify(firstAttempt)}).getAttribute('href')`);
  const removedRunId = removedHref.split('/').pop();
  await ready(tab, focusButtonExpression('Refresh history'), 'history removal: Refresh history takes keyboard focus');
  let held = holdHistory();
  await pressEnter(cdp, tab);
  let event = await held;
  await ready(tab, `(() => { const link = document.querySelector(${JSON.stringify(`a[href="${removedHref}"]`)}); link?.focus();
    return document.activeElement === link; })()`, 'history removal: the reader focuses the attempt during the read');
  await release(event, removedRunId);
  await ready(tab, `!document.querySelector(${JSON.stringify(`a[href="${removedHref}"]`)})
    && document.activeElement?.tagName === 'H2' && document.activeElement.textContent === 'Recorded attempts'`,
  'history removal: focus lands on Recorded attempts');
  await capture(tab, 'stale-context-history-removed-attempt.png');
  historyFocus.removedAttempt = { runId: removedRunId, focus: 'Recorded attempts' };

  // Click-away: the reader holds an attempt, starts a refresh, then clicks blank space with the real mouse; every row
  // survives, so focus stays where the click put it.
  await cdp.call('Page.navigate', { url: browserOrigin + historyRoute }, tab.sessionId);
  await requireVisibleTarget(tab, cdp, ready, 'history click-away fixture');
  await ready(tab, `(() => { const link = document.querySelector(${JSON.stringify(firstAttempt)}); link?.focus();
    return Boolean(link) && document.activeElement === link; })()`, 'history click-away: the reader focuses an attempt');
  const keptHref = await evaluate(tab, `document.activeElement.getAttribute('href')`);
  held = holdHistory();
  await evaluate(tab, `(() => [...document.querySelectorAll('button')].find(button => button.textContent.trim() === 'Refresh history')?.click())()`);
  event = await held;
  const point = await evaluate(tab, blankPointExpression('section[aria-labelledby="history-title"] h1'));
  assert.ok(point, 'history click-away: no blank point to click');
  await cdp.call('Input.dispatchMouseEvent', { type: 'mouseMoved', x: point.x, y: point.y }, tab.sessionId);
  await cdp.call('Input.dispatchMouseEvent', { type: 'mousePressed', x: point.x, y: point.y, button: 'left', clickCount: 1 }, tab.sessionId);
  await cdp.call('Input.dispatchMouseEvent', { type: 'mouseReleased', x: point.x, y: point.y, button: 'left', clickCount: 1 }, tab.sessionId);
  // A click on blank content lands on the document or on <main> (a programmatic focus target), never on a control.
  await ready(tab, `(() => { const active = document.activeElement;
    if (!active || active.closest('ul[aria-label="Recorded attempts"]') || active.matches('a, button, input, select, textarea, h2')) return false;
    active.dataset.staleContextClickAway = 'reader'; return true; })()`, 'history click-away: the click moves focus off the attempt');
  const clickedTo = await evaluate(tab, `document.activeElement === document.body ? 'document' : document.activeElement.tagName.toLowerCase()`);
  const responsesBeforeRelease = tab.responses.length;
  await release(event, null);
  await waitFor(() => hasSuccessfulResponseAfter(tab.responses, responsesBeforeRelease, historyPath, browserOrigin),
    'history click-away: the held refresh did not complete');
  await ready(tab, `document.querySelector(${JSON.stringify(`a[href="${keptHref}"]`)}) && document.querySelector('ul[aria-label="Recorded attempts"] li')
    && !document.body.innerText.includes('Refreshing attempt history')`, 'history click-away: rows rendered');
  // Give a late handoff time to act before asserting it did not.
  await new Promise(resolve => setTimeout(resolve, 500));
  assert.equal(await evaluate(tab, `document.activeElement?.dataset.staleContextClickAway === 'reader'`), true,
    `history click-away: the refresh moved focus away from where the reader clicked (${clickedTo})`);
  await capture(tab, 'stale-context-history-click-away.png');
  historyFocus.clickAway = { focus: clickedTo };

  // R4-J1: a real click on the footer (outside <main>, nothing focusable) leaves focus on <body> while the former attempt
  // stays connected; the held refresh then drops that attempt, and the reader's document focus must survive.
  await cdp.call('Page.navigate', { url: browserOrigin + historyRoute }, tab.sessionId);
  await requireVisibleTarget(tab, cdp, ready, 'history footer click fixture');
  await ready(tab, `(() => { const link = document.querySelector(${JSON.stringify(firstAttempt)}); link?.focus();
    return Boolean(link) && document.activeElement === link; })()`, 'history footer click: the reader focuses an attempt');
  const leftHref = await evaluate(tab, `document.activeElement.getAttribute('href')`);
  held = holdHistory();
  await evaluate(tab, `(() => [...document.querySelectorAll('button')].find(button => button.textContent.trim() === 'Refresh history')?.click())()`);
  event = await held;
  await evaluate(tab, `document.querySelector('footer.app-footer')?.scrollIntoView({ block: 'end' })`);
  const footerPoint = await evaluate(tab, blankPointExpression('footer.app-footer'));
  assert.ok(footerPoint, 'history footer click: no footer point to click');
  await cdp.call('Input.dispatchMouseEvent', { type: 'mouseMoved', x: footerPoint.x, y: footerPoint.y }, tab.sessionId);
  await cdp.call('Input.dispatchMouseEvent', { type: 'mousePressed', x: footerPoint.x, y: footerPoint.y, button: 'left', clickCount: 1 }, tab.sessionId);
  await cdp.call('Input.dispatchMouseEvent', { type: 'mouseReleased', x: footerPoint.x, y: footerPoint.y, button: 'left', clickCount: 1 }, tab.sessionId);
  await ready(tab, `document.activeElement === document.body && Boolean(document.querySelector(${JSON.stringify(`a[href="${leftHref}"]`)}))`,
    'history footer click: focus is on the document and the former attempt is still connected');
  const responsesBeforeDrop = tab.responses.length;
  await release(event, leftHref.split('/').pop());
  await waitFor(() => hasSuccessfulResponseAfter(tab.responses, responsesBeforeDrop, historyPath, browserOrigin),
    'history footer click: the held refresh did not complete');
  await ready(tab, `!document.querySelector(${JSON.stringify(`a[href="${leftHref}"]`)}) && document.querySelector('ul[aria-label="Recorded attempts"] li')`,
    'history footer click: the refresh dropped the former attempt');
  await new Promise(resolve => setTimeout(resolve, 500));
  assert.equal(await evaluate(tab, 'document.activeElement === document.body'), true,
    'history footer click: the refresh took focus from the document after the reader clicked away');
  await capture(tab, 'stale-context-history-footer-click.png');
  historyFocus.footerClickThenRemoval = { runId: leftHref.split('/').pop(), focus: 'document' };
  records.historyFocus = historyFocus;

  await cdp.call('Fetch.disable', {}, tab.sessionId);
  return records;
}
