import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';

/** Exercise the job catalog through its packaged routes and the history fixture's retained files. */
export async function qualifyArtifactHistory({ fixture, tab, cdp, evaluate, ready, waitFor, browserOrigin }) {
  const job = `/nested/jobs/${fixture.jobId}`;
  const catalog = job + '/artifacts';
  const api = catalog.replace('/nested/', '/nested/api/v1/');
  const { runId, revisionId } = fixture.acceptedRevision;
  const listSelector = 'ul[aria-labelledby="artifact-list-title"]';
  const rows = listSelector + ' > li';
  const selected = 'section[aria-labelledby="selected-artifact-title"]';
  const reads = [];
  cdp.on('Network.responseReceived', ({ response }) => {
    const url = new URL(response.url);
    if (url.origin === browserOrigin && (url.pathname === api || url.pathname.startsWith(api + '/'))) {
      reads.push([url.pathname + url.search, response.status]);
    }
  }, tab.sessionId);

  // Check each transition's own responses, including the absence of a list re-read on inspect.
  async function transition(action, search, visible, expectedReads, label) {
    const before = reads.length;
    await action();
    await waitFor(() => reads.length >= before + expectedReads.length, label + ' HTTP response');
    await ready(tab, `location.pathname === ${JSON.stringify(catalog)} && location.search === ${JSON.stringify(search)}
      && (${visible})`, label);
    assert.deepEqual(reads.slice(before).sort(), expectedReads.sort(), label);
  }
  const link = name => `[...document.querySelectorAll('a')].find(a => a.textContent.trim() === ${JSON.stringify(name)})`;
  const click = name => () => evaluate(tab, link(name) + '.click()');
  const enter = name => async () => {
    await evaluate(tab, link(name) + '.focus()');
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
    await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, tab.sessionId);
  };
  const reload = () => cdp.call('Page.reload', {}, tab.sessionId);
  const list = (count) => `document.querySelector(${JSON.stringify(listSelector)}) !== null &&
    document.querySelectorAll(${JSON.stringify(rows)}).length === ${count}`;
  const first = api + '?limit=50';
  await cdp.call('Page.navigate', { url: browserOrigin + job }, tab.sessionId);
  await ready(tab, link('Browse retained artifacts'), 'artifact catalog link on job overview');
  await transition(click('Browse retained artifacts'), '', list(4), [[first, 200]], 'job catalog from overview');
  const names = await evaluate(tab, `[...document.querySelectorAll('${rows} h3')].map(h => h.textContent)`);
  assert.deepEqual(names, ['Source manifest', 'Build contract', 'Exploration report', 'Progress journal']);
  assert.equal(await evaluate(tab, `document.querySelectorAll('${rows} .artifact-inventory-checked').length`), 2);
  assert.equal(await evaluate(tab, `document.querySelectorAll('${rows} .artifact-unverified').length`), 2);

  const inspect = 'Inspect exploration.json from attempt run_fixture_3';
  const id = new URL(await evaluate(tab, link(inspect) + '.href')).searchParams.get('artifact');
  assert.ok(id);
  const selection = 'artifact=' + id;
  const detail = api + '/' + id;
  const shown = `document.querySelector('${selected} h3')?.textContent === 'Exploration report'`;
  const rowDownloads = `[...document.querySelectorAll('${rows} a[download]')].map(a => a.href)`;
  const downloads = await evaluate(tab, rowDownloads);
  const staleDownload = await evaluate(tab, `${link(inspect)}.closest('li').querySelector('a[download]').href`);
  assert.equal(downloads.length, 4);
  try {
    await fs.writeFile(fixture.reportPath, fixture.exploration + '\n');
    await transition(enter(inspect), '?' + selection,
      list(4) + ` && document.activeElement === document.querySelector('${selected} [role="alert"]')
        && document.activeElement.textContent.includes(${JSON.stringify('The bytes of artifact ' + id + ' changed')})`,
      [[detail, 409]], 'keyboard inspect of changed report on its listed page');
    assert.equal(await evaluate(tab, `[...document.links].some(a => a.href === ${JSON.stringify(staleDownload)})`), false);
    const remaining = downloads.filter(url => url !== staleDownload);
    assert.deepEqual(await evaluate(tab, rowDownloads), remaining);
    await transition(enter('Close the selected artifact'), '',
      `!!${link(inspect)} && document.activeElement === ${link(inspect)}`, [], 'close restores inspect focus');
    assert.deepEqual(await evaluate(tab, rowDownloads), remaining);
  } finally {
    await fs.writeFile(fixture.reportPath, fixture.exploration);
  }
  await transition(enter(inspect), '?' + selection,
    shown + " && document.activeElement?.id === 'selected-artifact-title'", [[detail, 200]], 'inspect restored report');
  await transition(() => evaluate(tab, 'history.back()'), '',
    `!!${link(inspect)} && document.activeElement === ${link(inspect)}`, [], 'Back restores inspect focus');
  await transition(() => evaluate(tab, 'history.forward()'), '?' + selection,
    shown + " && document.activeElement?.id === 'selected-artifact-title'", [[detail, 200]], 'Forward focuses reopened inspection');
  const journal = await evaluate(tab, `[...document.querySelectorAll('${rows}')].find(row =>
    row.querySelector('h3')?.textContent === 'Progress journal').querySelector('a[data-inspect]').textContent`);
  const journalId = new URL(await evaluate(tab, link(journal) + '.href')).searchParams.get('artifact');
  assert.ok(journalId);
  const journalSearch = '?artifact=' + journalId;
  const journalRead = [api + '/' + journalId, 200];
  const journalShown = `document.querySelector('${selected} h3')?.textContent === 'Progress journal'`;
  const titleFocused = " && document.activeElement?.id === 'selected-artifact-title'";
  const focusDownload = () => evaluate(tab, `document.querySelector('${selected} a[download]').focus()`);
  await transition(enter(journal), journalSearch, journalShown, [journalRead], 'inspect progress journal');
  await focusDownload();
  await transition(() => evaluate(tab, 'history.back()'), '?' + selection, shown + titleFocused,
    [[detail, 200]], 'Back from a focused journal download to the report');
  await focusDownload();
  await transition(() => evaluate(tab, 'history.forward()'), journalSearch, journalShown + titleFocused,
    [journalRead], 'Forward from a focused report download to the journal');
  const closeLink = link('Close the selected artifact');
  await evaluate(tab, closeLink + '.focus()');
  await transition(() => evaluate(tab, 'history.back()'), '?' + selection, shown + ' && document.activeElement === ' + closeLink,
    [[detail, 200]], 'Back between selections keeps focus on Close');
  const next = new URL(await evaluate(tab, link('Next artifact page') + '.href')).searchParams.get('cursor');
  assert.ok(next);
  const second = first + '&cursor=' + next;
  const secondSearch = '?cursor=' + next + '&' + selection;
  await transition(click('Next artifact page'), secondSearch, list(0) + ' && ' + shown +
    ` && document.body.innerText.includes('No retained artifacts on this page.') && !!${link('First artifact page')}`, [[second, 200]], 'page with selected report');
  const listFocused = " && document.activeElement?.id === 'artifact-list-title'";
  await evaluate(tab, link('First artifact page') + '.focus()');
  await transition(() => evaluate(tab, 'history.back()'), '?' + selection, list(4) + ' && ' + shown + listFocused,
    [[first, 200]], 'Back from focused first-page link restores list focus');
  await evaluate(tab, link('Next artifact page') + '.focus()');
  await transition(() => evaluate(tab, 'history.forward()'), secondSearch, list(0) + ' && ' + shown + listFocused,
    [[second, 200]], 'Forward from focused next-page link restores list focus');
  await transition(reload, secondSearch, list(0) + ' && ' + shown, [[second, 200], [detail, 200]], 'reload saved cursor and selection');
  await transition(click('First artifact page'), '?' + selection, list(4), [[first, 200]], 'first page link');

  const runSearch = '?run=' + runId;
  const runPage = api + '?runId=' + runId;
  await transition(click('Show only artifacts of attempt ' + runId), runSearch + '&' + selection,
    list(2) + ` && document.querySelector('${selected} [role="note"]')?.textContent.includes('run_fixture_3')`,
    [[runPage + '&limit=50', 200]], 'attempt filter with out-of-scope selection');
  const allAttempts = 'Show artifacts from every attempt';
  await evaluate(tab, link(allAttempts) + '.focus()');
  await transition(() => evaluate(tab, 'history.back()'), '?' + selection, list(4) + listFocused,
    [[first, 200]], 'Back restores list focus after removing the attempt filter link');
  await transition(() => evaluate(tab, 'history.forward()'), runSearch + '&' + selection, list(2),
    [[runPage + '&limit=50', 200]], 'Forward restores the filtered catalog');
  await transition(enter(allAttempts), '?' + selection, list(4) + listFocused, [[first, 200]], 'show every attempt');
  await transition(() => evaluate(tab, 'history.back()'), runSearch + '&' + selection, list(2),
    [[runPage + '&limit=50', 200]], 'Back restores the filtered catalog');
  await evaluate(tab, link(allAttempts) + '.focus()');
  await transition(() => evaluate(tab, 'history.forward()'), '?' + selection, list(4) + listFocused,
    [[first, 200]], 'Forward restores list focus after removing the attempt filter link');
  await transition(() => evaluate(tab, 'history.back()'), runSearch + '&' + selection, list(2),
    [[runPage + '&limit=50', 200]], 'return to the attempt filter before selecting a revision');
  const revisionSearch = runSearch + '&revision=' + revisionId + '&' + selection;
  const revisionPage = runPage + '&revisionId=' + revisionId + '&limit=50';
  await transition(click('Show only files bound to revision ' + revisionId), revisionSearch, list(2),
    [[revisionPage, 200]], 'revision filter');
  assert.deepEqual(await evaluate(tab, `[...document.querySelectorAll('${rows} h3')].map(h => h.textContent)`),
    ['Source manifest', 'Build contract']);

  // Keep the saved identity in the URL while the same report has new bytes on disk.
  try {
    await fs.writeFile(fixture.reportPath, fixture.exploration + '\n');
    await transition(reload, revisionSearch,
      list(2) + ` && document.querySelector('${selected} [role="alert"]')?.textContent.includes(${JSON.stringify('The bytes of artifact ' + id + ' changed')})
        && !document.querySelector('${selected} a[download]')`,
      [[revisionPage, 200], [detail, 409]], 'stale identity after reload');
  } finally {
    await fs.writeFile(fixture.reportPath, fixture.exploration);
  }
  await transition(reload, revisionSearch, list(2) + ' && ' + shown,
    [[revisionPage, 200], [detail, 200]], 'restored bytes match saved identity');
  return { firstPageEntries: names, nextPageEntries: 0, cursorBackForwardReload: true, pagerTraversalRestoresListFocus: true,
    scopeRecoveryTraversalRestoresListFocus: true, runFilter: runId, revisionFilter: revisionId, inspectedReport: 'exploration.json', changedDetailStatus: 409, staleRowDownloadWithdrawn: true, unrelatedDownloadsPreserved: true, closeRestoresInspectFocus: true, backRestoresInspectFocus: true, forwardFocusesDetail: true,
    selectedArtifactTraversalRestoresFocus: true, selectedArtifactTraversalPreservesCloseFocus: true };
}
