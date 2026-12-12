import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { useEffect, useState } from 'preact/hooks';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, ResponseOf, Run } from '../src/api/generated';
import { App } from '../src/app/App';
import { createBrowserSession } from '../src/session/session';
import { RecordedValidationEvidence } from '../src/jobs/RecordedValidationEvidence';
import { validationLocation, validationObservationLocation, validationRouteLocation, validationRouteSearch, validationSearch } from '../src/jobs/validationNavigation';
import type { ValidationLocation } from '../src/jobs/validationNavigation';

const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
// The routed controls mount the whole attempt Evidence view; its other panels are inert here.
vi.mock('../src/jobs/ExplorationEvidence', () => ({ ExplorationEvidence: () => null }));
vi.mock('../src/jobs/ArtifactCatalog', () => ({ ArtifactCatalog: () => null }));
// Authored metadata and a virtual DOM/history only; no session, server, provider or validation process.
const fixture = <T,>(name: string) => JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as T;
const historyFixture = () => fixture<ResponseOf<'validationHistory'>>('validation-history');
const reportFixture = () => fixture<ResponseOf<'report'>>('report-normal-cases');
const jobId = historyFixture().data.binding.jobId, runId = historyFixture().data.binding.runId;
const pathname = `/nested/jobs/${jobId}/runs/${runId}/evidence`;

function observation(id: 'before' | 'after', page = 1, total = 80) {
  const document = reportFixture(), detail = document.data.validationCases!, item = detail.items[0]!;
  const owner = { ...historyFixture().data.items[0]!, ownerKind: 'attempt' as const, ownerId: `attempt_${id}`,
    candidateId: `revision_${id}`, sourceSha256: (id === 'before' ? 'd' : 'e').repeat(64), normalOutcome: 'behavior-checked' as const };
  const ordinals = Array.from({ length: 45 }, (_, index) => index + (id === 'before' ? 1 : 23));
  const mismatches = new Set(ordinals), bytes = new Uint8Array(Math.ceil(total / 8));
  for (const ordinal of ordinals) { const offset = (ordinal - 1) >>> 3; bytes[offset] = (bytes[offset] ?? 0) | (1 << ((ordinal - 1) & 7)); }
  const mismatchPages = [...new Set(ordinals.map(ordinal => Math.floor((ordinal - 1) / 20) + 1))];
  document.data.reportId = `validation_${id}`; document.data.binding.revisionId = owner.candidateId;
  document.data.summary = { result: 'failed', casesCompared: String(total), sourceSha256: owner.sourceSha256 };
  document.data.validationCases = { ...detail, ownerKind: owner.ownerKind, ownerId: owner.ownerId, sourceSha256: owner.sourceSha256,
    normalOutcome: 'behavior-checked', totalInputs: String(total), matchedInputs: String(total - mismatches.size), page, totalPages: Math.ceil(total / 20),
    previousPage: page > 1 ? page - 1 : null, nextPage: page < Math.ceil(total / 20) ? page + 1 : null,
    firstMismatchPage: mismatchPages[0] ?? null, previousMismatchPage: mismatchPages.filter(value => value < page).at(-1) ?? null,
    nextMismatchPage: mismatchPages.find(value => value > page) ?? null,
    comparisonIndex: { referenceObservationsSha256: 'c'.repeat(64), mismatchBitmapHex: Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('') },
    items: Array.from({ length: 20 }, (_, index) => {
      const ordinal = (page - 1) * 20 + index + 1, mismatch = mismatches.has(ordinal);
      return { ...item, ordinal: String(ordinal), caseId: `case_${ordinal}`, stdoutMatches: !mismatch,
        outcome: mismatch ? 'mismatch' as const : 'matched' as const,
        rebuiltStdoutPreview: mismatch ? { ...item.rebuiltStdoutPreview!, hex: '00 fe 0a' } : item.rebuiltStdoutPreview };
    }) };
  return { owner, document };
}
function historyPage(page = 1, split = false) {
  const document = historyFixture();
  Object.assign(document.data, { page, totalPages: split ? 2 : 1, previousPage: page > 1 ? page - 1 : null,
    nextPage: split && page === 1 ? 2 : null,
    items: split ? [observation(page === 1 ? 'before' : 'after').owner] : [observation('before').owner, observation('after').owner] });
  return document;
}
function selected(id: 'before' | 'after', page = 1, history = 1) {
  const value = observation(id, page);
  return validationObservationLocation(historyPage(history).data, value.owner, value.document.data);
}
function saved(id: 'before' | 'after' = 'after', page = 1): ValidationLocation {
  return { graphSha256: historyFixture().data.graphSha256!, historyPage: 1, selected: selected(id, page), baseline: null, comparisonPage: 1 };
}
function install(search: string) { history.replaceState(null, '', pathname + search); }
function respond(split = false, total = 80) {
  transport.get.mockImplementation((kind, path) => {
    const query = new URL(path, 'https://fixture.invalid').searchParams;
    if (kind === 'validationHistory') return Promise.resolve(historyPage(Number(query.get('historyPage') ?? 1), split));
    if (kind === 'report') return Promise.resolve(observation(query.get('historyEvidence') === 'attempt_before' ? 'before' : 'after',
      Number(query.get('historyValidationPage') ?? 1), total).document);
    return Promise.reject(new Error('Unexpected metadata read'));
  });
}
function Harness() {
  const [search, setSearch] = useState(location.search);
  useEffect(() => {
    const restore = () => setSearch(location.search);
    window.addEventListener('popstate', restore);
    return () => window.removeEventListener('popstate', restore);
  }, []);
  return <RecordedValidationEvidence jobId={jobId} runId={runId} basePath="/nested" navigation={{ search,
    currentSearch: () => location.pathname === pathname ? location.search : null,
    navigate: (next, expectedSearch) => { if (location.pathname === pathname && location.search === expectedSearch) { history.pushState(null, '', pathname + next); setSearch(next); } },
  }} />;
}
beforeEach(() => { transport.get.mockReset(); install(''); });

it('round trips exact validation commitments and refuses malformed or partial saved state without a read', async () => {
  const value = { ...saved('after', 2), baseline: selected('before'), comparisonPage: 2 };
  const encoded = validationSearch(value);
  expect(validationLocation(encoded)).toEqual(value);
  expect(validationRouteLocation('?from=restart-check')).toBeNull();
  const withContext = validationRouteSearch('?from=restart-check', encoded);
  expect(new URLSearchParams(withContext).get('from')).toBe('restart-check');
  expect(validationRouteLocation(withContext)).toEqual(value);
  expect(() => validationRouteLocation(withContext + '&validationUnexpected=foreign')).toThrow();
  expect(() => validationRouteLocation(withContext + '&comparisonUnexpected=foreign')).toThrow();
  expect(encoded).not.toMatch(/Preview|bitmap|prompt|token|credential/);
  for (const search of ['?validationGraph=bad&validationPage=1', encoded + '&validationOwner=duplicate',
    encoded.replace('validationPage=1', 'validationPage=01'), encoded.replace('&validationReport=validation_after', ''),
    encoded + '&unknown=value', encoded.replace('baselineKind=attempt', 'baselineKind=run-failure'), '?' + 'x'.repeat(4096)]) {
    expect(() => validationLocation(search)).toThrow(); install(search);
    const view = render(<Harness />);
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', expect.stringContaining('No validation read was made'));
    expect(transport.get).not.toHaveBeenCalled(); view.unmount();
  }
});

it('restores the selected case baseline and comparison window through direct entry and back without substituting newer observations', async () => {
  respond(); install(validationSearch({ ...saved('after', 2), baseline: selected('before'), comparisonPage: 2 }));
  render(<Harness />);
  const table = await screen.findByRole('table', { name: 'Complete-corpus mismatch changes' });
  expect(table.querySelectorAll('tbody tr')).toHaveLength(7);
  expect(screen.getByText('case_21')).toBeTruthy(); expect(transport.get).toHaveBeenCalledTimes(3);
  const length = history.length;
  fireEvent.click(screen.getByRole('button', { name: 'Previous comparison window' }));
  expect(table.querySelectorAll('tbody tr')).toHaveLength(60); expect(history.length).toBe(length + 1);
  expect(transport.get).toHaveBeenCalledTimes(3);
  await act(() => { history.back(); });
  await waitFor(() => expect(validationLocation(location.search)?.comparisonPage).toBe(2));
  await waitFor(() => expect(screen.getByRole('table', { name: 'Complete-corpus mismatch changes' }).querySelectorAll('tbody tr')).toHaveLength(7));
  expect(transport.get).toHaveBeenCalledTimes(6);
  fireEvent.click(screen.getByRole('button', { name: 'Next validation cases' }));
  await screen.findByText('case_41');
  expect(validationLocation(location.search)).toMatchObject({ selected: { reportId: 'validation_after', casePage: 3 }, baseline: { reportId: 'validation_before' }, comparisonPage: 2 });
  expect(transport.get).toHaveBeenCalledTimes(7);
  await act(() => { history.back(); });
  await screen.findByText('case_21');
  expect(validationLocation(location.search)?.selected?.casePage).toBe(2);
  expect(transport.get).toHaveBeenCalledTimes(10);
  for (const [kind, path] of transport.get.mock.calls) {
    expect(['validationHistory', 'report']).toContain(kind); expect(path).toContain(`historyGraph=${valueGraph()}`);
  }
});

function valueGraph() { return historyFixture().data.graphSha256!; }

it('pushes explicit history selection and baseline swaps with each owners original page and no duplicate reads', async () => {
  respond(true); render(<Harness />); expect(transport.get).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Read validation evidence' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Inspect cases: attempt attempt_before' }));
  await screen.findByRole('table', { name: 'Recorded validation cases' });
  fireEvent.click(screen.getByRole('button', { name: 'Use selected observation as comparison baseline' }));
  expect(transport.get).toHaveBeenCalledTimes(2);
  const length = history.length;
  fireEvent.click(screen.getByRole('button', { name: 'Use selected observation as comparison baseline' }));
  expect(history.length).toBe(length); expect(transport.get).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'Earlier validation operations' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Inspect cases: attempt attempt_after' }));
  await screen.findByRole('table', { name: 'Complete-corpus mismatch changes' });
  expect(validationLocation(location.search)).toMatchObject({ historyPage: 2, selected: { ownerId: 'attempt_after' }, baseline: { ownerId: 'attempt_before', historyPage: 1 } });
  fireEvent.click(screen.getByRole('button', { name: 'Swap baseline and selected observation' }));
  await waitFor(() => expect(validationLocation(location.search)).toMatchObject({ historyPage: 1,
    selected: { ownerId: 'attempt_before', reportId: 'validation_before' }, baseline: { ownerId: 'attempt_after', historyPage: 2 } }));
  expect(transport.get).toHaveBeenCalledTimes(5);
  expect(transport.get.mock.calls[4]?.[1]).toContain('historyPage=1&historyEvidence=attempt_before&historyValidationPage=1');
});

it('refuses changed saved graph owner revision source corpus report and comparison-window bindings without a fallback', async () => {
  for (const field of ['graph', 'owner', 'revision', 'source', 'corpus', 'report', 'window'] as const) {
    transport.get.mockReset();
    const selection = saved('after');
    if (field === 'window') { selection.baseline = selected('before'); selection.comparisonPage = 500; }
    const search = validationSearch(selection); install(search);
    transport.get.mockImplementation((kind, path) => {
      if (kind === 'validationHistory') {
        const value = historyPage(), owner = value.data.items[1]!;
        if (field === 'graph') value.data.graphSha256 = '9'.repeat(64);
        if (field === 'owner') owner.ownerId = 'attempt_other';
        if (field === 'revision') owner.candidateId = 'revision_other';
        if (field === 'source') owner.sourceSha256 = '9'.repeat(64);
        if (field === 'corpus') owner.corpusSha256 = '9'.repeat(64);
        return Promise.resolve(value);
      }
      const value = observation(path.includes('attempt_before') ? 'before' : 'after').document;
      if (field === 'report') value.data.reportId = 'report_other';
      return Promise.resolve(value);
    });
    const view = render(<Harness />);
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', expect.stringContaining('No different observation was substituted'));
    expect(screen.queryByRole('table')).toBeNull(); expect(screen.queryByRole('link', { name: 'Download this validation page JSON' })).toBeNull();
    expect(location.search).toBe(search);
    expect(transport.get).toHaveBeenCalledTimes(field === 'window' ? 3 : field === 'report' ? 2 : 1);
    view.unmount();
  }
});

it('aborts a superseded URI read and refuses its late report without rewriting the restored selection', async () => {
  let finish: (value: ResponseOf<'report'>) => void = () => undefined;
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'validationHistory') return Promise.resolve(historyPage());
    if (path.includes('attempt_before')) return new Promise(resolve => { finish = resolve; });
    return Promise.resolve(observation('after').document);
  });
  install(validationSearch(saved('before'))); render(<Harness />);
  await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(2));
  const oldSignal = transport.get.mock.calls[1]?.[2].signal;
  const next = validationSearch(saved('after'));
  await act(() => { history.pushState(null, '', pathname + next); window.dispatchEvent(new PopStateEvent('popstate')); });
  await screen.findByRole('table', { name: 'Recorded validation cases' });
  expect(oldSignal?.aborted).toBe(true); expect(transport.get).toHaveBeenCalledTimes(4);
  await act(async () => { finish(observation('before').document); await Promise.resolve(); });
  expect(location.search).toBe(next);
  expect(screen.getByRole('link', { name: 'Download this validation page JSON' }).getAttribute('href')).toContain('validation_after');
  expect(screen.queryByText('attempt: attempt_before')).toBeNull();
  await act(async () => {
    history.pushState(null, '', '/nested/runtime');
    fireEvent.click(screen.getByRole('button', { name: 'Read validation evidence' }));
    await Promise.resolve();
  });
  expect(transport.get).toHaveBeenCalledTimes(4);
  expect(location.pathname).toBe('/nested/runtime');
  expect(location.search).toBe('');
});

// Routed controls: the real attempt Evidence route, its router and jsdom history; Back, Forward and a remount for reload.
async function routedSession() {
  const bootstrap = fixture<{ data: Bootstrap }>('bootstrap').data;
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}
function respondRouted(total = 80) {
  respond(false, total);
  const metadata = transport.get.getMockImplementation()!;
  const attempt = { ...fixture<{ data: Run }>('run-completed-unaccepted').data, jobId, runId };
  transport.get.mockImplementation((kind, path, options) => kind === 'run' ? Promise.resolve({ data: attempt }) : metadata(kind, path, options));
}
const validationReads = () => transport.get.mock.calls.filter(([kind]) => kind !== 'run').length;

it.each(['exploration=report', 'artifacts=run'])('keeps a pending validation read through a sibling push (%s)', async query => {
  respondRouted();
  const auth = await routedSession();
  const navigation = Object.assign(new EventTarget(), { currentEntry: { key: 'initial' } });
  vi.stubGlobal('navigation', navigation);
  try {
    render(<App basePath="/nested" session={auth} />);
    const read = await screen.findByRole('button', { name: 'Read validation evidence' });
    const serve = transport.get.getMockImplementation()!;
    let finish!: () => void;
    let signal: AbortSignal | undefined;
    transport.get.mockImplementation((kind, path, options) => {
      if (kind !== 'validationHistory') return serve(kind, path, options);
      signal = options.signal;
      return new Promise(resolve => { finish = () => resolve(historyPage()); });
    });
    fireEvent.click(read);
    expect(signal?.aborted).toBe(false);
    await act(async () => {
      navigation.dispatchEvent(Object.assign(new Event('navigate'), { navigationType: 'push' }));
      history.pushState(null, '', `${pathname}?${query}`);
      navigation.currentEntry = { key: 'sibling' };
      navigation.dispatchEvent(Object.assign(new Event('currententrychange'), { navigationType: 'push' }));
      finish();
      await Promise.resolve();
    });
    expect(signal?.aborted).toBe(false);
    expect(validationReads()).toBe(1);
    expect(location.search).toBe(validationRouteSearch(`?${query}`,
      validationSearch({ ...saved(), selected: null })));
  } finally { auth.dispose(); cleanup(); vi.unstubAllGlobals(); }
}, 15000);

it.each(['popstate', 'before success', 'after success'] as const)(
  'keeps the restored duplicate Evidence entry when a pending validation read settles (%s)', async timing => {
    respondRouted();
    const auth = await routedSession();
    const navigation = Object.assign(new EventTarget(), { currentEntry: { key: 'second' } });
    if (timing !== 'popstate') vi.stubGlobal('navigation', navigation);
    history.replaceState({ entry: 'first' }, '', pathname);
    history.pushState({ entry: 'second' }, '', pathname);
    try {
      render(<App basePath="/nested" session={auth} />);
      const read = await screen.findByRole('button', { name: 'Read validation evidence' });
      let finish!: () => void;
      let signal: AbortSignal | undefined;
      const serve = transport.get.getMockImplementation()!;
      transport.get.mockImplementation((kind, path, options) => {
        if (kind !== 'validationHistory') return serve(kind, path, options);
        signal = options.signal;
        return new Promise(resolve => { finish = () => resolve(historyPage(1)); });
      });
      fireEvent.click(read);
      expect(signal?.aborted).toBe(false);
      const push = vi.spyOn(history, 'pushState');
      if (timing === 'popstate') {
        await act(() => { history.back(); });
        await waitFor(() => expect(history.state).toEqual({ entry: 'first' }));
      } else {
        const startTraversal = () => navigation.dispatchEvent(Object.assign(new Event('navigate'), {
          navigationType: 'traverse', destination: { url: location.href },
        }));
        startTraversal();
        navigation.dispatchEvent(new Event('navigateerror'));
        expect(signal?.aborted).toBe(false);
        startTraversal();
        navigation.currentEntry = { key: 'first' };
        navigation.dispatchEvent(Object.assign(new Event('currententrychange'), { navigationType: 'traverse' }));
        if (timing === 'before success') await act(async () => { finish(); await Promise.resolve(); });
        await act(() => { navigation.dispatchEvent(new Event('navigatesuccess')); });
      }
      if (timing !== 'before success') await act(async () => { finish(); await Promise.resolve(); });
      expect(push).not.toHaveBeenCalled();
      expect(signal?.aborted).toBe(true);
      expect(read.hasAttribute('aria-disabled')).toBe(false);
      expect(location.pathname + location.search).toBe(pathname);
      expect(validationReads()).toBe(1);
      if (timing === 'popstate') {
        await act(() => { history.forward(); });
        await waitFor(() => expect(history.state).toEqual({ entry: 'second' }));
      }
    } finally { auth.dispose(); cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); }
  }, 15000);

async function traverse(direction: 'back' | 'forward', search: string) {
  await act(() => { if (direction === 'back') history.back(); else history.forward(); });
  await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(pathname + search));
}

it('keeps the displayed case page when Back retires a proposed next page at an identical URL', async () => {
  respond();
  const search = validationSearch(saved('after', 1));
  history.replaceState({ entry: 'first' }, '', pathname + search);
  history.pushState({ entry: 'second' }, '', pathname + search);
  try {
    render(<Harness />);
    const row = await screen.findByText('case_1');
    const next = screen.getByRole('button', { name: 'Next validation cases' });
    let finish!: () => void;
    transport.get.mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve(observation('after', 2).document);
    }));
    next.focus();
    fireEvent.click(next);
    await act(() => { history.back(); });
    await waitFor(() => expect(history.state).toEqual({ entry: 'first' }));
    await act(async () => { finish(); await Promise.resolve(); });
    expect(location.search).toBe(search);
    expect(screen.getByText('case_1')).toBe(row);
    expect(screen.queryByText('case_21')).toBeNull();
    expect(next.hasAttribute('aria-disabled')).toBe(false);
    expect(document.activeElement).toBe(next);
    expect(validationReads()).toBe(3);
  } finally { cleanup(); }
});

it('restores the routed validation selection, comparison window and case page through Back, Forward and reload', async () => {
  respondRouted(); const auth = await routedSession();
  const first = validationSearch({ ...saved('after', 2), baseline: selected('before'), comparisonPage: 2 });
  install(first);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    const rows = async (count: number) => waitFor(() => expect(screen.getByRole('table', { name: 'Complete-corpus mismatch changes' })
      .querySelectorAll('tbody tr')).toHaveLength(count));
    await rows(7); expect(screen.getByText('case_21')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Previous comparison window' }));
    await rows(60);
    const second = location.search;
    expect(validationLocation(second)?.comparisonPage).toBe(1);
    fireEvent.click(screen.getByRole('button', { name: 'Next validation cases' }));
    await screen.findByText('case_41');
    const third = location.search;
    expect(validationLocation(third)?.selected?.casePage).toBe(3);

    await traverse('back', second); await rows(60); expect(await screen.findByText('case_21')).toBeTruthy();
    await traverse('back', first); await rows(7);
    await traverse('forward', second); await rows(60);
    await traverse('forward', third); expect(await screen.findByText('case_41')).toBeTruthy();
    view.unmount(); transport.get.mockClear();
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('case_41')).toBeTruthy();
    expect(location.search).toBe(third);
    expect(validationReads()).toBeGreaterThan(0);
    for (const [kind, path] of transport.get.mock.calls) if (kind !== 'run') expect(path).toContain(`historyGraph=${valueGraph()}`);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('treats an over-long routed address without validation keys as absent, and explains one that carries them', async () => {
  respondRouted(); const auth = await routedSession();
  install(`?x=${'y'.repeat(4100)}`);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('button', { name: 'Read validation evidence' })).toBeTruthy();
    // Let the restoration effect run before asserting that it reported nothing.
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
    expect(screen.queryByRole('alert')).toBeNull();
    view.unmount();
    install(`${validationSearch(saved())}&x=${'y'.repeat(4100)}`);
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(/longer than 4,096 characters, so the validation selection saved in it is not read/u)).toBeTruthy();
    expect(screen.queryByText(/selection is invalid/u)).toBeNull();
    expect(validationReads()).toBe(0);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  ['a foreign field with a literal backslash', String.raw`?other=\abc`, String.raw`?other=\abc`],
  ['a foreign field with invalid UTF-8', '?x=%ff', '?x=%ff'],
  ['an oversized previous validation page', ('?x=ok&validationPage=').padEnd(4100, '9'), '?x=ok'],
])('saves a fitting validation selection alongside %s', async (_label, current, foreign) => {
  respondRouted(); const auth = await routedSession();
  install(current);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read validation evidence' }));
    const expected = foreign + '&validationGraph=' + valueGraph() + '&validationPage=1';
    await waitFor(() => expect(location.search).toBe(expected));
    expect(validationRouteLocation(location.search)?.graphSha256).toBe(valueGraph());
    expect(screen.queryByText(/too long to also save/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('keeps the address and explains when a validation selection has no room in it', async () => {
  respondRouted(); const auth = await routedSession();
  const crowded = `?x=${'y'.repeat(4047)}`;
  install(crowded);
  try {
    render(<App basePath="/nested" session={auth} />);
    const entries = history.length;
    fireEvent.click(await screen.findByRole('button', { name: 'Read validation evidence' }));
    expect(await screen.findByText('The address is too long to also save this validation selection, so it was not saved. Clear other selections saved in the address, then select it again.')).toBeTruthy();
    expect(location.search).toBe(crowded);
    expect(history.length).toBe(entries);
    expect(screen.queryByText(/could not be read/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('keeps the applied validation report, baseline and comparison window while an oversized case selection is pending and after refusal', async () => {
  respondRouted(200); const auth = await routedSession();
  const selection = { ...saved('after', 9), baseline: selected('before'), comparisonPage: 2 };
  // Page 10 adds one digit to an address already at the limit.
  const crowded = (validationSearch(selection) + '&other=').padEnd(4096, '~');
  install(crowded);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('case_161');
    const entries = history.length;
    const next = screen.getByRole('button', { name: 'Next validation cases' });
    const comparison = screen.getByRole('table', { name: 'Complete-corpus mismatch changes' });
    const appliedCase = screen.getByText('case_161');
    const serve = transport.get.getMockImplementation()!;
    let finish: (() => void) | undefined;
    transport.get.mockImplementation((kind, path, options) => new Promise(resolve => {
      finish = () => resolve(serve(kind, path, options));
    }));
    next.focus();
    fireEvent.click(next);
    await waitFor(() => expect(finish).toBeDefined());
    const pendingReads = validationReads();
    expect(next.getAttribute('aria-disabled')).toBe('true');
    expect(next).toHaveProperty('disabled', false);
    fireEvent.click(next);
    fireEvent.click(screen.getByRole('button', { name: 'Clear comparison baseline' }));
    expect(validationReads()).toBe(pendingReads);
    const expectApplied = () => {
      expect(document.activeElement).toBe(next);
      expect(screen.getByText('case_161')).toBe(appliedCase);
      expect(screen.getByRole('table', { name: 'Complete-corpus mismatch changes' })).toBe(comparison);
      expect(comparison.querySelectorAll('tbody tr')).toHaveLength(7);
      expect(location.search).toBe(crowded);
      expect(history.length).toBe(entries);
    };
    expectApplied();
    await act(() => { finish!(); });
    await screen.findByText(/^The address is too long to also save this validation selection/u);
    expectApplied();
    expect(next.hasAttribute('aria-disabled')).toBe(false);
    expect(screen.queryByText('case_181')).toBeNull();
    expect(screen.getByRole('link', { name: 'Download this validation page JSON' }).getAttribute('href')).toContain('validation_after');
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('moves focus to restored validation cases and respects a focus change during the next traversal', async () => {
  respondRouted(); const auth = await routedSession();
  const first = validationSearch(saved());
  install(first);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Next validation cases' }));
    await screen.findByText('case_21');
    const second = location.search;
    screen.getByRole('button', { name: 'Previous validation cases' }).focus();
    await traverse('back', first);
    await screen.findByText('case_1');
    expect(document.activeElement).toBe(screen.getByRole('region', { name: 'Recorded validation cases' }));

    const serve = transport.get.getMockImplementation()!;
    let finish: (() => void) | undefined;
    transport.get.mockImplementation((kind, path, options) => kind === 'report'
      ? new Promise(resolve => { finish = () => resolve(serve(kind, path, options)); }) : serve(kind, path, options));
    screen.getByRole('button', { name: 'Next validation cases' }).focus();
    await traverse('forward', second);
    await waitFor(() => expect(finish).toBeDefined());
    const link = screen.getAllByRole('link')[0]!;
    link.focus();
    link.blur();
    await act(() => { finish!(); });
    await screen.findByText('case_21');
    expect(document.activeElement).toBe(document.body);
  } finally { auth.dispose(); cleanup(); }
}, 15000);
