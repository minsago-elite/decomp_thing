import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/client';
import type { Artifact, Bootstrap, Report, Run } from '../src/api/generated';
import { App } from '../src/app/App';
import { runViewPath } from '../src/app/paths';
import { explorationLocation, explorationRouteSearch } from '../src/jobs/explorationNavigation';
import { AddressTooLong } from '../src/shared/addressLength';
import { createBrowserSession } from '../src/session/session';

// Authored wire DTOs and a mocked transport only; jsdom history drives Back, Forward and a remount that stands in for reload.
const transport = vi.hoisted(() => ({
  get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>(),
  readArtifactText: vi.fn<(artifact: Artifact, expected: { jobId: string; runId: string }, options: { signal: AbortSignal }) => Promise<string>>(),
}));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/jobs/ProgressPin', () => ({ ProgressPin: () => null }));
vi.mock('../src/jobs/AttemptControls', () => ({ AttemptControls: () => null }));
vi.mock('../src/jobs/Activity', () => ({ Activity: ({ runId }: { runId: string }) => <p>Activity panel {runId}</p> }));
vi.mock('../src/jobs/ArtifactCatalog', () => ({ ArtifactCatalog: ({ runId }: { runId: string }) => <p>Artifact panel {runId}</p> }));
vi.mock('../src/jobs/RecordedValidationEvidence', () => ({ RecordedValidationEvidence: ({ runId }: { runId: string }) => <p>Validation panel {runId}</p> }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const run = fixture<Run>('run-completed-unaccepted');
const bootstrap = fixture<Bootstrap>('bootstrap');
const report = fixture<Report>('report-exploration');
const digest = report.sourceArtifact!.sha256;
// 23 retained cases: three SEED and twenty MUTATION, so the sorted sources are MUTATION (0) and SEED (1).
const cases = (() => {
  const candidates = Array.from({ length: 23 }, (_, index) => ({ id: `case_${index}`, source: index < 3 ? 'SEED' : 'MUTATION', args: [], stdinHex: '' }));
  return JSON.stringify({ candidateCount: 23, candidates, observations: candidates.map(value => ({ candidateId: value.id,
    signature: '0::', exitCode: 0, stdoutHex: '', stderrHex: '', networkIsolated: true })) });
})();
const reportPath = `/jobs/${run.jobId}/runs/${run.runId}/reports/exploration`;
const reportReads = () => transport.get.mock.calls.filter(([kind]) => kind === 'report').length;
const caseReads = () => transport.readArtifactText.mock.calls.length;
let currentReport: Report = report;
beforeEach(() => {
  currentReport = report;
  transport.get.mockReset(); transport.readArtifactText.mockReset();
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run' && path === `/jobs/${run.jobId}/runs/${run.runId}`) return Promise.resolve({ data: run });
    if (kind === 'report' && path === reportPath) return Promise.resolve({ data: currentReport });
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
  transport.readArtifactText.mockResolvedValue(cases);
});

async function session() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}

const overview = runViewPath('/nested', run.jobId, run.runId, 'overview');
const evidence = runViewPath('/nested', run.jobId, run.runId, 'evidence');
const validation = `validationGraph=${'a'.repeat(64)}&validationPage=1`;
const opened = `exploration=cases&explorationArtifact=${digest}`;
const pageText = (count: number, total: number, page: number) => `Showing ${count} of ${total} matching retained cases, page ${page}. Filters cover this artifact only.`;
const sourceFilter = () => screen.getByRole<HTMLSelectElement>('combobox', { name: 'Filter reported source' });

async function traverse(direction: 'back' | 'forward', url: string) {
  await act(() => { if (direction === 'back') history.back(); else history.forward(); });
  await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(url));
}

it.each([
  ['report', false], ['cases', false], ['report', true], ['cases', true],
])('settles an exploration %s tombstone only when the address owns the read (%s)', async (read, owned) => {
  const auth = await session();
  let refuse!: (failure: unknown) => void;
  const pending = new Promise<never>((_, reject) => { refuse = reject; });
  if (read === 'report') {
    const serve = transport.get.getMockImplementation()!;
    transport.get.mockImplementation((kind, path, options) => kind === 'report' ? pending : serve(kind, path, options));
  } else {
    transport.readArtifactText.mockReturnValue(pending);
  }
  const selection = read === 'report' ? 'exploration=report' : opened;
  history.replaceState(null, '', evidence + '?' + selection);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(read === 'report' ? reportReads() : caseReads()).toBe(1));
    const signal = read === 'report' ? transport.get.mock.calls.find(([kind]) => kind === 'report')?.[2].signal
      : transport.readArtifactText.mock.calls[0]?.[2].signal;
    const restored = owned ? evidence + '?' + selection + '&' + validation
      : evidence + (read === 'cases' ? '?exploration=report' : '');
    // Update the browser address before notifying the router, as can happen when a read settles during traversal.
    history.replaceState(null, '', restored);
    expect(signal?.aborted).toBe(false);
    await act(async () => {
      refuse(new ApiClientError('http_error', { status: 410, serverCode: 'RESOURCE_GONE' }));
      await Promise.resolve();
    });
    if (owned) {
      expect(await screen.findByText(/job was deleted from the library/u)).toBeTruthy();
    } else {
      expect(screen.queryByText(/job was deleted from the library/u)).toBeNull();
      await act(() => { window.dispatchEvent(new PopStateEvent('popstate')); });
      expect(await screen.findByRole('button', { name: read === 'cases' ? 'Read retained case details' : 'Read exploration evidence' })).toBeTruthy();
    }
  } finally { auth.dispose(); cleanup(); }
});

it('keeps the read report, case filter, page and inspected case in the attempt URL through Back, Forward and reload', async () => {
  const auth = await session();
  // Another owner's attempt query (validation selection) stays intact around every exploration change.
  history.replaceState(null, '', `${evidence}?${validation}`);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await screen.findByRole('heading', { level: 1, name: 'Attempt evidence' });
    expect(reportReads()).toBe(0);
    const entries = history.length;

    fireEvent.click(await screen.findByRole('button', { name: 'Read exploration evidence' }));
    await screen.findByRole('button', { name: 'Read retained case details' });
    expect(location.search).toBe(`?${validation}&exploration=report`);
    fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
    expect(await screen.findByText(pageText(20, 23, 1))).toBeTruthy();
    expect(location.search).toBe(`?${validation}&${opened}`);
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    expect(screen.getByText(pageText(3, 23, 2))).toBeTruthy();
    expect(location.search).toBe(`?${validation}&${opened}&explorationPage=2`);
    const seed = screen.getByRole<HTMLOptionElement>('option', { name: '"SEED"' });
    fireEvent.change(sourceFilter(), { target: { value: seed.value } });
    await waitFor(() => expect(location.search).toBe(`?${validation}&${opened}&explorationSource=1`));
    expect(screen.getByText(pageText(3, 3, 1))).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Inspect case "case_1"' }));
    await waitFor(() => expect(location.search).toBe(`?${validation}&${opened}&explorationSource=1&explorationCase=1`));
    expect(screen.getByRole('heading', { name: 'Retained case details' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Inspect case "case_1"' }).getAttribute('aria-pressed')).toBe('true');
    // Reading, opening, paging and filtering each pushed one entry; inspecting replaced the filtered page's entry.
    expect(history.length).toBe(entries + 4);
    expect([reportReads(), caseReads()]).toEqual([1, 1]);

    await traverse('back', `${evidence}?${validation}&${opened}&explorationPage=2`);
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Retained case details' })).toBeNull());
    expect(await screen.findByText(pageText(3, 23, 2))).toBeTruthy();
    expect(sourceFilter().value).toBe('');
    await traverse('back', `${evidence}?${validation}&${opened}`);
    expect(await screen.findByText(pageText(20, 23, 1))).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([1, 1]);
    // The entry before the case list opened keeps the read report and shows the unopened list.
    await traverse('back', `${evidence}?${validation}&exploration=report`);
    expect(await screen.findByRole('button', { name: 'Read retained case details' })).toBeTruthy();
    expect(screen.queryByRole('table', { name: 'Retained candidate records' })).toBeNull();
    // The entry before the report was read shows the unread panel; neither Back reads anything.
    await traverse('back', `${evidence}?${validation}`);
    expect(await screen.findByRole('button', { name: 'Read exploration evidence' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /retained case details$/u })).toBeNull();
    expect([reportReads(), caseReads()]).toEqual([1, 1]);

    // Forward restores each entry with only its own bounded read.
    await traverse('forward', `${evidence}?${validation}&exploration=report`);
    expect(await screen.findByRole('button', { name: 'Read retained case details' })).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([2, 1]);
    await traverse('forward', `${evidence}?${validation}&${opened}`);
    expect(await screen.findByText(pageText(20, 23, 1))).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([2, 2]);
    await traverse('forward', `${evidence}?${validation}&${opened}&explorationPage=2`);
    await traverse('forward', `${evidence}?${validation}&${opened}&explorationSource=1&explorationCase=1`);
    expect(await screen.findByRole('heading', { name: 'Retained case details' })).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([2, 2]);

    // A fresh mount of the same address, as after reload, reads the report and its cases once and restores the case.
    view.unmount();
    transport.get.mockClear(); transport.readArtifactText.mockClear();
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { name: 'Retained case details' })).toBeTruthy();
    expect(screen.getByText(pageText(3, 3, 1))).toBeTruthy();
    expect(sourceFilter().value).toBe(seed.value);
    expect([reportReads(), caseReads()]).toEqual([1, 1]);

    // Refresh returns the case list to its first unfiltered page in place, without another history entry.
    const before = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh retained case details' }));
    await waitFor(() => expect(location.search).toBe(`?${validation}&${opened}`));
    expect(await screen.findByText(pageText(20, 23, 1))).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([1, 2]);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh retained case details' }));
    await waitFor(() => expect(caseReads()).toBe(3));
    // Refreshing the report closes its case list in place.
    fireEvent.click(screen.getByRole('button', { name: 'Refresh exploration evidence' }));
    await waitFor(() => expect(location.search).toBe(`?${validation}&exploration=report`));
    expect(await screen.findByRole('button', { name: 'Read retained case details' })).toBeTruthy();
    expect([reportReads(), caseReads()]).toEqual([2, 3]);
    expect(history.length).toBe(before);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('explains a selection saved for another artifact without reading or substituting the current cases', async () => {
  const auth = await session();
  const stale = 'c'.repeat(64);
  history.replaceState(null, '', `${overview}?exploration=cases&explorationArtifact=${stale}&explorationPage=2&explorationCase=21`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const alert = await screen.findByText(/belongs to another exploration artifact/u);
    expect(alert.textContent).toContain(stale);
    expect(screen.queryByRole('table', { name: 'Retained candidate records' })).toBeNull();
    expect([reportReads(), caseReads()]).toEqual([1, 0]);
    // Opening the current artifact replaces the stale entry rather than keeping it as a Back destination.
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
    expect(await screen.findByText(pageText(20, 23, 1))).toBeTruthy();
    expect(location.search).toBe(`?${opened}`);
    expect(history.length).toBe(entries);
    expect(screen.queryByText(/belongs to another exploration artifact/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
});

it.each([
  ['an unknown source', '&explorationSource=2'],
  ['a page past the end', '&explorationPage=3'],
  ['a case beyond the artifact', '&explorationCase=23'],
  ['a case outside the saved page', '&explorationCase=21'],
  ['a case outside the saved filter', '&explorationSource=1&explorationCase=5'],
])('reports %s and shows all cases from the first page, then replaces that entry', async (_, extra) => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?${opened}${extra}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The case filter, page or selection saved in this address does not exist in this artifact. All retained cases are shown from the first page.')).toBeTruthy();
    expect(screen.getByText(pageText(20, 23, 1))).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Retained case details' })).toBeNull();
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    await waitFor(() => expect(location.search).toBe(`?${opened}&explorationPage=2`));
    expect(screen.getByText(pageText(3, 23, 2))).toBeTruthy();
    expect(history.length).toBe(entries);
    expect([reportReads(), caseReads()]).toEqual([1, 1]);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  '?exploration=cases',
  '?exploration=report&explorationPage=2',
  '?exploration=open',
  '?explorationArtifact=' + 'a'.repeat(64),
  '?exploration=report&exploration=report',
  `?exploration=cases&explorationArtifact=${'A'.repeat(64)}`,
  `?exploration=cases&explorationArtifact=${'a'.repeat(64)}&explorationPage=0`,
  `?exploration=cases&explorationArtifact=${'a'.repeat(64)}&explorationCase=-1`,
])('ignores the malformed saved selection %s without reading and replaces it on the next read', async search => {
  const auth = await session();
  history.replaceState(null, '', `${overview}${search}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The exploration selection saved in this address is invalid. Read exploration evidence again to select it.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Read exploration evidence' })).toBeTruthy();
    expect(reportReads()).toBe(0);
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Read exploration evidence' }));
    await waitFor(() => expect(location.search).toBe('?exploration=report'));
    expect(await screen.findByRole('button', { name: 'Read retained case details' })).toBeTruthy();
    expect(history.length).toBe(entries);
    expect(reportReads()).toBe(1);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('says when the read report has no case details for a saved case selection', async () => {
  const auth = await session();
  currentReport = { ...report, state: 'invalid' };
  history.replaceState(null, '', `${overview}?${opened}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(/this report has no case details that can be shown/u)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /retained case details$/u })).toBeNull();
    expect([reportReads(), caseReads()]).toEqual([1, 0]);
  } finally { auth.dispose(); cleanup(); }
});

it('replaces the entry for each inspection on one page, so a single Back leaves them all', async () => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?exploration=report`);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read retained case details' }));
    await screen.findByText(pageText(20, 23, 1));
    const entries = history.length;
    for (const index of [0, 4, 9]) {
      fireEvent.click(screen.getByRole('button', { name: `Inspect case "case_${index}"` }));
      await waitFor(() => expect(location.search).toBe(`?${opened}&explorationCase=${index}`));
    }
    expect(history.length).toBe(entries);
    await traverse('back', `${overview}?exploration=report`);
    expect(await screen.findByRole('button', { name: 'Read retained case details' })).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('moves focus that Back or Forward removed to the case-list control leading back, and keeps it in view', async () => {
  const auth = await session();
  const focus = vi.spyOn(HTMLElement.prototype, 'focus');
  history.replaceState(null, '', overview);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read exploration evidence' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Read retained case details' }));
    await screen.findByText(pageText(20, 23, 1));
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    const inspect = await screen.findByRole('button', { name: 'Inspect case "case_21"' });
    inspect.focus(); fireEvent.click(inspect);
    await waitFor(() => expect(location.search).toBe(`?${opened}&explorationPage=2&explorationCase=21`));
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Inspect case "case_21"' }));

    // Back to page one removes the focused row: focus lands on Next cases, which leads back to the page just left.
    focus.mockClear();
    await traverse('back', `${overview}?${opened}`);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Next cases' })));
    // Focus is moved with scrolling, so the landing control is brought into view.
    expect(focus).toHaveBeenLastCalledWith();
    // Forward disables Next on the last page: focus moves to the inspected case it restores.
    await traverse('forward', `${overview}?${opened}&explorationPage=2&explorationCase=21`);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Inspect case "case_21"' })));
    // Back from the opened list to the read report removes the list: focus lands on its read control.
    await traverse('back', `${overview}?${opened}`);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Next cases' })));
    await traverse('back', `${overview}?exploration=report`);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Read retained case details' })));
    // Back to the unread report removes the whole case panel: focus lands on the report's read control.
    await traverse('back', overview);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Read exploration evidence' })));
    // Focus that survives a traversal is left where it is.
    const read = screen.getByRole('button', { name: 'Read exploration evidence' });
    focus.mockClear();
    await traverse('forward', `${overview}?exploration=report`);
    await screen.findByRole('button', { name: 'Read retained case details' });
    expect(document.activeElement).toBe(read);
    expect(focus).not.toHaveBeenCalled();
  } finally { focus.mockRestore(); auth.dispose(); cleanup(); }
}, 15000);

it('handles a control already unfocused when the shell receives popstate', async () => {
  const auth = await session();
  history.replaceState(null, '', overview);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read exploration evidence' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Read retained case details' }));
    await screen.findByText(pageText(20, 23, 1));
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    const inspect = await screen.findByRole('button', { name: 'Inspect case "case_21"' });
    inspect.focus(); fireEvent.click(inspect);
    await waitFor(() => expect(location.search).toBe(`?${opened}&explorationPage=2&explorationCase=21`));
    // Simulate a browser that has already blurred the departing control.
    inspect.blur(); expect(document.activeElement).toBe(document.body);
    await traverse('back', `${overview}?${opened}`);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Next cases' })));
    // A surviving control that the browser unfocused gets focus back.
    const filter = sourceFilter();
    filter.focus(); filter.blur(); expect(document.activeElement).toBe(document.body);
    await traverse('forward', `${overview}?${opened}&explorationPage=2&explorationCase=21`);
    await waitFor(() => expect(document.activeElement).toBe(sourceFilter()));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('captures focus before a synchronous popstate render removes the departing case without the Navigation API', async () => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?${opened}`);
  // Register after the shell mounts and before the lazy case list mounts. Force the removal
  // during popstate dispatch so a listener registered by the case list would already be too late.
  let removed = false;
  const removeDeparting = () => {
    const active = document.activeElement;
    if (active?.textContent === 'Inspect case "case_21"') { active.remove(); removed = true; }
  };
  try {
    render(<App basePath="/nested" session={auth} />);
    window.addEventListener('popstate', removeDeparting, true);
    await screen.findByText(pageText(20, 23, 1));
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    const inspect = await screen.findByRole('button', { name: 'Inspect case "case_21"' });
    inspect.focus();
    await traverse('back', `${overview}?${opened}`);
    expect(removed).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Next cases' })));
  } finally { window.removeEventListener('popstate', removeDeparting, true); auth.dispose(); cleanup(); }
}, 15000);

it('keeps the applied source in the filter after two consecutive refused source changes', async () => {
  const auth = await session();
  // Room for the opened list, not for a source key as well.
  const crowded = `?x=${'y'.repeat(3980)}&${opened}`;
  history.replaceState(null, '', `${overview}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(pageText(20, 23, 1));
    const seed = screen.getByRole<HTMLOptionElement>('option', { name: '"SEED"' });
    const mutation = screen.getByRole<HTMLOptionElement>('option', { name: '"MUTATION"' });
    fireEvent.change(sourceFilter(), { target: { value: seed.value } });
    expect(await screen.findByText('The address is too long to also save the case selection. Clear other selections saved in the address, then try again.')).toBeTruthy();
    expect(sourceFilter().value).toBe('');
    fireEvent.change(sourceFilter(), { target: { value: mutation.value } });
    expect(sourceFilter().value).toBe('');
    expect(location.search).toBe(crowded);
    expect(screen.getByText(pageText(20, 23, 1))).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('does not take focus back to the list after the reader pressed on the page', async () => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?${opened}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(pageText(20, 23, 1));
    fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
    const inspect = await screen.findByRole('button', { name: 'Inspect case "case_21"' });
    inspect.focus();
    // A deliberate press on blank page area moves focus to the document.
    fireEvent.pointerDown(document.body); fireEvent.mouseDown(document.body); inspect.blur();
    expect(document.activeElement).toBe(document.body);
    await traverse('back', `${overview}?${opened}`);
    await screen.findByText(pageText(20, 23, 1));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
    expect(document.activeElement).toBe(document.body);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['unchanged', 'hash only', 'interrupted'] as const)('drops a %s traversal before a later explicit change', async kind => {
  const navigation = new EventTarget();
  vi.stubGlobal('navigation', navigation);
  const auth = await session();
  history.replaceState(null, '', `${overview}?${opened}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(pageText(20, 23, 1));
    const inspect = screen.getByRole('button', { name: 'Inspect case "case_0"' });
    inspect.focus();
    const to = new URL(location.href);
    if (kind === 'hash only') to.hash = '#retained-cases-title';
    if (kind === 'interrupted') to.searchParams.set('explorationPage', '2');
    navigation.dispatchEvent(Object.assign(new Event('navigate'), { navigationType: 'traverse', destination: { url: to.href } }));
    if (kind === 'interrupted') navigation.dispatchEvent(new Event('navigateerror'));
    else {
      history.replaceState(null, '', to.href);
      await act(() => { window.dispatchEvent(new PopStateEvent('popstate')); });
      navigation.dispatchEvent(new Event('navigatesuccess'));
    }
    // A later explicit filter removes the focused row. No traversal is pending, so nothing moves focus to the filter.
    const mutation = screen.getByRole<HTMLOptionElement>('option', { name: '"MUTATION"' });
    fireEvent.change(sourceFilter(), { target: { value: mutation.value } });
    await screen.findByText(pageText(20, 20, 1));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
    expect(document.activeElement).toBe(document.body);
  } finally { auth.dispose(); cleanup(); vi.unstubAllGlobals(); }
}, 15000);

it('treats an over-long address without exploration keys as absent, and explains one that carries them', async () => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?x=${'y'.repeat(4100)}`);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('button', { name: 'Read exploration evidence' })).toBeTruthy();
    // Neither an invalid nor a too-long explanation: the address carries no exploration state at all.
    expect(screen.queryByRole('alert')).toBeNull();
    expect(reportReads()).toBe(0);
    view.unmount();
    history.replaceState(null, '', `${overview}?${opened}&x=${'y'.repeat(4100)}`);
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('This address is longer than 4,096 characters, so the exploration selection saved in it is not read. Clear other selections saved in the address, then read exploration evidence again.')).toBeTruthy();
    expect(screen.queryByText(/is invalid/u)).toBeNull();
    expect([reportReads(), caseReads()]).toEqual([0, 0]);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('refuses a selection that would make the address too long and keeps the address and panel', async () => {
  const auth = await session();
  const crowded = `?x=${'y'.repeat(4080)}`;
  history.replaceState(null, '', `${overview}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const entries = history.length;
    fireEvent.click(await screen.findByRole('button', { name: 'Read exploration evidence' }));
    expect(await screen.findByText('The address is too long to also save the exploration selection. Clear other selections saved in the address, then read exploration evidence again.')).toBeTruthy();
    expect(location.search).toBe(crowded);
    expect(history.length).toBe(entries);
    expect(reportReads()).toBe(0);
    expect(screen.getByRole('button', { name: 'Read exploration evidence' })).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

/**
 * Packaged Chrome blurs a control the page disables under it, leaving focus on BODY; jsdom neither blurs nor re-focuses a
 * disabled control. This models that blur until the page focuses the control again (as attempt-panel-deletion does).
 */
function blurIfDisabled(control: HTMLElement) {
  if (!control.matches(':disabled') || document.activeElement !== control) return;
  const actual = Object.getOwnPropertyDescriptor(Document.prototype, 'activeElement')!;
  Object.defineProperty(document, 'activeElement', { configurable: true,
    get(this: Document) { const focused = actual.get!.call(this) as Element | null; return focused === control ? this.body : focused; } });
  control.dispatchEvent(new FocusEvent('focusout', { bubbles: true, relatedTarget: null }));
  control.dispatchEvent(new FocusEvent('blur'));
  const focus = HTMLElement.prototype.focus; // eslint-disable-line @typescript-eslint/unbound-method -- re-bound with call below
  control.focus = function (this: HTMLElement, options?: FocusOptions) {
    Reflect.deleteProperty(document, 'activeElement'); Reflect.deleteProperty(control, 'focus');
    control.dispatchEvent(new FocusEvent('focusin', { bubbles: true })); focus.call(this, options);
  };
}

it('returns focus to Read and Refresh once their read settles, after the browser blurred the disabled control', async () => {
  const auth = await session();
  let finishReport!: () => void, finishCases!: () => void;
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run') return Promise.resolve({ data: run });
    if (kind === 'report' && path === reportPath) return new Promise(resolve => { finishReport = () => resolve({ data: currentReport }); });
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
  transport.readArtifactText.mockImplementation(() => new Promise(resolve => { finishCases = () => resolve(cases); }));
  history.replaceState(null, '', overview);
  try {
    render(<App basePath="/nested" session={auth} />);
    const read = await screen.findByRole('button', { name: 'Read exploration evidence' });
    read.focus(); fireEvent.click(read);
    await waitFor(() => expect(read).toHaveProperty('disabled', true));
    // Chrome blurs a focused control when the page disables it.
    blurIfDisabled(read); expect(document.activeElement).toBe(document.body);
    await act(async () => { finishReport(); await Promise.resolve(); });
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Refresh exploration evidence' })));
    const open = screen.getByRole('button', { name: 'Read retained case details' });
    open.focus(); fireEvent.click(open);
    await waitFor(() => expect(open).toHaveProperty('disabled', true));
    blurIfDisabled(open); expect(document.activeElement).toBe(document.body);
    await act(async () => { finishCases(); await Promise.resolve(); });
    await screen.findByText(pageText(20, 23, 1));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Refresh retained case details' })));
  } finally { Reflect.deleteProperty(document, 'activeElement'); auth.dispose(); cleanup(); }
}, 15000);

it('shows a mismatched saved selection together with the omitted-details status', async () => {
  const auth = await session();
  currentReport = { ...report, producerSchemaVersion: 1, state: 'partial' };
  transport.readArtifactText.mockResolvedValue(JSON.stringify({ schema: 'decomp-exploration-failure', schemaVersion: 1, state: 'partial',
    coverage: null, confidence: null, failure: { phase: 'expanded', candidateIndex: 1, kind: 'timeout', code: 'behavior-deadline-exceeded' },
    samples: { baselineInputs: 2, expandedInputs: 3, baselineObserved: 2, expandedObserved: 1 }, details: null, detailsOmitted: 'detail-budget' }));
  history.replaceState(null, '', `${overview}?${opened}&explorationPage=2&explorationCase=21`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(/details were omitted by the producer’s detail budget/u)).toBeTruthy();
    expect(screen.getByText('The case filter, page or selection saved in this address cannot be shown because this record’s case details were omitted.')).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('refuses a case-list selection that would make the address too long and keeps the read report', async () => {
  const auth = await session();
  // Room for exploration=report, not for the case list keys with the artifact digest.
  const crowded = `?x=${'y'.repeat(4047)}`;
  history.replaceState(null, '', `${overview}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read exploration evidence' }));
    await waitFor(() => expect(location.search).toBe(`${crowded}&exploration=report`));
    const entries = history.length;
    fireEvent.click(await screen.findByRole('button', { name: 'Read retained case details' }));
    expect(await screen.findByText('The address is too long to also save the case selection. Clear other selections saved in the address, then try again.')).toBeTruthy();
    expect(location.search).toBe(`${crowded}&exploration=report`);
    expect(history.length).toBe(entries);
    expect([reportReads(), caseReads()]).toEqual([1, 0]);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('moves focus to the case-list heading when paging disables the activated page control', async () => {
  const auth = await session();
  history.replaceState(null, '', `${overview}?${opened}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(pageText(20, 23, 1));
    const next = screen.getByRole('button', { name: 'Next cases' });
    next.focus(); fireEvent.click(next);
    await screen.findByText(pageText(3, 23, 2));
    expect(next).toHaveProperty('disabled', true);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Retained exploration cases' })));
    const previous = screen.getByRole('button', { name: 'Previous cases' });
    previous.focus(); fireEvent.click(previous);
    await screen.findByText(pageText(20, 23, 1));
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Retained exploration cases' }));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('parses only the closed exploration keys, keeps other attempt query state and round-trips its own', () => {
  expect(explorationLocation('')).toBeNull();
  expect(explorationLocation(`?${validation}&artifacts=run`)).toBeNull();
  expect(explorationLocation('?exploration=report')).toEqual({ cases: null });
  expect(explorationLocation(`?${opened}&explorationPage=1`)).toEqual({ cases: { artifactSha256: digest, source: null, page: 1, selected: null } });
  const selected = { cases: { artifactSha256: digest, source: 0, page: 4, selected: 61 } };
  const search = explorationRouteSearch(`?${validation}&artifacts=run`, selected);
  expect(search).toBe(`?${validation}&artifacts=run&${opened}&explorationSource=0&explorationPage=4&explorationCase=61`);
  expect(explorationLocation(search)).toEqual(selected);
  // The first page is implicit and clearing removes every exploration key but no other owner's.
  expect(explorationRouteSearch(search, { cases: { ...selected.cases, source: null, page: 1, selected: null } })).toBe(`?${validation}&artifacts=run&${opened}`);
  expect(explorationRouteSearch(search, null)).toBe(`?${validation}&artifacts=run`);
  expect(() => explorationLocation(`?${opened}&explorationSource=00`)).toThrow();
  expect(() => explorationLocation(`?${opened}&explorationPage=10000`)).toThrow();
  expect(() => explorationLocation(`?${opened}&x=${'y'.repeat(4096)}`)).toThrow(AddressTooLong);
  expect(explorationLocation(`?x=${'y'.repeat(4096)}`)).toBeNull();
  expect(() => explorationRouteSearch(`?x=${'y'.repeat(4096)}`, { cases: null })).toThrow();
});
