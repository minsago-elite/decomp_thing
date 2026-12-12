import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, LogLine, Run } from '../src/api/generated';
import { App } from '../src/app/App';
import { runViewPath } from '../src/app/paths';
import type { AvailableLog } from '../src/jobs/logBuffer';
import { logLocation, logRouteSearch } from '../src/jobs/logNavigation';
import { createBrowserSession } from '../src/session/session';
import { AddressTooLong } from '../src/shared/addressLength';

// Authored wire DTOs and a mocked transport only; jsdom history drives Back, Forward and a remount that stands in for reload.
const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/jobs/ExplorationEvidence', () => ({ ExplorationEvidence: ({ runId }: { runId: string }) => <p>Exploration panel {runId}</p> }));
vi.mock('../src/jobs/ArtifactCatalog', () => ({ ArtifactCatalog: ({ runId }: { runId: string }) => <p>Artifact panel {runId}</p> }));
vi.mock('../src/jobs/RecordedValidationEvidence', () => ({ RecordedValidationEvidence: ({ runId }: { runId: string }) => <p>Validation panel {runId}</p> }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const run = fixture<Run>('run-completed-unaccepted');
const bootstrap = fixture<Bootstrap>('bootstrap');
const logFixture = fixture<AvailableLog>('log-range-available');
const recorded = 'a'.repeat(64), other = 'b'.repeat(64);
const line = (number: number): LogLine => ({ number: String(number), text: `line ${number}`, truncated: false, replacedInvalidText: false, redacted: false });
function range(first: number, count: number, sourceSha256 = recorded, extra: Partial<AvailableLog> = {}): AvailableLog {
  return { ...logFixture, jobId: run.jobId, runId: run.runId, sourceSha256, totalLines: '1000', redactedLines: '0', search: null,
    attempt: { ...logFixture.attempt, state: 'completed' },
    range: { firstLine: String(first), lineCount: String(count), truncatedBefore: first > 1, truncatedAfter: first + count - 1 < 1000, byteLimited: false },
    lines: Array.from({ length: count }, (_, index) => line(first + index)), ...extra };
}
const logReads = () => transport.get.mock.calls.filter(([kind]) => kind === 'logRange').map(([, path]) => new URL(path, 'https://log.invalid').search);
let current = recorded;
beforeEach(() => {
  current = recorded;
  transport.get.mockReset();
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run' && path === `/jobs/${run.jobId}/runs/${run.runId}`) return Promise.resolve({ data: run });
    if (kind === 'logRange') {
      const query = new URL(path, 'https://log.invalid').searchParams;
      if (query.get('tail') === 'true') return Promise.resolve({ data: range(801, 200, current) });
      if (query.has('search')) return Promise.resolve({ data: range(Number(query.get('fromLine')), 1, current, {
        search: { query: query.get('search')!, scope: 'whole-log', matchCount: '2', matches: ['5', '42'], matchesTruncated: false } }) });
      if (query.has('beforeLine')) { const before = Number(query.get('beforeLine')); return Promise.resolve({ data: range(Math.max(1, before - 500), Math.min(500, before - 1), current) }); }
      const from = Number(query.get('fromLine'));
      return Promise.resolve({ data: range(from, Math.min(500, 1001 - from), current) });
    }
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
});

async function session() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}

const logs = runViewPath('/nested', run.jobId, run.runId, 'logs');
const evidence = runViewPath('/nested', run.jobId, run.runId, 'evidence');
const at = (lineNumber: number) => `${logs}?log=${recorded}&logLine=${lineNumber}`;
const showing = (first: number, last: number) => `Showing lines ${first}–${last} of 1000. At most 2000 lines stay loaded.`;
const viewport = () => screen.getByRole('region', { name: 'Build log lines' });
async function traverse(direction: 'back' | 'forward', url: string) {
  await act(() => { if (direction === 'back') history.back(); else history.forward(); });
  await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(url));
}
async function searchFor(text: string) {
  fireEvent.input(screen.getByRole('textbox', { name: 'Search the whole log' }), { target: { value: text } });
  fireEvent.click(screen.getByRole('button', { name: 'Search the whole log' }));
  return screen.findByRole('button', { name: 'Go to line 42' });
}

it('keeps an opened earlier range and a searched line, bound to the log digest, through another tab, Back, Forward and reload', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(301)));
    expect(await screen.findByText(showing(301, 1000))).toBeTruthy();
    fireEvent.click(await searchFor('secret-search-text'));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(42)));
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();
    // The search text never enters the address; only the digest and the line do.
    expect(location.href).not.toContain('secret-search-text');
    expect(history.length).toBe(entries + 2);
    fireEvent.click(screen.getByRole('link', { name: 'Evidence' }));
    await waitFor(() => expect(location.pathname).toBe(evidence));

    // Back reopens the searched line from the same recording, scrolled to it, instead of the newest lines.
    const reads = logReads().length;
    await traverse('back', at(42));
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();
    expect(logReads().slice(reads)).toEqual(['?fromLine=32&limit=500']);
    await waitFor(() => expect(viewport().scrollTop).toBe(10 * 20));
    await traverse('back', at(301));
    expect(await screen.findByText(showing(291, 790))).toBeTruthy();
    await traverse('back', logs);
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    await traverse('forward', at(301));
    expect(await screen.findByText(showing(291, 790))).toBeTruthy();
    await traverse('forward', at(42));
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();

    view.unmount();
    transport.get.mockClear();
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();
    expect(logReads()).toEqual(['?fromLine=32&limit=500']);
    // Going to the newest lines is deliberate navigation: it pushes the address without a position.
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
    await traverse('back', at(42));
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['changed', 'missing', 'oversized'] as const)('Go to newest pushes once and preserves Back when the tail is %s', async outcome => {
  const auth = await session();
  history.pushState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    const serve = transport.get.getMockImplementation()!;
    transport.get.mockImplementation((kind, path, options) => {
      if (kind !== 'logRange' || !path.includes('tail=true')) return serve(kind, path, options);
      const data = outcome === 'changed' ? range(801, 200, other) : { ...logFixture, state: outcome, maximumBytes: '8388608' };
      return Promise.resolve({ data: { ...data, jobId: run.jobId, runId: run.runId } });
    });
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    await waitFor(() => expect(location.pathname + location.search).toBe(logs));
    expect(history.length).toBe(entries + 1);
    expect(logReads().filter(read => read.includes('tail=true'))).toHaveLength(1);
    await traverse('back', at(42));
    expect(await screen.findByText(showing(32, 531))).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('a pending newest read cannot publish over a different restored position', async () => {
  const auth = await session();
  history.replaceState(null, '', at(5));
  history.pushState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    let finish!: () => void;
    const serve = transport.get.getMockImplementation()!;
    transport.get.mockImplementation((kind, path, options) => kind === 'logRange' && path.includes('tail=true')
      ? new Promise(resolve => { finish = () => resolve({ data: range(801, 200) }); })
      : serve(kind, path, options));
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    await waitFor(() => expect(finish).toBeDefined());
    await traverse('back', at(5));
    await screen.findByText(showing(1, 500));
    await act(async () => { finish(); await new Promise(resolve => setTimeout(resolve, 0)); });
    expect(location.pathname + location.search).toBe(at(5));
    expect(screen.getByText(showing(1, 500))).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['before', 'after'] as const)('keeps the duplicate entry when the newest read settles %s navigatesuccess without popstate', async timing => {
  const auth = await session();
  const navigation = Object.assign(new EventTarget(), { currentEntry: { key: 'departing' } });
  vi.stubGlobal('navigation', navigation);
  history.replaceState(null, '', at(42));
  history.pushState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    let signal: AbortSignal | undefined;
    let finish!: () => void;
    const serve = transport.get.getMockImplementation()!;
    transport.get.mockImplementation((kind, path, options) => {
      if (kind !== 'logRange' || !path.includes('tail=true')) return serve(kind, path, options);
      signal = options.signal;
      return new Promise(resolve => { finish = () => resolve({ data: range(801, 200) }); });
    });
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    await waitFor(() => expect(signal).toBeDefined());
    const push = vi.spyOn(history, 'pushState');
    const begin = () => navigation.dispatchEvent(Object.assign(new Event('navigate'), {
      navigationType: 'traverse', destination: { url: location.href },
    }));
    begin();
    navigation.dispatchEvent(new Event('navigateerror'));
    expect(signal?.aborted).toBe(false);
    begin();
    navigation.currentEntry = { key: 'restored' };
    const settleTail = () => act(async () => {
      finish();
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    if (timing === 'before') await settleTail();
    navigation.dispatchEvent(new Event('navigatesuccess'));
    if (timing === 'after') {
      expect(signal?.aborted).toBe(true);
      await settleTail();
    }
    expect(push).not.toHaveBeenCalled();
    expect(location.pathname + location.search).toBe(at(42));
    expect(screen.getByText(showing(32, 531))).toBeTruthy();
    expect(logReads()).toEqual(['?fromLine=32&limit=500', '?tail=true&limit=200']);
  } finally { auth.dispose(); cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); }
}, 15000);

it('reports a saved position whose log bytes changed and never shows the other recording in its place', async () => {
  const auth = await session();
  current = other;
  history.replaceState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    const alert = await screen.findByText(/belongs to other log bytes/u);
    expect(alert.textContent).toContain(recorded); expect(alert.textContent).toContain(other);
    expect(document.querySelectorAll('.log-row')).toHaveLength(0);
    // Only the exact saved range was read; no tail of the other recording was substituted.
    expect(logReads()).toEqual(['?fromLine=32&limit=500']);
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Open the newest lines of the current build log' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    expect(history.length).toBe(entries);
    expect(screen.queryByText(/belongs to other log bytes/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('reports a saved line the recording does not have, and an unavailable log, explicitly', async () => {
  const auth = await session();
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run') return Promise.resolve({ data: run });
    if (kind === 'logRange' && path.includes('fromLine=1990')) return Promise.resolve({ data: range(990, 11) });
    return Promise.resolve({ data: { ...range(1, 0), state: 'missing' } });
  });
  history.replaceState(null, '', at(2000));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('Line 2000 saved in this address is not in this build log. No other lines were substituted.')).toBeTruthy();
    expect(document.querySelectorAll('.log-row')).toHaveLength(0);
    view.unmount();
    history.replaceState(null, '', at(42));
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The build-log position saved in this address cannot be shown because the build log is unavailable.')).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  [`?log=${recorded}`, 'invalid'], [`?log=bad&logLine=4`, 'invalid'], [`?log=${recorded}&logLine=0`, 'invalid'],
  [`?log=${recorded}&logLine=4&logLine=5`, 'invalid'], [`?log=${recorded}&logLine=4&x=${'y'.repeat(4100)}`, 'too long'],
])('explains the unusable saved position %s and shows the newest lines', async (search, kind) => {
  const auth = await session();
  history.replaceState(null, '', `${logs}${search}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(kind === 'invalid' ? 'The build-log position saved in this address is invalid. The newest lines are shown instead.'
      : 'This address is longer than 4,096 characters, so the build-log position saved in it is not read. The newest lines are shown instead.')).toBeTruthy();
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    expect(logReads()).toEqual(['?tail=true&limit=200']);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('refuses a log position with no room in the address before opening it, keeping the visible range', async () => {
  const auth = await session();
  const crowded = `?x=${'y'.repeat(4040)}`;
  history.replaceState(null, '', `${logs}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    expect(screen.queryByRole('alert')).toBeNull();
    const entries = history.length;
    const goTo = await searchFor('needle');
    const reads = logReads().length;
    fireEvent.click(goTo);
    expect(await screen.findByText(/too long to also save this build-log position, so those lines were not opened/u)).toBeTruthy();
    // Nothing was read or installed: the newest lines, their scroll and the address stay as they were.
    expect(screen.getByText(showing(801, 1000))).toBeTruthy();
    expect(logReads()).toHaveLength(reads);
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    expect(screen.getByText(showing(801, 1000))).toBeTruthy();
    expect(logReads()).toHaveLength(reads);
    expect(location.search).toBe(crowded);
    expect(history.length).toBe(entries);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('clears a saved position when following a missing log, so a different recording is never shown under it', async () => {
  const auth = await session();
  let published = false;
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run') return Promise.resolve({ data: run });
    if (kind === 'logRange') {
      if (!published) return Promise.resolve({ data: { ...range(1, 0), attempt: { ...logFixture.attempt, state: 'running', endedAt: null }, state: 'missing' } });
      return Promise.resolve({ data: { ...range(801, 200, other), attempt: { ...logFixture.attempt, state: 'running', endedAt: null } } });
    }
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
  history.replaceState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The build-log position saved in this address cannot be shown because the build log is unavailable.')).toBeTruthy();
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Follow new lines' }));
    // Following waits for the newest recording, so the address no longer names the old one; the entry is replaced.
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
    expect(history.length).toBe(entries);
    published = true;
    expect(await screen.findByText(showing(801, 1000), {}, { timeout: 8000 })).toBeTruthy();
    expect(screen.queryByText(/belongs to other log bytes/u)).toBeNull();
    expect(`${location.pathname}${location.search}`).toBe(logs);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('accepts the last server-addressable saved line and explains one beyond it without a read or Retry', async () => {
  const auth = await session();
  history.replaceState(null, '', at(999999999));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(logReads()).toEqual(['?fromLine=999999989&limit=500']));
    view.unmount(); transport.get.mockClear();
    history.replaceState(null, '', at(1000000000));
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The build-log position saved in this address is invalid. The newest lines are shown instead.')).toBeTruthy();
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    expect(logReads()).toEqual(['?tail=true&limit=200']);
    expect(screen.queryByRole('button', { name: 'Try reading the log again' })).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('settles the initial log read after Back between identical entries', async () => {
  const auth = await session();
  const serve = transport.get.getMockImplementation()!;
  let held: AbortSignal | undefined;
  transport.get.mockImplementation((kind, path, options) => {
    if (kind === 'logRange' && !held) {
      held = options.signal;
      return new Promise(() => {});
    }
    return serve(kind, path, options);
  });
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(held).toBeDefined());
    history.pushState(null, '', logs);
    await traverse('back', logs);
    await screen.findByText(showing(801, 1000));
    expect(held?.aborted).toBe(true);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('keeps the loaded log and focused search input on Back and Forward through duplicate entries', async () => {
  const auth = await session();
  const navigation = new EventTarget();
  vi.stubGlobal('navigation', navigation);
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    const field = screen.getByRole('textbox', { name: 'Search the whole log' });
    fireEvent.input(field, { target: { value: 'needle' } });
    field.focus();
    let top = -500;
    vi.spyOn(field, 'getBoundingClientRect').mockImplementation(() => new DOMRect(0, top, 100, 30));
    const reveal = vi.fn(() => { top = 10; });
    Object.defineProperty(field, 'scrollIntoView', { configurable: true, value: reveal });
    history.pushState(null, '', logs);
    for (const direction of ['back', 'forward'] as const) {
      navigation.dispatchEvent(Object.assign(new Event('navigate'), { navigationType: 'traverse', destination: { url: location.href } }));
      const popped = new Promise(resolve => window.addEventListener('popstate', resolve, { once: true }));
      await act(async () => { history[direction](); await popped; });
      navigation.dispatchEvent(new Event('navigatesuccess'));
      await waitFor(() => expect(top).toBe(10));
      expect(reveal).toHaveBeenCalledTimes(1); // Forward already has the focused field in view.
      expect(reveal).toHaveBeenCalledWith({ block: 'nearest' });
      expect(screen.getByText(showing(801, 1000))).toBeTruthy();
      expect(document.activeElement).toBe(field);
      expect(logReads()).toEqual(['?tail=true&limit=200']);
    }
  } finally { auth.dispose(); cleanup(); vi.unstubAllGlobals(); }
});

it('reveals a committed duplicate without popstate and leaves focus alone after hash-only or interrupted traversal', async () => {
  const auth = await session();
  const navigation = new EventTarget();
  vi.stubGlobal('navigation', navigation);
  history.replaceState(null, '', logs);
  const begin = (url: string) => navigation.dispatchEvent(Object.assign(new Event('navigate'),
    { navigationType: 'traverse', destination: { url } }));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    const field = screen.getByRole('textbox', { name: 'Search the whole log' });
    field.focus();
    const reveal = vi.fn();
    Object.defineProperty(field, 'scrollIntoView', { configurable: true, value: reveal });

    begin(location.href);
    navigation.dispatchEvent(new Event('navigateerror'));
    navigation.dispatchEvent(new Event('navigatesuccess'));
    expect(reveal).not.toHaveBeenCalled();

    begin(location.href + '#main');
    history.replaceState(null, '', logs + '#main');
    window.dispatchEvent(new PopStateEvent('popstate'));
    navigation.dispatchEvent(new Event('navigatesuccess'));
    expect(reveal).not.toHaveBeenCalled();

    begin(location.href);
    navigation.dispatchEvent(new Event('navigatesuccess'));
    expect(reveal).toHaveBeenCalledWith({ block: 'nearest' });
    expect(document.activeElement).toBe(field);
    expect(logReads()).toEqual(['?tail=true&limit=200']);
  } finally { auth.dispose(); cleanup(); vi.unstubAllGlobals(); }
});

it('ignores a range response once the browser address changes before the traversal listener runs', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    const serve = transport.get.getMockImplementation()!;
    let finish: (() => void) | undefined;
    transport.get.mockImplementation((kind, path, options) => path.includes('beforeLine')
      ? new Promise(resolve => { finish = () => resolve({ data: range(301, 500) }); })
      : serve(kind, path, options));
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await waitFor(() => expect(finish).toBeDefined());
    // Change only the browser address to isolate the interval before popstate is delivered.
    history.replaceState(null, '', at(42));
    await act(() => { finish!(); });
    expect(screen.queryByText(showing(301, 1000))).toBeNull();
    expect(location.pathname + location.search).toBe(at(42));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('respects a page press while a restored log range is pending', async () => {
  const auth = await session();
  history.replaceState(null, '', at(5));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(1, 500));
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    await screen.findByText(showing(801, 1000));
    screen.getByRole('button', { name: 'Load earlier lines' }).focus();
    const serve = transport.get.getMockImplementation()!;
    let finish: (() => void) | undefined;
    let departingRowsAtRestore: number | undefined;
    transport.get.mockImplementation((kind, path, options) => kind === 'logRange'
      ? new Promise(resolve => {
        departingRowsAtRestore = document.querySelectorAll('.log-row').length;
        finish = () => resolve({ data: range(1, 500) });
      })
      : serve(kind, path, options));
    await traverse('back', at(5));
    await waitFor(() => expect(finish).toBeDefined());
    expect(departingRowsAtRestore).toBe(0);
    expect(document.querySelectorAll('.log-row')).toHaveLength(0);
    fireEvent.mouseDown(document.body);
    await act(() => { finish!(); });
    await screen.findByText(showing(1, 500));
    expect(document.activeElement).toBe(document.body);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('moves focus from a control that Back or Forward disabled to the restored log lines', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    await searchFor('needle');
    fireEvent.click(screen.getByRole('button', { name: 'Go to line 5' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(5)));
    expect(await screen.findByText(showing(1, 500))).toBeTruthy();
    await traverse('back', logs);
    await screen.findByText(showing(801, 1000));
    const earlier = screen.getByRole('button', { name: 'Load earlier lines' });
    earlier.focus();
    // Forward restores lines 1–500, where Load earlier lines is disabled; focus moves to the restored lines.
    await traverse('forward', at(5));
    await screen.findByText(showing(1, 500));
    await waitFor(() => expect(document.activeElement).toBe(viewport()));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('clears the previous window when Back restores another position, so a failed read shows its error and Retry', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await screen.findByText(showing(301, 1000));
    fireEvent.click(await searchFor('needle'));
    await screen.findByText(showing(32, 531));
    const serve = transport.get.getMockImplementation()!;
    transport.get.mockImplementation((kind, path, options) => kind === 'logRange'
      ? Promise.reject(new Error('unavailable range')) : serve(kind, path, options));
    await traverse('back', at(301));
    expect(await screen.findByText('The build log could not be read.')).toBeTruthy();
    // No line of the entry just left stands under the restored address, and the saved position can be retried.
    expect(document.querySelectorAll('.log-row')).toHaveLength(0);
    expect(screen.queryByText(/^Showing lines /u)).toBeNull();
    transport.get.mockImplementation(serve);
    fireEvent.click(screen.getByRole('button', { name: 'Try reading the log again' }));
    expect(await screen.findByText(showing(291, 790))).toBeTruthy();
    expect(`${location.pathname}${location.search}`).toBe(at(301));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([600, 1099])('changes Follow only when the earlier range starting at %s fits in the address', async earlier => {
  const auth = await session();
  const query = '?x=' + 'y'.repeat(4012);
  const start = 1100;
  const tail = (first: number, count: number) => range(first, count, recorded, {
    totalLines: '1299', attempt: { ...logFixture.attempt, state: 'running', endedAt: null },
  });
  const serve = transport.get.getMockImplementation()!;
  transport.get.mockImplementation((kind, path, options) => {
    if (kind === 'logRange' && path.includes('tail=true')) return Promise.resolve({ data: tail(start, 200) });
    if (kind === 'logRange' && path.includes('beforeLine=')) return Promise.resolve({ data: tail(earlier, start - earlier) });
    return serve(kind, path, options);
  });
  history.replaceState(null, '', logs + query);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(/Showing lines 1100–1299 of 1299/u);
    fireEvent.click(screen.getByRole('button', { name: 'Follow new lines' }));
    expect(screen.getByRole('button', { name: 'Pause following' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    if (earlier === 600) {
      await screen.findByText(/Showing lines 600–1299 of 1299/u);
      expect(logLocation(location.search)?.line).toBe(600n);
      expect(screen.getByRole('button', { name: 'Follow new lines' })).toBeTruthy();
    } else {
      await screen.findByText(/The address is too long to also save this build-log position/u);
      expect(location.search).toBe(query);
      expect(screen.getByText(/Showing lines 1100–1299 of 1299/u)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Pause following' })).toBeTruthy();
    }
    expect(logReads().filter(read => read.includes('beforeLine='))).toEqual(['?beforeLine=1100&limit=500']);
  } finally { auth.dispose(); cleanup(); }
});

it('pauses active Follow on Back to another newest entry and clears a paused Find on Forward', async () => {
  const auth = await session();
  transport.get.mockImplementation(kind => kind === 'run' ? Promise.resolve({ data: run }) : Promise.resolve({
    data: range(801, 200, recorded, { attempt: { ...logFixture.attempt, state: 'running', endedAt: null } }),
  }));
  history.replaceState(null, '', logs);
  history.pushState(null, '', logs + '?other=kept');
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    fireEvent.click(screen.getByRole('button', { name: 'Follow new lines' }));
    expect(screen.getByRole('button', { name: 'Pause following' })).toBeTruthy();
    await traverse('back', logs);
    fireEvent.click(await screen.findByRole('button', { name: 'Follow new lines' }));
    const field = screen.getByRole<HTMLInputElement>('textbox', { name: 'Find in loaded lines' });
    fireEvent.input(field, { target: { value: 'line 810' } });
    expect(screen.getByRole('button', { name: 'Resume following' })).toBeTruthy();
    await traverse('forward', logs + '?other=kept');
    expect(await screen.findByRole('button', { name: 'Follow new lines' })).toBeTruthy();
    expect(field.value).toBe('');
  } finally { auth.dispose(); cleanup(); }
});

it('clears the in-page find when Back restores newest lines', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  history.pushState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    fireEvent.input(screen.getByRole('textbox', { name: 'Find in loaded lines' }), { target: { value: 'line 42' } });
    await traverse('back', logs);
    await screen.findByText(showing(801, 1000));
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Find in loaded lines' }).value).toBe('');
    expect(viewport().querySelector('.log-row')).toBeTruthy();
  } finally { auth.dispose(); cleanup(); }
});

it('clears the in-page find when Back restores a saved position, so the saved line is shown and scrolled to', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await screen.findByText(showing(301, 1000));
    fireEvent.click(await searchFor('needle'));
    await screen.findByText(showing(32, 531));
    // Filtering the loaded lines hides line 301's range; Back must not keep that filter.
    fireEvent.input(screen.getByRole('textbox', { name: 'Find in loaded lines' }), { target: { value: 'line 5' } });
    await traverse('back', at(301));
    expect(await screen.findByText(showing(291, 790))).toBeTruthy();
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Find in loaded lines' }).value).toBe('');
    await waitFor(() => expect(viewport().scrollTop).toBe(10 * 20));
    expect([...document.querySelectorAll('.log-number')].some(number => number.textContent === '301')).toBe(true);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('brings the surviving focused heading back into view after a same-route Back restores a scrolled entry', async () => {
  const auth = await session();
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    const title = screen.getByRole('heading', { level: 1, name: 'Attempt build log' });
    await waitFor(() => expect(document.activeElement).toBe(title));
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(301)));
    fireEvent.click(await searchFor('needle'));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(42)));
    // The browser restores the earlier entry scrolled past the heading that keeps focus.
    let top = -500;
    const rect = vi.spyOn(title, 'getBoundingClientRect').mockImplementation(() => ({ top, bottom: top + 40, height: 40, left: 0, right: 100, width: 100, x: 0, y: top, toJSON: () => ({}) }));
    const reveal = vi.fn(); Object.defineProperty(title, 'scrollIntoView', { configurable: true, value: reveal });
    await traverse('back', at(301));
    await screen.findByText(showing(291, 790));
    await waitFor(() => expect(reveal).toHaveBeenCalledWith({ block: 'nearest' }));
    expect(document.activeElement).toBe(title);
    // A heading already in view is not scrolled.
    reveal.mockClear(); top = 10;
    await traverse('forward', at(42));
    await screen.findByText(showing(32, 531));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 200)); });
    expect(reveal).not.toHaveBeenCalled();
    rect.mockRestore();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

/** Serve a log whose newest window starts at `first`, and `earlier` for the Load earlier read. */
function serveWindow(first: number, total: number, earlier: () => AvailableLog) {
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run') return Promise.resolve({ data: run });
    if (kind === 'logRange') {
      const query = new URL(path, 'https://log.invalid').searchParams;
      if (query.get('tail') === 'true') return Promise.resolve({ data: range(first, total - first + 1, recorded, { totalLines: String(total) }) });
      if (query.has('beforeLine')) return Promise.resolve({ data: { ...earlier(), totalLines: String(total) } });
    }
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
}

it('opens earlier one-digit lines from a two-digit window when the address has room for exactly them', async () => {
  const auth = await session();
  serveWindow(10, 209, () => range(1, 9));
  // 4,017 characters now; a one-digit position adds 79, exactly the 4,096 limit, and a two-digit one would not fit.
  const crowded = `?x=${'y'.repeat(4014)}`;
  history.replaceState(null, '', `${logs}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing lines 10–209 of 209. At most 2000 lines stay loaded.');
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    expect(await screen.findByText('Showing lines 1–209 of 209. At most 2000 lines stay loaded.')).toBeTruthy();
    expect(location.search).toBe(`${crowded}&log=${recorded}&logLine=1`);
    expect(location.search).toHaveLength(4096);
    expect(screen.queryByText(/too long to also save this build-log position/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  ['a byte-limited page starting at a three-digit line is refused before it replaces the window', 400, false],
  ['a full page starting at a one-digit line is applied', 5, true],
])('lets the returned first line decide when only some earlier lines fit: %s', async (_, earliest, applied) => {
  const auth = await session();
  serveWindow(505, 704, () => range(earliest, 505 - earliest));
  // Room for a two-digit position exactly: line 5 fits, line 504 does not.
  const crowded = `?x=${'y'.repeat(4013)}`;
  history.replaceState(null, '', `${logs}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing lines 505–704 of 704. At most 2000 lines stay loaded.');
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    if (applied) {
      expect(await screen.findByText('Showing lines 5–704 of 704. At most 2000 lines stay loaded.')).toBeTruthy();
      expect(location.search).toBe(`${crowded}&log=${recorded}&logLine=5`);
    } else {
      expect(await screen.findByText(/too long to also save this build-log position, so those lines were not opened/u)).toBeTruthy();
      expect(screen.getByText('Showing lines 505–704 of 704. At most 2000 lines stay loaded.')).toBeTruthy();
      expect(location.search).toBe(crowded);
      expect(history.length).toBe(entries);
    }
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([4096, 4097])('follows a missing log only when the remaining %i query characters fit', async size => {
  const auth = await session();
  const foreign = '?keep=%7e&x='.padEnd(size, '~');
  const original = foreign + '&log=' + recorded + '&logLine=4';
  transport.get.mockImplementation(kind => kind === 'run' ? Promise.resolve({ data: run })
    : Promise.resolve({ data: { ...range(1, 0), attempt: { ...logFixture.attempt, state: 'running', endedAt: null }, state: 'missing' } }));
  history.replaceState(null, '', logs + original);
  try {
    render(<App basePath="/nested" session={auth} />);
    const follow = await screen.findByRole('button', { name: 'Follow new lines' });
    fireEvent.click(follow);
    if (size === 4097) {
      expect(await screen.findByText(/too long to also save this build-log position/u)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Follow new lines' })).toBe(follow);
    }
    expect(location.search).toBe(size === 4096 ? foreign : original);
  } finally { auth.dispose(); cleanup(); }
});

it('refuses Go to the newest lines before a read if clearing the saved position exceeds the limit', async () => {
  const auth = await session();
  const search = '?x='.padEnd(4097, '~') + '&log=' + recorded + '&logLine=4';
  history.replaceState(null, '', logs + search);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
    expect(await screen.findByText(/too long to also save this build-log position/u)).toBeTruthy();
    expect(logReads()).toEqual(['?tail=true&limit=200']);
    expect(location.search).toBe(search);
  } finally { auth.dispose(); cleanup(); }
});

it('removes malformed log keys, and only them, when following a missing log', async () => {
  const auth = await session();
  transport.get.mockImplementation((kind, path) => kind === 'run' ? Promise.resolve({ data: run })
    : kind === 'logRange' ? Promise.resolve({ data: { ...range(1, 0), attempt: { ...logFixture.attempt, state: 'running', endedAt: null }, state: 'missing' } })
    : Promise.reject(new Error(`Unexpected read ${kind} ${path}`)));
  history.replaceState(null, '', `${logs}?keep=1&log=bad&other=2`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('The build-log position saved in this address is invalid. The newest lines are shown instead.')).toBeTruthy();
    const entries = history.length;
    fireEvent.click(await screen.findByRole('button', { name: 'Follow new lines' }));
    await waitFor(() => expect(location.search).toBe('?keep=1&other=2'));
    expect(history.length).toBe(entries);
    expect(screen.queryByText(/position saved in this address is invalid/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('reveals the focused heading after a same-route Back that follows a view switch, without the Navigation API', async () => {
  const auth = await session();
  expect('navigation' in window).toBe(false);
  history.replaceState(null, '', runViewPath('/nested', run.jobId, run.runId, 'overview'));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByRole('heading', { level: 1, name: 'Workflow attempt' });
    fireEvent.click(screen.getByRole('link', { name: 'Build log' }));
    await screen.findByText(showing(801, 1000));
    const title = screen.getByRole('heading', { level: 1, name: 'Attempt build log' });
    await waitFor(() => expect(document.activeElement).toBe(title));
    fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(301)));
    fireEvent.click(await searchFor('needle'));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at(42)));
    const rect = vi.spyOn(title, 'getBoundingClientRect').mockImplementation(() => ({ top: -500, bottom: -460, height: 40, left: 0, right: 100, width: 100, x: 0, y: -500, toJSON: () => ({}) }));
    const reveal = vi.fn(); Object.defineProperty(title, 'scrollIntoView', { configurable: true, value: reveal });
    await traverse('back', at(301));
    await waitFor(() => expect(reveal).toHaveBeenCalledWith({ block: 'nearest' }));
    rect.mockRestore();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('refuses a search-result line beyond the server range with that reason, before reading it', async () => {
  const auth = await session();
  const serve = transport.get.getMockImplementation()!;
  transport.get.mockImplementation((kind, path, options) => {
    if (kind === 'logRange' && new URL(path, 'https://log.invalid').searchParams.has('search')) return Promise.resolve({ data: range(801, 1, recorded, {
      search: { query: 'far', scope: 'whole-log', matchCount: '1', matches: ['1000000000'], matchesTruncated: false } }) });
    return serve(kind, path, options);
  });
  history.replaceState(null, '', logs);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(801, 1000));
    fireEvent.input(screen.getByRole('textbox', { name: 'Search the whole log' }), { target: { value: 'far' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search the whole log' }));
    const reads = logReads().length;
    fireEvent.click(await screen.findByRole('button', { name: 'Go to line 1000000000' }));
    expect(await screen.findByText('Line 1000000000 is beyond the line range the server can read, so it was not opened.')).toBeTruthy();
    expect(screen.queryByText(/too long to also save/u)).toBeNull();
    expect(logReads()).toHaveLength(reads);
    expect(location.search).toBe('');
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  ['Load earlier lines', 'beforeLine'],
  ['Load later lines', 'fromLine=532'],
])('drops the saved position when %s shows a replaced recording, so reload shows these lines', async (control, read) => {
  const auth = await session();
  const serve = transport.get.getMockImplementation()!;
  transport.get.mockImplementation((kind, path, options) => {
    // The recording changes after the saved position was restored: the next page belongs to other bytes.
    if (kind === 'logRange' && path.includes(read)) return Promise.resolve({ data: range(801, 200, other) });
    return serve(kind, path, options);
  });
  history.replaceState(null, '', at(42));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: control }));
    expect(await screen.findByText('The recorded log changed. Loaded lines were replaced with the new recording.')).toBeTruthy();
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
    expect(history.length).toBe(entries);
    // The address and the displayed recording agree: the lines shown name the other digest, and the address no position.
    expect(document.body.textContent).toContain(`Source SHA-256 ${other}`);
    // Reloading the address shows the current recording's lines, not a digest mismatch.
    view.unmount(); current = other;
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(showing(801, 1000))).toBeTruthy();
    expect(screen.queryByText(/belongs to other log bytes/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

/**
 * The address and the displayed lines agree: a saved position names the recording whose lines are shown, or no lines
 * are shown and its mismatch is reported; with no saved position the address makes no claim.
 */
function expectAddressMatchesDisplay() {
  const position = logLocation(location.search);
  if (position === null) return;
  const rows = document.querySelectorAll('.log-row').length;
  if (rows === 0) { expect(screen.getByText(/belongs to other log bytes/u)).toBeTruthy(); return; }
  expect(document.body.textContent).toContain(`Source SHA-256 ${position.sourceSha256}`);
}

it('drops the saved position when a whole-log search finds the recording replaced', async () => {
  const auth = await session();
  history.replaceState(null, '', at(42));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    const entries = history.length;
    // The recording changes after the restore; the search sees other bytes and reads their newest lines.
    current = other;
    fireEvent.input(screen.getByRole('textbox', { name: 'Search the whole log' }), { target: { value: 'needle' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search the whole log' }));
    expect(await screen.findByText('The recorded log changed. Loaded lines were replaced with the new recording.')).toBeTruthy();
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
    expect(history.length).toBe(entries);
    expect(document.body.textContent).toContain(`Source SHA-256 ${other}`);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([
  ['Load earlier lines', () => { fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' })); }],
  ['Load later lines', () => { fireEvent.click(screen.getByRole('button', { name: 'Load later lines' })); }],
  ['the whole-log search', () => {
    fireEvent.input(screen.getByRole('textbox', { name: 'Search the whole log' }), { target: { value: 'needle' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search the whole log' }));
  }],
  ['Go to line', () => { fireEvent.click(screen.getByRole('button', { name: 'Go to line 5' })); }],
  ['Go to the newest lines', () => { fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' })); }],
  ['Follow new lines', () => { fireEvent.click(screen.getByRole('button', { name: 'Follow new lines' })); }],
  ['a reload of the saved address', (remount: () => void) => { remount(); }],
])('keeps the address and the displayed recording in agreement after %s reads a replaced recording', async (_, perform: (remount: () => void) => void) => {
  const auth = await session();
  history.replaceState(null, '', at(42));
  try {
    let view = render(<App basePath="/nested" session={auth} />);
    await screen.findByText(showing(32, 531));
    // Search results for Go to line belong to the saved recording, found before it changes.
    await searchFor('needle');
    current = other;
    perform(() => { view.unmount(); view = render(<App basePath="/nested" session={auth} />); });
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)); });
    await waitFor(() => expectAddressMatchesDisplay());
    expect(screen.queryByRole('button', { name: 'Try reading the log again' })).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

describe.each([
  ['during popstate', (finish: () => void) => { window.addEventListener('popstate', finish, { capture: true, once: true }); }],
  ['in the next task', (finish: () => void) => { window.addEventListener('popstate', () => { setTimeout(finish, 0); }, { capture: true, once: true }); }],
])('a Load earlier response arriving %s after Back', (_, arrive) => {
  it.each([
    ['another recording', true],
    ['the same recording', false],
  ])('is never applied when it shows %s, and the restored address survives', async (__, replaced) => {
    const auth = await session();
    const serve = transport.get.getMockImplementation()!;
    let finishEarlier!: () => void;
    transport.get.mockImplementation((kind, path, options) => {
      if (kind === 'logRange' && path.includes('beforeLine')) {
        const late = range(301, 500, replaced ? other : recorded);
        return new Promise(resolve => { finishEarlier = () => resolve({ data: late }); });
      }
      return serve(kind, path, options);
    });
    history.replaceState(null, '', at(42));
    try {
      render(<App basePath="/nested" session={auth} />);
      await screen.findByText(showing(32, 531));
      fireEvent.click(screen.getByRole('button', { name: 'Go to the newest lines' }));
      await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(logs));
      await screen.findByText(showing(801, 1000));
      fireEvent.click(screen.getByRole('button', { name: 'Load earlier lines' }));
      await waitFor(() => expect(logReads().some(read => read.includes('beforeLine=801'))).toBe(true));
      const entries = history.length;
      // The restored entry's own read sees the replaced recording when the late response does.
      if (replaced) current = other;
      arrive(() => { finishEarlier(); });
      await traverse('back', at(42));
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)); });
      if (replaced) {
        expect(await screen.findByText(/belongs to other log bytes/u)).toBeTruthy();
        expect(document.querySelectorAll('.log-row')).toHaveLength(0);
      } else {
        expect(await screen.findByText(showing(32, 531))).toBeTruthy();
      }
      // The late page was neither applied nor published: the restored address and its history are intact.
      expect(`${location.pathname}${location.search}`).toBe(at(42));
      expect(history.length).toBe(entries);
      expect(screen.queryByText(showing(301, 1000))).toBeNull();
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)); });
      expect(`${location.pathname}${location.search}`).toBe(at(42));
    } finally { auth.dispose(); cleanup(); }
  }, 15000);
});

it('parses only the closed log keys and refuses a position with no room in the address', () => {
  expect(logLocation('')).toBeNull();
  expect(logLocation(`?x=${'y'.repeat(4096)}`)).toBeNull();
  // The server addresses lines with at most nine digits.
  expect(logLocation(`?log=${recorded}&logLine=999999999`)).toEqual({ sourceSha256: recorded, line: 999999999n });
  expect(() => logLocation(`?log=${recorded}&logLine=1000000000`)).toThrow();
  expect(() => logLocation(`?log=${recorded}&logLine=1000000020`)).toThrow();
  expect(() => logLocation(`?log=${recorded}&logLine=7&x=${'y'.repeat(4096)}`)).toThrow(AddressTooLong);
  expect(logRouteSearch('?other=1', { sourceSha256: recorded, line: 7n })).toBe(`?other=1&log=${recorded}&logLine=7`);
  expect(logRouteSearch(`?log=${recorded}&logLine=7&other=1`, null)).toBe('?other=1');
  expect(() => logRouteSearch(`?x=${'y'.repeat(4040)}`, { sourceSha256: recorded, line: 7n })).toThrow(AddressTooLong);
});
