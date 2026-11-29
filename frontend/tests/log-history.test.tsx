import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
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
