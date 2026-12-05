import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/client';
import type { Bootstrap, Run } from '../src/api/generated';
import { App } from '../src/app/App';
import { runViewPath, type RunView } from '../src/app/paths';
import { activityCategoryLocation, activityCategorySearch } from '../src/jobs/activityNavigation';
import { createBrowserSession } from '../src/session/session';
import { AddressTooLong } from '../src/shared/addressLength';

// Authored wire DTOs and a mocked transport only; jsdom history drives Back, Forward and a remount that stands in for reload.
const transport = vi.hoisted(() => ({
  get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>(), stream: vi.fn(),
}));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/api/eventStream', () => ({ createEventStream: () => transport.stream }));
vi.mock('../src/jobs/ProgressPin', () => ({ ProgressPin: () => null }));
vi.mock('../src/jobs/AttemptControls', () => ({ AttemptControls: () => null }));
vi.mock('../src/jobs/LogViewer', () => ({ LogViewer: ({ runId }: { runId: string }) => <p>Log panel {runId}</p> }));
vi.mock('../src/jobs/ExplorationEvidence', () => ({ ExplorationEvidence: ({ runId }: { runId: string }) => <p>Exploration panel {runId}</p> }));
vi.mock('../src/jobs/ArtifactCatalog', () => ({ ArtifactCatalog: ({ runId }: { runId: string }) => <p>Artifact panel {runId}</p> }));
vi.mock('../src/jobs/RecordedValidationEvidence', () => ({ RecordedValidationEvidence: ({ runId }: { runId: string }) => <p>Validation panel {runId}</p> }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const run = fixture<Run>('run-completed-unaccepted');
const bootstrap = fixture<Bootstrap>('bootstrap');
const runRead = `/jobs/${run.jobId}/runs/${run.runId}`;
beforeEach(() => {
  transport.get.mockReset(); transport.stream.mockReset();
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'run' && path === runRead) return Promise.resolve({ data: run });
    if (kind === 'run') return Promise.reject(new ApiClientError('http_error', { status: 404, serverCode: 'RUN_NOT_FOUND' }));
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

const at = (view: RunView, runId = run.runId) => runViewPath('/nested', run.jobId, runId, view);
const headings: Record<RunView, string> = { overview: 'Workflow attempt', activity: 'Attempt activity', evidence: 'Attempt evidence', logs: 'Attempt build log' };
const links: Record<RunView, string> = { overview: 'Overview', activity: 'Activity', evidence: 'Evidence', logs: 'Build log' };
const category = () => screen.getByRole<HTMLSelectElement>('combobox', { name: 'Observation category' });

async function shows(view: RunView) {
  await screen.findByRole('heading', { level: 1, name: headings[view] });
  await waitFor(() => expect(screen.getByRole('link', { name: links[view] }).getAttribute('aria-current')).toBe('page'));
  expect(location.pathname).toBe(at(view));
}
async function traverse(direction: 'back' | 'forward', url: string) {
  await act(() => { if (direction === 'back') history.back(); else history.forward(); });
  await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(url));
}

it('keeps every attempt tab in the address through Back, Forward and reload', async () => {
  const auth = await session();
  history.replaceState(null, '', at('overview'));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await shows('overview');
    const entries = history.length;
    for (const next of ['activity', 'evidence', 'logs'] as const) {
      fireEvent.click(screen.getByRole('link', { name: links[next] }));
      await shows(next);
    }
    expect(screen.getByText(`Log panel ${run.runId}`)).toBeTruthy();
    expect(history.length).toBe(entries + 3);
    for (const previous of ['evidence', 'activity', 'overview'] as const) {
      await traverse('back', at(previous));
      await shows(previous);
    }
    for (const next of ['activity', 'evidence', 'logs'] as const) {
      await traverse('forward', at(next));
      await shows(next);
    }
    view.unmount();
    render(<App basePath="/nested" session={auth} />);
    await shows('logs');
    expect(await screen.findByText(`Log panel ${run.runId}`)).toBeTruthy();
    // Every read was the routed attempt itself; no tab substitutes another attempt.
    expect(transport.get.mock.calls.every(([kind, path]) => kind === 'run' && path === runRead)).toBe(true);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['overview', 'activity', 'evidence', 'logs'] as const)('keeps a stale attempt id on the %s tab and explains it without substituting another attempt', async tab => {
  const auth = await session();
  history.replaceState(null, '', `${at(tab, 'run_missing')}?exploration=report&activityCategory=plans&artifacts=run`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByRole('heading', { level: 1, name: headings[tab] });
    expect((await screen.findByRole('alert')).textContent).toContain('This attempt is unavailable for this job.');
    expect(screen.queryByText(/ panel /u)).toBeNull();
    expect(screen.queryByText(run.runId)).toBeNull();
    expect(screen.getByRole('link', { name: links[tab] }).getAttribute('href')).toBe(at(tab, 'run_missing'));
    expect(`${location.pathname}${location.search}`).toBe(`${at(tab, 'run_missing')}?exploration=report&activityCategory=plans&artifacts=run`);
    expect(transport.get.mock.calls.map(([kind, path]) => [kind, path])).toEqual([['run', `/jobs/${run.jobId}/runs/run_missing`]]);
  } finally { auth.dispose(); cleanup(); }
});

it('keeps a stale revision id in the source address and explains it without reading another revision', async () => {
  const auth = await session();
  const stale = `${at('overview')}/revisions/revision_missing/sources/root`;
  transport.get.mockImplementation(() => Promise.reject(new ApiClientError('http_error', { status: 404, serverCode: 'REVISION_NOT_FOUND' })));
  history.replaceState(null, '', stale);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain('This recorded input or snapshot is unavailable.');
    expect(location.pathname).toBe(stale);
    expect(transport.get.mock.calls.length).toBeGreaterThan(0);
    expect(transport.get.mock.calls.every(([, path]) => path.includes('/revisions/revision_missing/'))).toBe(true);
  } finally { auth.dispose(); cleanup(); }
});

it('keeps the Activity tab category filter in the address in place while the task digest stays local', async () => {
  const auth = await session();
  history.replaceState(null, '', at('activity'));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await shows('activity');
    await screen.findByRole('combobox', { name: 'Observation category' });
    const entries = history.length;
    fireEvent.change(category(), { target: { value: 'plans' } });
    await waitFor(() => expect(location.search).toBe('?activityCategory=plans'));
    expect(category().value).toBe('plans');
    fireEvent.input(screen.getByRole('textbox', { name: 'Task digest contains' }), { target: { value: 'private-filter' } });
    expect(location.search).toBe('?activityCategory=plans');
    // Refining the filter replaces the entry; only leaving the tab adds one.
    expect(history.length).toBe(entries);
    fireEvent.click(screen.getByRole('link', { name: 'Evidence' }));
    await shows('evidence');
    expect(history.length).toBe(entries + 1);

    await traverse('back', `${at('activity')}?activityCategory=plans`);
    await shows('activity');
    await waitFor(() => expect(category().value).toBe('plans'));
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Task digest contains' }).value).toBe('');
    await traverse('forward', at('evidence'));
    await traverse('back', `${at('activity')}?activityCategory=plans`);

    view.unmount();
    render(<App basePath="/nested" session={auth} />);
    await shows('activity');
    await waitFor(() => expect(category().value).toBe('plans'));
    fireEvent.change(category(), { target: { value: 'tools' } });
    await waitFor(() => expect(location.search).toBe('?activityCategory=tools'));
    fireEvent.click(screen.getByRole('button', { name: 'Clear activity filters' }));
    await waitFor(() => expect(location.search).toBe(''));
    expect(category().value).toBe('all');
    expect(history.length).toBe(entries + 1);
    // Following never started, so the filter itself performed no activity read.
    expect(transport.get.mock.calls.every(([kind]) => kind === 'run')).toBe(true);
    expect(transport.stream).not.toHaveBeenCalled();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['?activityCategory=bogus', '?activityCategory=plans&activityCategory=tools', '?activityCategory='])(
  'reports the unrecognized saved category %s, shows all observations and replaces it on the next change', async search => {
    const auth = await session();
    history.replaceState(null, '', `${at('activity')}${search}`);
    try {
      render(<App basePath="/nested" session={auth} />);
      await shows('activity');
      expect(await screen.findByText('The observation category saved in this address is not recognized. All observations are shown.')).toBeTruthy();
      expect(category().value).toBe('all');
      const entries = history.length;
      fireEvent.change(category(), { target: { value: 'tools' } });
      await waitFor(() => expect(location.search).toBe('?activityCategory=tools'));
      expect(screen.queryByText(/observation category saved in this address/u)).toBeNull();
      expect(history.length).toBe(entries);
    } finally { auth.dispose(); cleanup(); }
  });

it('keeps the Overview category filter in its own address through another tab, Back and reload', async () => {
  const auth = await session();
  history.replaceState(null, '', at('overview'));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await shows('overview');
    await screen.findByRole('combobox', { name: 'Observation category' });
    const entries = history.length;
    fireEvent.change(category(), { target: { value: 'plans' } });
    await waitFor(() => expect(location.search).toBe('?activityCategory=plans'));
    fireEvent.input(screen.getByRole('textbox', { name: 'Task digest contains' }), { target: { value: 'private-filter' } });
    expect(location.search).toBe('?activityCategory=plans');
    expect(history.length).toBe(entries);
    fireEvent.click(screen.getByRole('link', { name: 'Evidence' }));
    await shows('evidence');
    await traverse('back', `${at('overview')}?activityCategory=plans`);
    await shows('overview');
    await waitFor(() => expect(category().value).toBe('plans'));
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Task digest contains' }).value).toBe('');
    view.unmount();
    render(<App basePath="/nested" session={auth} />);
    await shows('overview');
    await waitFor(() => expect(category().value).toBe('plans'));
    expect(transport.stream).not.toHaveBeenCalled();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each(['overview', 'activity'] as const)('refuses a %s category that would make the address too long and keeps the live panel', async tab => {
  const auth = await session();
  // 4,090 query characters leave no room for &activityCategory=plans.
  const crowded = `?x=${'y'.repeat(4087)}`;
  expect(crowded).toHaveLength(4090);
  history.replaceState(null, '', `${at(tab)}${crowded}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await shows(tab);
    await screen.findByRole('combobox', { name: 'Observation category' });
    expect(screen.queryByRole('alert')).toBeNull();
    const entries = history.length;
    fireEvent.change(category(), { target: { value: 'plans' } });
    expect(await screen.findByText('The address is too long to also save this observation category, so the filter was not changed. Clear other selections saved in the address, then choose the category again.')).toBeTruthy();
    expect(location.search).toBe(crowded);
    expect(history.length).toBe(entries);
    await waitFor(() => expect(category().value).toBe('all'));
    // A second refused change leaves no state change to re-render; the control still shows the applied category.
    fireEvent.change(category(), { target: { value: 'other' } });
    expect(category().value).toBe('all');
    expect(location.search).toBe(crowded);
    // The live panel stays: no saved-window error replaces it.
    expect(screen.getByRole('button', { name: 'Follow activity' })).toBeTruthy();
    expect(screen.queryByText(/saved activity window is invalid/u)).toBeNull();
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it.each([4096, 4097])('clears Activity filters only when the remaining %i query characters fit', async size => {
  const auth = await session();
  const foreign = '?keep=%7e&x='.padEnd(size, '~');
  const original = foreign + '&activityCategory=plans';
  history.replaceState(null, '', at('activity') + original);
  try {
    render(<App basePath="/nested" session={auth} />);
    const clear = await screen.findByRole('button', { name: 'Clear activity filters' });
    const digest = screen.getByRole<HTMLInputElement>('textbox', { name: 'Task digest contains' });
    fireEvent.input(digest, { target: { value: 'abc' } });
    fireEvent.click(clear);
    if (size === 4097) expect(await screen.findByText(/so the filter was not changed/u)).toBeTruthy();
    expect(location.search).toBe(size === 4096 ? foreign : original);
    expect(digest.value).toBe(size === 4096 ? '' : 'abc');
  } finally { auth.dispose(); cleanup(); }
});

it('treats an over-long Activity address without its keys as absent and explains one that carries them', async () => {
  const auth = await session();
  history.replaceState(null, '', `${at('activity')}?x=${'y'.repeat(4100)}`);
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await shows('activity');
    expect(await screen.findByRole('button', { name: 'Follow activity' })).toBeTruthy();
    const digest = screen.getByRole<HTMLInputElement>('textbox', { name: 'Task digest contains' });
    fireEvent.input(digest, { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Clear activity filters' }));
    expect(digest.value).toBe('');
    expect(screen.queryByRole('alert')).toBeNull();
    view.unmount();
    history.replaceState(null, '', `${at('activity')}?activityCategory=plans&x=${'y'.repeat(4100)}`);
    const second = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('This address is longer than 4,096 characters, so the observation category saved in it is not read. All observations are shown.')).toBeTruthy();
    expect(category().value).toBe('all');
    second.unmount();
    history.replaceState(null, '', `${at('activity')}?after=cursor_a&through=cursor_b&x=${'y'.repeat(4100)}`);
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(/so the activity window saved in it is not read/u)).toBeTruthy();
    expect(screen.queryByText(/saved activity window is invalid/u)).toBeNull();
    expect(transport.get.mock.calls.every(([kind]) => kind === 'run')).toBe(true);
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('moves focus across Back and Forward between a saved Activity window and live activity', async () => {
  const auth = await session();
  const saved = `${at('activity')}?after=cursor_a&through=cursor_b`;
  history.replaceState(null, '', saved);
  try {
    render(<App basePath="/nested" session={auth} />);
    const live = await screen.findByRole('link', { name: 'Open live activity explicitly' });
    fireEvent.click(live);
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at('activity')));
    const follow = await screen.findByRole('button', { name: 'Follow activity' });
    follow.focus();
    // Back swaps live activity for the saved window: focus lands on that panel's first available control.
    await traverse('back', saved);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('link', { name: 'Open live activity explicitly' })));
    await traverse('forward', at('activity'));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Follow activity' })));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('focuses the recovery heading when Back restores an Activity window whose live link is too long', async () => {
  const auth = await session();
  const saved = `${at('activity')}?after=cursor_a&through=cursor_b&x=${'y'.repeat(4100)}`;
  history.replaceState(null, '', saved);
  try {
    render(<App basePath="/nested" session={auth} />);
    await shows('activity');
    await screen.findByRole('heading', { level: 2, name: 'Saved activity window' });
    expect(await screen.findByText(/so the activity window saved in it is not read/u)).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'Open live activity explicitly' })).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: 'Activity' }));
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at('activity')));
    const control = await screen.findByRole('combobox', { name: 'Observation category' });
    control.focus();
    expect(document.activeElement).toBe(control);
    await traverse('back', saved);
    const heading = await screen.findByRole('heading', { level: 2, name: 'Saved activity window' });
    expect(screen.queryByRole('link', { name: 'Open live activity explicitly' })).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(heading));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('reveals the route heading a pathname Back focuses when the restored entry was scrolled below it', async () => {
  const auth = await session();
  const focus = vi.spyOn(HTMLElement.prototype, 'focus');
  let top = -600;
  const rect = vi.spyOn(HTMLHeadingElement.prototype, 'getBoundingClientRect').mockImplementation(() =>
    ({ top, bottom: top + 40, height: 40, left: 0, right: 100, width: 100, x: 0, y: top, toJSON: () => ({}) }));
  const reveal = vi.fn();
  Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: reveal });
  history.replaceState(null, '', at('overview'));
  try {
    render(<App basePath="/nested" session={auth} />);
    await shows('overview');
    fireEvent.click(screen.getByRole('link', { name: 'Evidence' }));
    await shows('evidence');
    reveal.mockClear();
    await traverse('back', at('overview'));
    await shows('overview');
    const heading = screen.getByRole('heading', { level: 1, name: 'Workflow attempt' });
    // The heading takes focus without scrolling over the restored viewport, then is revealed because it is off screen.
    await waitFor(() => expect(focus).toHaveBeenLastCalledWith({ preventScroll: true }));
    await waitFor(() => expect(reveal).toHaveBeenCalledWith({ block: 'nearest' }));
    expect(reveal.mock.contexts.at(-1)).toBe(heading);
    expect(document.activeElement).toBe(heading);
    // A heading the restored viewport already shows is left where the browser put it.
    reveal.mockClear(); top = 20;
    await traverse('forward', at('evidence'));
    await shows('evidence');
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 200)); });
    expect(reveal).not.toHaveBeenCalled();
  } finally {
    focus.mockRestore(); rect.mockRestore(); Reflect.deleteProperty(HTMLElement.prototype, 'scrollIntoView');
    auth.dispose(); cleanup();
  }
}, 15000);

it('focuses the heading after a quick Back from a route that never rendered its own heading', async () => {
  const auth = await session();
  history.replaceState(null, '', at('overview'));
  try {
    render(<App basePath="/nested" session={auth} />);
    await shows('overview');
    const heading = screen.getByRole('heading', { level: 1, name: 'Workflow attempt' });
    await waitFor(() => expect(document.activeElement).toBe(heading));
    // Attempt history loads on demand; going Back before it renders returns to a path focused earlier.
    fireEvent.click(screen.getByRole('link', { name: 'Browse attempt history' }));
    await act(() => { history.back(); });
    await waitFor(() => expect(`${location.pathname}${location.search}`).toBe(at('overview')));
    await shows('overview');
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { level: 1, name: 'Workflow attempt' })));
  } finally { auth.dispose(); cleanup(); }
}, 15000);

it('parses only the closed category vocabulary and keeps other attempt query state', () => {
  expect(activityCategoryLocation('')).toEqual({ group: 'all', invalid: false, tooLong: false });
  expect(activityCategoryLocation('?after=a&through=b&activityCategory=usage')).toEqual({ group: 'usage', invalid: false, tooLong: false });
  expect(activityCategoryLocation('?activityCategory=all')).toEqual({ group: 'all', invalid: true, tooLong: false });
  expect(activityCategoryLocation(`?x=${'y'.repeat(4096)}`)).toEqual({ group: 'all', invalid: false, tooLong: false });
  expect(activityCategoryLocation(`?activityCategory=plans&x=${'y'.repeat(4096)}`)).toEqual({ group: 'all', invalid: false, tooLong: true });
  expect(activityCategorySearch('?after=a&through=b', 'stages')).toBe('?after=a&through=b&activityCategory=stages');
  expect(activityCategorySearch('?after=a&activityCategory=stages&through=b', 'all')).toBe('?after=a&through=b');
  expect(() => activityCategorySearch(`?x=${'y'.repeat(4087)}`, 'plans')).toThrow(AddressTooLong);
  expect(activityCategorySearch(`?activityCategory=plans&x=${'y'.repeat(4087)}`, 'all')).toBe(`?x=${'y'.repeat(4087)}`);
});
