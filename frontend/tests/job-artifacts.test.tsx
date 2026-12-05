import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Artifacts, Bootstrap, ResponseOf } from '../src/api/generated';
import { App } from '../src/app/App';
import { jobArtifactAddress, jobArtifactsPath } from '../src/jobs/artifactAddress';
import { createBrowserSession } from '../src/session/session';

// Authored wire documents through the real API client and its contract checks over an in-memory fetch; jsdom history
// drives Back and Forward, and a remount of the same address stands in for reload. No server or browser is started.
const fixture = <T,>(name: string) => JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as T;
const bootstrap = fixture<{ data: Bootstrap }>('bootstrap').data;
// The application is mounted under /nested, so served content links carry that base path too.
const wire = (name: string) => {
  const value = fixture<ResponseOf<'artifacts'>>(name);
  for (const item of value.data.items) item.contentHref = `/nested${item.contentHref}`;
  return value;
};
const jobId = '1234567890abcdef1234567890abcdef', runId = 'run_example_1', revisionId = 'revision_example_1';

// The job-wide page lists both attempts' files and continues; its second page ends the catalog.
const jobPage = wire('artifacts-job-partial');
jobPage.data.page.limit = 50; jobPage.data.unavailableFiles = 0;
const jobSecond = wire('artifacts-job-partial');
jobSecond.data.page.limit = 50; jobSecond.data.unavailableFiles = 0; jobSecond.data.page.nextCursor = null;
jobSecond.data.items = jobSecond.data.items.slice(1);
const runPage = wire('artifacts-run');
const revisionPage = wire('artifacts-revision');
const [exploration, progress] = jobPage.data.items as [Artifacts['items'][number], Artifacts['items'][number]];
const manifest = runPage.data.items[1]!;

type Reply = { status: number; body: unknown };
const ok = (body: unknown): Reply => ({ status: 200, body });
const problem = (status: number, code: string): Reply => ({ status, body: { apiVersion: 1, kind: 'error', requestId: `request_${code}`,
  error: { code, message: 'private server detail', retryable: false, details: [], retryAfterMs: null } } });
const api = `/nested/api/v1/jobs/${jobId}/artifacts`;
let replies: Map<string, Reply>;
const reads: string[] = [];
beforeEach(() => {
  // Start each case at the end of the shared jsdom history, so entry counts compare only this case's navigation.
  history.pushState(null, '', '/nested/');
  reads.length = 0;
  replies = new Map([
    [`${api}?limit=50`, ok(jobPage)],
    [`${api}?limit=50&cursor=cursor_artifacts_2`, ok(jobSecond)],
    [`${api}?runId=${runId}&limit=50`, ok(runPage)],
    [`${api}?runId=${runId}&revisionId=${revisionId}&limit=50`, ok(revisionPage)],
    [`${api}/${exploration.artifactId}`, ok({ apiVersion: 1, kind: 'artifact', requestId: 'request_detail_1', data: exploration })],
    [`${api}/${progress.artifactId}`, ok({ apiVersion: 1, kind: 'artifact', requestId: 'request_detail_2', data: progress })],
  ]);
  vi.stubGlobal('fetch', vi.fn<typeof fetch>((input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.pathname + input.search : input.url;
    const path = url.startsWith('http') ? new URL(url).pathname + new URL(url).search : url;
    reads.push(path);
    const reply = replies.get(path) ?? problem(500, 'UNEXPECTED_TEST_READ');
    const body = reply.body as { requestId: string };
    return Promise.resolve(new Response(JSON.stringify(body), { status: reply.status,
      headers: { 'Content-Type': 'application/json', 'X-Request-ID': body.requestId } }));
  }));
});
afterEach(() => { vi.unstubAllGlobals(); cleanup(); });

async function session() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}

const catalog = (address: Parameters<typeof jobArtifactsPath>[2] = {}) => jobArtifactsPath('/nested', jobId, address);
const here = () => `${location.pathname}${location.search}`;
const catalogReads = () => reads.filter(path => path.startsWith(`${api}?`));
const detailReads = () => reads.filter(path => path.startsWith(`${api}/`));
const list = () => screen.getByRole('list', { name: 'Retained artifacts' });
async function traverse(direction: 'back' | 'forward', url: string) {
  await act(() => { if (direction === 'back') history.back(); else history.forward(); });
  await waitFor(() => expect(here()).toBe(url));
}

it('keeps the job catalog filter, page and inspected artifact in the address through Back, Forward and reload', async () => {
  const auth = await session();
  history.replaceState(null, '', catalog());
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { level: 1, name: 'Job artifacts' })).toBeTruthy();
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(screen.getByText('Showing artifacts from every recorded attempt.')).toBeTruthy();
    expect(catalogReads()).toEqual([`${api}?limit=50`]);
    // The available file and its observed digest stay distinct from a validated artifact.
    expect(within(list()).getAllByText(/^Available file\. The catalog computed/u)).toHaveLength(2);
    const entries = history.length;

    // Inspecting pushes one entry and reads only that artifact's detail, never the list again.
    fireEvent.click(screen.getByRole('link', { name: `Inspect exploration.json from attempt ${runId}` }));
    await waitFor(() => expect(here()).toBe(catalog({ artifact: exploration.artifactId })));
    expect(await screen.findByText(/^The server re-read this file for this view/u)).toBeTruthy();
    expect(detailReads()).toEqual([`${api}/${exploration.artifactId}`]);
    expect(catalogReads()).toHaveLength(1);
    expect(screen.getByText('Selected for inspection')).toBeTruthy();

    // Paging pushes and keeps the inspected artifact selected.
    fireEvent.click(screen.getByRole('link', { name: 'Next artifact page' }));
    await waitFor(() => expect(here()).toBe(catalog({ cursor: 'cursor_artifacts_2', artifact: exploration.artifactId })));
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    expect(detailReads()).toHaveLength(1);

    // Filtering by attempt pushes, drops the page cursor and reads that attempt's bounded first page.
    replies.set(`${api}?runId=run_example_2&limit=50`, ok({ ...jobSecond, data: { ...jobSecond.data, binding: { ...jobSecond.data.binding, runId: 'run_example_2' } } }));
    fireEvent.click(within(list()).getByRole('link', { name: /^Show only artifacts of attempt/u }));
    await waitFor(() => expect(here()).toBe(catalog({ run: 'run_example_2', artifact: exploration.artifactId })));
    await waitFor(() => expect(screen.getAllByRole('status').map(node => node.textContent)).toContain('Showing only artifacts of attempt run_example_2.'));
    await waitFor(() => expect(catalogReads().at(-1)).toBe(`${api}?runId=run_example_2&limit=50`));
    // The saved artifact belongs to another attempt; it stays open by identity with an explicit note.
    expect((await screen.findByRole('note')).textContent).toContain(`belongs to attempt ${runId}`);
    expect(history.length).toBe(entries + 3);

    await traverse('back', catalog({ cursor: 'cursor_artifacts_2', artifact: exploration.artifactId }));
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    expect(catalogReads().at(-1)).toBe(`${api}?limit=50&cursor=cursor_artifacts_2`);
    await traverse('back', catalog({ artifact: exploration.artifactId }));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    // Back to the unselected entry closes the detail without reading the list or the artifact again.
    const before = reads.length;
    await traverse('back', catalog());
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Selected artifact' })).toBeNull());
    expect(screen.getByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(reads).toHaveLength(before);
    await traverse('forward', catalog({ artifact: exploration.artifactId }));
    expect(await screen.findByText(/^The server re-read this file for this view/u)).toBeTruthy();
    expect(detailReads().at(-1)).toBe(`${api}/${exploration.artifactId}`);
    await traverse('forward', catalog({ cursor: 'cursor_artifacts_2', artifact: exploration.artifactId }));
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();

    // A fresh mount of the same address, as after reload, reads exactly the saved page and the saved artifact.
    view.unmount();
    reads.length = 0;
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    expect(await screen.findByText(/^The server re-read this file for this view/u)).toBeTruthy();
    expect(catalogReads()).toEqual([`${api}?limit=50&cursor=cursor_artifacts_2`]);
    expect(detailReads()).toEqual([`${api}/${exploration.artifactId}`]);

    // Refresh is a refinement: it returns to the first page in place and keeps the selection.
    const length = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh artifact list from its first page' }));
    await waitFor(() => expect(here()).toBe(catalog({ artifact: exploration.artifactId })));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(history.length).toBe(length);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh artifact list from its first page' }));
    await waitFor(() => expect(catalogReads().filter(path => path === `${api}?limit=50`)).toHaveLength(2));
    expect(history.length).toBe(length);
  } finally { auth.dispose(); }
}, 15000);

it('narrows to an attempt revision and back to every attempt, restoring each filter from history', async () => {
  const auth = await session();
  history.replaceState(null, '', catalog({ run: runId }));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText('Showing 3 artifacts on this page.')).toBeTruthy();
    // The inventory-checked manifest says its digest is still only observed, never validated or accepted.
    const manifestEntry = within(list()).getByRole('link', { name: `Inspect ${manifest.displayName} from attempt ${runId}` }).closest('li')!;
    expect(within(manifestEntry).getByText(/^Digest not validated; source inventory checked/u)).toBeTruthy();
    expect(within(list()).queryByRole('link', { name: /^Show only artifacts of attempt/u })).toBeNull();
    fireEvent.click(within(manifestEntry).getByRole('link', { name: /^Show only files bound to revision/u }));
    await waitFor(() => expect(here()).toBe(catalog({ run: runId, revision: revisionId })));
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    expect(catalogReads().at(-1)).toBe(`${api}?runId=${runId}&revisionId=${revisionId}&limit=50`);
    fireEvent.click(screen.getByRole('link', { name: 'Show artifacts from every attempt' }));
    await waitFor(() => expect(here()).toBe(catalog()));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    await traverse('back', catalog({ run: runId, revision: revisionId }));
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    await traverse('back', catalog({ run: runId }));
    expect(await screen.findByText('Showing 3 artifacts on this page.')).toBeTruthy();
    expect(catalogReads().at(-1)).toBe(`${api}?runId=${runId}&limit=50`);
  } finally { auth.dispose(); }
});

it('explains a stale saved attempt or revision with its identity and never widens the list', async () => {
  const auth = await session();
  replies.set(`${api}?runId=run_gone&limit=50`, problem(404, 'RUN_NOT_FOUND'));
  replies.set(`${api}?runId=${runId}&revisionId=revision_gone&limit=50`, problem(404, 'REVISION_NOT_FOUND'));
  history.replaceState(null, '', catalog({ run: 'run_gone' }));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain('Attempt run_gone saved in this address is not recorded for this job.');
    expect(catalogReads()).toEqual([`${api}?runId=run_gone&limit=50`]);
    expect(screen.queryByRole('list', { name: 'Retained artifacts' })).toBeNull();
    expect(here()).toBe(catalog({ run: 'run_gone' }));
    // Widening is an explicit, pushed choice.
    const entries = history.length;
    fireEvent.click(screen.getByRole('link', { name: 'Show artifacts from every attempt' }));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(history.length).toBe(entries + 1);

    history.pushState(null, '', catalog({ run: runId, revision: 'revision_gone' }));
    await act(() => { dispatchEvent(new PopStateEvent('popstate')); });
    expect((await screen.findByRole('alert')).textContent).toContain('Revision revision_gone saved in this address is not the result revision of attempt run_example_1.');
    expect(catalogReads().at(-1)).toBe(`${api}?runId=${runId}&revisionId=revision_gone&limit=50`);
    expect(screen.queryByRole('list', { name: 'Retained artifacts' })).toBeNull();
  } finally { auth.dispose(); }
});

function serveDownloadableProgress() {
  const item = { ...progress, content: { projection: 'redacted' } };
  replies.set(`${api}?limit=50`, ok({ ...jobPage, data: { ...jobPage.data, items: [exploration, item] } }));
  return ok({ apiVersion: 1, kind: 'artifact', requestId: 'request_detail_2', data: item });
}

it('explains a missing or changed saved artifact by its identity and never shows other bytes for it', async () => {
  const auth = await session();
  serveDownloadableProgress();
  const gone = `exploration_${'0'.repeat(32)}_${'0'.repeat(64)}`;
  replies.set(`${api}/${gone}`, problem(404, 'NOT_FOUND'));
  replies.set(`${api}/${progress.artifactId}`, problem(409, 'ARTIFACT_CHANGED'));
  history.replaceState(null, '', catalog({ artifact: gone }));
  try {
    render(<App basePath="/nested" session={auth} />);
    const missing = await screen.findByText(new RegExp(`^Artifact ${gone} saved in this address is no longer retained for this job\\.`, 'u'));
    expect(missing.textContent).toContain('It was not replaced with another file.');
    expect(screen.queryByText(/^The server re-read this file for this view/u)).toBeNull();
    // The list still loads, and the saved identity stays in the address.
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(here()).toBe(catalog({ artifact: gone }));

    const inspectName = 'Inspect agent-progress.json from attempt run_example_2';
    const inspect = within(list()).getByRole('link', { name: inspectName });
    expect(within(list()).getByRole('link', { name: 'Download agent-progress.json' })).toBeTruthy();
    const otherDownload = within(list()).getByRole('link', { name: 'Download exploration.json' });
    inspect.focus();
    fireEvent.click(inspect);
    const error = await screen.findByText(/bytes of artifact progress_/u);
    expect(error.textContent).toContain('It was not replaced with the new bytes.');
    expect(document.activeElement).toBe(error);
    expect(screen.queryByRole('link', { name: 'Download agent-progress.json' })).toBeNull();
    expect(otherDownload.isConnected).toBe(true);
    const close = screen.getByRole('link', { name: 'Close the selected artifact' });
    close.focus();
    fireEvent.click(close);
    expect(document.activeElement).toBe(within(list()).getByRole('link', { name: inspectName }));
    expect(screen.queryByRole('link', { name: 'Download agent-progress.json' })).toBeNull();
    await waitFor(() => expect(here()).toBe(catalog()));
    expect(screen.queryByRole('heading', { name: 'Selected artifact' })).toBeNull();
  } finally { auth.dispose(); }
});

it.each([[404, 'NOT_FOUND'], [409, 'ARTIFACT_CHANGED']] as const)(
  'keeps a detail %s with the listed identity when the list arrives after close', async (status, code) => {
    const auth = await session();
    const detailPath = `${api}/${progress.artifactId}`;
    const success = serveDownloadableProgress();
    replies.set(detailPath, problem(status, code));
    const fetchNow = vi.mocked(fetch).getMockImplementation()!;
    let release!: () => void;
    const held = new Promise<void>(resolve => { release = resolve; });
    vi.mocked(fetch).mockImplementation(async (...args) => {
      const result = await fetchNow(...args);
      if (typeof args[0] === 'string' && args[0].endsWith('?limit=50')) await held;
      return result;
    });
    history.replaceState(null, '', catalog({ artifact: progress.artifactId }));
    try {
      render(<App basePath="/nested" session={auth} />);
      await screen.findByRole('alert');
      fireEvent.click(screen.getByRole('link', { name: 'Close the selected artifact' }));
      await waitFor(() => expect(here()).toBe(catalog()));
      release();
      await screen.findByText('Showing 2 artifacts on this page.');
      expect(within(list()).queryByRole('link', { name: 'Download agent-progress.json' })).toBeNull();
      expect(within(list()).getByRole('link', { name: 'Download exploration.json' })).toBeTruthy();
      expect(within(list()).getByText(status === 404 ? /^This file is no longer available/u : /^This file changed after listing/u)).toBeTruthy();
      replies.set(detailPath, success);
      const inspect = within(list()).getByRole('link', { name: 'Inspect agent-progress.json from attempt run_example_2' });
      inspect.focus();
      fireEvent.click(inspect);
      expect(await within(list()).findByRole('link', { name: 'Download agent-progress.json' })).toBeTruthy();
      expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Selected artifact' }));
    } finally { release(); auth.dispose(); }
  },
);

it('restores focus after Back closes a focused detail and preserves focus moved outside it', async () => {
  const auth = await session();
  history.replaceState(null, '', catalog());
  try {
    render(<App basePath="/nested" session={auth} />);
    const name = `Inspect exploration.json from attempt ${runId}`;
    const inspect = await screen.findByRole('link', { name });
    inspect.focus();
    fireEvent.click(inspect);
    await waitFor(() => expect(document.activeElement?.id).toBe('selected-artifact-title'));
    await traverse('back', catalog());
    expect(document.activeElement).toBe(within(list()).getByRole('link', { name }));
    await traverse('forward', catalog({ artifact: exploration.artifactId }));
    await screen.findByText(/^The server re-read this file for this view/u);
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Selected artifact' }));
    const elsewhere = screen.getByRole('link', { name: 'Return to job overview' });
    elsewhere.focus();
    await traverse('back', catalog());
    expect(document.activeElement).toBe(elsewhere);
    await traverse('forward', catalog({ artifact: exploration.artifactId }));
    await screen.findByText(/^The server re-read this file for this view/u);
    expect(document.activeElement).toBe(elsewhere);
  } finally { auth.dispose(); }
});

it('restores focus when traversal between artifacts removes the focused download', async () => {
  const auth = await session();
  replies.set(`${api}/${progress.artifactId}`, serveDownloadableProgress());
  history.replaceState(null, '', catalog({ artifact: exploration.artifactId }));
  try {
    render(<App basePath="/nested" session={auth} />);
    const panel = within(await screen.findByRole('region', { name: 'Selected artifact' }));
    const download = (name: string) => panel.findByRole('link', { name: `Download ${name}` });
    await download('exploration.json');
    fireEvent.click(await within(list()).findByRole('link', { name: 'Inspect agent-progress.json from attempt run_example_2' }));
    (await download('agent-progress.json')).focus();
    await traverse('back', catalog({ artifact: exploration.artifactId }));
    const first = await download('exploration.json');
    expect(document.activeElement?.id).toBe('selected-artifact-title');
    first.focus();
    await traverse('forward', catalog({ artifact: progress.artifactId }));
    await download('agent-progress.json');
    expect(document.activeElement?.id).toBe('selected-artifact-title');

    const close = panel.getByRole('link', { name: 'Close the selected artifact' });
    close.focus();
    await traverse('back', catalog({ artifact: exploration.artifactId }));
    await download('exploration.json');
    expect(document.activeElement).toBe(close);
    const overview = screen.getByRole('link', { name: 'Return to job overview' });
    overview.focus();
    await traverse('forward', catalog({ artifact: progress.artifactId }));
    await download('agent-progress.json');
    expect(document.activeElement).toBe(overview);
  } finally { auth.dispose(); }
});

it('keeps explicit user focus while a keyboard inspection settles', async () => {
  const auth = await session();
  history.replaceState(null, '', catalog());
  try {
    render(<App basePath="/nested" session={auth} />);
    const inspect = await screen.findByRole('link', { name: `Inspect exploration.json from attempt ${runId}` });
    let settle!: (value: Response) => void;
    vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(resolve => { settle = resolve; }));
    inspect.focus();
    fireEvent.click(inspect);
    await waitFor(() => expect(document.activeElement?.id).toBe('selected-artifact-title'));
    await waitFor(() => expect(settle).toBeTypeOf('function'));
    const elsewhere = screen.getByRole('link', { name: 'Return to job overview' });
    elsewhere.focus();
    const changed = problem(409, 'ARTIFACT_CHANGED');
    settle(new Response(JSON.stringify(changed.body), { status: changed.status,
      headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'request_ARTIFACT_CHANGED' } }));
    expect((await screen.findByRole('alert')).textContent).toContain('changed since it was listed');
    expect(document.activeElement).toBe(elsewhere);
  } finally { auth.dispose(); }
});

it('keeps continuation usable on an empty page and focuses the list after clearing a filter', async () => {
  const auth = await session();
  replies.set(`${api}?limit=50`, ok({ ...jobPage, data: { ...jobPage.data, items: [] } }));
  history.replaceState(null, '', catalog({ run: runId }));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 3 artifacts on this page.');
    const clear = screen.getByRole('link', { name: 'Show artifacts from every attempt' });
    clear.focus();
    fireEvent.click(clear);
    expect(await screen.findByText('No retained artifacts on this page.')).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Retained artifacts' }));
    const next = screen.getByRole('link', { name: 'Next artifact page' });
    next.focus();
    fireEvent.click(next);
    expect(await screen.findByText('Showing 1 artifacts on this page.')).toBeTruthy();
    expect(here()).toBe(catalog({ cursor: 'cursor_artifacts_2' }));
    expect(document.activeElement?.id).toBe('artifact-list-title');
    screen.getByRole('link', { name: 'First artifact page' }).focus();
    await traverse('back', catalog());
    await screen.findByText('No retained artifacts on this page.');
    expect(document.activeElement?.id).toBe('artifact-list-title');
    screen.getByRole('link', { name: 'Next artifact page' }).focus();
    await traverse('forward', catalog({ cursor: 'cursor_artifacts_2' }));
    await screen.findByText('Showing 1 artifacts on this page.');
    expect(document.activeElement?.id).toBe('artifact-list-title');
  } finally { auth.dispose(); }
});

it.each([
  'Inspect agent-progress.json from attempt run_example_2', 'Next artifact page', 'Return to job overview',
])('preserves keyboard focus across a library refresh from %s', async name => {
  const auth = await session();
  const channel = new BroadcastChannel('decomp-jobs-v1:/nested');
  history.replaceState(null, '', catalog());
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 2 artifacts on this page.');
    const from = screen.getByRole('link', { name });
    const overview = screen.getByRole('link', { name: 'Return to job overview' });
    const heading = screen.getByRole('heading', { name: 'Retained artifacts' });
    let settle!: (value: Response) => void;
    vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(resolve => { settle = resolve; }));
    from.focus();
    channel.postMessage({ version: 1, type: 'jobs-changed' });
    await waitFor(() => expect(settle).toBeTypeOf('function'));
    expect(from.isConnected).toBe(from === overview);
    expect(document.activeElement).toBe(from === overview ? overview : heading);
    overview.focus();
    settle(new Response(JSON.stringify(jobPage), { headers: {
      'Content-Type': 'application/json', 'X-Request-ID': jobPage.requestId,
    } }));
    await screen.findByText('Showing 2 artifacts on this page.');
    expect(document.activeElement).toBe(overview);
  } finally { channel.close(); auth.dispose(); }
});

it('keeps Refresh focused and prevents a second read during a library update', async () => {
  const auth = await session();
  const channel = new BroadcastChannel('decomp-jobs-v1:/nested');
  history.replaceState(null, '', catalog({ cursor: 'cursor_artifacts_2' }));
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 1 artifacts on this page.');
    const refresh = screen.getByRole('button', { name: 'Refresh artifact list from its first page' });
    let settle!: (value: Response) => void;
    vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(resolve => { settle = resolve; }));
    refresh.focus();
    channel.postMessage({ version: 1, type: 'jobs-changed' });
    await waitFor(() => expect(settle).toBeTypeOf('function'));
    expect(refresh.getAttribute('aria-disabled')).toBe('true');
    expect((refresh as HTMLButtonElement).disabled).toBe(false);
    expect(document.activeElement).toBe(refresh);
    const pendingReadCount = vi.mocked(fetch).mock.calls.length;
    fireEvent.click(refresh);
    expect(here()).toBe(catalog({ cursor: 'cursor_artifacts_2' }));
    settle(new Response(JSON.stringify(jobSecond), { headers: {
      'Content-Type': 'application/json', 'X-Request-ID': jobSecond.requestId,
    } }));
    await screen.findByText('Showing 1 artifacts on this page.');
    expect(vi.mocked(fetch).mock.calls).toHaveLength(pendingReadCount);
    expect(refresh.hasAttribute('aria-disabled')).toBe(false);
    expect(document.activeElement).toBe(refresh);
    fireEvent.click(refresh);
    await screen.findByText('Showing 2 artifacts on this page.');
    expect(here()).toBe(catalog());
    expect(catalogReads().at(-1)).toBe(`${api}?limit=50`);
    expect(vi.mocked(fetch).mock.calls).toHaveLength(pendingReadCount + 1);
  } finally { channel.close(); auth.dispose(); }
});

it.each([
  [catalog({ run: runId }), 'link', 'Show artifacts from every attempt'],
  [catalog({ cursor: 'expired' }), 'button', 'Return to the first page'],
] as const)('restores focus when Back or Forward removes the recovery control at %s', async (scoped, role, name) => {
  const auth = await session();
  replies.set(`${api}?limit=50&cursor=expired`, problem(410, 'CURSOR_EXPIRED'));
  history.replaceState(null, '', catalog());
  history.pushState(null, '', scoped);
  history.pushState(null, '', catalog());
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 2 artifacts on this page.');
    const overview = screen.getByRole('link', { name: 'Return to job overview' });
    await traverse('back', scoped);
    for (const direction of ['back', 'forward'] as const) {
      const recovery = await screen.findByRole(role, { name });
      recovery.focus();
      await traverse(direction, catalog());
      await screen.findByText('Showing 2 artifacts on this page.');
      expect(recovery.isConnected).toBe(false);
      expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Retained artifacts' }));
      overview.focus();
      await traverse(direction === 'back' ? 'forward' : 'back', scoped);
      await screen.findByRole(role, { name });
      expect(document.activeElement).toBe(overview);
    }
  } finally { auth.dispose(); }
});

it.each([
  [404, 'NOT_FOUND', true], [409, 'ARTIFACT_CHANGED', true], [409, 'ARTIFACT_CHANGED', false],
] as const)('hands off only the withdrawn download on delayed %s %s (focused: %s)', async (status, code, focusWithdrawn) => {
  const auth = await session();
  serveDownloadableProgress();
  history.replaceState(null, '', catalog());
  try {
    render(<App basePath="/nested" session={auth} />);
    const inspect = await screen.findByRole('link', { name: 'Inspect agent-progress.json from attempt run_example_2' });
    let settle!: (value: Response) => void;
    vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(resolve => { settle = resolve; }));
    inspect.focus();
    fireEvent.click(inspect);
    await waitFor(() => expect(settle).toBeTypeOf('function'));
    const download = within(list()).getByRole('link', { name: 'Download agent-progress.json' });
    const other = within(list()).getByRole('link', { name: 'Download exploration.json' });
    (focusWithdrawn ? download : other).focus();
    settle(new Response(JSON.stringify(problem(status, code).body), { status,
      headers: { 'Content-Type': 'application/json', 'X-Request-ID': `request_${code}` } }));
    const notice = await screen.findByRole('alert');
    await waitFor(() => expect(download.isConnected).toBe(false));
    expect(document.activeElement).toBe(focusWithdrawn ? notice : other);
  } finally { auth.dispose(); }
});

it.each([[404, 'NOT_FOUND'], [409, 'ARTIFACT_CHANGED']] as const)(
  'keeps focus on an unrelated download when Back restores an unlisted artifact with delayed %s',
  async (status, code) => {
    const auth = await session();
    replies.set(`${api}/${progress.artifactId}`, serveDownloadableProgress());
    const unlisted = `exploration_${'0'.repeat(32)}_${'0'.repeat(64)}`;
    history.replaceState(null, '', catalog({ artifact: unlisted }));
    replies.set(`${api}/${unlisted}`, problem(status, code));
    try {
      render(<App basePath="/nested" session={auth} />);
      await screen.findByRole('alert');
      const inspect = await screen.findByRole('link', { name: 'Inspect agent-progress.json from attempt run_example_2' });
      inspect.focus();
      fireEvent.click(inspect);
      const selection = screen.getByRole('region', { name: 'Selected artifact' });
      await within(selection).findByRole('link', { name: 'Download agent-progress.json' });
      const download = within(list()).getByRole('link', { name: 'Download agent-progress.json' });
      let settle!: (response: Response) => void;
      vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(resolve => { settle = resolve; }));

      await traverse('back', catalog({ artifact: unlisted }));
      await waitFor(() => expect(settle).toBeTypeOf('function'));
      download.focus();
      settle(new Response(JSON.stringify(problem(status, code).body), { status,
        headers: { 'Content-Type': 'application/json', 'X-Request-ID': `request_${code}` } }));
      expect((await screen.findByRole('alert')).textContent).toContain(unlisted);
      expect(within(list()).getByRole('link', { name: 'Download agent-progress.json' })).toBe(download);
      expect(catalogReads()).toEqual([`${api}?limit=50`]);
      expect(document.activeElement).toBe(download);
    } finally { auth.dispose(); }
  },
);

it('notes a saved artifact outside the current filter instead of hiding or substituting it', async () => {
  const auth = await session();
  history.replaceState(null, '', catalog({ run: runId, artifact: progress.artifactId }));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('note')).textContent).toContain('This artifact belongs to attempt run_example_2, outside the attempt or revision shown in the list.');
    expect(await screen.findByText('Showing 3 artifacts on this page.')).toBeTruthy();
    const close = screen.getByRole('link', { name: 'Close the selected artifact' });
    close.focus();
    fireEvent.click(close);
    expect(document.activeElement?.id).toBe('artifact-list-title');
  } finally { auth.dispose(); }
});

it('returns an expired page to the first page by replacing it, and reads nothing for an invalid saved address', async () => {
  const auth = await session();
  replies.set(`${api}?limit=50&cursor=cursor_old`, problem(410, 'CURSOR_EXPIRED'));
  history.replaceState(null, '', catalog({ cursor: 'cursor_old' }));
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain('The attempt set changed or this catalog page expired.');
    const entries = history.length;
    fireEvent.click(screen.getByRole('button', { name: 'Return to the first page' }));
    await waitFor(() => expect(here()).toBe(catalog()));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(history.length).toBe(entries);
    view.unmount();

    reads.length = 0;
    history.replaceState(null, '', `${catalog()}?revision=${revisionId}`);
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(/^The artifact selection saved in this address is invalid\. Nothing was read for it\./u)).toBeTruthy();
    expect(reads).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: 'Show the full artifact catalog' }));
    await waitFor(() => expect(here()).toBe(catalog()));
    expect(await screen.findByText('Showing 2 artifacts on this page.')).toBeTruthy();
    expect(history.length).toBe(entries);
  } finally { auth.dispose(); }
});

it('accepts only closed identifier keys in canonical order', () => {
  expect(jobArtifactAddress('')).toEqual({ run: null, revision: null, cursor: null, artifact: null });
  expect(jobArtifactAddress(`?artifact=a_1&run=${runId}`)).toEqual({ run: runId, revision: null, cursor: null, artifact: 'a_1' });
  for (const search of [`?revision=${revisionId}`, '?run=a&run=b', '?kind=archive', '?run=..%2Fforeign', `?cursor=${'a'.repeat(129)}`,
    '?artifact=', `?run=a&cursor=${'b'.repeat(1100)}`]) {
    expect(() => jobArtifactAddress(search), search).toThrow();
  }
  expect(catalog({ artifact: 'a_1', run: runId, cursor: 'c_1' })).toBe(`/nested/jobs/${jobId}/artifacts?run=${runId}&cursor=c_1&artifact=a_1`);
  expect(() => catalog({ revision: revisionId })).toThrow();
});
