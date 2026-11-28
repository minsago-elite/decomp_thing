import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Artifacts, Bootstrap, Job, Run } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { App } from '../src/app/App';
import { jobPath, runPath, runViewPath, sourceDirectoryPath } from '../src/app/paths';
import { acceptedWorkCopy } from '../src/copy/acceptedWork';
import { artifactCopy } from '../src/copy/artifacts';
import { attemptStandingCopy, runCopy } from '../src/copy/attempt';
import { runHistoryCopy } from '../src/copy/history';
import { sourceCopy } from '../src/copy/sources';
import { attemptStanding } from '../src/jobs/AttemptStanding';
import { createBrowserSession } from '../src/session/session';

// Authored wire DTOs and a mocked transport only (#502): these tests cover selecting an earlier attempt, reaching its own
// evidence, sources and artifacts, and the job record staying the only authority for the accepted reconstruction.
const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/jobs/RecoverySummary', () => ({ RecoverySummary: () => null }));
vi.mock('../src/jobs/ProgressPin', () => ({ ProgressPin: () => null }));
vi.mock('../src/jobs/AttemptControls', () => ({ AttemptControls: () => null }));
vi.mock('../src/jobs/Activity', () => ({ Activity: ({ runId }: { runId: string }) => <p>Activity panel {runId}</p> }));
vi.mock('../src/jobs/ExplorationEvidence', () => ({ ExplorationEvidence: ({ runId }: { runId: string }) => <p>Exploration panel {runId}</p> }));
vi.mock('../src/jobs/RecordedValidationEvidence', () => ({ RecordedValidationEvidence: ({ runId }: { runId: string }) => <p>Validation panel {runId}</p> }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const v = (name: string) => `version_${createHash('sha256').update(name).digest('hex').slice(0, 32)}`;
const sampleJob = { ...fixture<Job>('job-lossless'), version: v('standing') };
const sampleRun = fixture<Run>('run-completed-unaccepted');
const bootstrap = fixture<Bootstrap>('bootstrap');
const jobId = sampleJob.jobId;
const run = (runId: string, extra: Partial<Run> = {}): Run => ({ ...sampleRun, jobId, runId, resultRevisionId: `revision_of_${runId}`, ...extra });
const earlier = run('run_earlier', { acceptance: 'accepted' });
const accepted = run('run_accepted', { acceptance: 'accepted', resultRevisionId: 'revision_accepted' });
const latest = run('run_latest', { state: 'running', resultRevisionId: null, endedAt: null, terminalReason: null });
const job: Job = { ...sampleJob, latestRunId: 'run_latest', acceptedRevisionId: 'revision_accepted' };
/** The authored run catalog rebound to one attempt, exactly as the server binds a run-filtered page. */
function catalogFor(target: Run, extra: Partial<Artifacts['binding']> = {}): Artifacts {
  const page = fixture<Artifacts>('artifacts-run');
  const binding = { jobId, runId: target.runId, revisionId: null, ...extra };
  return { ...page, binding, items: page.items.map(item => ({ ...item,
    binding: { jobId, runId: target.runId, revisionId: item.binding.revisionId === null ? null : target.resultRevisionId } })) };
}
const runs = [latest, earlier, accepted];
beforeEach(() => { transport.get.mockReset(); });

async function session() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}

function serve(overrides: { job?: () => Promise<unknown>; artifacts?: (path: string) => Promise<unknown> } = {}) {
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'job' && path === `/jobs/${jobId}`) return overrides.job?.() ?? Promise.resolve({ data: job });
    if (kind === 'run') {
      const selected = runs.find(item => path === `/jobs/${jobId}/runs/${item.runId}`);
      if (selected) return Promise.resolve({ data: selected });
    }
    if (kind === 'runs' && path === `/jobs/${jobId}/runs?limit=50`) {
      return Promise.resolve({ data: { jobId, items: runs, page: { limit: 50, snapshotVersion: sampleJob.version, nextCursor: null, pageNumber: 1 } } });
    }
    if (kind === 'artifacts' && overrides.artifacts) return overrides.artifacts(path);
    return Promise.reject(new Error(`Unexpected read ${kind} ${path}`));
  });
}
const reads = (kind: string) => transport.get.mock.calls.filter(([called]) => called === kind).map(([, path]) => path);
const standing = () => within(screen.getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!);

it.each([
  { name: 'latest attempt without an accepted revision', job: { latestRunId: 'run_a', acceptedRevisionId: null }, run: { runId: 'run_a', acceptance: 'not-evaluated', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'none' },
  { name: 'attempt that recorded the job acceptance', job: { latestRunId: 'run_b', acceptedRevisionId: 'r_a' }, run: { runId: 'run_a', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'earlier', acceptance: 'recorded' },
  { name: 'superseded earlier acceptance', job: { latestRunId: 'run_c', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'earlier', acceptance: 'superseded' },
  { name: 'unaccepted earlier attempt', job: { latestRunId: 'run_c', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', acceptance: 'rejected', resultRevisionId: null }, position: 'earlier', acceptance: 'other' },
  { name: 'same revision without recorded acceptance', job: { latestRunId: 'run_a', acceptedRevisionId: 'r_a' }, run: { runId: 'run_a', acceptance: 'not-evaluated', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'unconfirmed' },
  { name: 'recorded acceptance the job does not name', job: { latestRunId: 'run_a', acceptedRevisionId: null }, run: { runId: 'run_a', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'unrecorded' },
] as const)('compares only recorded identities: $name', ({ job: observed, run: attempt, position, acceptance }) => {
  expect(attemptStanding(observed, attempt)).toEqual({ position, latestRunId: observed.latestRunId, acceptance, acceptedRevisionId: observed.acceptedRevisionId });
});

it('cannot compare with a job record that lists no latest attempt', () => {
  expect(attemptStanding({ latestRunId: null, acceptedRevisionId: 'r_a' }, { runId: 'run_a', acceptance: 'accepted', resultRevisionId: 'r_a' }))
    .toEqual({ position: 'unbound' });
});

it('states a superseded earlier attempt only on request and never presents it as the accepted reconstruction', async () => {
  const auth = await session();
  serve();
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const view = await waitFor(() => standing());
    expect(view.getByText(attemptStandingCopy.boundary)).toBeTruthy();
    expect(view.getByRole('link', { name: attemptStandingCopy.jobWork }).getAttribute('href')).toBe(jobPath('/nested', jobId));
    // The attempt's own acceptance is labelled as its record, and no job read happens until it is requested.
    expect(screen.getByText(runCopy.acceptance)).toBeTruthy();
    expect(reads('job')).toEqual([]);
    fireEvent.click(view.getByRole('button', { name: attemptStandingCopy.read }));
    const facts = await waitFor(() => view.getByLabelText(attemptStandingCopy.facts));
    expect(reads('job')).toEqual([`/jobs/${jobId}`]);
    expect(facts.textContent).toContain('Earlier attempt. The latest recorded attempt is run_latest.');
    expect(view.getByRole('link', { name: 'Open the latest attempt run_latest' }).getAttribute('href')).toBe(runPath('/nested', jobId, 'run_latest'));
    expect(facts.textContent).toContain('This attempt recorded acceptance of revision revision_of_run_earlier, but the job’s accepted revision is now revision_accepted.');
    expect(facts.textContent).not.toContain(textOf(attemptStandingCopy.recorded));
    expect(view.getByRole('button', { name: attemptStandingCopy.refresh })).toBeTruthy();
    // Its revision views stay bound to its own revision, not the accepted one.
    expect(screen.getByRole('link', { name: sourceCopy.browse }).getAttribute('href'))
      .toBe(sourceDirectoryPath('/nested', { jobId, runId: earlier.runId, revisionId: 'revision_of_run_earlier' }));
  } finally { auth.dispose(); }
});

it('names the attempt that recorded the job acceptance and the latest attempt without a link to itself', async () => {
  const auth = await session();
  serve({ job: () => Promise.resolve({ data: { ...job, latestRunId: accepted.runId } }) });
  history.replaceState(null, '', runViewPath('/nested', jobId, accepted.runId, 'evidence'));
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: attemptStandingCopy.read }));
    const facts = await waitFor(() => standing().getByLabelText(attemptStandingCopy.facts));
    expect(facts.textContent).toContain(attemptStandingCopy.latest);
    expect(facts.textContent).toContain('This attempt recorded the job’s accepted revision revision_accepted.');
    expect(standing().queryByRole('link', { name: /^Open the latest attempt/ })).toBeNull();
  } finally { auth.dispose(); }
});

it('refuses a job record for another job and reports a failed read without showing standing', async () => {
  const auth = await session();
  let answer: () => Promise<unknown> = () => Promise.resolve({ data: { ...job, jobId: 'b'.repeat(32) } });
  serve({ job: () => answer() });
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: attemptStandingCopy.read }));
    expect((await standing().findByRole('alert')).textContent).toBe(attemptStandingCopy.mismatch);
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
    answer = () => Promise.reject(new ApiClientError('http_error', { status: 503 }));
    fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.refresh }));
    await waitFor(() => expect(standing().getByRole('alert').textContent).toContain(attemptStandingCopy.failed));
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
  } finally { auth.dispose(); }
});

it('ends the routed attempt when the job read confirms deletion', async () => {
  const auth = await session();
  serve({ job: () => Promise.reject(new ApiClientError('http_error', { status: 410, serverCode: 'RESOURCE_GONE' })) });
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: attemptStandingCopy.read }));
    expect((await screen.findByRole('alert')).textContent).toContain(runCopy.thisJobWasDeleted);
    expect(screen.queryByRole('heading', { name: attemptStandingCopy.title })).toBeNull();
  } finally { auth.dispose(); }
});

it('opens an earlier attempt’s own artifact catalog from history and refuses a page bound to another attempt', async () => {
  const auth = await session();
  let bound: Run = earlier;
  serve({ artifacts: path => path === `/jobs/${jobId}/artifacts?runId=${earlier.runId}&limit=50`
    ? Promise.resolve({ data: catalogFor(bound) }) : Promise.reject(new Error(`Unexpected artifacts ${path}`)) });
  history.replaceState(null, '', `${jobPath('/nested', jobId)}/runs`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(runHistoryCopy.acceptanceBelongsToEachAttempt)).toBeTruthy();
    const row = within((await screen.findByRole('link', { name: `reconstruct: ${earlier.runId}` })).closest('li')!);
    expect(row.getByText(/Recorded acceptance: accepted\./)).toBeTruthy();
    const link = row.getByRole('link', { name: `Artifacts for attempt ${earlier.runId}` });
    expect(link.getAttribute('href')).toBe(`${runViewPath('/nested', jobId, earlier.runId, 'evidence')}?artifacts=run`);
    fireEvent.click(link);
    await screen.findByText(`Validation panel ${earlier.runId}`);
    expect(`${location.pathname}${location.search}`).toBe(`${runViewPath('/nested', jobId, earlier.runId, 'evidence')}?artifacts=run`);
    const catalog = within(screen.getByRole('heading', { name: artifactCopy.title }).closest('section')!);
    await waitFor(() => expect(catalog.getAllByText(`revision_of_${earlier.runId}`).length).toBeGreaterThan(0));
    expect(reads('artifacts')).toEqual([`/jobs/${jobId}/artifacts?runId=${earlier.runId}&limit=50`]);
    expect(catalog.queryByText('revision_accepted')).toBeNull();
    // A page the server bound to another attempt is withheld rather than shown under this attempt.
    bound = accepted;
    fireEvent.click(catalog.getByRole('button', { name: artifactCopy.refresh }));
    await waitFor(() => expect(catalog.getByRole('alert').textContent).toContain(artifactCopy.failed));
    expect(catalog.queryByText('revision_accepted')).toBeNull();
    expect(catalog.queryByRole('list', { name: artifactCopy.title })).toBeNull();
  } finally { auth.dispose(); }
});

it('keeps the job overview’s accepted reconstruction after an earlier attempt is opened and compared', async () => {
  const auth = await session();
  serve();
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: attemptStandingCopy.read }));
    await waitFor(() => standing().getByLabelText(attemptStandingCopy.facts));
    await act(() => { fireEvent.click(standing().getByRole('link', { name: attemptStandingCopy.jobWork })); });
    const accepting = await screen.findByRole('link', { name: `Open the accepted attempt ${accepted.runId}` });
    expect(accepting.getAttribute('href')).toBe(runPath('/nested', jobId, accepted.runId));
    const work = within(screen.getByRole('heading', { name: acceptedWorkCopy.title }).closest('section')!);
    expect(work.getByText(/was recorded by attempt/).textContent).toContain(accepted.runId);
    expect(work.queryByRole('link', { name: `Open the accepted attempt ${earlier.runId}` })).toBeNull();
  } finally { auth.dispose(); }
});

/** The catalog sentence with its placeholder removed, so a test can prove it is absent whatever the identity. */
function textOf(template: string) { return template.split('{')[0]!; }
