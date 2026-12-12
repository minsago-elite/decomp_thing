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

function serve(overrides: { job?: () => Promise<unknown>; run?: (runId: string) => Promise<unknown> | undefined; artifacts?: (path: string) => Promise<unknown> } = {}) {
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'job' && path === `/jobs/${jobId}`) return overrides.job?.() ?? Promise.resolve({ data: job });
    if (kind === 'run' && path.startsWith(`/jobs/${jobId}/runs/`)) {
      const runId = path.slice(`/jobs/${jobId}/runs/`.length);
      const answer = overrides.run?.(runId);
      if (answer) return answer;
      const selected = runs.find(item => item.runId === runId);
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
const compare = async () => {
  fireEvent.click(await screen.findByRole('button', { name: attemptStandingCopy.read }));
  return waitFor(() => standing().getByLabelText(attemptStandingCopy.facts));
};
// Revision IDs are content addressed (webSourceRevisionId: `source_<sha256>`), so two attempts can share one.
const sharedRevision = `source_${'c'.repeat(64)}`;

it.each([
  { name: 'latest attempt without an accepted revision', job: { latestRunId: 'run_a', acceptedRevisionId: null }, run: { runId: 'run_a', state: 'completed', acceptance: 'not-evaluated', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'none' },
  { name: 'recorded acceptance of the accepted revision', job: { latestRunId: 'run_b', acceptedRevisionId: 'r_a' }, run: { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'earlier', acceptance: 'same-recorded' },
  { name: 'superseded earlier acceptance', job: { latestRunId: 'run_c', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'earlier', acceptance: 'superseded' },
  { name: 'final unaccepted earlier attempt', job: { latestRunId: 'run_c', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', state: 'failed', acceptance: 'rejected', resultRevisionId: null }, position: 'earlier', acceptance: 'other' },
  { name: 'shared content-addressed revision without recorded acceptance', job: { latestRunId: 'run_a', acceptedRevisionId: 'r_a' }, run: { runId: 'run_a', state: 'completed', acceptance: 'not-evaluated', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'same-unrecorded' },
  { name: 'recorded acceptance the job does not name', job: { latestRunId: 'run_a', acceptedRevisionId: null }, run: { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'unrecorded' },
  { name: 'attempt record without a final result', job: { latestRunId: 'run_a', acceptedRevisionId: 'r_a' }, run: { runId: 'run_a', state: 'running', acceptance: 'not-evaluated', resultRevisionId: null }, position: 'latest', acceptance: 'unattributed' },
  { name: 'latest attempt whose acceptance cannot be superseded', job: { latestRunId: 'run_a', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: 'r_a' }, position: 'latest', acceptance: 'disagreement-latest' },
  { name: 'recorded acceptance without a result revision', job: { latestRunId: 'run_c', acceptedRevisionId: 'r_b' }, run: { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: null }, position: 'earlier', acceptance: 'disagreement-no-result' },
] as const)('compares revision identity and recorded acceptance separately: $name', ({ job: observed, run: attempt, position, acceptance }) => {
  expect(attemptStanding(observed, attempt)).toEqual({ position, latestRunId: observed.latestRunId, acceptance, acceptedRevisionId: observed.acceptedRevisionId });
});

it('cannot compare with a job record that lists no latest attempt', () => {
  expect(attemptStanding({ latestRunId: null, acceptedRevisionId: 'r_a' }, { runId: 'run_a', state: 'completed', acceptance: 'accepted', resultRevisionId: 'r_a' }))
    .toEqual({ position: 'unbound' });
});

it('states a superseded earlier attempt only on request and never presents it as the accepted reconstruction', async () => {
  const auth = await session();
  serve();
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const view = await waitFor(() => standing());
    // A-J3: attempt-wide wording for evidence and artifacts; revision wording only for sources and revision-bound artifacts.
    expect(view.getByText(attemptStandingCopy.boundary).textContent).toBe('Evidence, report snapshots and artifacts on this page belong to this attempt. '
      + 'Its sources and revision-bound artifacts belong to its own result revision. Only the job record names the job’s accepted reconstruction.');
    expect(view.getByRole('link', { name: attemptStandingCopy.jobWork }).getAttribute('href')).toBe(jobPath('/nested', jobId));
    // The attempt's own acceptance is labelled as its record, and no job read happens until it is requested.
    expect(screen.getByText(runCopy.acceptance)).toBeTruthy();
    expect(reads('job')).toEqual([]);
    const facts = await compare();
    expect(reads('job')).toEqual([`/jobs/${jobId}`]);
    expect(facts.textContent).toContain('Earlier attempt. The latest recorded attempt is run_latest.');
    expect(view.getByRole('link', { name: 'Open the latest attempt run_latest' }).getAttribute('href')).toBe(runPath('/nested', jobId, 'run_latest'));
    expect(facts.textContent).toContain('This attempt recorded acceptance of revision revision_of_run_earlier, but the job’s accepted revision is now revision_accepted. '
      + 'This attempt’s sources and revision-bound artifacts describe revision revision_of_run_earlier only.');
    expect(facts.textContent).not.toContain('sources and artifacts describe');
    // One polite summary announces the settled comparison.
    expect(view.getByRole('status').textContent).toBe('Compared with the job record. This is an earlier attempt. Its recorded acceptance was superseded by another accepted revision.');
    expect(view.getByRole('button', { name: attemptStandingCopy.refresh })).toBeTruthy();
    // Its revision views stay bound to its own revision, not the accepted one.
    expect(screen.getByRole('link', { name: sourceCopy.browse }).getAttribute('href'))
      .toBe(sourceDirectoryPath('/nested', { jobId, runId: earlier.runId, revisionId: 'revision_of_run_earlier' }));
  } finally { auth.dispose(); }
});

it.each([sharedRevision, 'revision_shared'])('compares the recorded revision ID %s without inferring source equality or acceptance', async revisionId => {
  const auth = await session();
  const rerun = run('run_rerun', { acceptance: 'not-evaluated', resultRevisionId: revisionId });
  serve({ job: () => Promise.resolve({ data: { ...job, latestRunId: rerun.runId, acceptedRevisionId: revisionId } }),
    run: id => id === rerun.runId ? Promise.resolve({ data: rerun }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, rerun.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const facts = await compare();
    expect(facts.textContent).toContain(attemptStandingCopy.latest);
    expect(standing().queryByRole('link', { name: /^Open the latest attempt/ })).toBeNull();
    expect(facts.textContent).toContain(`Both records name revision ID ${revisionId}. `
      + 'This attempt has no recorded acceptance. Open the job overview to look for the attempt that recorded acceptance.');
    expect(standing().getByRole('status').textContent).toContain('Both records name the same revision ID.');
    // Refreshing can never change a shared revision identity, so nothing asks for one.
    expect(standing().getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!.textContent).not.toMatch(/refresh the attempt/i);
    expect(standing().queryByRole('alert')).toBeNull();
    expect(standing().getByText(attemptStandingCopy.boundaryAcceptedRevision)).toBeTruthy();
  } finally { auth.dispose(); }
});

it('O-J1: an earlier attempt that recorded the shared revision is not named as the attempt the job acceptance refers to', async () => {
  const auth = await session();
  // A recorded acceptance of the shared revision first; a later attempt B accepted the same revision and is the latest.
  const first = run('run_first', { acceptance: 'accepted', resultRevisionId: sharedRevision });
  serve({ job: () => Promise.resolve({ data: { ...job, latestRunId: 'run_later', acceptedRevisionId: sharedRevision } }),
    run: id => id === first.runId ? Promise.resolve({ data: first }) : undefined });
  history.replaceState(null, '', runViewPath('/nested', jobId, first.runId, 'evidence'));
  try {
    render(<App basePath="/nested" session={auth} />);
    const facts = await compare();
    expect(facts.textContent).toContain('Earlier attempt. The latest recorded attempt is run_later.');
    expect(facts.textContent).toContain(`This attempt recorded acceptance of revision ${sharedRevision}, the revision the job names as accepted. `
      + 'The job record does not say which attempt its acceptance refers to. Open the job overview to look for the attempt that recorded acceptance.');
    expect(facts.textContent).not.toContain('This attempt recorded the job’s accepted revision');
    // The accepted attempt's own page reads its boundary without "does not replace" wording.
    expect(standing().getByText(attemptStandingCopy.boundaryAcceptedRevision)).toBeTruthy();
    expect(standing().queryByText(attemptStandingCopy.boundary)).toBeNull();
  } finally { auth.dispose(); }
});

it('A-J2: a first comparison from an attempt record without a final result does not attribute the job acceptance', async () => {
  const auth = await session();
  // The page shows the attempt while running; it completes and is accepted before Compare reads the job record.
  const running = run('run_now', { state: 'running', resultRevisionId: null, endedAt: null, terminalReason: null });
  serve({ job: () => Promise.resolve({ data: { ...job, latestRunId: running.runId, acceptedRevisionId: 'revision_of_run_now' } }),
    run: id => id === running.runId ? Promise.resolve({ data: running }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, running.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const facts = await compare();
    expect(facts.textContent).toContain('The job’s accepted revision is revision_of_run_now. This attempt record had no final result when it was read, '
      + 'so this comparison does not say which attempt recorded that acceptance.');
    expect(facts.textContent).not.toContain('recorded by another attempt');
    expect(standing().getByRole('status').textContent).toBe('Compared with the job record. This is the job’s latest attempt. '
      + 'The job names an accepted revision that this comparison does not attribute.');
  } finally { auth.dispose(); }
});

it('A-J1: refreshing the attempt to another version discards a settled or in-flight comparison', async () => {
  const auth = await session();
  const before = run('run_refresh', { version: v('refresh-1'), acceptance: 'not-evaluated' });
  const after = run('run_refresh', { version: v('refresh-2'), acceptance: 'accepted' });
  let shown = before;
  let jobAnswer = (): Promise<unknown> => Promise.resolve({ data: { ...job, latestRunId: 'run_refresh', acceptedRevisionId: 'revision_old' } });
  serve({ job: () => jobAnswer(), run: id => id === 'run_refresh' ? Promise.resolve({ data: shown }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, 'run_refresh'));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await compare()).textContent).toContain('The job’s accepted revision is revision_old, recorded by another attempt.');
    // The attempt is accepted in between; the comparison read for the previous version must not be reused against it.
    shown = after;
    jobAnswer = () => Promise.resolve({ data: { ...job, latestRunId: 'run_refresh', acceptedRevisionId: 'revision_of_run_refresh' } });
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.changed));
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
    expect(standing().getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!.textContent).not.toContain('superseded');
    expect(reads('job')).toHaveLength(1);
    const facts = await (async () => {
      fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.refresh }));
      return waitFor(() => standing().getByLabelText(attemptStandingCopy.facts));
    })();
    expect(facts.textContent).toContain('This attempt recorded acceptance of revision revision_of_run_refresh, the revision the job names as accepted.');
    // An in-flight comparison is aborted and never applied when the attempt version changes under it.
    let finish: (value: unknown) => void = () => undefined;
    jobAnswer = () => new Promise(resolve => { finish = resolve; });
    fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.refresh }));
    await waitFor(() => expect(reads('job')).toHaveLength(3));
    const signal = transport.get.mock.calls.filter(([kind]) => kind === 'job').at(-1)![2].signal;
    shown = before;
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(signal.aborted).toBe(true));
    await act(async () => { finish({ data: { ...job, latestRunId: 'run_refresh', acceptedRevisionId: 'revision_of_run_refresh' } }); await Promise.resolve(); });
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
    expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.changed);
  } finally { auth.dispose(); }
});

const sectionText = () => standing().getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!.textContent ?? '';

it('G-J2: a latest attempt with recorded acceptance is a records disagreement, never superseded', async () => {
  const auth = await session();
  const latestAccepted = run('run_top', { acceptance: 'accepted', resultRevisionId: 'revision_top' });
  serve({ job: () => Promise.resolve({ data: { ...job, latestRunId: latestAccepted.runId, acceptedRevisionId: 'revision_other' } }),
    run: id => id === latestAccepted.runId ? Promise.resolve({ data: latestAccepted }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, latestAccepted.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const facts = await compare();
    expect(facts.textContent).toContain(attemptStandingCopy.latest);
    expect(facts.textContent).toContain('This attempt record shows acceptance of revision revision_top, but the job record names revision revision_other as accepted. '
      + 'A later accepted revision needs a later attempt, and this is the latest attempt, so the two records disagree. Refresh the attempt, then compare again to read both.');
    expect(sectionText()).not.toContain('is now');
    expect(standing().getByRole('status').textContent).toBe('Compared with the job record. This is the job’s latest attempt. '
      + 'This attempt record and the job record disagree; refresh the attempt and compare again.');
  } finally { auth.dispose(); }
});

it('G-J2: recorded acceptance without a result revision is a records disagreement and never interpolates a missing revision', async () => {
  const auth = await session();
  // Contract-invalid (accepted requires a result revision), so only a records disagreement can describe it.
  const broken = run('run_broken', { acceptance: 'accepted', resultRevisionId: null });
  serve({ run: id => id === broken.runId ? Promise.resolve({ data: broken }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, broken.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const facts = await compare();
    expect(facts.textContent).toContain('This attempt record shows acceptance without a result revision, while the job record names revision revision_accepted as accepted. '
      + 'The two records disagree. Refresh the attempt, then compare again to read both.');
    expect(sectionText()).not.toMatch(/revision ,|revision {2}|superseded|is now/);
  } finally { auth.dispose(); }
});

it('renders the unrecorded and unbound outcomes in the attempt page', async () => {
  const auth = await session();
  let answer = { ...job, latestRunId: earlier.runId, acceptedRevisionId: null } as Job;
  serve({ job: () => Promise.resolve({ data: answer }) });
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await compare()).textContent).toContain('This attempt record shows acceptance, but the job record names no accepted revision. '
      + 'Recording acceptance always updates the job record, so the two records disagree. Refresh the attempt, then compare again to read both.');
    answer = { ...job, latestRunId: null };
    fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.refresh }));
    await waitFor(() => expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull());
    // Shown once, by the visible status region, not repeated in a second paragraph.
    expect(standing().getAllByText(attemptStandingCopy.unbound)).toHaveLength(1);
    expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.unbound);
    expect(standing().getByRole('status').className).toBe('');
  } finally { auth.dispose(); }
});

/**
 * Packaged Chrome blurs a control the page disables under it, leaving focus on BODY; jsdom neither blurs nor re-focuses a
 * disabled control. Focusing the control again ends the simulated blur, so a page returning focus to it is observable.
 */
function chromeBlurIfDisabled(control: HTMLElement) {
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

it('G-J3: returns focus to the Compare button that the browser blurred while it was disabled', async () => {
  const auth = await session();
  let finish: (value: unknown) => void = () => undefined;
  serve({ job: () => new Promise(resolve => { finish = resolve; }) });
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const button = await screen.findByRole('button', { name: attemptStandingCopy.read });
    button.focus(); fireEvent.click(button);
    await waitFor(() => expect(button.matches(':disabled')).toBe(true));
    expect(standing().getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!.getAttribute('aria-busy')).toBe('true');
    chromeBlurIfDisabled(button);
    expect(document.activeElement).toBe(document.body);
    await act(async () => { finish({ data: job }); await Promise.resolve(); });
    await waitFor(() => standing().getByLabelText(attemptStandingCopy.facts));
    expect(button.matches(':disabled')).toBe(false);
    expect(document.activeElement).toBe(button);
    expect(button.textContent).toBe(attemptStandingCopy.refresh);
    expect(standing().getByRole('heading', { name: attemptStandingCopy.title }).closest('section')!.getAttribute('aria-busy')).toBe('false');
  } finally { Reflect.deleteProperty(document, 'activeElement'); auth.dispose(); }
});

it('ends a first comparison on an attempt version change with generic copy, the first-comparison label and focus returned', async () => {
  const auth = await session();
  const before = run('run_moving', { version: v('moving-1') });
  let shown = before;
  serve({ job: () => new Promise(() => undefined), run: id => id === before.runId ? Promise.resolve({ data: shown }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, before.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const button = await screen.findByRole('button', { name: attemptStandingCopy.read });
    button.focus(); fireEvent.click(button);
    await waitFor(() => expect(button.matches(':disabled')).toBe(true));
    chromeBlurIfDisabled(button);
    expect(document.activeElement).toBe(document.body);
    // Another tab or command refreshes the attempt to a new version without the reader moving focus.
    shown = run('run_moving', { version: v('moving-2') });
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.changed));
    expect(attemptStandingCopy.changed).not.toContain('Compare again');
    expect(button.textContent).toBe(attemptStandingCopy.read);
    await waitFor(() => expect(button.matches(':disabled')).toBe(false));
    expect(document.activeElement).toBe(button);
    expect(transport.get.mock.calls.filter(([kind]) => kind === 'job').at(-1)![2].signal.aborted).toBe(true);
  } finally { Reflect.deleteProperty(document, 'activeElement'); auth.dispose(); }
});

it('never revives a discarded comparison when an earlier attempt version recurs', async () => {
  const auth = await session();
  const first = run('run_recur', { version: v('recur-1') });
  let shown = first;
  serve({ run: id => id === first.runId ? Promise.resolve({ data: shown }) : undefined });
  history.replaceState(null, '', runPath('/nested', jobId, first.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    await compare();
    shown = run('run_recur', { version: v('recur-2') });
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.changed));
    // A later observation reports the first version again; the comparison read for it stays discarded.
    shown = first;
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(transport.get.mock.calls.filter(([kind]) => kind === 'run')).toHaveLength(3));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
    expect(standing().getByRole('status').textContent).toBe(attemptStandingCopy.changed);
    expect(reads('job')).toHaveLength(1);
    // Only a new comparison, which reads the job record again, shows standing for the recurring version.
    fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.refresh }));
    expect((await waitFor(() => standing().getByLabelText(attemptStandingCopy.facts))).textContent)
      .toContain('Earlier attempt. The latest recorded attempt is run_latest.');
    expect(reads('job')).toHaveLength(2);
  } finally { auth.dispose(); }
});

it('announces through one persistent status region that exists before it is filled', async () => {
  const auth = await session();
  serve();
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => standing());
    const region = standing().getByRole('status');
    expect(region.textContent).toBe('');
    expect(region.className).toBe('sr-only');
    await compare();
    expect(standing().getByRole('status')).toBe(region);
    expect(region.textContent).toBe('Compared with the job record. This is an earlier attempt. Its recorded acceptance was superseded by another accepted revision.');
    expect(region.className).toBe('sr-only');
  } finally { auth.dispose(); }
});

it('scrolls only the first catalog read at a pushed address, not a later re-read there', async () => {
  const auth = await session();
  let shown = earlier;
  serve({ run: id => id === earlier.runId ? Promise.resolve({ data: shown }) : undefined,
    artifacts: path => path === `/jobs/${jobId}/artifacts?runId=${earlier.runId}&revisionId=${shown.resultRevisionId!}&include=validation-receipt&limit=50`
      ? Promise.resolve({ data: catalogFor(shown, { revisionId: shown.resultRevisionId }) }) : Promise.reject(new Error(`Unexpected artifacts ${path}`)) });
  history.replaceState(null, '', runPath('/nested', jobId, earlier.runId));
  const focus = vi.spyOn(HTMLElement.prototype, 'focus');
  const headingFocus = () => focus.mock.contexts.flatMap((element, index) =>
    (element as HTMLElement).id === 'artifact-catalog-title' ? [focus.mock.calls[index]![0]] : []);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => standing());
    const link = document.createElement('a');
    link.href = `${runViewPath('/nested', jobId, earlier.runId, 'evidence')}?artifacts=revision`;
    document.body.append(link); fireEvent.click(link); link.remove();
    await waitFor(() => expect(headingFocus()).toEqual([undefined]));
    // A later non-user re-read at the same pushed address (the attempt's result revision changed) keeps the scroll.
    shown = { ...earlier, version: v('earlier-2'), resultRevisionId: 'revision_second' };
    fireEvent.click(screen.getByRole('button', { name: runCopy.refreshAttempt }));
    await waitFor(() => expect(headingFocus()).toEqual([undefined, { preventScroll: true }]));
    expect(reads('artifacts')).toEqual([`/jobs/${jobId}/artifacts?runId=${earlier.runId}&revisionId=revision_of_run_earlier&include=validation-receipt&limit=50`,
      `/jobs/${jobId}/artifacts?runId=${earlier.runId}&revisionId=revision_second&include=validation-receipt&limit=50`]);
  } finally { focus.mockRestore(); auth.dispose(); }
});

it('shows recorded acceptance as readable copy beside its recorded value', async () => {
  const auth = await session();
  serve();
  history.replaceState(null, '', runPath('/nested', jobId, latest.runId));
  try {
    render(<App basePath="/nested" session={auth} />);
    const value = (await screen.findByText(runCopy.acceptance)).nextElementSibling!;
    expect(value.textContent).toBe('Not evaluated (not-evaluated)');
    expect(value.querySelector('code')?.textContent).toBe('not-evaluated');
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
    // No job record has been compared yet, so the control still offers the first comparison.
    expect(standing().queryByRole('button', { name: attemptStandingCopy.refresh })).toBeNull();
    answer = () => Promise.reject(new ApiClientError('http_error', { status: 503 }));
    fireEvent.click(standing().getByRole('button', { name: attemptStandingCopy.read }));
    await waitFor(() => expect(standing().getByRole('alert').textContent).toContain(attemptStandingCopy.failed));
    expect(standing().queryByLabelText(attemptStandingCopy.facts)).toBeNull();
    expect(standing().getByRole('button', { name: attemptStandingCopy.read })).toBeTruthy();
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

it.each([false, true])('keeps focus with Compare when the earlier catalog settles (comparison pending: %s)', async comparing => {
  const auth = await session();
  let resolvePage!: (response: { data: Artifacts }) => void;
  let resolveJob!: (response: { data: Job }) => void;
  serve({ job: () => new Promise(resolve => { resolveJob = resolve; }), artifacts: () => new Promise(resolve => { resolvePage = resolve; }) });
  history.replaceState(null, '', `${jobPath('/nested', jobId)}/runs`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const link = await screen.findByRole('link', { name: `Artifacts for attempt ${earlier.runId}` });
    link.focus();
    fireEvent.click(link);
    await waitFor(() => expect(reads('artifacts')).toHaveLength(1));
    const compareButton = await screen.findByRole('button', { name: attemptStandingCopy.read });
    compareButton.focus();
    if (comparing) {
      fireEvent.click(compareButton);
      await waitFor(() => expect(compareButton.matches(':disabled')).toBe(true));
      chromeBlurIfDisabled(compareButton);
      expect(document.activeElement).toBe(document.body);
    }
    await act(() => { resolvePage({ data: catalogFor(earlier) }); });
    const catalog = within(screen.getByRole('heading', { name: artifactCopy.title }).closest('section')!);
    await waitFor(() => expect(catalog.getAllByText(earlier.resultRevisionId!).length).toBeGreaterThan(0));
    if (comparing) {
      expect(document.activeElement).toBe(document.body);
      await act(() => { resolveJob({ data: job }); });
      await waitFor(() => expect(compareButton.matches(':disabled')).toBe(false));
    }
    expect(document.activeElement).toBe(compareButton);
  } finally { Reflect.deleteProperty(document, 'activeElement'); auth.dispose(); }
});

it('opens an earlier attempt’s own artifact catalog from history and refuses a page bound to another attempt', async () => {
  const auth = await session();
  let bound: Run = earlier;
  serve({ artifacts: path => path === `/jobs/${jobId}/artifacts?runId=${earlier.runId}&include=validation-receipt&limit=50`
    ? Promise.resolve({ data: catalogFor(bound) }) : Promise.reject(new Error(`Unexpected artifacts ${path}`)) });
  history.replaceState(null, '', `${jobPath('/nested', jobId)}/runs`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByText(runHistoryCopy.acceptanceBelongsToEachAttempt)).toBeTruthy();
    const row = within((await screen.findByRole('link', { name: `reconstruct: ${earlier.runId}` })).closest('li')!);
    const state = row.getByText((_, node) => node?.tagName === 'P' && (node.textContent ?? '').startsWith('Attempt state:'));
    expect(state.textContent).toBe('Attempt state: completed. Recorded acceptance: Accepted (accepted).');
    expect(state.querySelector('code')?.textContent).toBe('accepted');
    const link = row.getByRole('link', { name: `Artifacts for attempt ${earlier.runId}` });
    expect(link.getAttribute('href')).toBe(`${runViewPath('/nested', jobId, earlier.runId, 'evidence')}?artifacts=run`);
    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    const headingFocus = () => focus.mock.contexts.flatMap((element, index) =>
      (element as HTMLElement).id === 'artifact-catalog-title' ? [focus.mock.calls[index]![0]] : []);
    fireEvent.click(link);
    await screen.findByText(`Validation panel ${earlier.runId}`);
    // Reached by a link (a push), the opened list scrolls into view instead of keeping the top-of-page position.
    await waitFor(() => expect(headingFocus()).toEqual([undefined]));
    focus.mockRestore();
    expect(`${location.pathname}${location.search}`).toBe(`${runViewPath('/nested', jobId, earlier.runId, 'evidence')}?artifacts=run`);
    const catalog = within(screen.getByRole('heading', { name: artifactCopy.title }).closest('section')!);
    await waitFor(() => expect(catalog.getAllByText(`revision_of_${earlier.runId}`).length).toBeGreaterThan(0));
    expect(reads('artifacts')).toEqual([`/jobs/${jobId}/artifacts?runId=${earlier.runId}&include=validation-receipt&limit=50`]);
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
