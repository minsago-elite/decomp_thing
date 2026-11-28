import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/errors';
import type { Bootstrap, Capability, Job, Runs, WorkflowStartControls, WorkflowStartOption } from '../src/api/generated';
import { App } from '../src/app/App';
import { WorkflowAvailability } from '../src/jobs/WorkflowAvailability';
import { WorkflowLaunch } from '../src/jobs/WorkflowLaunch';
import type { StartControlsView } from '../src/jobs/startControls';
import { createBrowserSession } from '../src/session/session';
import type { RuntimeSnapshot } from '../src/session/session';

// Job-specific start checks come from GET J/start-controls (#503); these views explain them and never infer them.
const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, settings: { signal: AbortSignal }) => Promise<unknown>>(), post: vi.fn() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/jobs/RecoverySummary', () => ({ RecoverySummary: () => null }));

const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const job = fixture<Job>('job-lossless');
const launch = fixture<Bootstrap>('bootstrap-workflow-launch');
const available = fixture<WorkflowStartControls>('start-controls-available');
const activeRun = fixture<WorkflowStartControls>('start-controls-active-run');
const prerequisite = fixture<WorkflowStartControls>('start-controls-prerequisite');
const emptyRuns: Runs = { ...fixture<Runs>('runs-page'), items: [], page: { limit: 200, pageNumber: 1, snapshotVersion: job.version, nextCursor: null } };

/** Every launch option reported supported, so only the server's job checks can withhold one. */
const allSupported: Capability[] = launch.capabilities.map(capability => capability.launch
  ? { ...capability, state: 'supported', reasonCode: null, message: 'Ready.' } : capability);
function runtime(capabilities: Capability[] = allSupported): RuntimeSnapshot {
  const { applicationBuildId, uiBuildId, readiness, limits, runtime: facts } = launch;
  return { applicationBuildId, uiBuildId, readiness, capabilities, limits, runtime: facts };
}
const ready = (controls: WorkflowStartControls): StartControlsView => ({ state: 'ready', controls, retry: vi.fn() });
const withOption = (controls: WorkflowStartControls, id: string, change: Partial<WorkflowStartOption>): WorkflowStartControls =>
  ({ ...controls, options: controls.options.map(option => option.capabilityId === id ? { ...option, ...change } : option) });

function launchForm(view: StartControlsView | undefined, selected: Job = job) {
  return render(<WorkflowLaunch job={selected} runtime={runtime()} basePath="/nested/" session={{ csrf: () => 'a'.repeat(43) }}
    onRefresh={vi.fn()} onStarted={vi.fn()} {...(view ? { startControls: view } : {})} />);
}
const radio = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const facts = (label: string) => document.getElementById(radio(label).getAttribute('aria-describedby')!)!;
const workflow = (name: string) => within(screen.getByRole('heading', { name }).closest('li')!);

beforeEach(() => { transport.get.mockReset(); transport.post.mockReset(); });
afterEach(() => { cleanup(); });

it('offers every option the server admits for this job and says when the sandbox is checked at start', () => {
  launchForm(ready(available));
  expect(screen.getAllByRole<HTMLInputElement>('radio').map(option => option.disabled)).toEqual([false, false, false, false]);
  expect(facts('Exploration: local tools').textContent).toContain('Can start now.');
  expect(facts('Reconstruction: configured agent').textContent)
    .toContain('Can start now. The server checks the sandbox helpers when you start this option.');
  expect(screen.queryByText(/already has an active attempt/)).toBeNull();
});

it('withholds every option of a busy job, explains why, and links the active attempt from server facts', () => {
  // The job record still reads "uploaded"; only the server's ACTIVE_RUN guard says the job is busy.
  launchForm(ready(activeRun), { ...job, status: 'uploaded', latestRunId: 'run_active_1' });
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
  expect(facts('Exploration: local tools').textContent).toContain('Cannot start now:');
  expect(facts('Exploration: local tools').textContent)
    .toContain('This job already has an active attempt. Wait for it to finish, or cancel it, before starting another.');
  const repair = facts('Repair: configured agent');
  expect(within(repair).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    'This job already has an active attempt. Wait for it to finish, or cancel it, before starting another.',
    'This option starts from a revision this job recorded, and the job has none yet. Complete a reconstruction first.',
  ]);
  expect(screen.getByRole('note').textContent).toContain('This job already has an active attempt.');
  expect(screen.getByRole('link', { name: 'Open the active attempt' }).getAttribute('href')).toBe(`/nested/jobs/${job.jobId}/runs/run_active_1`);
  expect(screen.getByRole('button', { name: /^Start/ })).toHaveProperty('disabled', true);
});

it('explains a missing prerequisite, a full queue and an input revision without retained source', () => {
  launchForm(ready(prerequisite));
  const explore = facts('Exploration: local tools');
  expect(within(explore).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    'A runtime prerequisite for this option is missing (EXPLORATION_HELPERS_UNQUALIFIED).',
    "The server's workflow workers and queue are full. Try again after current work finishes.",
  ]);
  expect(within(explore).getByText('EXPLORATION_HELPERS_UNQUALIFIED').tagName).toBe('CODE');
  expect(facts('Repair: configured agent').textContent)
    .toContain('The revisions this job recorded no longer have retained source, so this option has nothing to start from.');
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
});

it('names an unchecked prerequisite and an unrecognized reason code instead of guessing', () => {
  const unknown = withOption(withOption(prerequisite, 'workflow-reconstruct-agent', {
    prerequisite: { reasonCode: 'AGENT_UNINSPECTED', unknown: true },
  }), 'workflow-reconstruct-evidence-only', { reasons: ['FUTURE_REASON' as never] });
  launchForm(ready(unknown));
  expect(facts('Reconstruction: configured agent').textContent)
    .toContain('A runtime prerequisite for this option has not been checked yet (AGENT_UNINSPECTED).');
  expect(facts('Reconstruction: evidence only').textContent).toContain('The server reported a reason this page does not recognize (FUTURE_REASON).');
  expect(radio('Reconstruction: evidence only').disabled).toBe(true);
});

it('withholds an option the server did not report for this job', () => {
  launchForm(ready({ ...available, options: available.options.filter(option => option.capabilityId !== 'workflow-explore-tools') }));
  expect(radio('Exploration: local tools').disabled).toBe(true);
  expect(facts('Exploration: local tools').textContent)
    .toContain('The server did not report start checks for this option on this job, so it cannot start.');
});

it('lists only the input revisions the server admits for this job', async () => {
  const withRun = { ...emptyRuns, items: [{ ...fixture<Runs>('runs-page').items[0]!, jobId: job.jobId, runId: 'run_candidate_2',
    state: 'completed', resultRevisionId: 'revision_candidate_2' }, { ...fixture<Runs>('runs-page').items[0]!, jobId: job.jobId,
    runId: 'run_candidate_3', state: 'completed', resultRevisionId: 'revision_without_source_3' }] } as Runs;
  transport.get.mockImplementation(kind => kind === 'runs' ? Promise.resolve({ data: withRun }) : Promise.reject(new ApiClientError('timeout')));
  launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect([...select.options].map(option => option.value)).toEqual(['', 'revision_accepted_1', 'revision_candidate_2']);
});

it('falls back to reported states only when the server checks are unavailable or stale', () => {
  launchForm({ state: 'failed', retry: vi.fn() }, { ...job, status: 'running' });
  expect(screen.getAllByRole<HTMLInputElement>('radio').map(option => option.disabled)).toEqual([false, false, false, false]);
  expect(screen.getByRole('note').textContent).toContain('This job already has an active attempt.');
  expect(screen.queryByText('Can start now.')).toBeNull();
});

it('summarises each workflow on the overview from the server checks for this job', () => {
  render(<WorkflowAvailability runtime={runtime()} job={job} startControls={ready(prerequisite)} />);
  expect(screen.getByText(/The server checked this job's start guards when this page read them/)).toBeTruthy();
  expect(workflow('Reconstruction').getByText(/No option for this workflow can start for this job now/)).toBeTruthy();
  const agent = workflow('Reconstruction').getByText('workflow-reconstruct-agent').closest('li')!;
  const forJob = within(agent).getByText('For this job', { selector: 'dt' }).nextElementSibling!;
  expect(within(forJob as HTMLElement).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    'A runtime prerequisite for this option is missing (HARNESS_NOT_CONFIGURED).',
    "The server's workflow workers and queue are full. Try again after current work finishes.",
  ]);
  cleanup();
  render(<WorkflowAvailability runtime={runtime()} job={job} startControls={ready(available)} />);
  expect(workflow('Repair').getByText(/At least one option for this workflow can start for this job now/)).toBeTruthy();
  expect(workflow('Build').getByText('The server offers no start option for this workflow.')).toBeTruthy();
});

it('explains a stale or failed read and retries it without moving focus to the document', () => {
  const retry = vi.fn();
  const view = render(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'stale', retry }} />);
  expect(screen.getByText('This job changed while its start checks were read. Refresh the job to read them again.')).toBeTruthy();
  expect(screen.queryByText('For this job')).toBeNull();
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'failed', retry }} />);
  expect(screen.getByText(/This job's start checks could not be read/)).toBeTruthy();
  const button = screen.getByRole('button', { name: 'Read start checks again' });
  button.focus();
  fireEvent.click(button);
  expect(retry).toHaveBeenCalledTimes(1);
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'reading', retry }} />);
  expect(screen.getByRole('status').textContent).toBe("Reading this job's start checks from the server…");
  expect(document.activeElement?.classList.contains('start-controls-status')).toBe(true);
});

async function routeSession() {
  const session = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...launch, capabilities: allSupported, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await session.initialize({ kind: 'absent' });
  return session;
}

it('reads the start checks for each job observation and binds them to its version', async () => {
  const session = await routeSession();
  const versions = [job.version, 'job_version_2'];
  let observed = 0;
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'job') { const version = versions[Math.min(observed++, 1)]!; return Promise.resolve({ data: { ...job, version } }); }
    if (kind === 'workflowStartControls') {
      expect(path).toBe(`/jobs/${job.jobId}/start-controls`);
      // The second answer still names the first version: the job changed while the checks were read.
      return Promise.resolve({ data: activeRun });
    }
    if (kind === 'runs') return Promise.resolve({ data: emptyRuns });
    return Promise.reject(new ApiClientError('timeout'));
  });
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  try {
    render(<App basePath="/nested" session={session} />);
    expect(await screen.findByText(/The server checked this job's start guards/)).toBeTruthy();
    expect(workflow('Exploration').getAllByText(/This job already has an active attempt/).length).toBeGreaterThan(0);
    expect(radio('Exploration: local tools').disabled).toBe(true);
    fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
    expect(await screen.findByText('This job changed while its start checks were read. Refresh the job to read them again.')).toBeTruthy();
    // Stale checks offer no facts: the form falls back to the reported option states.
    await waitFor(() => expect(radio('Exploration: local tools').disabled).toBe(false));
    expect(transport.get.mock.calls.filter(call => call[0] === 'workflowStartControls')).toHaveLength(2);
    expect(transport.post).not.toHaveBeenCalled();
  } finally { session.dispose(); }
});

it('recovers from a failed read with an explicit retry', async () => {
  const session = await routeSession();
  const answers = [() => Promise.reject(new ApiClientError('timeout')), () => Promise.resolve({ data: prerequisite })];
  transport.get.mockImplementation(kind => {
    if (kind === 'job') return Promise.resolve({ data: job });
    if (kind === 'workflowStartControls') return answers.shift()!();
    return Promise.reject(new ApiClientError('timeout'));
  });
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  try {
    render(<App basePath="/nested" session={session} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Read start checks again' }));
    expect(await screen.findByText(/The server checked this job's start guards/)).toBeTruthy();
    expect(workflow('Exploration').getByText('EXPLORATION_HELPERS_UNQUALIFIED', { selector: 'dd code' })).toBeTruthy();
  } finally { session.dispose(); }
});
