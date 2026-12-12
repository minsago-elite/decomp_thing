import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { decodeResponse } from '../src/api/decode';
import { ApiClientError } from '../src/api/errors';
import type { Bootstrap, Capability, Job, Run, Runs, WorkflowStartControls, WorkflowStartOption } from '../src/api/generated';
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

const raw = (name: string) => readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8');
const fixture = <T,>(name: string) => (JSON.parse(raw(name)) as { data: T }).data;
const job = fixture<Job>('job-lossless');
const launch = fixture<Bootstrap>('bootstrap-workflow-launch');
const available = fixture<WorkflowStartControls>('start-controls-available');
const activeRun = fixture<WorkflowStartControls>('start-controls-active-run');
const prerequisite = fixture<WorkflowStartControls>('start-controls-prerequisite');
const emptyRuns: Runs = { ...fixture<Runs>('runs-page'), items: [], page: { limit: 200, pageNumber: 1, snapshotVersion: job.version, nextCursor: null } };
const ACTIVE = 'This job already has an active attempt. Wait for it to finish, or cancel it, before starting another.';
const QUEUE = "The server's workflow workers and queue are full. Try again after current work finishes.";
const BRIEF = 'This job already has an active attempt; see the note above.';
const COMPILATION = 'This server build cannot run this option: compiling generated C is not yet contained and qualified for production agent reconstruction. No setting on this server enables it.';
const VALIDATOR = 'This server build cannot run repair: its contained candidate validator is not yet qualified for production use. No setting on this server enables it.';
const HELPERS = 'This server build cannot run exploration: ownership and cancellation of its helper processes are not yet qualified for production use. No setting on this server enables it.';

/** Every launch option reported supported, so only the server's job checks can withhold one. */
const allSupported: Capability[] = launch.capabilities.map(capability => capability.launch
  ? { ...capability, state: 'supported', reasonCode: null, message: 'Ready.' } : capability);
function runtime(capabilities: Capability[] = allSupported): RuntimeSnapshot {
  const { applicationBuildId, uiBuildId, readiness, limits, runtime: facts } = launch;
  return { applicationBuildId, uiBuildId, readiness, capabilities, limits, runtime: facts };
}
const ready = (controls: WorkflowStartControls, refreshing = false): StartControlsView => ({ state: 'ready', controls, refreshing, retry: vi.fn() });
const withOption = (controls: WorkflowStartControls, id: string, change: Partial<WorkflowStartOption>): WorkflowStartControls =>
  ({ ...controls, options: controls.options.map(option => option.capabilityId === id ? { ...option, ...change } : option) });

function launchForm(view: StartControlsView | undefined, selected: Job = job, capabilities: Capability[] = allSupported) {
  const element = (next: StartControlsView | undefined) => <WorkflowLaunch job={selected} runtime={runtime(capabilities)} basePath="/nested/"
    session={{ csrf: () => 'a'.repeat(43) }} onRefresh={vi.fn()} onStarted={vi.fn()} {...(next ? { startControls: next } : {})} />;
  const result = render(element(view));
  return { ...result, update: (next: StartControlsView | undefined) => { result.rerender(element(next)); } };
}
function overview(view: StartControlsView, capabilities: Capability[] = allSupported, selected: Job = job) {
  return render(<>
    <WorkflowAvailability runtime={runtime(capabilities)} job={selected} startControls={view} />
    <WorkflowLaunch job={selected} runtime={runtime(capabilities)} basePath="/nested/" session={{ csrf: () => 'a'.repeat(43) }}
      onRefresh={vi.fn()} onStarted={vi.fn()} startControls={view} />
  </>);
}
const radio = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const facts = (label: string) => document.getElementById(radio(label).getAttribute('aria-describedby')!)!;
const workflow = (name: string) => within(screen.getByRole('heading', { name }).closest('li')!);
const row = (id: string) => {
  const report = screen.getByText(id, { selector: 'code' }).closest('li')!;
  return within(report).getByText('For this job', { selector: 'dt' }).nextElementSibling as HTMLElement;
};
const startButton = () => screen.getByRole('button', { name: /^Start/ });
const submitForm = () => { fireEvent.submit(startButton().closest('form')!); };

beforeEach(() => { transport.get.mockReset(); transport.post.mockReset(); });
afterEach(() => { cleanup(); });

it('offers every option the server admits for this job and says when the sandbox is checked at start', () => {
  launchForm(ready(available));
  expect(screen.getAllByRole<HTMLInputElement>('radio').map(option => option.disabled)).toEqual([false, false, false, false]);
  expect(facts('Exploration: local tools').textContent).toContain('Can start now.');
  expect(facts('Reconstruction: configured agent').textContent)
    .toContain('The server checks the sandbox helpers when you start this option, and refuses the start if they are unavailable.');
  expect(screen.queryByRole('note')).toBeNull();
});

it('withholds every option of a busy job and states the active attempt once, from the server fact', () => {
  // The job record still reads "uploaded"; only the server's ACTIVE_RUN guard says the job is busy.
  launchForm(ready(activeRun), { ...job, status: 'uploaded', latestRunId: 'run_latest_1' });
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
  expect(document.body.textContent.split(ACTIVE).length - 1).toBe(1);
  expect(screen.getByRole('note').textContent).toContain(ACTIVE);
  // Each withheld option still lists every server reason, pointing to the one note for the active attempt.
  expect(within(facts('Exploration: local tools')).getAllByRole('listitem').map(item => item.textContent)).toEqual([BRIEF]);
  expect(within(facts('Repair: configured agent')).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    BRIEF, 'This option starts from a revision this job recorded, and the job has none yet. Complete a reconstruction first.',
  ]);
  // The link names the job's latest recorded attempt; the server does not identify the active one.
  expect(screen.getByRole('link', { name: "Open this job's latest attempt" }).getAttribute('href')).toBe(`/nested/jobs/${job.jobId}/runs/run_latest_1`);
  expect(startButton()).toHaveProperty('disabled', true);
});

it('explains a missing prerequisite in the server sentence, then a full queue and an unretained input', () => {
  launchForm(ready(prerequisite));
  const explore = facts('Exploration: local tools');
  expect(within(explore).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    `${HELPERS} (EXPLORATION_HELPERS_UNQUALIFIED)`, QUEUE,
  ]);
  expect(within(explore).getByText('EXPLORATION_HELPERS_UNQUALIFIED').tagName).toBe('CODE');
  expect(facts('Repair: configured agent').textContent)
    .toContain('The revisions this job recorded no longer have retained source, so this option has nothing to start from.');
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
});

it('names an unchecked prerequisite and the retained attempt limit', () => {
  const limited = withOption(withOption(prerequisite, 'workflow-reconstruct-agent', {
    prerequisite: { reasonCode: 'AGENT_UNINSPECTED', unknown: true, message: 'The agent has not been started by an operator inspection.' },
  }), 'workflow-reconstruct-evidence-only', { reasons: ['STORE_LIMIT'] });
  launchForm(ready(limited));
  expect(facts('Reconstruction: configured agent').textContent)
    .toContain('A runtime prerequisite has not been checked yet: The agent has not been started by an operator inspection. (AGENT_UNINSPECTED)');
  expect(facts('Reconstruction: evidence only').textContent)
    .toContain('This job has reached its limit of retained attempts, so it cannot record another one.');
});

it('refuses an unknown reason at the decoder, so the read fails and nothing can start', () => {
  const unknown = JSON.parse(raw('start-controls-active-run')) as { data: WorkflowStartControls };
  (unknown.data.options[0]!.reasons as string[]).splice(0, 1, 'FUTURE_REASON');
  expect(() => decodeResponse(JSON.stringify(unknown), 'workflowStartControls')).toThrow(ApiClientError);
  expect(decodeResponse(raw('start-controls-active-run'), 'workflowStartControls').data.options).toHaveLength(4);
});

it('uses the server sentence for a prerequisite code this page does not recognize', () => {
  launchForm(ready(withOption(prerequisite, 'workflow-explore-tools', {
    prerequisite: { reasonCode: 'FUTURE_PREREQUISITE', unknown: false, message: 'A future helper is absent.' } })));
  expect(within(facts('Exploration: local tools')).getAllByRole('listitem')[0]!.textContent)
    .toBe('A runtime prerequisite is missing: A future helper is absent. (FUTURE_PREREQUISITE)');
});

it('names a reason this page does not recognize instead of guessing', () => {
  // Only an out-of-contract producer could deliver this; the view still degrades to the literal code.
  launchForm(ready(withOption(activeRun, 'workflow-explore-tools', { reasons: ['FUTURE_REASON' as never] })));
  expect(facts('Exploration: local tools').textContent).toContain('The server reported a reason this page does not recognize (FUTURE_REASON).');
});

it('withholds an option the server did not report for this job', () => {
  launchForm(ready({ ...available, options: available.options.filter(option => option.capabilityId !== 'workflow-explore-tools') }));
  expect(radio('Exploration: local tools').disabled).toBe(true);
  expect(facts('Exploration: local tools').textContent)
    .toContain('The server did not report start checks for this option on this job, so it cannot start.');
});

it.each<Partial<WorkflowStartOption>>([
  { harnessCapabilityId: 'agent-acp' },
  { workflow: 'repair' },
])('requires the start checks to match the exact launch option (%j)', change => {
  const controls = withOption(available, 'workflow-reconstruct-evidence-only', change);
  overview(ready(controls));
  const candidate = radio('Reconstruction: evidence only');
  expect(candidate.disabled).toBe(true);
  expect(facts('Reconstruction: evidence only').textContent)
    .toContain('The server did not report start checks for this option on this job, so it cannot start.');
  expect(row('workflow-reconstruct-evidence-only').textContent)
    .toContain('The server did not report start checks for this option on this job, so it cannot start.');
  expect(radio('Exploration: local tools').disabled).toBe(false);
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
});

it.each<[string, StartControlsView | undefined]>([
  ['no checks', undefined],
  ['a read in progress', { state: 'reading', retry: vi.fn() }],
  ['a failed read', { state: 'failed', failureCode: null, retry: vi.fn() }],
  ['a stale read', { state: 'stale', retry: vi.fn() }],
])('never starts with %s, even for an idle job the session reports ready', (_label, view) => {
  launchForm(view);
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
  expect(screen.getByText(/Starting needs this job's current start checks from the server/)).toBeTruthy();
  expect(startButton()).toHaveProperty('disabled', true);
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
});

it('keeps a chosen option explained but not startable while its checks are read again', () => {
  const { update } = launchForm(ready(available));
  fireEvent.click(radio('Reconstruction: evidence only'));
  expect(startButton()).toHaveProperty('disabled', false);
  update(ready(available, true));
  // The previous result is labelled as such, and says it cannot start until the new read settles.
  expect(radio('Reconstruction: evidence only').checked).toBe(true);
  expect(facts('Reconstruction: evidence only').textContent).toContain('Reported state: supportedPrevious result, being read again:'
    + 'The previous check allowed this option. Waiting for the new result.');
  expect(screen.queryByText('Can start now.')).toBeNull();
  expect(startButton()).toHaveProperty('disabled', true);
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
});

it.each(['option', 'start'])('recovers focus when a reread disables the focused %s control', kind => {
  const { update } = launchForm(ready(available));
  const option = radio('Reconstruction: evidence only');
  fireEvent.click(option);
  const control = kind === 'option' ? option : startButton();
  expect(control).toHaveProperty('disabled', false);
  control.focus();
  update(ready(available, true));
  expect(control).toHaveProperty('disabled', true);
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
  update(ready(available));
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
});

it('uses the re-reading state consistently in the summary, report row and form', () => {
  overview(ready(available, true));
  for (const name of ['Exploration', 'Reconstruction', 'Repair']) {
    expect(workflow(name).getByText(/Reading this job's start checks again. The previous result is shown below/)).toBeTruthy();
  }
  expect(row('workflow-explore-tools').textContent).toBe('Previous result, being read again:'
    + 'The previous check allowed this option. Waiting for the new result.');
  expect(screen.queryByText(/At least one option for this workflow can start/)).toBeNull();
  expect(screen.queryByText('Can start now.')).toBeNull();
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => option.disabled)).toBe(true);
  cleanup();
  // A previous refusal keeps its reasons, labelled as the previous result.
  overview(ready(prerequisite, true));
  expect(row('workflow-reconstruct-agent').textContent).toMatch(/^Previous result, being read again:Cannot start now:/);
});

function candidateRuns(...revisions: string[]): Runs {
  const base = fixture<Runs>('runs-page').items[0]!;
  return { ...emptyRuns, items: revisions.map((revision, index): Run => ({ ...base, jobId: job.jobId, runId: `run_candidate_${index}`,
    state: 'completed', resultRevisionId: revision })) };
}

it('lists only the input revisions the server admits for this job', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2', 'revision_without_source_3') }) : Promise.reject(new ApiClientError('timeout')));
  launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect([...select.options].map(option => option.value)).toEqual(['', 'revision_accepted_1', 'revision_candidate_2']);
});

it('keeps a withdrawn revision in a choose-again state that only a new choice clears', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const selected = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const { update } = launchForm(ready(available), selected);
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  fireEvent.change(select, { target: { value: 'revision_candidate_2' } });
  expect(screen.getByRole('region', { name: 'Configuration to submit' }).textContent).toContain('revision_candidate_2');
  // The same job version, read again: its retained source is gone, so the server no longer admits that revision.
  update(ready(withOption(available, 'workflow-repair-agent', { inputRevisionIds: ['revision_accepted_1'] })));
  const current = screen.getByLabelText<HTMLSelectElement>('Input revision');
  expect(current.value).toBe('#choose-again');
  expect(current.selectedOptions[0]!.textContent).toBe('Choose an input again');
  expect(current.getAttribute('aria-invalid')).toBe('true');
  expect(screen.getByText('The selected revision is no longer accepted for this job. Choose an input again before starting.')).toBeTruthy();
  expect(screen.queryByRole('region', { name: 'Configuration to submit' })).toBeNull();
  // A later read admits it again: it is not restored without the user choosing it.
  update(ready(available));
  expect(screen.getByLabelText<HTMLSelectElement>('Input revision').value).toBe('#choose-again');
  expect(startButton()).toHaveProperty('disabled', true);
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText('Input revision'), { target: { value: 'revision_candidate_2' } });
  expect(screen.getByLabelText('Input revision').getAttribute('aria-invalid')).toBeNull();
  expect(startButton()).toHaveProperty('disabled', false);
});

/** An option whose input is the uploaded binary or, optionally, the job's accepted revision. */
const acceptedOptional: Capability = {
  ...allSupported.find(capability => capability.id === 'workflow-reconstruct-evidence-only')!,
  id: 'workflow-validate-accepted', workflows: ['validate'],
  launch: { ...allSupported.find(capability => capability.id === 'workflow-reconstruct-evidence-only')!.launch!, input: 'accepted-optional' },
};
const acceptedOption: WorkflowStartOption = { capabilityId: 'workflow-validate-accepted', workflow: 'validate', harnessCapabilityId: 'evidence-only',
  available: true, reasons: [], prerequisite: null, checkedAtStart: false, inputRevisionIds: ['revision_accepted_1'] };
const withAccepted = (inputs: string[]): WorkflowStartControls => ({ ...available, options: [...available.options, { ...acceptedOption, inputRevisionIds: inputs }] });

it('recovers a withdrawn accepted revision by an explicit choice of the uploaded binary', async () => {
  transport.get.mockImplementation(kind => kind === 'runs' ? Promise.resolve({ data: candidateRuns() }) : Promise.reject(new ApiClientError('timeout')));
  const selected = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const { update } = launchForm(ready(withAccepted(['revision_accepted_1'])), selected, [...allSupported, acceptedOptional]);
  fireEvent.click(radio('Validation: evidence only'));
  fireEvent.change(await screen.findByLabelText('Input revision'), { target: { value: 'revision_accepted_1' } });
  expect(startButton()).toHaveProperty('disabled', false);
  update(ready(withAccepted([])));
  const current = screen.getByLabelText<HTMLSelectElement>('Input revision');
  expect(current.value).toBe('#choose-again');
  expect([...current.options].map(option => option.textContent)).toEqual(['Choose an input again', 'The uploaded binary']);
  expect(screen.getByText('The selected revision is no longer accepted for this job, and no other revision is. Choose the uploaded binary before starting.')).toBeTruthy();
  expect(startButton()).toHaveProperty('disabled', true);
  // Choosing the uploaded binary is a change from the placeholder, so it clears the error and can start.
  fireEvent.change(current, { target: { value: '' } });
  expect(current.getAttribute('aria-invalid')).toBeNull();
  expect(screen.queryByText(/no longer accepted for this job/)).toBeNull();
  expect(startButton()).toHaveProperty('disabled', false);
});

it.each<[string, StartControlsView]>([
  ['a failed read', { state: 'failed', failureCode: null, retry: vi.fn() }],
  ['a read for another job version', { state: 'stale', retry: vi.fn() }],
])('says revisions await the checks after %s, never that the job has none', async (_label, view) => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const selected = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const { update } = launchForm(ready(withAccepted(['revision_accepted_1'])), selected, [...allSupported, acceptedOptional]);
  fireEvent.click(radio('Repair: configured agent'));
  fireEvent.change(await screen.findByLabelText<HTMLSelectElement>('Input revision'), { target: { value: 'revision_candidate_2' } });
  update(view);
  expect(screen.getByText("The revisions this option can start from are listed once this job's start checks have been read.")).toBeTruthy();
  expect(screen.queryByText(/has no recorded revision yet/)).toBeNull();
  expect(screen.queryByText(/no longer accepted/)).toBeNull();
  expect(document.querySelector('[aria-invalid="true"]')).toBeNull();
  // An accepted-optional choice that is still valid is not marked invalid either.
  update(ready(withAccepted(['revision_accepted_1'])));
  fireEvent.click(radio('Validation: evidence only'));
  fireEvent.change(await screen.findByLabelText('Input revision'), { target: { value: 'revision_accepted_1' } });
  update(view);
  expect(screen.getByText("The revisions this option can start from are listed once this job's start checks have been read.")).toBeTruthy();
  expect(document.querySelector('[aria-invalid="true"]')).toBeNull();
  expect(startButton()).toHaveProperty('disabled', true);
});

it('uses one decision for summary, row and form when the session reports ready but the server refuses', () => {
  overview(ready(prerequisite));
  expect(workflow('Reconstruction').getByText(/No option for this workflow can start for this job now/)).toBeTruthy();
  expect(within(row('workflow-reconstruct-agent')).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    `${COMPILATION} (MODULE_COMPILATION_UNQUALIFIED)`, QUEUE,
  ]);
  expect(radio('Reconstruction: configured agent').disabled).toBe(true);
  expect(within(facts('Reconstruction: configured agent')).getAllByRole('listitem')[0]!.textContent)
    .toBe(`${COMPILATION} (MODULE_COMPILATION_UNQUALIFIED)`);
});

it('uses one decision for summary, row and form when the session report is older than the server checks', () => {
  // The session report still says the agent harness is not configured; the server's newer read found nothing missing.
  overview(ready(available), launch.capabilities);
  const older = /this page's runtime report is older and still says this option is not ready/;
  expect(within(row('workflow-repair-agent')).getByText(older)).toBeTruthy();
  expect(within(row('workflow-repair-agent')).queryByText('Can start now.')).toBeNull();
  // One coherent summary: the runtime report is older, not "each option below says what is missing".
  expect(workflow('Repair').getByText(/This page's runtime report is older than the server's checks for this job/)).toBeTruthy();
  expect(workflow('Repair').queryByText(/Each option below says what is missing/)).toBeNull();
  expect(radio('Repair: configured agent').disabled).toBe(true);
  expect(facts('Repair: configured agent').textContent).toMatch(older);
  // Options both reports admit stay startable, so the summary for that workflow agrees.
  expect(workflow('Exploration').getByText(/can start for this job now/)).toBeTruthy();
  expect(radio('Exploration: local tools').disabled).toBe(false);
  // The session report's own code is shown once, not repeated by the server's matching prerequisite.
  const refused = withOption(available, 'workflow-repair-agent', { available: false, reasons: ['WORKFLOW_PREREQUISITE_UNAVAILABLE'],
    prerequisite: { reasonCode: 'REPAIR_VALIDATOR_UNQUALIFIED', unknown: false, message: 'The repair validator is unqualified.' }, inputRevisionIds: [] });
  cleanup();
  overview(ready(refused), launch.capabilities);
  expect(row('workflow-repair-agent').textContent).toBe(`Cannot start now:${VALIDATOR}`);
});

it('bases input guidance on the revisions the server admits', () => {
  overview(ready(prerequisite), allSupported, { ...job, acceptedRevisionId: 'revision_accepted_1' });
  const input = (id: string) => within(screen.getByText(id, { selector: 'code' }).closest('li')!).getByText('Input revision', { selector: 'dt' })
    .nextElementSibling!.textContent;
  expect(input('workflow-repair-agent')).toBe('Required. The server reports no revision recorded by this job that this workflow can start from.');
  cleanup();
  overview(ready(available), allSupported, { ...job, acceptedRevisionId: 'revision_accepted_1' });
  expect(input('workflow-repair-agent'))
    .toBe('Required. The server accepts these revisions recorded by this job: revision_accepted_1, revision_candidate_2. Choose one in the start form.');
});

it('announces each settled read in one persistent status line and retries without dropping focus', () => {
  const retry = vi.fn();
  const view = render(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'reading', retry }} />);
  const region = screen.getByRole('status');
  expect(region.tagName).toBe('P');
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={ready(available)} />);
  expect(screen.getByRole('status')).toBe(region);
  expect(region.textContent).toMatch(/The server checked this job's start guards/);
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'stale', retry }} />);
  expect(screen.getByRole('status')).toBe(region);
  expect(region.textContent).toBe('This job changed while its start checks were read. Refresh the job to read them again; nothing can start until then.');
  expect(screen.queryByRole('button', { name: 'Read start checks again' })).toBeNull();
  expect(screen.queryByText('For this job')).toBeNull();
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'failed', failureCode: 'RECOVERY_REQUIRED', retry }} />);
  expect(region.textContent).toContain('Storage needs reconciliation after an uncertain write.');
  const button = screen.getByRole('button', { name: 'Read start checks again' });
  button.focus(); fireEvent.click(button);
  expect(retry).toHaveBeenCalledTimes(1);
  view.rerender(<WorkflowAvailability runtime={runtime()} job={job} startControls={{ state: 'reading', retry }} />);
  expect(screen.getByRole('status')).toBe(region);
  expect(document.activeElement).toBe(region);
});

async function routeSession(capabilities: Capability[] = allSupported, base: Bootstrap = launch) {
  const session = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...base, capabilities, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await session.initialize({ kind: 'absent' });
  return session;
}

it('reads the start checks for each job observation, keeps them while re-reading, and binds them to its version', async () => {
  const session = await routeSession();
  const versions = [job.version, job.version, 'job_version_2'];
  let observed = 0;
  let answer!: (value: unknown) => void;
  const controls: (() => Promise<unknown>)[] = [
    () => Promise.resolve({ data: activeRun }),
    () => new Promise(resolve => { answer = resolve; }),
    // The third answer still names the first version: the job changed while the checks were read.
    () => Promise.resolve({ data: activeRun }),
  ];
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'job') return Promise.resolve({ data: { ...job, version: versions[Math.min(observed++, 2)]! } });
    if (kind === 'workflowStartControls') { expect(path).toBe(`/jobs/${job.jobId}/start-controls`); return controls.shift()!(); }
    if (kind === 'runs') return Promise.resolve({ data: emptyRuns });
    return Promise.reject(new ApiClientError('timeout'));
  });
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  try {
    render(<App basePath="/nested" session={session} />);
    expect(await screen.findByText(/The server checked this job's start guards/)).toBeTruthy();
    expect(within(row('workflow-explore-tools')).getByText(ACTIVE)).toBeTruthy();
    fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
    // Same job version, read again: the previous explanations stay while the new read is in flight.
    await waitFor(() => expect(screen.getAllByRole('status').some(line => /Reading this job's start checks again/.test(line.textContent))).toBe(true));
    expect(within(row('workflow-explore-tools')).getByText(ACTIVE)).toBeTruthy();
    await waitFor(() => expect(transport.get.mock.calls.filter(call => call[0] === 'workflowStartControls')).toHaveLength(2));
    await act(async () => { answer({ data: available }); await Promise.resolve(); });
    expect(await screen.findByText(/The server checked this job's start guards/)).toBeTruthy();
    expect(radio('Exploration: local tools').disabled).toBe(false);
    fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
    expect(await screen.findByText(/This job changed while its start checks were read/)).toBeTruthy();
    // Stale checks admit nothing.
    await waitFor(() => expect(radio('Exploration: local tools').disabled).toBe(true));
    expect(transport.get.mock.calls.filter(call => call[0] === 'workflowStartControls')).toHaveLength(3);
    expect(transport.post).not.toHaveBeenCalled();
  } finally { session.dispose(); }
});

it.each([false, true])('rereads the owning job controls once and clears the refused choice (readiness expired: %s)', async expired => {
  const session = await routeSession();
  const refused = withOption(available, 'workflow-explore-tools', {
    available: false, checkedAtStart: false, reasons: ['WORKFLOW_PREREQUISITE_UNAVAILABLE'],
    prerequisite: { reasonCode: 'SANDBOX_HELPER_MISSING', unknown: false, message: 'The sandbox helpers are unavailable.' },
  });
  const expiredControls = { ...withOption(available, 'workflow-explore-tools', { checkedAtStart: true }), readinessObserved: false };
  const observations = [available, expired ? expiredControls : refused];
  transport.get.mockImplementation((kind, path) => {
    if (kind === 'job') return Promise.resolve({ data: job });
    if (kind === 'workflowStartControls') {
      expect(path).toBe(`/jobs/${job.jobId}/start-controls`);
      return Promise.resolve({ data: observations.shift()! });
    }
    if (kind === 'runs') return Promise.resolve({ data: emptyRuns });
    return Promise.reject(new ApiClientError('timeout'));
  });
  transport.post.mockRejectedValue(new ApiClientError('http_error', {
    status: 503, serverCode: 'CAPABILITY_UNAVAILABLE', startPrerequisite: 'SANDBOX_HELPER_MISSING',
  }));
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  try {
    render(<App basePath="/nested" session={session} />);
    await waitFor(() => expect(radio('Exploration: local tools').disabled).toBe(false));
    fireEvent.click(radio('Exploration: local tools'));
    fireEvent.click(startButton());
    expect(await screen.findByText(/The sandbox helpers this option needs are unavailable/, { selector: '[role="alert"]' })).toBeTruthy();
    await waitFor(() => expect(facts('Exploration: local tools').textContent).toContain(expired
      ? "The server checks this option's runtime prerequisites" : 'SANDBOX_HELPER_MISSING'));
    expect(radio('Exploration: local tools').disabled).toBe(!expired);
    expect(radio('Exploration: local tools').checked).toBe(false);
    expect(startButton()).toHaveProperty('disabled', true);
    expect(transport.get.mock.calls.filter(call => call[0] === 'workflowStartControls')).toHaveLength(2);
    expect(transport.get.mock.calls.filter(call => call[0] === 'job')).toHaveLength(1);
    expect(transport.post).toHaveBeenCalledOnce();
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
    const retry = await screen.findByRole('button', { name: 'Read start checks again' });
    const line = screen.getByText(/This job's start checks could not be read/);
    expect(line.getAttribute('role')).toBe('status');
    retry.focus(); fireEvent.click(retry);
    // The same status line settles in place, and keeps focus once the retry button is gone.
    await waitFor(() => expect(line.textContent).toMatch(/The server checked this job's start guards/));
    expect(document.activeElement).toBe(line);
    expect(within(row('workflow-explore-tools')).getByText('EXPLORATION_HELPERS_UNQUALIFIED')).toBeTruthy();
  } finally { session.dispose(); }
});

it('never reads start checks when the production bootstrap reports no launchable option', async () => {
  const production = fixture<Bootstrap>('bootstrap');
  expect(production.capabilities.some(capability => capability.launch != null)).toBe(false);
  const session = await routeSession(production.capabilities, production);
  transport.get.mockImplementation(kind => kind === 'job' ? Promise.resolve({ data: job }) : Promise.reject(new ApiClientError('timeout')));
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  try {
    render(<App basePath="/nested" session={session} />);
    expect(await screen.findByRole('heading', { name: 'Workflow availability for this job' })).toBeTruthy();
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
    expect(transport.get.mock.calls.map(call => call[0])).not.toContain('workflowStartControls');
    expect(screen.queryByText(/start checks/)).toBeNull();
  } finally { session.dispose(); }
});

it('explains every start reason the contract defines', () => {
  const reasons = ['RECOVERY_REQUIRED', 'SERVICE_STOPPED', 'UPLOAD_CAPACITY', 'WORKFLOW_PREREQUISITE_UNAVAILABLE', 'ACTIVE_RUN',
    'CAPACITY_UNAVAILABLE', 'INPUT_REVISION_REQUIRED', 'STORE_LIMIT'] as const;
  launchForm(ready(withOption(withOption(available, 'workflow-explore-tools', { available: false, reasons: [...reasons],
    prerequisite: { reasonCode: 'GHIDRA_MISSING', unknown: false, message: 'The bundled Ghidra distribution is not present.' } }),
  'workflow-reconstruct-evidence-only', { available: false, reasons: ['INPUT_REVISION_UNAVAILABLE'] })));
  expect(within(facts('Exploration: local tools')).getAllByRole('listitem').map(item => item.textContent)).toEqual([
    'Storage needs reconciliation after an uncertain write. Restart the server to reconcile it before new work starts.',
    'The server is shutting down, so it starts no new work.',
    'An upload is in progress. New work can start after it finishes.',
    'The bundled Ghidra distribution is missing from this server. Reinstall the complete application, then reload this page. (GHIDRA_MISSING)',
    BRIEF, QUEUE,
    'This option starts from a revision this job recorded, and the job has none yet. Complete a reconstruction first.',
    'This job has reached its limit of retained attempts, so it cannot record another one.',
  ]);
  expect(facts('Reconstruction: evidence only').textContent).toContain('Run a new reconstruction to record a revision with retained source.');
  expect(document.body.textContent).not.toMatch(/does not recognize/);
});

it.each([
  ['PREREQUISITES_UNKNOWN', true, /whether it can run is unknown. Reload the page to read readiness again\. \(PREREQUISITES_UNKNOWN\)$/],
  ['MODULE_COMPILATION_UNQUALIFIED', false, /This server build cannot run this option/],
  ['REPAIR_VALIDATOR_UNQUALIFIED', false, /This server build cannot run repair/],
  ['HARNESS_CONFIGURATION_INVALID', false, /An operator must correct it/],
  ['HARNESS_UNSUPPORTED', false, /select a supported harness/],
  ['AGENT_PREFLIGHT_FAILED', false, /An operator must check the agent configuration and run the agent inspection again, then reload/],
  ['SANDBOX_HELPER_MISSING', false, /check that they are installed, executable and supported by this host/],
  ['SANDBOX_HELPER_UNCHECKED', true, /The server checks them when you start this option, once its other prerequisites hold/],
])('explains the %s prerequisite with its own next step', (code, unknown, text) => {
  launchForm(ready(withOption(prerequisite, 'workflow-explore-tools', { prerequisite: { reasonCode: code, unknown, message: 'Server sentence.' } })));
  const item = within(facts('Exploration: local tools')).getAllByRole('listitem')[0]!.textContent;
  expect(item).toMatch(text);
  expect(item).toContain(`(${code})`);
  expect(item).not.toMatch(/runtime prerequisite is missing/);
});

it('explains the server checks under mixed session states for each option', () => {
  // bootstrap-workflow-launch: exploration and evidence-only supported, both agent options HARNESS_NOT_CONFIGURED.
  overview(ready(activeRun), launch.capabilities);
  for (const id of ['workflow-explore-tools', 'workflow-reconstruct-agent', 'workflow-reconstruct-evidence-only']) {
    expect(within(row(id)).getAllByRole('listitem').map(item => item.textContent)).toEqual([ACTIVE]);
  }
  expect(workflow('Reconstruction').getByText(/No option for this workflow can start for this job now/)).toBeTruthy();
  // The withheld agent option carries the server's job guard, not only its session-reported harness state.
  expect(within(facts('Reconstruction: configured agent')).getAllByRole('listitem').map(item => item.textContent)).toEqual([BRIEF]);
  expect(within(facts('Repair: configured agent')).getAllByRole('listitem').map(item => item.textContent)).toEqual([BRIEF,
    'This option starts from a revision this job recorded, and the job has none yet. Complete a reconstruction first.']);
});

it('clears a choice the server refuses and never restores it or an unadmitted revision on a later read', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const selected = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const { update } = launchForm(ready(available), selected);
  fireEvent.click(radio('Repair: configured agent'));
  fireEvent.change(await screen.findByLabelText<HTMLSelectElement>('Input revision'), { target: { value: 'revision_candidate_2' } });
  update({ state: 'failed', failureCode: null, retry: vi.fn() });
  expect(startButton()).toHaveProperty('disabled', true);
  // Ready again, but without that revision: it is not restored as a submitted input.
  update(ready(withOption(available, 'workflow-repair-agent', { inputRevisionIds: ['revision_accepted_1'] })));
  expect((await screen.findByLabelText<HTMLSelectElement>('Input revision')).value).toBe('#choose-again');
  expect(screen.queryByRole('region', { name: 'Configuration to submit' })).toBeNull();
  // A settled refusal ends the choice; a later admitting read leaves nothing selected.
  update(ready(withOption(available, 'workflow-repair-agent', { available: false, reasons: ['CAPACITY_UNAVAILABLE'], inputRevisionIds: [] })));
  expect(radio('Repair: configured agent').checked).toBe(false);
  update({ state: 'failed', failureCode: null, retry: vi.fn() });
  update(ready(available));
  expect(radio('Repair: configured agent').checked).toBe(false);
  expect(screen.getByText('Select a workflow option to review its settings.')).toBeTruthy();
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
});

it('records a withdrawal while a start is outstanding, so a later readmission never restores the choice', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  let refuse!: (failure: unknown) => void;
  transport.post.mockImplementation(() => new Promise((_, reject) => { refuse = reject; }));
  const { update } = launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  fireEvent.change(await screen.findByLabelText<HTMLSelectElement>('Input revision'), { target: { value: 'revision_candidate_2' } });
  fireEvent.click(startButton());
  expect(transport.post).toHaveBeenCalledOnce();
  // Both reads settle while the start is outstanding: one withdraws the revision, the next admits it again.
  update(ready(withOption(available, 'workflow-repair-agent', { inputRevisionIds: ['revision_accepted_1'] })));
  update(ready(available));
  await act(async () => { refuse(new ApiClientError('http_error', { status: 409 })); await Promise.resolve(); });
  await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
  const current = screen.getByLabelText<HTMLSelectElement>('Input revision');
  expect(current.value).toBe('#choose-again');
  expect(screen.getByText('The selected revision is no longer accepted for this job. Choose an input again before starting.')).toBeTruthy();
  expect(startButton()).toHaveProperty('disabled', true);
  expect(transport.post).toHaveBeenCalledOnce();
});

it('starts from the uploaded binary when the history read fails but the start checks admit the option', async () => {
  transport.get.mockImplementation(() => Promise.reject(new ApiClientError('timeout')));
  transport.post.mockImplementation(() => new Promise(() => undefined));
  launchForm(ready(withAccepted(['revision_accepted_1'])), { ...job, acceptedRevisionId: 'revision_accepted_1' }, [...allSupported, acceptedOptional]);
  fireEvent.click(radio('Validation: evidence only'));
  expect(await screen.findByText(/The revisions recorded by this job could not be loaded/)).toBeTruthy();
  expect(screen.getByRole('region', { name: 'Configuration to submit' }).textContent).toContain('The uploaded binary');
  expect(startButton()).toHaveProperty('disabled', false);
  fireEvent.click(startButton());
  expect(transport.post.mock.calls[0]![3]).toMatchObject({ workflow: 'validate', inputRevisionId: null });
});

it('keeps the revision list visible while the same job version is read again', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const { update } = launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  fireEvent.change(select, { target: { value: 'revision_candidate_2' } });
  select.focus();
  update(ready(available, true));
  expect(screen.getByLabelText('Input revision')).toBe(select);
  expect(select.value).toBe('revision_candidate_2');
  expect(document.activeElement).toBe(select);
  expect(screen.queryByText(/listed once this job's start checks have been read/)).toBeNull();
  expect(startButton()).toHaveProperty('disabled', true);
});

it('leaves runtime prerequisites to the start when the server has no current readiness observation', () => {
  const unobserved = fixture<WorkflowStartControls>('start-controls-unobserved');
  overview(ready(unobserved));
  expect(screen.getByRole('status').textContent).toMatch(/It had no current readiness observation, so it checks each option's runtime prerequisites when you start it/);
  const checkedAtStart = "Can start now. The server checks this option's runtime prerequisites when you start it.";
  expect(row('workflow-reconstruct-agent').textContent).toBe(checkedAtStart);
  expect(radio('Reconstruction: configured agent').disabled).toBe(false);
  expect(facts('Reconstruction: configured agent').textContent).toContain(checkedAtStart);
  // Build gates stay definite without an observation.
  expect(row('workflow-repair-agent').textContent).toBe(`Cannot start now:${VALIDATOR} (REPAIR_VALIDATOR_UNQUALIFIED)`);
  expect(radio('Repair: configured agent').disabled).toBe(true);
  cleanup();
  // A session report that says not ready is not overridden by an unobserved read, and the copy says so.
  overview(ready(unobserved), launch.capabilities);
  expect(row('workflow-reconstruct-agent').textContent).toMatch(/the server has no current readiness observation to confirm or replace it/);
  expect(workflow('Reconstruction').queryByText(/older than the server's checks/)).toBeNull();
});

it('never points to a readiness or inspection control the page does not have', async () => {
  const copy = await import('../src/copy/job');
  const texts = [...Object.values(copy.startEligibilityCopy), ...Object.values(copy.prerequisiteCopy), ...Object.values(copy.startReasonCopy)];
  expect(texts.filter(text => /Runtime page/.test(text))).toEqual([]);
});

/** Chrome blurs a focused control when its fieldset is disabled, without moving focus anywhere (as in workflow-launch). */
const chromeBlurIfDisabled = (control: HTMLElement) => {
  if (!control.matches(':disabled') || document.activeElement !== control) return;
  const actual = Object.getOwnPropertyDescriptor(Document.prototype, 'activeElement')!;
  let blurred = true;
  Object.defineProperty(document, 'activeElement', { configurable: true,
    get(this: Document) { const focused = actual.get!.call(this) as Element | null; return blurred && focused === control ? this.body : focused; } });
  const focus = control.focus.bind(control);
  control.focus = (options?: FocusOptions) => { blurred = false; focus(options); };
  control.dispatchEvent(new FocusEvent('focusout', { bubbles: true, relatedTarget: null }));
  control.dispatchEvent(new FocusEvent('blur'));
};

const refuseEvidence = (controls: WorkflowStartControls) =>
  withOption(controls, 'workflow-reconstruct-evidence-only', { available: false, reasons: ['CAPACITY_UNAVAILABLE'] });

it('moves focus to the form heading when a refusal removes the focused settings control', async () => {
  const { update } = launchForm(ready(available));
  fireEvent.click(radio('Reconstruction: evidence only'));
  const limit = screen.getByLabelText<HTMLInputElement>('Wall-clock limit (ms)');
  limit.focus();
  expect(document.activeElement).toBe(limit);
  update(ready(refuseEvidence(available)));
  await waitFor(() => expect(screen.queryByLabelText('Wall-clock limit (ms)')).toBeNull());
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
});

it('keeps the start answer focus target when a refusal arrives while the start is outstanding', async () => {
  let refuse!: (failure: unknown) => void;
  transport.post.mockImplementation(() => new Promise((_, reject) => { refuse = reject; }));
  const { update } = launchForm(ready(available));
  fireEvent.click(radio('Reconstruction: evidence only'));
  const limit = screen.getByLabelText<HTMLInputElement>('Wall-clock limit (ms)');
  limit.focus();
  fireEvent.submit(startButton().closest('form')!);
  expect(transport.post).toHaveBeenCalledOnce();
  // A background read refuses the option while the start is outstanding; then the start is refused.
  update(ready(refuseEvidence(available)));
  await act(async () => { refuse(new ApiClientError('http_error', { status: 429 })); await Promise.resolve(); });
  await waitFor(() => expect(screen.queryByLabelText('Wall-clock limit (ms)')).toBeNull());
  // The start's own settlement (its refusal notice) wins over the background refusal's heading.
  const notice = screen.getByRole('alert');
  expect(notice.textContent).toMatch(/workflow capacity/);
  expect(document.activeElement).toBe(notice);
});

it('accepts an older v1 response without readinessObserved and treats its facts as definite', () => {
  // The prior v1 shape names a runtime prerequisite without the field; only an explicit false restricts that.
  const legacy = decodeResponse(raw('start-controls-legacy-observation-omitted'), 'workflowStartControls').data;
  expect('readinessObserved' in legacy).toBe(false);
  expect(legacy.options.find(option => option.capabilityId === 'workflow-reconstruct-agent')!.prerequisite!.reasonCode).toBe('HARNESS_NOT_CONFIGURED');
  // An explicit false still allows only build gates.
  const unobserved = JSON.parse(raw('start-controls-legacy-observation-omitted')) as { data: WorkflowStartControls };
  unobserved.data.readinessObserved = false;
  expect(() => decodeResponse(JSON.stringify(unobserved), 'workflowStartControls')).toThrow(ApiClientError);
  overview(ready(legacy));
  expect(screen.getByRole('status').textContent).toMatch(/against its current readiness observation/);
  expect(within(row('workflow-reconstruct-agent')).getAllByRole('listitem')[0]!.textContent)
    .toBe('No agent harness is configured on the server. An operator must configure one, then reload this page. (HARNESS_NOT_CONFIGURED)');
  expect(screen.queryByText(/checks this option's runtime prerequisites when you start it/)).toBeNull();
});

it('records a withdrawal from the settled inputs while a version change reloads the history', async () => {
  let historyReads = 0;
  let history!: (value: unknown) => void;
  transport.get.mockImplementation(kind => {
    if (kind !== 'runs') return Promise.reject(new ApiClientError('timeout'));
    // The newer version's history arrives only after both of its checks settled, so the form had no list meanwhile.
    return historyReads++ === 0 ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : new Promise(resolve => { history = resolve; });
  });
  let refuse!: (failure: unknown) => void;
  transport.post.mockImplementation(() => new Promise((_, reject) => { refuse = reject; }));
  const first = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const second = { ...first, version: 'job_version_2' };
  const element = (selected: Job, view: StartControlsView) => <WorkflowLaunch job={selected} runtime={runtime()} basePath="/nested/"
    session={{ csrf: () => 'a'.repeat(43) }} onRefresh={vi.fn()} onStarted={vi.fn()} startControls={view} />;
  const at = (version: string, controls: WorkflowStartControls) => ready({ ...controls, jobVersion: version });
  const view = render(element(first, at(first.version, available)));
  fireEvent.click(radio('Repair: configured agent'));
  fireEvent.change(await screen.findByLabelText<HTMLSelectElement>('Input revision'), { target: { value: 'revision_candidate_2' } });
  fireEvent.click(startButton());
  // The start is outstanding, so the newer version keeps the selection; its checks withdraw, then readmit, the revision.
  view.rerender(element(second, at(second.version, withOption(available, 'workflow-repair-agent', { inputRevisionIds: ['revision_accepted_1'] }))));
  view.rerender(element(second, at(second.version, available)));
  await act(async () => { refuse(new ApiClientError('http_error', { status: 409 })); await Promise.resolve(); });
  await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
  await act(async () => { history({ data: { ...candidateRuns('revision_candidate_2'), page: { ...emptyRuns.page, snapshotVersion: second.version } } }); await Promise.resolve(); });
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  // The withdrawal was recorded from the settled inputs: the readmitted revision is not restored.
  expect(select.value).toBe('#choose-again');
  expect(screen.queryByRole('region', { name: 'Configuration to submit' })).toBeNull();
  expect(startButton()).toHaveProperty('disabled', true);
  expect(transport.post).toHaveBeenCalledOnce();
});

it('moves focus from the revision selector to the heading when a re-read refuses the option', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const { update } = launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  select.focus();
  update(ready(available, true));
  expect(document.activeElement).toBe(select);
  update(ready(withOption(available, 'workflow-repair-agent', { available: false, reasons: ['CAPACITY_UNAVAILABLE'], inputRevisionIds: [] })));
  await waitFor(() => expect(screen.queryByLabelText('Input revision')).toBeNull());
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
});

it('recovers revision-selector focus when a new job version starts a fresh controls read', async () => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const selected = { ...job, acceptedRevisionId: 'revision_accepted_1' };
  const element = (value: Job, startControls: StartControlsView) => <WorkflowLaunch job={value} runtime={runtime()}
    basePath="/nested/" session={{ csrf: () => 'a'.repeat(43) }} onRefresh={vi.fn()} onStarted={vi.fn()}
    startControls={startControls} />;
  const view = render(element(selected, ready(available)));
  fireEvent.click(radio('Repair: configured agent'));
  (await screen.findByLabelText('Input revision')).focus();
  view.rerender(element({ ...selected, version: 'job_version_newer' }, { state: 'reading', retry: vi.fn() }));
  expect(screen.queryByLabelText('Input revision')).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
});

it.each<[string, StartControlsView]>([
  ['failed', { state: 'failed', failureCode: null, retry: vi.fn() }],
  ['stale', { state: 'stale', retry: vi.fn() }],
])('moves focus to the input heading when a %s reread removes the revision selector', async (_state, result) => {
  transport.get.mockImplementation(kind => kind === 'runs'
    ? Promise.resolve({ data: candidateRuns('revision_candidate_2') }) : Promise.reject(new ApiClientError('timeout')));
  const { update } = launchForm(ready(available), { ...job, acceptedRevisionId: 'revision_accepted_1' });
  fireEvent.click(radio('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  select.focus();
  update(ready(available, true));
  expect(document.activeElement).toBe(select);
  update(result);
  expect(screen.queryByLabelText('Input revision')).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Input revision' }));
  expect(startButton()).toHaveProperty('disabled', true);
  submitForm();
  expect(transport.post).not.toHaveBeenCalled();
});

it('lands on the refusal notice when the browser blurred the focused limit while the start was pending', async () => {
  let refuse!: (failure: unknown) => void;
  transport.post.mockImplementation(() => new Promise((_, reject) => { refuse = reject; }));
  const { update } = launchForm(ready(available));
  fireEvent.click(radio('Reconstruction: evidence only'));
  const limit = screen.getByLabelText<HTMLInputElement>('Wall-clock limit (ms)');
  limit.focus();
  fireEvent.submit(startButton().closest('form')!);
  // Chrome blurs a control its disabled fieldset contains; jsdom keeps focus, so blur it as the browser would.
  try {
    chromeBlurIfDisabled(limit);
    expect(document.activeElement).toBe(document.body);
    update(ready(refuseEvidence(available)));
    await act(async () => { refuse(new ApiClientError('http_error', { status: 429 })); await Promise.resolve(); });
    await waitFor(() => expect(screen.queryByLabelText('Wall-clock limit (ms)')).toBeNull());
    expect(document.activeElement).toBe(screen.getByRole('alert'));
  } finally { Reflect.deleteProperty(document, 'activeElement'); }
});

it('never pulls focus back to a control that stayed mounted after its settlement', async () => {
  transport.post.mockImplementation(() => Promise.reject(new ApiClientError('http_error', { status: 429 })));
  const { update } = launchForm(ready(available));
  fireEvent.click(radio('Reconstruction: evidence only'));
  const start = startButton();
  start.focus();
  fireEvent.click(start);
  await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
  expect(document.activeElement).toBe(start);
  // The user clicks blank page space; later renders leave focus where the user put it.
  start.blur();
  update(ready(available, true));
  update(ready(available));
  expect(document.activeElement).toBe(document.body);
});
