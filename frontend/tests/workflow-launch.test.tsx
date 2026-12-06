import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/client';
import type { Bootstrap, Capability, Job, Run, WorkflowStart } from '../src/api/generated';
import { WorkflowLaunch } from '../src/jobs/WorkflowLaunch';
import type { RuntimeSnapshot } from '../src/session/session';

type Post = (kind: string, path: string, request: string, data: WorkflowStart,
  settings: { csrfToken: string; ifMatch: string; idempotencyKey: string; signal: AbortSignal }) => Promise<unknown>;
const transport = vi.hoisted(() => ({
  get: vi.fn<(kind: string, path: string, settings: { signal: AbortSignal }) => Promise<unknown>>(),
  post: vi.fn<Post>(),
}));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));

const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const job = fixture<Job>('job-lossless');
const launchBootstrap = fixture<Bootstrap>('bootstrap-workflow-launch');
const harnessBootstrap = fixture<Bootstrap>('bootstrap-harness-options');
const session = { csrf: () => 'a'.repeat(43) };

function runtime(capabilities: Capability[] = launchBootstrap.capabilities): RuntimeSnapshot {
  const { applicationBuildId, uiBuildId, readiness, limits, runtime } = launchBootstrap;
  return { applicationBuildId, uiBuildId, readiness, capabilities, limits, runtime };
}
function supported(id: string): Capability[] {
  return launchBootstrap.capabilities.map(capability => capability.id === id
    ? { ...capability, state: 'supported', reasonCode: null, message: 'Ready.' } : capability);
}
function run(overrides: Partial<Run> = {}): { data: Run } {
  return { data: { ...fixture<Run>('run-queued'), jobId: job.jobId, workflow: 'reconstruct', ...overrides } };
}
/** An answer recording exactly the submitted configuration. */
function recorded(overrides: Partial<Run> = {}) {
  return (...[, , , body]: Parameters<Post>) => Promise.resolve(run({ workflow: body.workflow, inputRevisionId: body.inputRevisionId,
    harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection ?? null, limits: body.limits, ...overrides }));
}
function mount(options: { capabilities?: Capability[]; selected?: Job; onDeleted?: (failure: unknown) => void } = {}) {
  const onStarted = vi.fn<(path: string) => void>(); const onRefresh = vi.fn();
  const element = (selected: Job) => <WorkflowLaunch key={selected.jobId} job={selected} runtime={runtime(options.capabilities)} basePath="/nested/"
    session={session} onRefresh={onRefresh} onStarted={onStarted} {...(options.onDeleted ? { onDeleted: options.onDeleted } : {})} />;
  const view = render(element(options.selected ?? job));
  return { view, onStarted, onRefresh, observe: (next: Job) => { view.rerender(element(next)); } };
}
const start = (name: RegExp = /^Start/) => screen.getByRole('button', { name });

beforeEach(() => { transport.get.mockReset(); transport.post.mockReset(); });
afterEach(() => { cleanup(); Reflect.deleteProperty(document, 'activeElement'); });

it('describes every server option and allows an explicit choice only among supported ones', () => {
  mount();
  const options = screen.getAllByRole('radio');
  expect(options.map(option => option.getAttribute('value'))).toEqual(['workflow-explore-tools', 'workflow-reconstruct-agent-acp',
    'workflow-reconstruct-evidence-only', 'workflow-repair-agent-acp']);
  expect(options.map(option => (option as HTMLInputElement).disabled)).toEqual([false, true, false, true]);
  expect(options.every(option => !(option as HTMLInputElement).checked)).toBe(true);
  expect(start()).toHaveProperty('disabled', true);
  const agent = screen.getByLabelText('Reconstruction: configured agent');
  const facts = document.getElementById(agent.getAttribute('aria-describedby')!)!;
  expect(facts.textContent).toContain('HARNESS_NOT_CONFIGURED');
  expect(facts.textContent).toContain('Contacts an agent (acp harness, agent contract 1)');
  expect(facts.textContent).toContain('Requires: bundled Ghidra, its agent harness, the C build toolchain');
  // The unavailable harness names its actionable requirement and where an operator acts on it.
  expect(facts.textContent).toContain('Requirement: an operator must configure an agent harness for this server');
  expect(within(facts).getByRole('link', { name: 'Open the runtime status page' }).getAttribute('href')).toBe('/nested/runtime');
  expect(facts.textContent).toContain('Agent harness: acp, implementation not resolved');
  expect(facts.textContent).toContain('Operations this harness runs on this server: Reconstruction, Repair');
  const explore = document.getElementById(screen.getByLabelText('Exploration: local tools').getAttribute('aria-describedby')!)!;
  expect(explore.textContent).toContain('Runs the uploaded binary inside the sandbox.');
  expect(explore.textContent).toContain('Does not contact any agent and uses no model credentials.');
  const evidence = document.getElementById(screen.getByLabelText('Reconstruction: evidence only').getAttribute('aria-describedby')!)!;
  expect(evidence.textContent).toMatch(/explicit choice.*never used automatically when the agent is unavailable/);
  expect(screen.queryByText(/workflow-build/)).toBeNull();
});

it.each([
  ['workflow-reconstruct-agent-acp', 'Reconstruction: configured agent', 'MODULE_COMPILATION_UNQUALIFIED', 'generated-C compilation must be contained and qualified'],
  ['workflow-repair-agent-acp', 'Repair: configured agent', 'REPAIR_VALIDATOR_UNQUALIFIED', 'the contained repair validator must be qualified'],
  ['workflow-explore-tools', 'Exploration: local tools', 'EXPLORATION_HELPERS_UNQUALIFIED', 'exploration helper ownership and cancellation must be qualified'],
])('reports qualification guidance for disabled %s', (id, label, reasonCode, requirement) => {
  mount({ capabilities: launchBootstrap.capabilities.map(option => option.id === id
    ? { ...option, state: 'unavailable', reasonCode, message: 'Qualification required.' } : option) });
  const control = screen.getByLabelText<HTMLInputElement>(label);
  expect(control.disabled).toBe(true);
  const facts = document.getElementById(control.getAttribute('aria-describedby')!)!;
  expect(facts.textContent).toContain(`Requirement: ${requirement}`);
  expect(within(facts).getByRole('link', { name: 'Open the runtime status page' }).getAttribute('href')).toBe('/nested/runtime');
  expect(transport.post).not.toHaveBeenCalled();
});

it('labels omitted older-server harness facts as not reported without inferring provenance', () => {
  mount({ capabilities: fixture<Bootstrap>('legacy-bootstrap-before-configuration').capabilities });
  expect(screen.getAllByText('This server did not report harness provenance for this option.')).toHaveLength(2);
  expect(screen.queryByText(/Agent harness: acp/)).toBeNull();
  expect(transport.post).not.toHaveBeenCalled();
});

it('does not send unsupported scope fields to a pre-scope v1 server', async () => {
  transport.post.mockImplementation(recorded());
  mount({ capabilities: fixture<Bootstrap>('legacy-bootstrap-before-configuration').capabilities });
  fireEvent.click(screen.getByLabelText('Reconstruction: evidence only'));
  expect(screen.queryByLabelText('Per-module agent context (characters)')).toBeNull();
  fireEvent.click(start(/Start Reconstruction/));
  expect(transport.post).toHaveBeenCalledOnce();
  const body = transport.post.mock.calls[0]![3];
  expect(Object.keys(body).sort()).toEqual(['harnessCapabilityId', 'inputRevisionId', 'launchSelection', 'limits', 'workflow']);
  expect(body).not.toHaveProperty('scope');
  await waitFor(() => expect(screen.getByRole('link', { name: 'Open the started attempt' })).toBeTruthy());
});

it('starts from server defaults with one guarded keyed request and opens the recorded attempt', async () => {
  let answer!: (value: unknown) => void;
  transport.post.mockImplementation(() => new Promise(resolve => { answer = resolve; }));
  const { onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Reconstruction: evidence only'));
  expect(screen.getByLabelText<HTMLInputElement>('Wall-clock limit (ms)').value).toBe('7200000');
  const summary = within(screen.getByRole('region', { name: 'Configuration to submit' }));
  const fact = (term: string) => summary.getByText(term, { selector: 'dt' }).nextElementSibling?.textContent;
  expect([fact('Option'), fact('Mode'), fact('Harness capability')]).toEqual(['workflow-reconstruct-evidence-only', 'evidence-only', 'evidence-only']);
  fireEvent.click(start(/Start Reconstruction/)); fireEvent.click(start(/Start Reconstruction/));
  fireEvent.submit(start(/Start Reconstruction/).closest('form')!);
  expect(transport.post).toHaveBeenCalledOnce();
  const [kind, path, requestKind, body, settings] = transport.post.mock.calls[0]!;
  expect([kind, path, requestKind]).toEqual(['run', '/jobs/' + job.jobId + '/runs', 'workflowStartRequest']);
  expect(body).toEqual({ workflow: 'reconstruct', inputRevisionId: null, harnessCapabilityId: 'evidence-only',
    launchSelection: { capabilityId: 'workflow-reconstruct-evidence-only', mode: 'evidence-only' },
    limits: { wallClockMs: '7200000', idleMs: '1200000', maxOutputBytes: '4294967296', maxToolCalls: '0' } });
  expect(settings).toMatchObject({ csrfToken: session.csrf(), ifMatch: '"job_version_1"' });
  expect(settings.idempotencyKey).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
  expect(start(/Start Reconstruction/)).toHaveProperty('disabled', true);
  answer(run({ runId: 'run_started', harnessCapabilityId: 'evidence-only',
    launchSelection: { capabilityId: 'workflow-reconstruct-evidence-only', mode: 'evidence-only' },
    limits: { wallClockMs: '7200000', idleMs: '1200000', maxOutputBytes: '4294967296', maxToolCalls: '0' } }));
  await waitFor(() => expect(onStarted).toHaveBeenCalledWith('/nested/jobs/' + job.jobId + '/runs/run_started'));
  expect(screen.getByRole('link', { name: 'Open the started attempt' }).getAttribute('href')).toBe('/nested/jobs/' + job.jobId + '/runs/run_started');
});

it('validates lowered bounds locally and never submits a raised or inconsistent limit', () => {
  mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  const wall = screen.getByLabelText<HTMLInputElement>('Wall-clock limit (ms)');
  fireEvent.input(wall, { target: { value: '1800001' } });
  expect(wall.getAttribute('aria-invalid')).toBe('true');
  expect(screen.getByText('Enter a whole number from 1 to 1800000.')).toBeTruthy();
  expect(start()).toHaveProperty('disabled', true);
  fireEvent.input(wall, { target: { value: '1000' } });
  expect(screen.getByText('The idle limit cannot exceed the wall-clock limit.')).toBeTruthy();
  fireEvent.input(screen.getByLabelText('Idle limit (ms)'), { target: { value: '1000' } });
  fireEvent.input(screen.getByLabelText('Output limit (bytes)'), { target: { value: '1e6' } });
  expect(start()).toHaveProperty('disabled', true);
  fireEvent.input(screen.getByLabelText('Output limit (bytes)'), { target: { value: '1024' } });
  expect(start()).toHaveProperty('disabled', false);
  fireEvent.click(start());
  expect(transport.post.mock.calls[0]?.[3]).toEqual({ workflow: 'explore', inputRevisionId: null, harnessCapabilityId: null,
    launchSelection: { capabilityId: 'workflow-explore-tools', mode: 'tools' },
    limits: { wallClockMs: '1000', idleMs: '1000', maxOutputBytes: '1024', maxToolCalls: '0' } });
});

it('requires a revision recorded by this job for repair and keeps its fixed limits read-only', async () => {
  transport.get.mockResolvedValue({ data: { jobId: job.jobId, items: [
    { ...run().data, runId: 'run_new', state: 'completed', resultRevisionId: 'source_candidate' },
    { ...run().data, runId: 'run_failed', state: 'failed', resultRevisionId: 'source_failed' },
  ], page: { nextCursor: null, limit: 50, snapshotVersion: 'snapshot_1' } } });
  transport.post.mockImplementation(recorded({ runId: 'run_repair' }));
  mount({ capabilities: supported('workflow-repair-agent-acp'), selected: { ...job, acceptedRevisionId: 'source_accepted' } });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  expect(screen.queryByLabelText('Wall-clock limit (ms)')).toBeNull();
  expect(screen.getByText('These limits are fixed by the server for this option.')).toBeTruthy();
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect(Array.from(select.options).map(option => option.value)).toEqual(['', 'source_accepted', 'source_candidate']);
  expect(transport.get).toHaveBeenCalledWith('runs', '/jobs/' + job.jobId + '/runs?limit=200', expect.anything());
  expect(start(/Start Repair/)).toHaveProperty('disabled', true);
  fireEvent.change(select, { target: { value: 'source_candidate' } });
  fireEvent.click(start(/Start Repair/));
  await waitFor(() => expect(transport.post).toHaveBeenCalledOnce());
  expect(transport.post.mock.calls[0]?.[3]).toMatchObject({ workflow: 'repair', inputRevisionId: 'source_candidate', harnessCapabilityId: 'agent-acp',
    launchSelection: { capabilityId: 'workflow-repair-agent-acp', mode: 'agent' },
    limits: { wallClockMs: '21600000', idleMs: '1200000', maxOutputBytes: '4294967296', maxToolCalls: '1280' } });
});

it('follows attempt pagination so an older completed candidate stays selectable', async () => {
  const page = (items: Run[], nextCursor: string | null) => ({ data: { jobId: job.jobId, items, page: { nextCursor, limit: 200, snapshotVersion: 'snapshot_1' } } });
  const failed = Array.from({ length: 200 }, (_, index) => ({ ...run().data, runId: `run_failed_${index}`, state: 'failed' as const }));
  transport.get.mockResolvedValueOnce(page(failed, 'older_page'))
    .mockResolvedValueOnce(page([{ ...run().data, runId: 'run_oldest', state: 'completed', resultRevisionId: 'source_oldest' }], null));
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect(Array.from(select.options).map(option => option.value)).toEqual(['', 'source_oldest']);
  expect(transport.get.mock.calls.map(call => call[1])).toEqual(['/jobs/' + job.jobId + '/runs?limit=200',
    '/jobs/' + job.jobId + '/runs?limit=200&cursor=older_page']);
});

it('reaches a repair candidate on the sixth page at the full retained-attempt bound', async () => {
  transport.get.mockImplementation((_kind, path) => {
    const cursor = new URL(path, 'http://localhost').searchParams.get('cursor');
    const page = cursor ? Number(cursor) : 0;
    const count = page < 5 ? 200 : 24;
    return Promise.resolve({ data: { jobId: job.jobId, items: Array.from({ length: count }, (_, index) => ({
      ...run().data, runId: `run_${page * 200 + index}`, state: page === 5 && index === 23 ? 'completed' : 'failed',
      resultRevisionId: page === 5 && index === 23 ? 'source_oldest' : null,
    })), page: { nextCursor: page < 5 ? String(page + 1) : null, limit: 200, snapshotVersion: 'snapshot_1' } } });
  });
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect(Array.from(select.options).map(option => option.value)).toEqual(['', 'source_oldest']);
  expect(transport.get).toHaveBeenCalledTimes(6);
  expect(start(/Start Repair/)).toHaveProperty('disabled', true);
  fireEvent.change(select, { target: { value: 'source_oldest' } });
  expect(start(/Start Repair/)).toHaveProperty('disabled', false);
});

it.each(['page', 'attempt'] as const)('refuses foreign-job %s data in a repair revision page', async foreign => {
  transport.get.mockResolvedValue({ data: {
    jobId: foreign === 'page' ? 'f'.repeat(32) : job.jobId,
    items: [{ ...run().data, jobId: foreign === 'attempt' ? 'f'.repeat(32) : job.jobId,
      state: 'completed', resultRevisionId: 'source_foreign' }],
    page: { nextCursor: null, limit: 200, snapshotVersion: 'snapshot_1' },
  } });
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  expect(await screen.findByText(/could not be loaded/)).toBeTruthy();
  expect(screen.queryByLabelText('Input revision')).toBeNull();
  expect(start(/Start Repair/)).toHaveProperty('disabled', true);
  expect(transport.post).not.toHaveBeenCalled();
});

it('discards partial revision choices on a continuation failure and retries from the first page', async () => {
  const first = { data: { jobId: job.jobId,
    items: [{ ...run().data, state: 'completed', resultRevisionId: 'source_partial' }],
    page: { nextCursor: 'older_page', limit: 200, snapshotVersion: 'snapshot_1' } } };
  const last = { data: { jobId: job.jobId,
    items: [{ ...run().data, state: 'completed', resultRevisionId: 'source_older' }],
    page: { nextCursor: null, limit: 200, snapshotVersion: 'snapshot_1' } } };
  transport.get.mockResolvedValueOnce(first).mockRejectedValueOnce(new ApiClientError('network_error'))
    .mockResolvedValueOnce(first).mockResolvedValueOnce(last);
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  expect(await screen.findByText(/could not be loaded/)).toBeTruthy();
  expect(screen.queryByLabelText('Input revision')).toBeNull();
  expect(start(/Start Repair/)).toHaveProperty('disabled', true);
  fireEvent.click(screen.getByRole('button', { name: 'Load revisions again' }));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect(Array.from(select.options).map(option => option.value)).toEqual(['', 'source_partial', 'source_older']);
  expect(transport.get.mock.calls.map(call => call[1])).toEqual([
    '/jobs/' + job.jobId + '/runs?limit=200', '/jobs/' + job.jobId + '/runs?limit=200&cursor=older_page',
    '/jobs/' + job.jobId + '/runs?limit=200', '/jobs/' + job.jobId + '/runs?limit=200&cursor=older_page',
  ]);
});

it('retries a failed revision load explicitly without remounting the form', async () => {
  transport.get.mockRejectedValueOnce(new ApiClientError('network_error'))
    .mockResolvedValueOnce({ data: { jobId: job.jobId, items: [{ ...run().data, runId: 'run_done', state: 'completed', resultRevisionId: 'source_done' }],
      page: { nextCursor: null, limit: 200, snapshotVersion: 'snapshot_1' } } });
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  expect(await screen.findByText(/could not be loaded/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Load revisions again' }));
  const select = await screen.findByLabelText<HTMLSelectElement>('Input revision');
  expect(Array.from(select.options).map(option => option.value)).toEqual(['', 'source_done']);
  expect(transport.get).toHaveBeenCalledTimes(2);
});

it('blocks a busy job and explains that only one attempt may be active', () => {
  mount({ selected: { ...job, status: 'running', latestRunId: 'run_active' } });
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  expect(screen.getByRole('note').textContent).toContain('already has an active attempt');
  expect(screen.getByRole('link', { name: 'Open the active attempt' }).getAttribute('href')).toBe('/nested/jobs/' + job.jobId + '/runs/run_active');
  expect(start()).toHaveProperty('disabled', true);
});

it.each([
  [412, 'VERSION_CONFLICT', /job changed after this page loaded/, true, true],
  [409, 'ACTIVE_RUN', /Another attempt became active/, true, true],
  [409, 'IDEMPOTENCY_CONFLICT', /already used for a different configuration/, false, true],
  [429, 'QUOTA_EXCEEDED', /workflow capacity/, false, false],
  [503, 'CAPABILITY_UNAVAILABLE', /not available now/, true, true],
  [404, 'NOT_FOUND', /no longer starts attempts for this job/, true, true],
  [405, 'METHOD_NOT_ALLOWED', /no longer starts attempts for this job/, true, true],
  [410, 'RESOURCE_GONE', /no longer starts attempts for this job/, true, true],
  [503, 'RECOVERY_REQUIRED', /did not confirm/, false, false],
  [undefined, undefined, /did not confirm/, false, false],
] as const)('reports HTTP %s %s once and decides whether a resend reuses its key', async (status, serverCode, text, refresh, renewed) => {
  transport.post.mockRejectedValueOnce(status === undefined ? new ApiClientError('network_error')
    : new ApiClientError('http_error', { status, ...(serverCode ? { serverCode } : {}) }));
  transport.post.mockImplementationOnce(recorded({ runId: 'run_retry' }));
  const { onRefresh, onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  fireEvent.click(start());
  expect(await screen.findByText(text)).toBeTruthy();
  expect(screen.getAllByRole('alert')).toHaveLength(1);
  const refreshButton = screen.queryByRole('button', { name: 'Refresh job' });
  expect(refreshButton !== null).toBe(refresh);
  if (refreshButton) { fireEvent.click(refreshButton); expect(onRefresh).toHaveBeenCalledOnce(); }
  expect(start()).toHaveProperty('disabled', false);
  fireEvent.click(start());
  await waitFor(() => expect(onStarted).toHaveBeenCalledOnce());
  const [first, second] = transport.post.mock.calls.map(call => call[4].idempotencyKey);
  expect(first === second).toBe(!renewed);
});

it('changing the configuration after an uncertain answer sends a fresh key', async () => {
  transport.post.mockRejectedValueOnce(new ApiClientError('timeout')).mockImplementationOnce(recorded());
  mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  fireEvent.click(start());
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  fireEvent.input(screen.getByLabelText('Tool-call limit'), { target: { value: '0' } });
  fireEvent.input(screen.getByLabelText('Idle limit (ms)'), { target: { value: '1000' } });
  fireEvent.click(start());
  await waitFor(() => expect(transport.post).toHaveBeenCalledTimes(2));
  const [first, second] = transport.post.mock.calls.map(call => call[4].idempotencyKey);
  expect(first).not.toBe(second);
});

it('refuses a response for another job instead of opening it', async () => {
  transport.post.mockImplementation(recorded({ jobId: 'f'.repeat(32) }));
  const { onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  fireEvent.click(start());
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  expect(onStarted).not.toHaveBeenCalled();
});

it('lets an option whose sandbox check runs at start be chosen, but no other unknown option', () => {
  transport.post.mockImplementation(recorded({ runId: 'run_explore' }));
  const unchecked = launchBootstrap.capabilities.map(capability => capability.id === 'workflow-explore-tools'
    ? { ...capability, state: 'unknown' as const, reasonCode: 'SANDBOX_HELPER_UNCHECKED', message: 'Sandbox helpers are checked when this workflow starts.' }
    : capability.id === 'workflow-reconstruct-evidence-only'
      ? { ...capability, state: 'unknown' as const, reasonCode: 'PROBE_TIMEOUT', message: 'Readiness timed out.' } : capability);
  mount({ capabilities: unchecked });
  const explore = screen.getByLabelText<HTMLInputElement>('Exploration: local tools');
  expect(explore.disabled).toBe(false);
  expect(document.getElementById(explore.getAttribute('aria-describedby')!)!.textContent).toContain('checks the sandbox helpers when you start');
  expect(screen.getByLabelText<HTMLInputElement>('Reconstruction: evidence only').disabled).toBe(true);
  expect(document.body.textContent).not.toMatch(/preflight|inspect the agent/i);
  fireEvent.click(explore); fireEvent.click(start());
  expect(transport.post).toHaveBeenCalledOnce();
});

it('offers no start controls when the server describes no launch option', () => {
  mount({ capabilities: launchBootstrap.capabilities.map(capability => ({ ...capability, launch: null })) });
  expect(screen.queryByRole('radio')).toBeNull();
  expect(screen.queryByRole('button')).toBeNull();
  expect(screen.getByText(/reported no workflow option that can be started/)).toBeTruthy();
});

it('shows each reported harness with its identity and status and never substitutes one for another', async () => {
  transport.post.mockImplementation(recorded({ runId: 'run_legacy', harnessCapabilityId: 'agent-legacy-openai' }));
  mount({ capabilities: harnessBootstrap.capabilities });
  const values = screen.getAllByRole('radio').map(option => option.getAttribute('value'));
  expect(values).toEqual(['workflow-explore-tools', 'workflow-reconstruct-agent-acp', 'workflow-reconstruct-agent-legacy-openai',
    'workflow-reconstruct-agent-builtin', 'workflow-reconstruct-evidence-only', 'workflow-repair-agent-acp',
    'workflow-repair-agent-legacy-openai', 'workflow-repair-agent-builtin']);
  const facts = (label: string) => document.getElementById(screen.getByLabelText(label).getAttribute('aria-describedby')!)!;
  const current = facts('Reconstruction: configured agent');
  expect(current.textContent).toContain('Agent harness: acp, implementation fixture-agent');
  expect(current.textContent).toContain('Harness protocol version: 1');
  expect(current.textContent).toContain('Status: current.');
  expect(current.textContent).toContain('nothing else is used in its place');
  const legacy = facts('Reconstruction: legacy compatibility agent');
  expect(legacy.textContent).toContain('Status: deprecated.');
  // Each option names its own harness; none claims the "configured agent" label that belongs to the acp option.
  expect(legacy.textContent).toContain('Contacts an agent (legacy-openai harness, agent contract 1)');
  expect(legacy.textContent).toContain('Prefer the acp harness when it is available.');
  for (const label of ['Reconstruction: legacy compatibility agent', 'Repair: built-in agent']) {
    expect(facts(label).textContent).not.toMatch(/configured agent harness|Contacts the configured agent|Prefer the configured agent/);
  }
  expect(legacy.textContent).toContain('implementation legacy-openai-compatible');
  // The built-in harness is visible, unsupported and points at the work that must land first.
  const builtin = screen.getByLabelText<HTMLInputElement>('Repair: built-in agent');
  expect(builtin.disabled).toBe(true);
  const builtinFacts = facts('Repair: built-in agent');
  expect(builtinFacts.textContent).toContain('BUILTIN_HARNESS_NOT_INTEGRATED');
  expect(builtinFacts.textContent).toContain('This server runs no workflow with this harness.');
  expect(builtinFacts.textContent).toContain('Contacts an agent (builtin harness, agent contract 1)');
  expect(builtinFacts.textContent).not.toContain('Status: current.');
  expect(within(builtinFacts).getByRole('link', { name: 'Built-in harness prerequisites' }).getAttribute('href')).toMatch(/\/issues\/79$/);
  expect(within(builtinFacts).getByRole('link', { name: 'Built-in Repair work' }).getAttribute('href')).toMatch(/\/issues\/77$/);
  expect(screen.getAllByRole('radio').every(option => !(option as HTMLInputElement).checked)).toBe(true);
  // Choosing the deprecated adapter is explicit and submits exactly its identity.
  fireEvent.click(screen.getByLabelText('Reconstruction: legacy compatibility agent'));
  const summary = within(screen.getByRole('region', { name: 'Configuration to submit' }));
  expect(summary.getByText('agent-legacy-openai')).toBeTruthy();
  expect(summary.getByText(/legacy-openai, implementation legacy-openai-compatible\. The server records the exact resolution/)).toBeTruthy();
  fireEvent.click(start(/Start Reconstruction/));
  await waitFor(() => expect(transport.post).toHaveBeenCalledOnce());
  expect(transport.post.mock.calls[0]?.[3]).toMatchObject({ workflow: 'reconstruct', harnessCapabilityId: 'agent-legacy-openai' });
  expect(document.body.textContent).not.toMatch(/api[_-]?key|ACP_CONFIG_FILE|\/home\//i);
});

it('explains an unavailable configured agent without enabling another harness in its place', () => {
  const capabilities = harnessBootstrap.capabilities.map(capability => capability.id === 'workflow-reconstruct-agent-acp'
    ? { ...capability, state: 'unavailable' as const, reasonCode: 'HARNESS_CONFIGURATION_INVALID', message: 'The agent harness configuration is invalid.' }
    : capability);
  mount({ capabilities });
  const acp = screen.getByLabelText<HTMLInputElement>('Reconstruction: configured agent');
  expect(acp.disabled).toBe(true);
  const facts = document.getElementById(acp.getAttribute('aria-describedby')!)!;
  expect(facts.textContent).toContain('configuration values are never shown here');
  expect(screen.getByLabelText<HTMLInputElement>('Reconstruction: legacy compatibility agent').checked).toBe(false);
  expect(start()).toHaveProperty('disabled', true);
});

it('shows the whole-plan reconstruction scope and submits only a server-bounded context budget', async () => {
  transport.post.mockImplementation(recorded({ runId: 'run_scoped', configuration: fixture<Run>('run-configured-agent').configuration ?? null }));
  const { onStarted } = mount({ capabilities: harnessBootstrap.capabilities });
  fireEvent.click(screen.getByLabelText('Reconstruction: configured agent'));
  const settings = screen.getByRole('group', { name: 'Settings' });
  expect(settings.textContent).toContain('Reconstruction profile: generated-c-make-v1');
  expect(settings.textContent).toContain('Modules cannot be selected, excluded or reordered here.');
  expect(settings.textContent).toContain('at most 250000 entities, 2000000 dependency edges and 50000000 work units, with at most 24 functions per module');
  expect(settings.textContent).toContain('does not promise that every uploaded binary can be reconstructed');
  const context = screen.getByLabelText<HTMLInputElement>('Per-module agent context (characters)');
  expect(context.value).toBe('120000');
  for (const value of ['4095', '120001', '6e4', '']) {
    fireEvent.input(context, { target: { value } });
    expect(context.getAttribute('aria-invalid')).toBe('true');
    expect(start(/Start Reconstruction/)).toHaveProperty('disabled', true);
  }
  fireEvent.input(context, { target: { value: '60000' } });
  const summary = within(screen.getByRole('region', { name: 'Configuration to submit' }));
  expect(summary.getByText('Whole deterministic plan; 60000 characters of agent context per module')).toBeTruthy();
  fireEvent.click(start(/Start Reconstruction/));
  await waitFor(() => expect(transport.post).toHaveBeenCalledOnce());
  expect(transport.post.mock.calls[0]?.[3]).toMatchObject({ harnessCapabilityId: 'agent-acp', scope: { maxContextCharacters: '60000' } });
  await waitFor(() => expect(onStarted).toHaveBeenCalledOnce());
  // Evidence-only reconstruction plans the same way but has no agent context to narrow.
  fireEvent.click(screen.getByLabelText('Reconstruction: evidence only'));
  expect(screen.queryByLabelText('Per-module agent context (characters)')).toBeNull();
  expect(screen.getByText('Evidence-only reconstruction uses no agent context budget.')).toBeTruthy();
});

it('does not open an attempt when the server did not record the requested context budget', async () => {
  transport.post.mockImplementation(recorded({ configuration: null }));
  const { onStarted } = mount({ capabilities: harnessBootstrap.capabilities });
  fireEvent.click(screen.getByLabelText('Reconstruction: configured agent'));
  fireEvent.input(screen.getByLabelText('Per-module agent context (characters)'), { target: { value: '60000' } });
  fireEvent.click(start(/Start Reconstruction/));
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  expect(onStarted).not.toHaveBeenCalled();
});

it('treats an older producer that omits launch facts like one that reports none', () => {
  mount({ capabilities: launchBootstrap.capabilities.map(capability => { const legacy: Capability = { ...capability }; delete legacy.launch; return legacy; }) });
  expect(screen.queryByRole('radio')).toBeNull();
  expect(screen.queryByRole('button')).toBeNull();
});

it.each([
  ['absent', undefined],
  ['legacy null', null],
  ['another option', { capabilityId: 'workflow-reconstruct-agent-acp', mode: 'evidence-only' as const }],
  ['another mode', { capabilityId: 'workflow-reconstruct-evidence-only', mode: 'agent' as const }],
] as const)('refuses a started attempt whose recorded selection is %s instead of opening it', async (_label, recorded) => {
  const response = run({ runId: 'run_mismatch', harnessCapabilityId: 'evidence-only' });
  if (recorded === undefined) delete response.data.launchSelection; else response.data.launchSelection = recorded;
  transport.post.mockResolvedValue(response);
  const { onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Reconstruction: evidence only'));
  fireEvent.click(start(/Start Reconstruction/));
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  expect(onStarted).not.toHaveBeenCalled();
  expect(screen.queryByRole('link', { name: 'Open the started attempt' })).toBeNull();
  // The unconfirmed intent keeps its key, so a resend replays instead of starting a second attempt.
  fireEvent.click(start(/Start Reconstruction/));
  await waitFor(() => expect(transport.post).toHaveBeenCalledTimes(2));
  const [first, second] = transport.post.mock.calls.map(call => call[4]);
  expect(second!.idempotencyKey).toBe(first!.idempotencyKey);
  expect(transport.post.mock.calls[1]![3].launchSelection).toEqual({ capabilityId: 'workflow-reconstruct-evidence-only', mode: 'evidence-only' });
});

it('never selects an option or submits a selection on its own', () => {
  mount({ capabilities: supported('workflow-reconstruct-agent-acp') });
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => !option.checked)).toBe(true);
  expect(start()).toHaveProperty('disabled', true);
  fireEvent.submit(start().closest('form')!);
  expect(transport.post).not.toHaveBeenCalled();
});

it.each([
  ['wall-clock limit', { limits: { wallClockMs: '60000', idleMs: '1200000', maxOutputBytes: '4294967296', maxToolCalls: '0' } }],
  ['idle limit', { limits: { wallClockMs: '7200000', idleMs: '15000', maxOutputBytes: '4294967296', maxToolCalls: '0' } }],
  ['output limit', { limits: { wallClockMs: '7200000', idleMs: '1200000', maxOutputBytes: '1048576', maxToolCalls: '0' } }],
  ['tool-call limit', { limits: { wallClockMs: '7200000', idleMs: '1200000', maxOutputBytes: '4294967296', maxToolCalls: '16' } }],
  ['harness', { harnessCapabilityId: 'harness_acp' }],
  ['input revision', { inputRevisionId: 'source_other' }],
] as const)('refuses a started attempt that records another %s and keeps the original key', async (_label, mismatch) => {
  transport.post.mockImplementation(recorded({ runId: 'run_mismatch', ...mismatch }));
  const { onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Reconstruction: evidence only'));
  fireEvent.click(start(/Start Reconstruction/));
  expect((await screen.findByRole('alert')).textContent).toBe(
    'The server did not confirm the submitted configuration: the attempt it reports differs from this request, so it was not opened. Check this job\'s attempts before starting again.');
  expect(onStarted).not.toHaveBeenCalled();
  expect(screen.queryByRole('link', { name: 'Open the started attempt' })).toBeNull();
  fireEvent.click(start(/Start Reconstruction/));
  await waitFor(() => expect(transport.post).toHaveBeenCalledTimes(2));
  const [first, second] = transport.post.mock.calls.map(call => call[4].idempotencyKey);
  expect(second).toBe(first);
});

// Packaged Chrome blurs a focused control the page disables under it, leaving focus on BODY; jsdom keeps it focused
// (and refuses to blur a disabled control), so the document reports BODY until something focuses the control again.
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

it.each([[412, 'VERSION_CONFLICT'], [429, 'QUOTA_EXCEEDED']] as const)(
  'returns keyboard focus to Start when a keyboard submission is refused with HTTP %s', async (status, serverCode) => {
    let refuse!: () => void;
    transport.post.mockImplementation(() => new Promise((_resolve, reject) => {
      refuse = () => { reject(new ApiClientError('http_error', { status, serverCode })); };
    }));
    mount();
    fireEvent.click(screen.getByLabelText('Exploration: local tools'));
    const button = start(); button.focus();
    fireEvent.keyDown(button, { key: 'Enter' }); fireEvent.click(button);
    chromeBlurIfDisabled(button);
    expect(document.activeElement).toBe(document.body);
    refuse();
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(document.activeElement).toBe(button);
  });

it('leaves focus the user moved elsewhere while the start was outstanding', async () => {
  let refuse!: () => void;
  transport.post.mockImplementation(() => new Promise((_resolve, reject) => {
    refuse = () => { reject(new ApiClientError('http_error', { status: 429, serverCode: 'QUOTA_EXCEEDED' })); };
  }));
  const elsewhere = document.body.appendChild(document.createElement('button'));
  try {
    mount();
    fireEvent.click(screen.getByLabelText('Exploration: local tools'));
    const button = start(); button.focus(); fireEvent.click(button); chromeBlurIfDisabled(button);
    elsewhere.focus();
    refuse();
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(document.activeElement).toBe(elsewhere);
  } finally { elsewhere.remove(); }
});

it('lands on the form heading when a refresh after a refusal replaces the focused Refresh control', async () => {
  transport.post.mockRejectedValueOnce(new ApiClientError('http_error', { status: 412, serverCode: 'VERSION_CONFLICT' }));
  const { observe, onRefresh } = mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  const button = start(); button.focus(); fireEvent.click(button); chromeBlurIfDisabled(button);
  const refresh = await screen.findByRole('button', { name: 'Refresh job' });
  refresh.focus(); fireEvent.click(refresh);
  expect(onRefresh).toHaveBeenCalledOnce();
  observe({ ...job, version: 'job_version_2' });
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Refresh job' })).toBeNull());
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.getAllByRole<HTMLInputElement>('radio').every(option => !option.checked)).toBe(true);
});

it('keeps an outstanding start alive across a newer observation of the same job and opens its attempt', async () => {
  let answer!: (value: unknown) => void;
  transport.post.mockImplementation((...call) => new Promise(resolve => { answer = () => { resolve(recorded({ runId: 'run_held' })(...call)); }; }));
  const { observe, onStarted } = mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  fireEvent.click(start());
  const signal = transport.post.mock.calls[0]![4].signal;
  observe({ ...job, version: 'job_version_2', status: 'queued', latestRunId: 'run_held' });
  expect(screen.getByRole('status').textContent).toMatch(/^Starting/);
  answer(undefined);
  await waitFor(() => expect(onStarted).toHaveBeenCalledWith('/nested/jobs/' + job.jobId + '/runs/run_held'));
  expect(signal.aborted).toBe(false);
  expect(transport.post).toHaveBeenCalledOnce();
});

it('hands a deletion tombstone from the start request to the job view instead of offering a resend', async () => {
  const gone = new ApiClientError('http_error', { status: 410, serverCode: 'RESOURCE_GONE' });
  transport.post.mockRejectedValueOnce(gone);
  const onDeleted = vi.fn();
  mount({ onDeleted });
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  fireEvent.click(start());
  await waitFor(() => expect(onDeleted).toHaveBeenCalledWith(gone));
  expect(screen.queryByRole('alert')).toBeNull();
  expect(document.body.textContent).not.toMatch(/did not confirm/);
});

it('hands a deletion tombstone from a revision read to the job view', async () => {
  const gone = new ApiClientError('http_error', { status: 410, serverCode: 'RESOURCE_GONE' });
  transport.get.mockRejectedValueOnce(gone);
  const onDeleted = vi.fn();
  mount({ capabilities: supported('workflow-repair-agent-acp'), onDeleted });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  await waitFor(() => expect(onDeleted).toHaveBeenCalledWith(gone));
});

it('lands on the input revision heading when Load revisions again removes itself', async () => {
  let release!: () => void;
  transport.get.mockRejectedValueOnce(new ApiClientError('network_error'))
    .mockImplementationOnce(() => new Promise(resolve => { release = () => { resolve({ data: { jobId: job.jobId, items: [],
      page: { nextCursor: null, limit: 200, snapshotVersion: 'snapshot_1' } } }); }; }));
  mount({ capabilities: supported('workflow-repair-agent-acp') });
  fireEvent.click(screen.getByLabelText('Repair: configured agent'));
  const retry = await screen.findByRole('button', { name: 'Load revisions again' });
  retry.focus(); fireEvent.click(retry);
  expect(retry.isConnected).toBe(false);
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Input revision' }));
  release();
  expect(await screen.findByText(/no completed attempt|no recorded/i)).toBeTruthy();
});

it('lands on the form heading when a newer job observation disables the focused Start control', () => {
  const { observe } = mount();
  fireEvent.click(screen.getByLabelText('Exploration: local tools'));
  const button = start(); button.focus();
  // Blur the way Chrome does, at the moment the page disables the focused control during the reset render.
  const own = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, 'disabled')!;
  Object.defineProperty(button, 'disabled', { configurable: true, get() { return own.get!.call(button) as boolean; },
    set(value: boolean) { own.set!.call(button, value); chromeBlurIfDisabled(button); } });
  observe({ ...job, version: 'job_version_2' });
  expect(button).toHaveProperty('disabled', true);
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Start a workflow' }));
});
