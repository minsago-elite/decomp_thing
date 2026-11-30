import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/errors';
import type { Bootstrap, Job, Run, WorkflowStart } from '../src/api/generated';
import { App } from '../src/app/App';
import { createBrowserSession } from '../src/session/session';

type Post = (kind: string, path: string, request: string, data: WorkflowStart,
  settings: { signal: AbortSignal; ifMatch: string; idempotencyKey: string }) => Promise<unknown>;
const transport = vi.hoisted(() => ({
  get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>(),
  post: vi.fn<Post>(),
}));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const job = fixture<Job>('job-lossless');
const launch = fixture<Bootstrap>('bootstrap-workflow-launch');
const queued = fixture<Run>('run-queued');
const sessions: ReturnType<typeof createBrowserSession>[] = [];

/** The job route answering job reads in order (the last one repeating) and refusing every other read. */
function serveJob(...versions: Job[]) {
  transport.get.mockImplementation(kind => {
    if (kind !== 'job') return Promise.reject(new ApiClientError('http_error', { serverCode: 'NOT_FOUND' }));
    return Promise.resolve({ data: versions.length > 1 ? versions.shift() : versions[0] });
  });
}
async function open() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...launch, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  sessions.push(value);
  await value.initialize({ kind: 'absent' });
  history.replaceState(null, '', `/nested/jobs/${job.jobId}`);
  render(<App basePath="/nested" session={value} />);
  fireEvent.click(await screen.findByLabelText('Exploration: local tools'));
}
const start = () => screen.getByRole('button', { name: 'Start Exploration' });

beforeEach(() => { transport.get.mockReset(); transport.post.mockReset(); });
afterEach(() => { cleanup(); for (const session of sessions.splice(0)) session.dispose(); });

it('keeps a held start alive when a job refresh observes a newer version, then opens the attempt it recorded', async () => {
  serveJob(job, { ...job, version: 'job_version_2', status: 'queued', latestRunId: 'run_held' });
  let answer!: () => void;
  transport.post.mockImplementation((...[, , , body, settings]) => new Promise(resolve => {
    answer = () => { resolve({ data: { ...queued, jobId: job.jobId, runId: 'run_held', workflow: body.workflow, inputRevisionId: body.inputRevisionId,
      harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection, limits: body.limits } }); };
    settings.signal.addEventListener('abort', () => { answer = () => undefined; });
  }));
  await open();
  fireEvent.click(start());
  expect(transport.post).toHaveBeenCalledOnce();
  const route = screen.getAllByRole('button', { name: 'Refresh job' })[0]!;
  fireEvent.click(route);
  await screen.findByText(/already has an active attempt/);
  expect(transport.post.mock.calls[0]![4].signal.aborted).toBe(false);
  answer();
  await waitFor(() => expect(location.pathname).toBe(`/nested/jobs/${job.jobId}/runs/run_held`));
  expect(transport.post).toHaveBeenCalledOnce();
});

it('resends a lost start with its original key, body and If-Match after a refresh observed a newer finished version', async () => {
  serveJob(job, { ...job, version: 'job_version_2', status: 'completed', latestRunId: 'run_held' });
  // The server records one durable attempt per new key and replays it for a key it has seen; a fresh key with the
  // current version would be admitted as a second attempt.
  const attempts = new Map<string, Run>();
  let lose!: () => void;
  transport.post.mockImplementation((...[, , , body, options]) => {
    const { ifMatch, idempotencyKey } = options;
    const known = attempts.get(idempotencyKey);
    if (known) return Promise.resolve({ data: known });
    if (ifMatch !== `"${attempts.size === 0 ? job.version : 'job_version_2'}"`) return Promise.reject(new ApiClientError('http_error', { status: 412 }));
    attempts.set(idempotencyKey, { ...queued, jobId: job.jobId, runId: `run_${attempts.size === 0 ? 'held' : 'second'}`, workflow: body.workflow,
      inputRevisionId: body.inputRevisionId, harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection ?? null, limits: body.limits });
    if (attempts.size > 1) return Promise.resolve({ data: attempts.get(idempotencyKey) });
    return new Promise((_, reject) => { lose = () => { reject(new ApiClientError('network_error')); }; });
  });
  await open();
  fireEvent.click(start());
  expect(transport.post).toHaveBeenCalledOnce();
  fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
  await waitFor(() => expect(transport.get.mock.calls.filter(([kind]) => kind === 'job')).toHaveLength(2));
  lose();
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  expect(start()).toHaveProperty('disabled', false);
  fireEvent.click(start());
  await waitFor(() => expect(location.pathname).toBe(`/nested/jobs/${job.jobId}/runs/run_held`));
  expect(transport.post).toHaveBeenCalledTimes(2);
  const [first, second] = transport.post.mock.calls.map(([, , , body, options]) => ({ body, ...options }));
  expect(second!.idempotencyKey).toBe(first!.idempotencyKey);
  expect(second!.ifMatch).toBe('"job_version_1"');
  expect(second!.body).toEqual(first!.body);
  expect(attempts.size).toBe(1);
});

it.each(['before', 'after'] as const)('replays a lost start when the refreshed job arrives %s a SERVER_BUSY resend', async timing => {
  serveJob(job, { ...job, version: 'job_version_2', status: 'completed', latestRunId: 'run_original' });
  let overload!: () => void;
  transport.post.mockRejectedValueOnce(new ApiClientError('network_error'))
    .mockImplementationOnce(() => new Promise((_, reject) => {
      overload = () => reject(new ApiClientError('http_error', { status: 429, serverCode: 'SERVER_BUSY' }));
    }))
    .mockImplementationOnce((_kind, _path, _request, body) => Promise.resolve({ data: {
      ...queued, jobId: job.jobId, runId: 'run_original', workflow: body.workflow, inputRevisionId: body.inputRevisionId,
      harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection, limits: body.limits,
    } }));
  await open();
  fireEvent.click(start());
  await screen.findByText(/did not confirm/);
  fireEvent.click(start());
  const refresh = async () => {
    fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
    const latest = await screen.findByRole('link', { name: 'Open latest recorded attempt' });
    expect(latest.getAttribute('href')).toBe(`/nested/jobs/${job.jobId}/runs/run_original`);
  };
  if (timing === 'before') await refresh();
  overload();
  await screen.findByText(/did not confirm|at its workflow capacity/);
  if (timing === 'after') await refresh();
  expect(transport.post).toHaveBeenCalledTimes(2);
  fireEvent.click(start());
  expect(transport.post).toHaveBeenCalledTimes(3);
  const original = transport.post.mock.calls[0]!;
  for (const call of transport.post.mock.calls.slice(1)) {
    expect(call[3]).toEqual(original[3]);
    expect(call[4]).toMatchObject({ idempotencyKey: original[4].idempotencyKey, ifMatch: '"job_version_1"' });
  }
  await waitFor(() => expect(location.pathname).toBe(`/nested/jobs/${job.jobId}/runs/run_original`));
});

it('rebinds a start refused for capacity to the newer version a held refresh observed, instead of a stale If-Match (#525)', async () => {
  serveJob(job, { ...job, version: 'job_version_2', status: 'completed', latestRunId: 'run_previous' });
  let refuse!: () => void;
  transport.post.mockImplementation((...[, , , body, options]) => {
    const { ifMatch } = options;
    if (transport.post.mock.calls.length === 1) return new Promise((_, reject) => {
      refuse = () => { reject(new ApiClientError('http_error', { status: 429, serverCode: 'QUOTA_EXCEEDED' })); };
    });
    if (ifMatch !== '"job_version_2"') return Promise.reject(new ApiClientError('http_error', { status: 412, serverCode: 'VERSION_CONFLICT' }));
    return Promise.resolve({ data: { ...queued, jobId: job.jobId, runId: 'run_after_capacity', workflow: body.workflow, inputRevisionId: body.inputRevisionId,
      harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection ?? null, limits: body.limits } });
  });
  await open();
  fireEvent.click(start());
  expect(transport.post).toHaveBeenCalledOnce();
  fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
  await waitFor(() => expect(transport.get.mock.calls.filter(([kind]) => kind === 'job')).toHaveLength(2));
  refuse();
  expect(await screen.findByText(/workflow capacity/)).toBeTruthy();
  // Capacity returns: the next explicit start is bound to the version the page now shows.
  fireEvent.click(start());
  await waitFor(() => expect(location.pathname).toBe(`/nested/jobs/${job.jobId}/runs/run_after_capacity`));
  expect(transport.post).toHaveBeenCalledTimes(2);
  const [first, second] = transport.post.mock.calls.map(([, , , body, options]) => ({ body, ...options }));
  expect(first!.ifMatch).toBe('"job_version_1"');
  expect(second!.ifMatch).toBe('"job_version_2"');
  // A confirmed refusal recorded nothing, so the rebound command is a new intent with its own key.
  expect(second!.idempotencyKey).not.toBe(first!.idempotencyKey);
  expect(second!.body).toEqual(first!.body);
});

it('replays a resend that may have landed after an earlier capacity refusal, even once a refresh observed its attempt (#525)', async () => {
  // The open reads job_version_1; the refresh sees the attempt the lost resend recorded.
  serveJob(job, { ...job, version: 'job_version_2', status: 'completed', latestRunId: 'run_held' });
  // The server records one durable attempt per admitted key and replays it for a key it has seen.
  const attempts = new Map<string, Run>();
  let lose!: () => void;
  transport.post.mockImplementation((...[, , , body, options]) => {
    const { ifMatch, idempotencyKey } = options;
    const call = transport.post.mock.calls.length;
    if (call === 1) return Promise.reject(new ApiClientError('http_error', { status: 429, serverCode: 'QUOTA_EXCEEDED' }));
    const known = attempts.get(idempotencyKey);
    if (known) return Promise.resolve({ data: known });
    if (ifMatch !== `"${attempts.size === 0 ? job.version : 'job_version_2'}"`) return Promise.reject(new ApiClientError('http_error', { status: 412 }));
    attempts.set(idempotencyKey, { ...queued, jobId: job.jobId, runId: `run_${attempts.size === 0 ? 'held' : 'second'}`, workflow: body.workflow,
      inputRevisionId: body.inputRevisionId, harnessCapabilityId: body.harnessCapabilityId, launchSelection: body.launchSelection ?? null, limits: body.limits });
    if (attempts.size > 1) return Promise.resolve({ data: attempts.get(idempotencyKey) });
    // The resend is admitted, but its answer is lost.
    return new Promise((_, reject) => { lose = () => { reject(new ApiClientError('network_error')); }; });
  });
  await open();
  fireEvent.click(start());
  expect(await screen.findByText(/workflow capacity/)).toBeTruthy();
  // Capacity returns at the same job version: the resend reuses the refused command.
  fireEvent.click(start());
  await waitFor(() => expect(transport.post).toHaveBeenCalledTimes(2));
  fireEvent.click(screen.getAllByRole('button', { name: 'Refresh job' })[0]!);
  await waitFor(() => expect(transport.get.mock.calls.filter(([kind]) => kind === 'job')).toHaveLength(2));
  lose();
  expect(await screen.findByText(/did not confirm/)).toBeTruthy();
  fireEvent.click(start());
  await waitFor(() => expect(location.pathname).toBe(`/nested/jobs/${job.jobId}/runs/run_held`));
  expect(transport.post).toHaveBeenCalledTimes(3);
  const [first, second, third] = transport.post.mock.calls.map(([, , , body, options]) => ({ body, ...options }));
  expect(second!.idempotencyKey).toBe(first!.idempotencyKey);
  expect(third!.idempotencyKey).toBe(second!.idempotencyKey);
  expect(third!.ifMatch).toBe('"job_version_1"');
  expect(attempts.size).toBe(1);
});

it('ends the job view when the start request finds the job concurrently deleted', async () => {
  serveJob(job);
  transport.post.mockRejectedValue(new ApiClientError('http_error', { status: 410, serverCode: 'RESOURCE_GONE' }));
  await open();
  fireEvent.click(start());
  expect((await screen.findByRole('alert')).textContent).toMatch(/deleted/i);
  expect(screen.queryByRole('button', { name: 'Start Exploration' })).toBeNull();
  expect(document.body.textContent).not.toMatch(/did not confirm/);
});
