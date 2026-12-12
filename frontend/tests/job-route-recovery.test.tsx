import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, Job } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { App } from '../src/app/App';
import { createBrowserSession } from '../src/session/session';
import { jobCopy, jobOrganizationCopy } from '../src/copy/job';

const transport = vi.hoisted(() => ({
  get: vi.fn<(kind: string, path: string, settings: { signal: AbortSignal }) => Promise<unknown>>(),
  put: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
}));
vi.mock('../src/api/client', async importOriginal => ({ ...await importOriginal<typeof ClientModule>(), createApiClient: () => transport }));
const sample = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/job-lossless.json'), 'utf8')) as { data: Job }).data;
const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
const jobA = { ...sample, jobId: 'a'.repeat(32), displayFilename: 'first.elf' };
const jobB = { ...sample, jobId: 'b'.repeat(32), displayFilename: 'second.elf' };
beforeEach(() => { transport.get.mockReset(); transport.put.mockReset(); });

async function session() {
  const auth = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await auth.initialize({ kind: 'absent' });
  return auth;
}

// Server text, status codes and error classes must never become UI copy.
const RAW = /Web API request failed|unsupported_contract|invalid_response|JOB_NOT_FOUND|http_error|\b40[0-9]\b|\b410\b/;

it.each([
  ['a missing job (404)', new ApiClientError('http_error', { status: 404, serverCode: 'JOB_NOT_FOUND' }), jobCopy.thisJobIsUnavailableItMayHaveBeenRemoved],
  ['a deleted job (410)', new ApiClientError('http_error', { status: 410 }), jobCopy.thisJobIsUnavailableItMayHaveBeenRemoved],
  ['an expired session (401)', new ApiClientError('http_error', { status: 401 }), jobCopy.reconnectToReadThisJob],
  ['a denied read (403)', new ApiClientError('http_error', { status: 403 }), jobCopy.jobAccessDenied],
  ['an unsupported contract', new ApiClientError('unsupported_contract'), jobCopy.incompatibleJobResponse],
  ['a malformed response', new ApiClientError('invalid_response'), jobCopy.storedJobMetadataIsUnavailableOrMalformedNoBinaryFacts],
])('presents %s as one accessible state with a safe route back and no raw diagnostics', async (_name, failure, expected) => {
  const auth = await session();
  transport.get.mockRejectedValue(failure);
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(expected);
    expect(alert.textContent).not.toMatch(RAW);
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByRole('heading', { level: 1, name: jobCopy.jobOverview })).toBeTruthy();
    // The way back is always present and never depends on the failed read.
    expect(screen.getByRole('link', { name: jobCopy.returnToJobs }).getAttribute('href')).toBe('/nested/');
    expect(screen.queryByRole('heading', { name: jobA.displayFilename })).toBeNull();
    expect(screen.getByRole('button', { name: jobCopy.refreshJob })).toHaveProperty('disabled', false);
  } finally { auth.dispose(); }
});

it('refuses a response for a different job identity without showing any of its data', async () => {
  const auth = await session();
  transport.get.mockResolvedValue({ data: jobB });
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain(jobCopy.theServerReturnedADifferentJobIdentity);
    expect(screen.queryByText(jobB.displayFilename)).toBeNull();
    expect(screen.queryByText(jobA.displayFilename)).toBeNull();
    expect(screen.getByRole('link', { name: jobCopy.returnToJobs })).toBeTruthy();
  } finally { auth.dispose(); }
});

it('refuses a malformed job identity in the URL without making a request', async () => {
  const auth = await session();
  history.replaceState(null, '', '/nested/jobs/not-a-job-identity');
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain(jobCopy.thisJobIdentityIsInvalid);
    expect(transport.get).not.toHaveBeenCalled();
    expect(screen.getByRole('link', { name: jobCopy.returnToJobs }).getAttribute('href')).toBe('/nested/');
  } finally { auth.dispose(); }
});

it('aborts the obsolete job read and never lets its late response replace the newly selected job', async () => {
  const auth = await session();
  let finishFirst: (response: unknown) => void = () => undefined;
  transport.get.mockImplementationOnce(() => new Promise(resolveFirst => { finishFirst = resolveFirst; }))
    .mockResolvedValueOnce({ data: jobB });
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(1));
    const obsolete = transport.get.mock.calls[0]![2].signal;
    await act(async () => {
      history.pushState(null, '', '/nested/jobs/' + jobB.jobId);
      window.dispatchEvent(new PopStateEvent('popstate'));
      await Promise.resolve();
    });
    expect(await screen.findByRole('heading', { name: jobB.displayFilename })).toBeTruthy();
    expect(obsolete.aborted).toBe(true);
    await act(async () => { finishFirst({ data: jobA }); await Promise.resolve(); });
    expect(screen.queryByRole('heading', { name: jobA.displayFilename })).toBeNull();
    expect(screen.getByRole('heading', { name: jobB.displayFilename })).toBeTruthy();
    expect(transport.get).toHaveBeenCalledTimes(2);
  } finally { auth.dispose(); }
});

it('keeps asking for a refresh when a refused change\'s readback lands after a newer Refresh failed', async () => {
  Object.defineProperty(navigator, 'onLine', { configurable: true, value: true });
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  const auth = await session();
  const reads: { resolve: (value: unknown) => void; reject: (failure: unknown) => void }[] = [];
  transport.get.mockImplementation(kind => kind !== 'job' ? Promise.reject(new ApiClientError('http_error', { status: 503 }))
    : new Promise((resolveRead, rejectRead) => { reads.push({ resolve: resolveRead, reject: rejectRead }); }));
  transport.put.mockRejectedValue(new ApiClientError('http_error', { status: 412 }));
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(reads).toHaveLength(1));
    await act(async () => { reads[0]!.resolve({ data: jobA }); await Promise.resolve(); });
    fireEvent.input(await screen.findByLabelText(jobOrganizationCopy.displayLabel), { target: { value: 'Mine' } });
    fireEvent.click(screen.getByRole('button', { name: jobOrganizationCopy.save }));
    // The 412 starts the refusal readback; it stays pending while the user asks for a Refresh.
    await waitFor(() => expect(reads).toHaveLength(2));
    expect(await screen.findByText(jobOrganizationCopy.refused)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: jobCopy.refreshJob }));
    await waitFor(() => expect(reads).toHaveLength(3));
    await act(async () => { reads[2]!.reject(new ApiClientError('http_error', { status: 503 })); await Promise.resolve(); });
    await screen.findByText(jobCopy.previousJobMetadataMayBeOutdated);
    await act(async () => { reads[1]!.resolve({ data: { ...jobA, label: 'Other tab', version: 'job_version_2' } }); await Promise.resolve(); });
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    // The overview still shows the refused version, so the notice must not claim the current one is shown.
    expect(screen.getByRole('heading', { name: jobA.displayFilename })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Other tab' })).toBeNull();
    expect(screen.getByText(jobOrganizationCopy.refused)).toBeTruthy();
    expect(document.body.textContent).not.toContain('current version is shown');
    expect(transport.put).toHaveBeenCalledOnce();
  } finally { auth.dispose(); }
});

it.each([
  ['saved without readback', jobOrganizationCopy.savedUnread, undefined],
  ['refused', jobOrganizationCopy.refused, new ApiClientError('http_error', { status: 412 })],
  ['unconfirmed', jobOrganizationCopy.unconfirmed, new ApiClientError('http_error', { status: 503, serverCode: 'STORAGE_UNCONFIRMED' })],
  ['failed', jobOrganizationCopy.failed, new ApiClientError('network_error')],
] as const)('clears a %s refresh instruction only after a newer job is applied (#525)', async (_name, notice, failure) => {
  Object.defineProperty(navigator, 'onLine', { configurable: true, value: true });
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  const auth = await session();
  const fresh = { ...jobA, label: 'Saved label', version: 'job_version_2' };
  let current = jobA;
  let readFails = false;
  transport.get.mockImplementation(kind => kind !== 'job' || readFails
    ? Promise.reject(new ApiClientError('network_error')) : Promise.resolve({ data: current }));
  let openJob!: (response: unknown) => void;
  transport.get.mockImplementationOnce(() => new Promise(resolveRead => { openJob = resolveRead; }));
  transport.put.mockImplementation(() => {
    if (!failure || failure.status === 412) readFails = true;
    return failure ? Promise.reject(failure) : Promise.resolve({ data: fresh });
  });
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    await waitFor(() => expect(openJob).toBeDefined());
    await act(async () => { openJob({ data: jobA }); await Promise.resolve(); });
    const label = await screen.findByLabelText<HTMLInputElement>(jobOrganizationCopy.displayLabel);
    fireEvent.input(label, { target: { value: 'Saved label' } });
    const save = screen.getByRole('button', { name: jobOrganizationCopy.save });
    fireEvent.click(save);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    await screen.findByText(notice);
    await waitFor(() => expect(save).toHaveProperty('disabled', false));
    readFails = false;
    const refresh = screen.getByRole('button', { name: jobCopy.refreshJob });
    await act(async () => { fireEvent.click(refresh); await Promise.resolve(); });
    await waitFor(() => expect(refresh).toHaveProperty('disabled', false));
    expect(screen.getByText(notice)).toBeTruthy();
    current = fresh;
    await act(async () => { fireEvent.click(refresh); await Promise.resolve(); });
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Saved label' })).toBeTruthy());
    expect(screen.queryByText(notice)).toBeNull();
    expect(label.value).toBe('Saved label');
    expect(screen.queryByText(jobCopy.previousJobMetadataMayBeOutdated)).toBeNull();
    expect(transport.put).toHaveBeenCalledOnce();
  } finally { auth.dispose(); }
});
