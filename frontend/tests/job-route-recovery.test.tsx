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

it('preserves job metadata node, selection, focus, scroll and receipt through transient failure and retry', async () => {
  const auth = await session();
  let rejectRead: (failure: unknown) => void = () => undefined;
  transport.get.mockResolvedValueOnce({ data: jobA })
    .mockImplementationOnce(() => new Promise((_, reject) => { rejectRead = reject; }))
    .mockResolvedValueOnce({ data: jobA });
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    const heading = await screen.findByRole('heading', { name: jobA.displayFilename });
    const identity = screen.getByText(jobA.jobId);
    const receipt = screen.getByLabelText('Job metadata').querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at');
    heading.tabIndex = -1; heading.focus();
    const range = document.createRange(); range.selectNodeContents(heading);
    window.getSelection()?.removeAllRanges(); window.getSelection()?.addRange(range);
    document.documentElement.scrollTop = 432;
    const before = transport.get.mock.calls.length;
    // Put focus and selection back after the explicit request has been initiated.
    screen.getByRole('button', { name: jobCopy.refreshJob }).click();
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(before + 1));
    heading.focus(); window.getSelection()?.removeAllRanges(); window.getSelection()?.addRange(range);
    await act(async () => { rejectRead(new ApiClientError('network_error')); await Promise.resolve(); });
    expect(await screen.findByText(jobCopy.previousJobMetadataMayBeOutdated)).toBeTruthy();
    expect(document.querySelector('p.metadata-stale')?.textContent).toBe(jobCopy.previousJobMetadataMayBeOutdated);
    expect(screen.getByRole('heading', { name: jobA.displayFilename })).toBe(heading);
    expect(screen.getByText(jobA.jobId)).toBe(identity);
    expect(document.activeElement).toBe(heading);
    expect(window.getSelection()?.toString()).toBe(jobA.displayFilename);
    expect(document.documentElement.scrollTop).toBe(432);
    expect(screen.getByLabelText('Job metadata').querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at')).toBe(receipt);
    screen.getByRole('button', { name: jobCopy.refreshJob }).click();
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(before + 2));
    expect(await screen.findByRole('heading', { name: jobA.displayFilename })).toBe(heading);
    expect(document.activeElement).toBe(heading);
    expect(document.documentElement.scrollTop).toBe(432);
  } finally { auth.dispose(); }
});

it('keeps the focused job heading in place while read and stale-data notices appear above it', async () => {
  const auth = await session();
  let rejectRead: (failure: unknown) => void = () => undefined;
  let finishRead: (response: unknown) => void = () => undefined;
  transport.get.mockResolvedValueOnce({ data: jobA })
    .mockImplementationOnce(() => new Promise((_, reject) => { rejectRead = reject; }))
    .mockImplementationOnce(() => new Promise(resolve => { finishRead = resolve; }));
  history.replaceState(null, '', '/nested/jobs/' + jobA.jobId);
  const scroller = document.scrollingElement ?? document.documentElement;
  try {
    render(<App basePath="/nested" session={auth} />);
    const heading = await screen.findByRole('heading', { name: jobA.displayFilename });
    const details = heading.closest('section')!;
    // jsdom has no layout: each read notice rendered above the heading pushes it 50px down the page.
    const rect = vi.spyOn(heading, 'getBoundingClientRect').mockImplementation(() => {
      const notices = details.querySelectorAll('p[role="status"], p[role="alert"], p.metadata-stale').length;
      const top = 900 + notices * 50 - scroller.scrollTop;
      return { x: 0, y: top, top, right: 300, bottom: top + 30, left: 0, width: 300, height: 30, toJSON: () => ({}) };
    });
    heading.tabIndex = -1; heading.focus();
    scroller.scrollTop = 600;
    const top = heading.getBoundingClientRect().top;
    screen.getByRole('button', { name: jobCopy.refreshJob }).click();
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(2));
    expect(heading.getBoundingClientRect().top).toBe(top);
    await act(async () => { rejectRead(new ApiClientError('network_error')); await Promise.resolve(); });
    await screen.findByText(jobCopy.previousJobMetadataMayBeOutdated);
    expect(document.activeElement).toBe(heading);
    expect(heading.getBoundingClientRect().top).toBe(top);
    expect(scroller.scrollTop).toBeGreaterThan(600);
    screen.getByRole('button', { name: jobCopy.refreshJob }).click();
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(3));
    await act(async () => { finishRead({ data: jobA }); await Promise.resolve(); });
    await waitFor(() => expect(screen.queryByText(jobCopy.previousJobMetadataMayBeOutdated)).toBeNull());
    await waitFor(() => expect(screen.queryByText(jobCopy.refreshingJob)).toBeNull());
    expect(document.activeElement).toBe(heading);
    expect(heading.getBoundingClientRect().top).toBe(top);
    rect.mockRestore();
  } finally { scroller.scrollTop = 0; auth.dispose(); }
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
