import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, Job } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { App } from '../src/app/App';
import Home from '../src/routes/Home';
import { createBrowserSession } from '../src/session/session';
import { Dashboard } from '../src/jobs/Dashboard';
import { DEFAULT_FILTERS, jobFilters, filterSearch } from '../src/jobs/query';

const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, settings: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async importOriginal => ({ ...await importOriginal<typeof ClientModule>(), createApiClient: () => transport }));
// Recovery has its own transport/lifecycle scenarios in dashboard-recovery.test.tsx.
vi.mock('../src/jobs/RecoverySummary', () => ({ RecoverySummary: () => null }));
const sample = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/job-lossless.json'), 'utf8')) as { data: Job }).data;
function job(index: number): Job { return { ...sample, jobId: index.toString(16).padStart(32, '0'), displayFilename: `program-${index}.elf` }; }
function page(items: Job[], nextCursor: string | null = null) { return { data: { items, page: { nextCursor, limit: 50, snapshotVersion: 'snapshot_1' } } }; }
function snapshotPage(items: Job[], currentCursor: string, navigation: { previousCursor?: string | null; nextCursor?: string | null; pageNumber?: number } = {}) {
  return { data: { items, page: { currentCursor, previousCursor: navigation.previousCursor ?? null,
    nextCursor: navigation.nextCursor ?? null, pageNumber: navigation.pageNumber ?? 1, limit: 50, snapshotVersion: 'snapshot_1' } } };
}
beforeEach(() => { transport.get.mockReset(); });

it('renders only a bounded page of a 10000-job library and navigates without background reorder', async () => {
  const library = Array.from({ length: 10000 }, (_, index) => job(index));
  transport.get.mockImplementation((_kind: string, path: string) => {
    const next = new URL(path, 'http://localhost').searchParams.has('cursor');
    return Promise.resolve(page(library.slice(next ? 50 : 0, next ? 100 : 50), next ? 'page_3' : 'next_page'));
  });
  render(<Dashboard basePath="/nested" />);
  expect(await screen.findByText('program-0.elf')).toBeTruthy();
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(screen.getAllByRole('listitem')).toHaveLength(50);
  expect(screen.getByRole('link', { name: 'program-0.elf' }).getAttribute('href')).toBe('/nested/jobs/' + '0'.repeat(32));
  const next = screen.getByRole('button', { name: 'Next page' }); next.focus();
  expect(transport.get).toHaveBeenCalledOnce();
  expect(document.activeElement).toBe(next);
  fireEvent.click(next);
  expect(await screen.findByText('program-50.elf')).toBeTruthy();
  expect(screen.getByText('Page 2')).toBeTruthy();
  expect(screen.queryByText('program-0.elf')).toBeNull();
  expect(screen.getAllByRole('listitem')).toHaveLength(50);
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Job results' }));
  expect(transport.get.mock.calls[1]?.[1]).toContain('cursor=next_page');
  library.unshift(job(10000));
  fireEvent.click(screen.getByRole('button', { name: 'Previous page' }));
  expect(await screen.findByText('program-0.elf')).toBeTruthy();
  expect(screen.queryByText('program-10000.elf')).toBeNull();
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Job results' }));
  expect(transport.get).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-10000.elf')).toBeTruthy();
  expect(transport.get).toHaveBeenCalledTimes(3);
});

it.each([
  [410, 'CURSOR_EXPIRED', 'This page snapshot expired.'],
  [503, 'LISTING_BUSY', 'Another job listing is in progress.'],
])('keeps the displayed page truthful and restores keyboard focus after a failed %s continuation', async (status, code, message) => {
  let rejectContinuation: (reason: unknown) => void = () => undefined;
  transport.get.mockResolvedValueOnce(page([job(1)], 'next_page'))
    .mockImplementationOnce(() => new Promise((_resolve, reject) => { rejectContinuation = reject; }))
    .mockResolvedValueOnce(page([job(3)]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  const next = screen.getByRole('button', { name: 'Next page' });
  next.focus();
  fireEvent.click(next);
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(screen.getByText(/Loading jobs… Previously loaded rows remain below/)).toBeTruthy();
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  await act(async () => { rejectContinuation(new ApiClientError('http_error', { status, serverCode: code })); await Promise.resolve(); });
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(message);
  expect(alert.textContent).toContain('Previously loaded rows are shown below; their state may be outdated.');
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(screen.queryByText('Page 2')).toBeNull();
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', true);
  expect(screen.getByRole('button', { name: 'Next page' })).toHaveProperty('disabled', true);
  await waitFor(() => expect(document.activeElement).toBe(alert));
  expect(transport.get).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-3.elf')).toBeTruthy();
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.getByText('Page 1')).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Job results' })));
  expect(transport.get).toHaveBeenCalledTimes(3);
});

it('persists submitted filters in the URL and distinguishes no matches from an empty library', async () => {
  transport.get.mockResolvedValue(page([]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  const historyLength = history.length;
  fireEvent.input(screen.getByLabelText('Filename or label search'), { target: { value: 'my binary' } });
  fireEvent.change(screen.getByLabelText('Workflow state'), { target: { value: 'failed' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  expect(await screen.findByText('No jobs match these filters.')).toBeTruthy();
  expect(location.search).toBe('?search=my+binary&status=failed');
  expect(history.length).toBe(historyLength + 1);
  expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?search=my+binary&status=failed&limit=50');
  fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  expect(location.search).toBe('');
  expect(history.length).toBe(historyLength + 2);
});

it('makes each applied filter set a history step so back and forward restore the previous results', async () => {
  history.replaceState(null, '', '/');
  transport.get.mockResolvedValue(page([]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  const start = history.length;
  fireEvent.change(screen.getByLabelText('Workflow state'), { target: { value: 'failed' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?status=failed&limit=50'));
  expect(history.length).toBe(start + 1);
  // Explicit defaults and reordered parameters still describe the same applied filters.
  history.replaceState(null, '', '/?limit=50&status=failed');
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  expect(history.length).toBe(start + 1);
  expect(location.search).toBe('?status=failed');
  fireEvent.change(screen.getByLabelText('Sort by'), { target: { value: 'oldest' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?status=failed&sort=oldest&limit=50'));
  expect(location.search).toBe('?status=failed&sort=oldest');
  expect(history.length).toBe(start + 2);
  history.back();
  await waitFor(() => expect(location.search).toBe('?status=failed'));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?status=failed&limit=50'));
  expect(screen.getByLabelText('Workflow state')).toHaveProperty('value', 'failed');
  expect(screen.getByLabelText('Sort by')).toHaveProperty('value', 'newest');
  history.back();
  await waitFor(() => expect(location.search).toBe(''));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?limit=50'));
  expect(screen.getByLabelText('Workflow state')).toHaveProperty('value', '');
  history.forward();
  await waitFor(() => expect(location.search).toBe('?status=failed'));
  await waitFor(() => expect(screen.getByLabelText('Workflow state')).toHaveProperty('value', 'failed'));
});

it('retains stale rows after failed refresh and clears private rows on denied access', async () => {
  transport.get.mockResolvedValueOnce(page([job(1)])).mockRejectedValueOnce(new ApiClientError('timeout'))
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 401 }));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(screen.getByText(/Previously loaded rows/)).toBeTruthy();
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  await waitFor(() => expect(screen.queryByText('program-1.elf')).toBeNull());
});

it('shows a safe API correlation reference without exposing opaque response metadata', async () => {
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  transport.get.mockRejectedValueOnce(new ApiClientError('http_error', { status: 503, requestId, serverCode: 'LISTING_BUSY' }));
  render(<Dashboard basePath="" />);
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(`Reference ID: ${requestId}.`);
  expect(alert.textContent).not.toContain('LISTING_BUSY');
});

it.each([
  {
    name: 'empty library followed by transport failure', query: '', empty: 'No uploaded jobs yet.',
    failure: new ApiClientError('timeout'), stale: 'The previous library snapshot was empty; current results are unknown until refresh succeeds.',
  },
  {
    name: 'no matches followed by a transient timeout', query: '?search=missing', empty: 'No jobs match these filters.',
    failure: new ApiClientError('timeout'),
    stale: 'The previous filtered result had no matches; current results are unknown until refresh succeeds.',
  },
])('does not present $name as a fresh empty result', async ({ query, empty, failure, stale }) => {
  history.replaceState(null, '', `/${query}`);
  let resolveInitial: (value: ReturnType<typeof page>) => void = () => undefined;
  let rejectRefresh: (reason: unknown) => void = () => undefined;
  transport.get.mockImplementationOnce(() => new Promise(resolve => { resolveInitial = resolve; }))
    .mockImplementationOnce(() => new Promise((_, reject) => { rejectRefresh = reject; }))
    .mockResolvedValueOnce(page([job(5)]));
  render(<Dashboard basePath="" />);
  await waitFor(() => expect(transport.get).toHaveBeenCalledOnce());
  expect(screen.getByRole('status').textContent).toBe('Loading jobs…');
  expect(screen.queryByText(empty)).toBeNull();
  await act(async () => { resolveInitial(page([])); await Promise.resolve(); });
  expect(await screen.findByText(empty)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(2));
  expect(screen.getByRole('status').textContent).toContain('The previous empty result may be outdated.');
  expect(screen.queryByText(empty)).toBeNull();
  await act(async () => { rejectRefresh(failure); await Promise.resolve(); });
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(stale);
  expect(alert.textContent).toContain('Refresh jobs to try again');
  expect(screen.queryByText(empty)).toBeNull();
  expect(screen.getByRole('status').textContent).not.toContain('0 jobs on this page');
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-5.elf')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
});

it.each([
  ['session expiry', new ApiClientError('http_error', { status: 401, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'SECRET_DIAGNOSTIC' }), 'Your local session expired or is unavailable', true],
  ['access denial', new ApiClientError('http_error', { status: 403, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'SECRET_DIAGNOSTIC' }), 'Access to the job library was denied', true],
  ['missing library route', new ApiClientError('http_error', { status: 404, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'SECRET_DIAGNOSTIC' }), 'The job library is unavailable at this address', true],
  ['unsupported contract', new ApiClientError('unsupported_contract', { serverCode: 'SECRET_DIAGNOSTIC' }), 'This interface cannot read the job library format', false],
  ['corrupt stored entry', new ApiClientError('http_error', { status: 503, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'CORRUPT_LEGACY_JOB' }), 'Stored jobs could not be listed completely', true],
  ['unavailable listing', new ApiClientError('http_error', { status: 503, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'LISTING_UNAVAILABLE' }), 'Stored jobs could not be listed completely', true],
  ['recovery-required storage', new ApiClientError('http_error', { status: 503, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'RECOVERY_REQUIRED' }), 'Stored jobs could not be listed completely', true],
  ['malformed response', new ApiClientError('invalid_response', { serverCode: 'CORRUPT_LEGACY_JOB' }), 'The job library could not verify the server’s response. Refresh jobs to retry.', false],
  ['non-transient request refusal', new ApiClientError('http_error', { status: 422, requestId: '123e4567-e89b-42d3-a456-426614174000', serverCode: 'SECRET_DIAGNOSTIC' }), 'Jobs could not be loaded. Refresh jobs to try again.', true],
] as const)('classifies %s and removes unverified prior rows and page navigation', async (_name, failure, expected, hasReference) => {
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  transport.get.mockResolvedValueOnce(page([job(1)], 'next_page')).mockRejectedValueOnce(failure);
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(expected);
  if (hasReference) expect(alert.textContent).toContain(`Reference ID: ${requestId}.`);
  else expect(alert.textContent).not.toContain('Reference ID:');
  expect(alert.textContent).not.toContain('SECRET_DIAGNOSTIC');
  expect(alert.textContent).not.toContain('CORRUPT_LEGACY_JOB');
  expect(alert.textContent).not.toContain('RECOVERY_REQUIRED');
  expect(alert.textContent).not.toContain('ApiClientError');
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.getByRole('button', { name: 'Next page' })).toHaveProperty('disabled', true);
  expect(screen.getByRole('button', { name: 'Apply filters' })).toBeTruthy();
  expect(transport.get).toHaveBeenCalledTimes(2);
});

it('ignores late results after filter replacement and cancels reads on unmount', async () => {
  let complete: (value: ReturnType<typeof page>) => void = () => undefined;
  transport.get.mockImplementationOnce(() => new Promise(resolve => { complete = resolve; })).mockResolvedValue(page([job(2)]));
  const view = render(<Dashboard basePath="" />);
  await waitFor(() => expect(transport.get).toHaveBeenCalledOnce());
  const originalSignal = transport.get.mock.calls[0]?.[2].signal as AbortSignal;
  fireEvent.input(screen.getByLabelText('Filename or label search'), { target: { value: 'replacement' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(originalSignal.aborted).toBe(true);
  await act(async () => { complete(page([job(1)])); await Promise.resolve(); });
  expect(screen.queryByText('program-1.elf')).toBeNull();
  const signal = transport.get.mock.calls.at(-1)?.[2].signal as AbortSignal;
  view.unmount(); expect(signal.aborted).toBe(true);
});

it('rejects invalid saved filters without fetching and has a visible reset', async () => {
  history.replaceState(null, '', '/?limit=10000');
  transport.get.mockResolvedValue(page([]));
  render(<Dashboard basePath="" />);
  expect(screen.getByRole('alert').textContent).toContain('saved filters are invalid');
  expect(transport.get).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  transport.get.mockRejectedValueOnce(new ApiClientError('timeout'));
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect((await screen.findByRole('alert')).textContent).toContain('Refresh jobs to try again');
  history.back();
  await waitFor(() => {
    expect(location.search).toBe('?limit=10000');
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByRole('alert').textContent).toContain('saved filters are invalid');
  });
  expect(transport.get).toHaveBeenCalledTimes(2);
});

it('validates URL filter keys and preserves literal filenames through one encoding', () => {
  const filters = { ...DEFAULT_FILTERS, search: 'literal %20 + space', status: 'unknown' };
  expect(jobFilters(filterSearch(filters))).toEqual(filters);
  for (const query of ['status=bogus', 'search=a&search=b', '__proto__=value', 'toString=value', 'createdAfter=bad', 'search=%00']) {
    expect(() => jobFilters(query)).toThrow();
  }
});


it('opens an authenticated durable job deep link and clears metadata on logout', async () => {
  const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
  const session = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  const selected = job(3);
  transport.get.mockResolvedValue({ data: selected });
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    await session.initialize({ kind: 'absent' });
    render(<App basePath="/nested" session={session} />);
    expect(await screen.findByRole('heading', { name: 'program-3.elf' })).toBeTruthy();
    expect(screen.getByText(selected.binary.entryPoint)).toBeTruthy();
    expect(screen.getByText(selected.sizeBytes + ' bytes')).toBeTruthy();
    expect(screen.getByText('Not reported by the job API')).toBeTruthy();
    expect(screen.getByText(/a report-artifact digest identifies different bytes/)).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Workflow availability for this job' })).toBeTruthy();
    expect(transport.get).toHaveBeenCalledWith('job', '/jobs/' + selected.jobId, expect.anything());
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByText('Connect a local session to view this job.')).toBeTruthy();
    expect(screen.queryByText('program-3.elf')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Workflow availability for this job' })).toBeNull();
  } finally { session.dispose(); }
});

it.each(['unavailable', 'unsupported', 'unknown', 'missing', 'empty'] as const)(
  'keeps workflow starts unavailable for %s capability evidence without selecting another harness', async reported => {
    const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
    const workflows: Bootstrap['capabilities'][number]['workflows'] = ['explore', 'reconstruct', 'build', 'validate', 'repair'];
    const capabilities: Bootstrap['capabilities'] = [];
    if (reported !== 'missing' && reported !== 'empty') capabilities.push({
      id: 'harness_acp', state: reported, reasonCode: 'SELECTED_HARNESS_NOT_READY',
      message: 'The selected harness cannot start these workflows.', workflows,
      agentContractVersion: 1, limits: null, launch: null,
    });
    if (reported !== 'empty') capabilities.push({
      id: 'harness_builtin', state: 'supported', reasonCode: null,
      message: 'The alternate harness fixture reports support.', workflows,
      agentContractVersion: null,
      limits: { wallClockMs: '60000', idleMs: '15000', maxOutputBytes: '1048576', maxToolCalls: '16' },
      launch: null,
    });
    const gateway = {
      bootstrap: vi.fn().mockResolvedValue({ ...bootstrap, capabilities, basePath: '/nested/',
        sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
      exchange: vi.fn(), logout: vi.fn(),
    };
    const session = createBrowserSession(gateway, '/nested');
    const fetch = vi.fn(); vi.stubGlobal('fetch', fetch);
    const selected = job(3);
    transport.get.mockResolvedValue({ data: selected });
    history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
    try {
      await session.initialize({ kind: 'absent' });
      render(<App basePath="/nested" session={session} />);
      expect(await screen.findByRole('heading', { name: selected.displayFilename })).toBeTruthy();
      expect(screen.getByText(/reported no workflow option that can be started/)).toBeTruthy();
      expect(screen.getAllByRole('button').map(button => button.textContent)).toEqual(['Display preferences', 'Sign out', 'Refresh job', 'Save organization', 'Review what would be deleted']);
      fireEvent.click(screen.getByRole('link', { name: 'View reported workflow availability' }));
      expect(await screen.findByRole('heading', { level: 1, name: 'Runtime status' })).toBeTruthy();
      if (reported === 'empty') expect(screen.getByText('No capabilities reported.')).toBeTruthy();
      else {
        expect(screen.getByText('harness_builtin').closest('li')?.textContent).toContain('supported');
        if (reported === 'missing') expect(screen.queryByText('harness_acp')).toBeNull();
        else {
          const selectedCapability = screen.getByText('harness_acp').closest('li');
          expect(selectedCapability?.textContent).toContain(reported);
          expect(selectedCapability?.textContent).toContain('SELECTED_HARNESS_NOT_READY');
          expect(selectedCapability?.textContent).toContain('The selected harness cannot start these workflows.');
        }
      }
      expect(screen.getAllByRole('button').map(button => button.textContent)).toEqual(['Display preferences', 'Sign out', 'Read storage and maintenance preview', 'Preview export']);
      expect(gateway.bootstrap).toHaveBeenCalledOnce();
      expect(gateway.exchange).not.toHaveBeenCalled();
      expect(gateway.logout).not.toHaveBeenCalled();
      expect(transport.get).toHaveBeenCalledOnce();
      expect(transport.get).toHaveBeenCalledWith('job', '/jobs/' + selected.jobId, expect.anything());
      expect(fetch).not.toHaveBeenCalled();
      expect(document.body.textContent).not.toContain(bootstrap.csrfToken);
    } finally { session.dispose(); }
  },
);

it.each([
  new ApiClientError('http_error', { status: 503, serverCode: 'CORRUPT_LEGACY_JOB' }),
  new ApiClientError('invalid_response'),
])('shows a metadata limitation without fabricated binary values for %s', async failure => {
  const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
  const session = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  const selected = job(3);
  transport.get.mockRejectedValue(failure);
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    await session.initialize({ kind: 'absent' });
    render(<App basePath="/nested" session={session} />);
    expect(await screen.findByRole('alert')).toHaveProperty('textContent',
      'Stored job metadata is unavailable or malformed. No binary facts can be shown; inspect job storage or retry after repair.');
    expect(screen.queryByText('Binary metadata')).toBeNull();
    expect(screen.queryByText('Entry address')).toBeNull();
    expect(screen.getByRole('button', { name: 'Refresh job' })).toBeTruthy();
  } finally { session.dispose(); }
});


it('keeps exact row metadata and separates completion from accepted revisions', async () => {
  const item = { ...job(1), status: 'completed' as const, latestRunId: 'run_latest', acceptedRevisionId: 'revision_prior', updatedAt: '2026-09-05T01:00:00Z' };
  transport.get.mockResolvedValue(page([item]));
  render(<Dashboard basePath="/nested" />);
  const link = await screen.findByRole('link', { name: item.displayFilename });
  const row = within(link.closest('li')!);
  expect(row.getByText(item.sizeBytes + ' bytes')).toBeTruthy();
  expect(row.getByText('2026-09-05 00:00:00 UTC')).toHaveProperty('dateTime', item.createdAt);
  expect(row.getByText('2026-09-05 01:00:00 UTC')).toHaveProperty('dateTime', item.updatedAt);
  expect(row.getByText('Completed')).toBeTruthy();
  expect(row.getByText('run_latest')).toBeTruthy();
  expect(row.getByText('revision_prior')).toBeTruthy();
  expect(screen.getByText('1 jobs on this page. No total count is available.')).toBeTruthy();
  expect(screen.getByText(/Completion does not establish validated reconstruction/)).toBeTruthy();
  link.focus();
  transport.get.mockResolvedValue(page([{ ...job(2), status: 'running' }, item]));
  vi.useFakeTimers();
  try {
    await act(async () => { vi.advanceTimersByTime(60000); await Promise.resolve(); });
    expect(transport.get).toHaveBeenCalledOnce();
    expect(document.activeElement).toBe(link);
    expect(screen.queryByText('program-2.elf')).toBeNull();
  } finally { vi.useRealTimers(); }
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(transport.get).toHaveBeenCalledTimes(2);
});

it('distinguishes a partial storage failure from server unavailability', async () => {
  transport.get.mockRejectedValueOnce(new ApiClientError('http_error', { status: 503, serverCode: 'JOB_RECORD_UNAVAILABLE' }))
    .mockRejectedValueOnce(new ApiClientError('timeout'));
  render(<Dashboard basePath="" />);
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Stored jobs could not be listed completely. The server has not returned a partial library; inspect job storage before retrying.');
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('Refresh jobs to try again'));
});

it.each([
  ['LISTING_BUSY', 'Another job listing is in progress. Wait a moment, then refresh jobs to retry.'],
  ['LISTING_LIMIT', 'This library exceeds a listing limit. No partial results were returned. Narrowing filters may help; if the limit persists, the stored library needs attention.'],
])('explains %s while retaining stale rows and allowing deliberate recovery', async (serverCode, message) => {
  transport.get.mockResolvedValueOnce(page([job(1)]))
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 503, serverCode }))
    .mockResolvedValueOnce(page([job(2)]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(message);
  expect(alert.textContent).toContain('Previously loaded rows are shown below; their state may be outdated.');
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Next page' })).toHaveProperty('disabled', true);
  expect(transport.get).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(transport.get).toHaveBeenCalledTimes(3);
});

it('keeps a retained signed snapshot navigable after a transient read failure', async () => {
  transport.get.mockResolvedValueOnce(snapshotPage([job(1)], 'cursor_before', { nextCursor: 'cursor_next' }))
    .mockRejectedValueOnce(new ApiClientError('timeout'))
    .mockResolvedValueOnce(snapshotPage([job(2)], 'cursor_next', { previousCursor: 'cursor_before', pageNumber: 2 }));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  expect(location.search).toBe('?cursor=cursor_before');
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('Jobs could not be loaded. Refresh jobs to try again.');
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  expect(alert.textContent).toContain('Previously loaded rows are shown below; their state may be outdated.');
  expect(location.search).toBe('?cursor=cursor_before');
  const next = screen.getByRole('button', { name: 'Next page' });
  expect(next).toHaveProperty('disabled', false);
  fireEvent.click(next);
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(location.search).toBe('?cursor=cursor_next');
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', false);
  expect(transport.get.mock.calls.map(call => call[1])).toEqual(['/jobs?limit=50', '/jobs?limit=50', '/jobs?limit=50&cursor=cursor_next']);
});

it('retries the next legacy page from the retained page without skipping or auto-retrying', async () => {
  history.replaceState(null, '', '/');
  transport.get.mockResolvedValueOnce(page([job(1)], 'cursor_1'))
    .mockRejectedValueOnce(new ApiClientError('timeout'))
    .mockResolvedValueOnce(page([job(2)], 'cursor_2'))
    .mockResolvedValueOnce(page([job(3)]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));

  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('Previously loaded rows are shown below; their state may be outdated.');
  await waitFor(() => expect(document.activeElement).toBe(alert));
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(screen.getByText('program-1.elf')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', true);
  expect(screen.getByRole('button', { name: 'Next page' })).toHaveProperty('disabled', false);
  expect(transport.get).toHaveBeenCalledTimes(2);
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  expect(transport.get).toHaveBeenCalledTimes(2);

  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.getByText('Page 2')).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Job results' })));
  expect(transport.get.mock.calls.map(call => call[1])).toEqual([
    '/jobs?limit=50', '/jobs?limit=50&cursor=cursor_1', '/jobs?limit=50&cursor=cursor_1',
  ]);

  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-3.elf')).toBeTruthy();
  expect(screen.getByText('Page 3')).toBeTruthy();
  expect(transport.get.mock.calls[3]?.[1]).toBe('/jobs?limit=50&cursor=cursor_2');
});

it('bases previous navigation on the displayed legacy page after a failed next read', async () => {
  history.replaceState(null, '', '/');
  transport.get.mockResolvedValueOnce(page([job(1)], 'cursor_1'))
    .mockResolvedValueOnce(page([job(2)], 'cursor_2'))
    .mockResolvedValueOnce(page([job(3)], 'cursor_3'))
    .mockRejectedValueOnce(new ApiClientError('timeout'))
    .mockResolvedValueOnce(page([job(2)], 'cursor_2'));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-3.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  const alert = await screen.findByRole('alert');
  await waitFor(() => expect(document.activeElement).toBe(alert));

  expect(screen.getByText('Page 3')).toBeTruthy();
  expect(screen.getByText('program-3.elf')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', false);
  fireEvent.click(screen.getByRole('button', { name: 'Previous page' }));
  await waitFor(() => expect(document.querySelector('ul[aria-label="Uploaded jobs"] li h4 a')?.textContent).toBe('program-2.elf'));
  expect(screen.getByText('Page 2')).toBeTruthy();
  console.log('focus after previous', document.activeElement?.outerHTML, 'page', screen.getByText('Page 2').textContent);
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Job results' })));
  expect(transport.get.mock.calls[4]?.[1]).toBe('/jobs?limit=50&cursor=cursor_1');
});

it('keeps the legacy cursor chain after a failed first-page refresh from page three', async () => {
  transport.get.mockResolvedValueOnce(page([job(1)], 'cursor_1'))
    .mockResolvedValueOnce(page([job(2)], 'cursor_2'))
    .mockResolvedValueOnce(page([job(3)], 'cursor_3'))
    .mockRejectedValueOnce(new ApiClientError('timeout'))
    .mockImplementationOnce((_kind, path) => Promise.resolve(path.includes('cursor=cursor_1')
      ? page([job(2)], 'cursor_2') : page([job(1)], 'cursor_1')));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('program-3.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('Previously loaded rows are shown below; their state may be outdated.');
  expect(screen.getByText('Page 3')).toBeTruthy();
  expect(screen.getByText('program-3.elf')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', false);
  fireEvent.click(screen.getByRole('button', { name: 'Previous page' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.getByText('Page 2')).toBeTruthy();
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.queryByText('program-3.elf')).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(transport.get.mock.calls.map(call => call[1])).toEqual([
    '/jobs?limit=50', '/jobs?limit=50&cursor=cursor_1', '/jobs?limit=50&cursor=cursor_2',
    '/jobs?limit=50', '/jobs?limit=50&cursor=cursor_1',
  ]);
});

it('classifies a mismatched signed page cursor as an unverified response, not a storage failure', async () => {
  transport.get.mockResolvedValueOnce(snapshotPage([job(1)], 'first_cursor', { nextCursor: 'next_cursor' }))
    .mockResolvedValueOnce(snapshotPage([job(2)], 'wrong_cursor', { previousCursor: 'first_cursor', pageNumber: 2 }));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toBe('The job library could not verify the server’s response. Refresh jobs to retry.');
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.queryByText('program-2.elf')).toBeNull();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', true);
  expect(screen.getByRole('button', { name: 'Next page' })).toHaveProperty('disabled', true);
  expect(location.search).toBe('?cursor=first_cursor');
  expect(transport.get.mock.calls.map(call => call[1])).toEqual(['/jobs?limit=50', '/jobs?limit=50&cursor=next_cursor']);
});

it('preserves nanosecond date ranges and compares timezone-equivalent boundaries exactly', () => {
  const filters = { ...DEFAULT_FILTERS, status: 'uploaded', limit: '200',
    createdAfter: '2026-09-05T00:00:00.000000001Z', createdBefore: '2026-09-05T09:00:00.000000002+09:00' };
  expect(jobFilters(filterSearch(filters))).toEqual(filters);
  expect(() => jobFilters(filterSearch({ ...filters, createdBefore: '2026-09-05T09:00:00.000000001+09:00' }))).toThrow();
  expect(() => jobFilters(filterSearch({ ...filters, createdBefore: '2026-09-05T00:00:00Z' }))).toThrow();
  expect(jobFilters('createdAfter=1969-12-31T23%3A59%3A59.999999998Z&createdBefore=1969-12-31T23%3A59%3A59.999999999Z').createdAfter)
    .toBe('1969-12-31T23:59:59.999999998Z');
});

it('rejects normalized invalid calendar dates and excess timestamp precision', () => {
  for (const value of ['2026-02-29T00:00:00Z', '2026-04-31T00:00:00Z', '1900-02-29T00:00:00Z',
    '2026-01-01T24:00:00Z', '2026-01-01T00:00:00.1234567890Z', '2026-01-01T00:00:00+24:00']) {
    expect(() => jobFilters(filterSearch({ ...DEFAULT_FILTERS, createdAfter: value })), value).toThrow();
  }
  for (const value of ['2000-02-29T00:00:00Z', '2024-02-29T00:00:00.123456789Z']) {
    expect(jobFilters(filterSearch({ ...DEFAULT_FILTERS, createdAfter: value })).createdAfter).toBe(value);
  }
});

it('persists and restores oldest-first sorting and resets to newest without treating sort as a filter', async () => {
  transport.get.mockResolvedValue(page([]));
  const view = render(<Dashboard basePath="" />);
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Sort by'), { target: { value: 'oldest' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?sort=oldest&limit=50'));
  expect(location.search).toBe('?sort=oldest');
  expect(screen.getByText('No uploaded jobs yet.')).toBeTruthy();
  view.unmount();
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('No uploaded jobs yet.')).toBeTruthy();
  expect(screen.getByLabelText('Sort by')).toHaveProperty('value', 'oldest');
  fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
  await waitFor(() => expect(transport.get.mock.calls.at(-1)?.[1]).toBe('/jobs?limit=50'));
  expect(location.search).toBe('');
  expect(screen.getByLabelText('Sort by')).toHaveProperty('value', 'newest');
  expect(() => jobFilters('sort=unknown')).toThrow();
});

it('does not revive a retained first page after a continuation denies access', async () => {
  transport.get.mockResolvedValueOnce(page([job(1)], 'next_page'))
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 403 }))
    .mockResolvedValueOnce(page([job(2)]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  const next = screen.getByRole('button', { name: 'Next page' });
  next.focus();
  fireEvent.click(next);
  const alert = await screen.findByRole('alert');
  expect(alert).toHaveProperty('textContent', 'Access to the job library was denied. Check the local session and server permissions.');
  await waitFor(() => expect(document.activeElement).toBe(alert));
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(screen.getByText('No page available')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous page' })).toHaveProperty('disabled', true);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.getByText('Page 1')).toBeTruthy();
  expect(transport.get).toHaveBeenCalledTimes(3);
});

it('refreshes a signed first-page route after a non-retainable read clears its rows', async () => {
  transport.get.mockResolvedValueOnce(snapshotPage([job(1)], 'cursor_before'))
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 403 }))
    .mockResolvedValueOnce(snapshotPage([job(2)], 'cursor_after'));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  expect(location.search).toBe('?cursor=cursor_before');

  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(screen.queryByText('program-1.elf')).toBeNull();
  expect(location.search).toBe('?cursor=cursor_before');

  fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs' }));
  expect(await screen.findByText('program-2.elf')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(location.search).toBe('?cursor=cursor_after');
  expect(transport.get).toHaveBeenCalledTimes(3);
  expect(transport.get.mock.calls.map(call => call[1])).toEqual([
    '/jobs?limit=50', '/jobs?limit=50', '/jobs?limit=50',
  ]);
});

it('identifies and focuses invalid dates without changing the current result snapshot', async () => {
  transport.get.mockResolvedValue(page([job(1)]));
  render(<Dashboard basePath="" />);
  expect(await screen.findByText('program-1.elf')).toBeTruthy();
  const after = screen.getByLabelText('Created at or after');
  const before = screen.getByLabelText('Created before');
  fireEvent.input(after, { target: { value: '2026-02-29T00:00:00Z' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  expect(await screen.findByRole('alert')).toHaveProperty('id', 'job-filter-error');
  expect(after.getAttribute('aria-invalid')).toBe('true');
  expect(after.getAttribute('aria-describedby')).toBe('job-filter-error');
  expect(document.activeElement).toBe(after);
  expect(screen.queryByText(/Previously loaded rows/)).toBeNull();
  expect(location.search).toBe('');
  expect(transport.get).toHaveBeenCalledOnce();
  fireEvent.input(after, { target: { value: '2026-09-05T00:00:00Z' } });
  fireEvent.input(before, { target: { value: '2026-09-04T00:00:00Z' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  await waitFor(() => expect(document.activeElement).toBe(before));
  expect(after.hasAttribute('aria-invalid')).toBe(false);
  expect(screen.getByRole('alert').textContent).toContain('must be later');
  fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  expect(before.hasAttribute('aria-invalid')).toBe(false);
  expect(transport.get).toHaveBeenCalledTimes(2);
});


async function metadataSession() {
  const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
  const auth = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await auth.initialize({ kind: 'absent' });
  return auth;
}

it('keeps the independent upload and filter controls available when the dashboard listing fails', async () => {
  const auth = await metadataSession();
  transport.get.mockRejectedValueOnce(new ApiClientError('http_error', {
    status: 503, serverCode: 'CORRUPT_WORKFLOW_STATE', requestId: '123e4567-e89b-42d3-a456-426614174000',
  }));
  try {
    render(<Home basePath="/nested" session={auth} />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Stored jobs could not be listed completely');
    expect(alert.textContent).toContain('Reference ID: 123e4567-e89b-42d3-a456-426614174000.');
    expect(screen.getByRole('heading', { name: 'Upload a binary' })).toBeTruthy();
    expect(screen.getByLabelText('Binary file')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Apply filters' })).toBeTruthy();
    expect(document.body.textContent).not.toContain('CORRUPT_WORKFLOW_STATE');
  } finally { auth.dispose(); }
});

it('retains job navigation through a transient metadata refresh and explicit recovery', async () => {
  const auth = await metadataSession(); const selected = job(3);
  let rejectRefresh: (reason: unknown) => void = () => undefined;
  transport.get.mockResolvedValueOnce({ data: selected })
    .mockImplementationOnce(() => new Promise((_, reject) => { rejectRefresh = reject; }))
    .mockResolvedValueOnce({ data: selected });
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { name: selected.displayFilename })).toBeTruthy();
    const historyLink = screen.getByRole('link', { name: 'Browse attempt history' });
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(2));
    historyLink.focus();
    expect(screen.getByText('Refreshing job… Previously loaded metadata may be outdated.')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Browse attempt history' })).toBe(historyLink);
    await act(async () => { rejectRefresh(new ApiClientError('timeout')); await Promise.resolve(); });
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByText('Previously loaded job metadata may be outdated. Refresh the job to read current details.')).toBeTruthy();
    expect(screen.getByRole('heading', { name: selected.displayFilename })).toBeTruthy();
    expect(document.activeElement).toBe(historyLink);
    expect(transport.get).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Refresh job' }).disabled).toBe(false));
    expect(screen.queryByText(/Previously loaded job metadata may be outdated/)).toBeNull();
    expect(screen.getByRole('link', { name: 'Browse attempt history' })).toBe(historyLink);
    expect(transport.get.mock.calls.map(call => call[0])).toEqual(['job', 'job', 'job']);
  } finally { auth.dispose(); }
});

it.each([
  ['401', new ApiClientError('http_error', { status: 401 }), 'Reconnect the session to read this job'],
  ['403', new ApiClientError('http_error', { status: 403 }), 'Access to this job was denied'],
  ['404', new ApiClientError('http_error', { status: 404 }), 'This job is unavailable'],
  ['corrupt-storage', new ApiClientError('http_error', { status: 503, serverCode: 'CORRUPT_LEGACY_JOB' }), 'Stored job metadata is unavailable'],
  ['invalid-response', new ApiClientError('invalid_response'), 'Stored job metadata is unavailable'],
  ['unsupported-contract', new ApiClientError('unsupported_contract'), "This interface cannot read the server's response format"],
] as const)('discards retained job metadata and navigation after a %s refresh refusal', async (_label, failure, expected) => {
  const auth = await metadataSession(); const selected = job(3);
  transport.get.mockResolvedValueOnce({ data: selected }).mockRejectedValueOnce(failure);
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { name: selected.displayFilename })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    expect((await screen.findByRole('alert')).textContent).toContain(expected);
    expect(screen.queryByRole('heading', { name: selected.displayFilename })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Browse attempt history' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Workflow availability for this job' })).toBeNull();
    expect(screen.queryByText(/Previously loaded job metadata may be outdated/)).toBeNull();
    expect(transport.get).toHaveBeenCalledTimes(2);
  } finally { auth.dispose(); }
});

it('discards old job metadata when the requested identity changes during a refresh', async () => {
  const { default: JobView } = await import('../src/routes/Job');
  const auth = await metadataSession(); const first = job(3); const next = job(4);
  let finishRefresh: (response: unknown) => void = () => undefined;
  transport.get.mockResolvedValueOnce({ data: first })
    .mockImplementationOnce(() => new Promise(resolve => { finishRefresh = resolve; }))
    .mockResolvedValueOnce({ data: next });
  try {
    const view = render(<JobView basePath="/nested" jobId={first.jobId} session={auth} />);
    expect(await screen.findByRole('heading', { name: first.displayFilename })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(2));
    const obsolete = transport.get.mock.calls[1]![2].signal;
    view.rerender(<JobView basePath="/nested" jobId={next.jobId} session={auth} />);
    expect(await screen.findByRole('heading', { name: next.displayFilename })).toBeTruthy();
    expect(obsolete.aborted).toBe(true);
    await act(async () => { finishRefresh({ data: first }); await Promise.resolve(); });
    expect(screen.queryByRole('heading', { name: first.displayFilename })).toBeNull();
    expect(screen.getByRole('heading', { name: next.displayFilename })).toBeTruthy();
    expect(transport.get).toHaveBeenCalledTimes(3);
  } finally { auth.dispose(); }
});


it('clears retained job metadata and navigation after a generic unverified storage refusal', async () => {
  const auth = await metadataSession(); const selected = job(3);
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  transport.get.mockResolvedValueOnce({ data: selected })
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 503, serverCode: 'JOB_STORAGE_UNAVAILABLE', requestId }));
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { name: selected.displayFilename })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Stored job metadata is unavailable');
    expect(alert.textContent).toContain(`Reference ID: ${requestId}.`);
    expect(screen.queryByRole('heading', { name: selected.displayFilename })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Browse attempt history' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Workflow availability for this job' })).toBeNull();
    expect(screen.queryByText(/Previously loaded job metadata may be outdated/)).toBeNull();
    expect(document.body.textContent).not.toContain('JOB_STORAGE_UNAVAILABLE');
    expect(transport.get.mock.calls.map(call => call[0])).toEqual(['job', 'job']);
  } finally { auth.dispose(); }
});


it.each(['STORE_LIMIT', 'RECOVERY_REQUIRED'] as const)('clears retained job metadata and navigation after a %s storage refusal', async serverCode => {
  const auth = await metadataSession(); const selected = job(3);
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  transport.get.mockResolvedValueOnce({ data: selected })
    .mockRejectedValueOnce(new ApiClientError('http_error', { status: 503, serverCode, requestId }));
  history.replaceState(null, '', '/nested/jobs/' + selected.jobId);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect(await screen.findByRole('heading', { name: selected.displayFilename })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh job' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Stored job metadata is unavailable');
    expect(alert.textContent).toContain(`Reference ID: ${requestId}.`);
    expect(screen.queryByRole('heading', { name: selected.displayFilename })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Browse attempt history' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Workflow availability for this job' })).toBeNull();
    expect(screen.queryByText(/Previously loaded job metadata may be outdated/)).toBeNull();
    expect(document.body.textContent).not.toContain(serverCode);
    expect(transport.get.mock.calls.map(call => call[0])).toEqual(['job', 'job']);
  } finally { auth.dispose(); }
});
