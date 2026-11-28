import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { expect, it, vi } from 'vitest';
import type { Bootstrap } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { formatExactBytes } from '../src/copy/format';
import Runtime from '../src/routes/Runtime';
import { createBrowserSession } from '../src/session/session';

// The Runtime view has several live regions; storage invalidation announces only in the storage summary's own status.
const storageStatus = () => within(screen.getByRole('region', { name: 'Stored data' })).getByRole('status');

it('projects existing session evidence, reports mismatches, and clears it at logout without probes', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap-scheduler-saturated.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  data.limits.maxUploadBytes = '0';
  const gateway = {
    bootstrap: vi.fn(() => Promise.resolve(data)),
    exchange: vi.fn(),
    logout: vi.fn(() => Promise.resolve()),
  };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: 'old_ui' }} session={session} />);
    expect(screen.getByText('Web workflow scheduler')).toBeTruthy();
    expect(screen.getByText('Queued tasks (count)')).toBeTruthy();
    expect(screen.getAllByText('32')).toHaveLength(2);
    expect(screen.getByText(/approximate aggregate observations/)).toBeTruthy();
    expect(screen.getByText(/own approximate queue position is shown on its attempt page/)).toBeTruthy();
    expect(screen.getByText('degraded')).toBeTruthy();
    expect(screen.getByText('Uploads unavailable')).toBeTruthy();
    expect(screen.getByText('Server instance').nextElementSibling?.textContent).toBe('Not reported');
    expect(screen.getByText('AGENT_NOT_CONFIGURED')).toBeTruthy();
    expect(screen.getByText(/server reports a different UI build/)).toBeTruthy();
    expect(document.body.textContent).not.toContain(data.csrfToken);
    expect(JSON.stringify(session.snapshot())).not.toContain(data.csrfToken);
    expect(gateway.bootstrap).toHaveBeenCalledOnce();
    expect(gateway.exchange).not.toHaveBeenCalled();
    await act(async () => { await session.logout(); });
    expect(screen.queryByText('Web workflow scheduler')).toBeNull();
    expect(screen.queryByText('degraded')).toBeNull();
    expect(screen.queryByText('AGENT_NOT_CONFIGURED')).toBeNull();
    expect(screen.getByText('Runtime information is not connected')).toBeTruthy();
    expect(gateway.bootstrap).toHaveBeenCalledOnce();
  } finally { session.dispose(); }
});


it('reports a new server instance with unchanged builds and does not fetch on render', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = { bootstrap: vi.fn().mockResolvedValue(data), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    expect(screen.getByText('server_fixture_1')).toBeTruthy();
    expect(screen.queryByText(/server reports a different UI build/)).toBeNull();
    expect(gateway.bootstrap).toHaveBeenCalledOnce();
    gateway.bootstrap.mockResolvedValueOnce({ ...data, serverInstanceId: 'server_fixture_2' });
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText('server_fixture_1')).toBeNull();
    expect(screen.getByText('server_fixture_2')).toBeTruthy();
    expect(screen.queryByText(/server reports a different UI build/)).toBeNull();
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
    expect(gateway.exchange).not.toHaveBeenCalled();
    expect(gateway.logout).not.toHaveBeenCalled();
    expect(document.body.textContent).not.toContain(data.csrfToken);
  } finally { session.dispose(); }
});

it('retains only the last runtime receipt across a transient reconnect read and ages it without another request', async () => {
  vi.useFakeTimers(); vi.setSystemTime(0);
  let monotonic = 0;
  vi.spyOn(performance, 'now').mockImplementation(() => monotonic);
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')).mockResolvedValueOnce(data), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    const view = render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const report = screen.getByLabelText('Runtime report');
    const receipt = report.querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at');
    expect(receipt).toBeTruthy();
    const instance = screen.getByText('server_fixture_1');
    instance.tabIndex = -1; instance.focus();
    const range = document.createRange(); range.selectNodeContents(instance);
    window.getSelection()?.removeAllRanges(); window.getSelection()?.addRange(range);
    document.documentElement.scrollTop = 543;
    await act(async () => { await session.refresh(); });
    expect(screen.getByText('Connected server')).toBeTruthy();
    expect(screen.getByText('server_fixture_1')).toBeTruthy();
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    expect(screen.getByLabelText('Runtime report').querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at')).toBe(receipt);
    expect(screen.getByText('server_fixture_1')).toBe(instance);
    expect(document.activeElement).toBe(instance);
    expect(window.getSelection()?.toString()).toBe('server_fixture_1');
    expect(document.documentElement.scrollTop).toBe(543);
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
    monotonic = 10_000;
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(screen.getByLabelText('Runtime report').textContent).toContain('about 10 seconds ago');
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeNull();
    expect(screen.getByText('server_fixture_1')).toBe(instance);
    expect(document.activeElement).toBe(instance);
    expect(window.getSelection()?.toString()).toBe('server_fixture_1');
    expect(document.documentElement.scrollTop).toBe(543);
    expect(gateway.bootstrap).toHaveBeenCalledTimes(3);
    expect(document.body.textContent).not.toContain(data.csrfToken);
    view.unmount();
  } finally { session.dispose(); vi.restoreAllMocks(); vi.useRealTimers(); }
});

it('keeps the Runtime retry control focused after a transient session check failure', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const check = screen.getByRole('button', { name: 'Refresh runtime report' });
    check.focus();
    expect(document.activeElement).toBe(check);
    fireEvent.click(check);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Refresh runtime report' })).toBe(check);
    expect(document.activeElement).toBe(check);
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
  } finally { session.dispose(); }
});

it('discards instance-bound storage and maintenance results when the Runtime server changes', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const storage = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/storage-summary.json'), 'utf8')) as { requestId: string; data: { totalBytes: string } };
  const maintenance = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/maintenance-preview.json'), 'utf8')) as { requestId: string };
  const responses = new Map([
    ['/api/v1/storage', storage], ['/api/v1/storage/maintenance-preview', maintenance],
  ]);
  const fetcher = vi.fn<typeof fetch>(input => {
    const requestUrl = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const path = new URL(requestUrl, window.location.origin).pathname;
    const suffix = path.endsWith('/storage/maintenance-preview') ? '/api/v1/storage/maintenance-preview' : '/api/v1/storage';
    const document = responses.get(suffix);
    expect(document).toBeTruthy();
    return Promise.resolve(new Response(JSON.stringify(document), { status: 200, headers: {
      'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': document!.requestId,
    } }));
  });
  vi.stubGlobal('fetch', fetcher);
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockResolvedValueOnce({ ...data, serverInstanceId: 'server_fixture_2' }),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    fireEvent.click(screen.getByRole('button', { name: 'Read storage and maintenance preview' }));
    await waitFor(() => expect(screen.getByText('Total').nextElementSibling?.textContent).toBe(formatExactBytes(storage.data.totalBytes)));
    expect(screen.getByText('Maintenance preview (dry run)')).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(screen.getByText('server_fixture_2')).toBeTruthy();
    expect(screen.queryByText(formatExactBytes(storage.data.totalBytes))).toBeNull();
    expect(screen.queryByText('Maintenance preview (dry run)')).toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(2);
  } finally { session.dispose(); }
});

it('discards instance-bound storage and maintenance results when a refresh omits the server instance', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, serverInstanceId: fixture.data.serverInstanceId ?? 'server_fixture_1', sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const storage = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/storage-summary.json'), 'utf8')) as { requestId: string; data: { totalBytes: string } };
  const maintenance = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/maintenance-preview.json'), 'utf8')) as { requestId: string };
  const { serverInstanceId: knownInstance, ...unknownIdentity } = data;
  const responses = new Map([
    ['/api/v1/storage', storage], ['/api/v1/storage/maintenance-preview', maintenance],
  ]);
  const fetcher = vi.fn<typeof fetch>(input => {
    const requestUrl = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const path = new URL(requestUrl, window.location.origin).pathname;
    const suffix = path.endsWith('/storage/maintenance-preview') ? '/api/v1/storage/maintenance-preview' : '/api/v1/storage';
    const document = responses.get(suffix);
    expect(document).toBeTruthy();
    return Promise.resolve(new Response(JSON.stringify(document), { status: 200, headers: {
      'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': document!.requestId,
    } }));
  });
  vi.stubGlobal('fetch', fetcher);
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockResolvedValueOnce(unknownIdentity).mockResolvedValueOnce(unknownIdentity),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const read = screen.getByRole('button', { name: 'Read storage and maintenance preview' });
    read.focus();
    fireEvent.click(read);
    await waitFor(() => expect(screen.getByText('Total').nextElementSibling?.textContent).toBe(formatExactBytes(storage.data.totalBytes)));
    expect(screen.getByText('Maintenance preview (dry run)')).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText(knownInstance)).toBeNull();
    expect(screen.queryByText(formatExactBytes(storage.data.totalBytes))).toBeNull();
    expect(screen.queryByText('Maintenance preview (dry run)')).toBeNull();
    expect(screen.getByRole('button', { name: 'Read storage and maintenance preview' })).toBe(read);
    expect(document.activeElement).toBe(read);
    expect(storageStatus().textContent).toContain('Storage results were cleared because the session or server identity changed or could not be confirmed.');
    expect(fetcher).toHaveBeenCalledTimes(2);
    // A second refresh still without identity keys identically, so only session invalidation can clear it.
    fireEvent.click(screen.getByRole('button', { name: 'Read storage and maintenance preview' }));
    await waitFor(() => expect(screen.getByText('Total').nextElementSibling?.textContent).toBe(formatExactBytes(storage.data.totalBytes)));
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText(formatExactBytes(storage.data.totalBytes))).toBeNull();
    expect(screen.queryByText('Maintenance preview (dry run)')).toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(4);
  } finally { session.dispose(); }
});

it('preserves storage and maintenance results through a transient reconnect failure', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const storage = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/storage-summary.json'), 'utf8')) as { requestId: string; data: { totalBytes: string } };
  const maintenance = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/maintenance-preview.json'), 'utf8')) as { requestId: string };
  const fetcher = vi.fn<typeof fetch>(input => {
    const requestUrl = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const path = new URL(requestUrl, window.location.origin).pathname;
    const document = path.endsWith('/storage/maintenance-preview') ? maintenance : storage;
    return Promise.resolve(new Response(JSON.stringify(document), { status: 200, headers: {
      'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': document.requestId,
    } }));
  });
  vi.stubGlobal('fetch', fetcher);
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')).mockResolvedValueOnce(data),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const read = screen.getByRole('button', { name: 'Read storage and maintenance preview' });
    read.focus();
    fireEvent.click(read);
    await waitFor(() => expect(screen.getByText('Total').nextElementSibling?.textContent).toBe(formatExactBytes(storage.data.totalBytes)));
    expect(screen.getByText('Maintenance preview (dry run)')).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
    expect(screen.getByText(formatExactBytes(storage.data.totalBytes))).toBeTruthy();
    expect(screen.getByText('Maintenance preview (dry run)')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Read storage and maintenance preview' })).toBe(read);
    expect(document.activeElement).toBe(read);
    await act(async () => { await session.refresh(); });
    expect(screen.getByText(formatExactBytes(storage.data.totalBytes))).toBeTruthy();
    expect(screen.getByText('Maintenance preview (dry run)')).toBeTruthy();
    expect(fetcher).toHaveBeenCalledTimes(2);
  } finally { session.dispose(); }
});

it('does not announce cleared storage results before they have been read', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const unknownIdentity = { ...data };
  delete unknownIdentity.serverInstanceId;
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockResolvedValueOnce(unknownIdentity).mockResolvedValueOnce(unknownIdentity),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    await act(async () => { await session.refresh(); });
    expect(storageStatus().textContent).toBe('');
    await act(async () => { await session.refresh(); });
    expect(storageStatus().textContent).toBe('');
  } finally { session.dispose(); }
});

it('clears retained Runtime facts after a non-transient session refusal', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(
    new ApiClientError('http_error', { status: 401, serverCode: 'SESSION_EXPIRED' })).mockRejectedValueOnce(new ApiClientError('network_error')),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    expect(screen.getByText('server_fixture_1')).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText('server_fixture_1')).toBeNull();
    expect(screen.queryByLabelText('Runtime report')).toBeNull();
    expect(screen.queryByText(/Previously reported runtime details may be outdated/)).toBeNull();
    expect(screen.getByText('Runtime information is not connected')).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText('server_fixture_1')).toBeNull();
    expect(screen.queryByLabelText('Runtime report')).toBeNull();
  } finally { session.dispose(); }
});

it.each(['invalid_json', 'invalid_response', 'unexpected_response'] as const)(
  'clears previously verified Runtime facts after an unverified bootstrap response (%s)', async code => {
    const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
    const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError(code)),
      exchange: vi.fn(), logout: vi.fn() };
    const session = createBrowserSession(gateway, '/');
    try {
      await session.initialize({ kind: 'absent' });
      render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
      expect(screen.getByText('server_fixture_1')).toBeTruthy();
      await act(async () => { await session.refresh(); });
      expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
      expect(session.snapshot()).not.toHaveProperty('runtime');
      expect(session.snapshot()).not.toHaveProperty('runtimeReceipt');
      expect(screen.queryByText('server_fixture_1')).toBeNull();
      expect(screen.queryByLabelText('Runtime report')).toBeNull();
      expect(screen.queryByText(/Previously reported runtime details may be outdated/)).toBeNull();
      expect(screen.getByText('Runtime information is not connected')).toBeTruthy();
      expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
    } finally { session.dispose(); }
  },
);

it('clears connection-retained Runtime facts when another tab invalidates the session', async () => {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const listeners = new Set<EventListenerOrEventListenerObject>();
  class TestBroadcastChannel {
    static current: TestBroadcastChannel | null = null;
    constructor() { TestBroadcastChannel.current = this; }
    addEventListener(_type: string, listener: EventListenerOrEventListenerObject) {
      listeners.add(listener);
    }
    removeEventListener(_type: string, listener: EventListenerOrEventListenerObject) {
      listeners.delete(listener);
    }
    postMessage() {}
    close() {}
    emit(data: unknown) {
      const event = { data } as MessageEvent;
      for (const listener of listeners) {
        if (typeof listener === 'function') listener(event);
        else listener.handleEvent(event);
      }
    }
  }
  vi.stubGlobal('BroadcastChannel', TestBroadcastChannel);
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    await act(async () => { await session.refresh(); });
    expect(screen.getByText('server_fixture_1')).toBeTruthy();
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    await act(async () => {
      TestBroadcastChannel.current?.emit({ version: 1, type: 'session-invalidated' });
      await Promise.resolve();
    });
    expect(screen.queryByText('server_fixture_1')).toBeNull();
    expect(screen.queryByLabelText('Runtime report')).toBeNull();
    expect(screen.queryByText(/Previously reported runtime details may be outdated/)).toBeNull();
    expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
    expect(session.snapshot()).not.toHaveProperty('runtime');
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
  } finally { session.dispose(); }
});

it('keeps missing scheduler metadata unknown', async () => {
  const { SchedulerSummary } = await import('../src/jobs/SchedulerSummary');
  render(<SchedulerSummary />);
  expect(screen.getByText('Scheduler measurements were not reported.')).toBeTruthy();
  expect(screen.queryByText('0')).toBeNull();
});

it('explains unavailable borrowed-executor telemetry without zero metrics', async () => {
  const { SchedulerSummary } = await import('../src/jobs/SchedulerSummary');
  render(<SchedulerSummary scheduler={{ state: 'unavailable', reasonCode: 'EXTERNAL_EXECUTOR', sampledAt: '2026-09-05T00:00:00Z' }} />);
  expect(screen.getByText(/unavailable for the externally supplied executor/)).toBeTruthy();
  expect(screen.queryByText('Active workers (count)')).toBeNull();
});


it('uses accepted bootstrap time across late runtime mounts without another session read', async () => {
  const epoch = Date.parse('2026-09-05T00:00:00Z'); let elapsed = 0;
  vi.spyOn(Date, 'now').mockImplementation(() => epoch + elapsed);
  vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  const data = { ...fixture.data, sessionExpiresAt: new Date(epoch + 120_000).toISOString() };
  const gateway = { bootstrap: vi.fn().mockResolvedValue(data), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    elapsed = 40_000;
    const view = render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const at = screen.getByLabelText('Runtime report').querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at');
    expect(at).toBe(new Date(epoch).toISOString());
    expect(screen.getByLabelText('Runtime report').textContent).toContain('about 40 seconds ago');
    view.unmount(); elapsed = 60_000;
    const later = render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    expect(screen.getByLabelText('Runtime report').querySelector<HTMLElement>('[data-received-at]')?.getAttribute('data-received-at')).toBe(at);
    expect(screen.getByLabelText('Runtime report').textContent).toContain('about 1 minute ago');
    expect(gateway.bootstrap).toHaveBeenCalledOnce();
    expect(gateway.exchange).not.toHaveBeenCalled(); expect(gateway.logout).not.toHaveBeenCalled();
    expect(document.body.textContent).not.toContain(data.csrfToken);
    expect(JSON.stringify(session.snapshot())).not.toContain(data.csrfToken);
    later.unmount();
  } finally { session.dispose(); vi.restoreAllMocks(); }
});

function runtimeFixture() {
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
  return { ...fixture.data, sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
}

it('drops connection-retained Runtime facts and storage results once the session would have expired offline', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
  const data = runtimeFixture();
  const storage = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/storage-summary.json'), 'utf8')) as { requestId: string; data: { totalBytes: string } };
  const maintenance = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/maintenance-preview.json'), 'utf8')) as { requestId: string };
  vi.stubGlobal('fetch', vi.fn<typeof fetch>(input => {
    const requestUrl = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const document = new URL(requestUrl, window.location.origin).pathname.endsWith('/storage/maintenance-preview') ? maintenance : storage;
    return Promise.resolve(new Response(JSON.stringify(document), { status: 200, headers: {
      'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': document.requestId } }));
  }));
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValue(new ApiClientError('network_error')), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    fireEvent.click(screen.getByRole('button', { name: 'Read storage and maintenance preview' }));
    await vi.waitFor(() => expect(screen.getByText('Total').nextElementSibling?.textContent).toBe(formatExactBytes(storage.data.totalBytes)));
    await act(async () => { await session.refresh(); });
    expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
    expect(screen.getByText(formatExactBytes(storage.data.totalBytes))).toBeTruthy();
    // A-J3: offline past sessionExpiresAt, the retained facts belong to an expired session.
    await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
    expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
    const offline = session.snapshot();
    expect(offline.status === 'unavailable' ? offline.runtime : 'not unavailable').toBeUndefined();
    expect(screen.queryByText('server_fixture_1')).toBeNull();
    expect(screen.queryByText(formatExactBytes(storage.data.totalBytes))).toBeNull();
    expect(screen.getByText('Runtime information is not connected')).toBeTruthy();
    // A later failed check cannot bring them back.
    await act(async () => { await session.refresh(); });
    expect(screen.queryByText('server_fixture_1')).toBeNull();
  } finally { session.dispose(); vi.unstubAllGlobals(); vi.useRealTimers(); }
});

it('keeps focused Runtime facts below the stale notice in place when a check fails', async () => {
  const data = runtimeFixture();
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  const scroller = document.scrollingElement ?? document.documentElement;
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const fact = within(screen.getByRole('region', { name: 'Connected server' })).getAllByRole('definition')[0]!;
    fact.tabIndex = -1; fact.focus();
    scroller.scrollTop = 200;
    // G-J1: the stale notice renders above the facts.
    const rect = vi.spyOn(fact, 'getBoundingClientRect').mockImplementation(() => {
      const top = 700 + (document.querySelector('.metadata-stale') ? 70 : 0) - scroller.scrollTop;
      return { x: 0, y: top, top, right: 300, bottom: top + 20, left: 0, width: 300, height: 20, toJSON: () => ({}) };
    });
    const top = fact.getBoundingClientRect().top;
    await act(async () => { await session.refresh(); });
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    expect(document.activeElement).toBe(fact);
    expect(fact.getBoundingClientRect().top).toBe(top);
    expect(scroller.scrollTop).toBe(270);
    rect.mockRestore();
  } finally { scroller.scrollTop = 0; session.dispose(); }
});

it('returns focus to the Runtime check control after Chromium blurred it while disabled', async () => {
  const data = runtimeFixture();
  let fail!: (failure: unknown) => void;
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockImplementationOnce(() => new Promise((_ok, reject) => { fail = reject; })),
    exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  const actual = Object.getOwnPropertyDescriptor(Document.prototype, 'activeElement')!;
  try {
    await session.initialize({ kind: 'absent' });
    render(<Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />);
    const check = screen.getByRole<HTMLButtonElement>('button', { name: 'Refresh runtime report' });
    check.focus();
    fireEvent.click(check);
    await waitFor(() => expect(check.disabled).toBe(true));
    // G-J3: Chromium blurs a focused control once it is disabled; jsdom does not, so reproduce that state.
    let blurred = true;
    Object.defineProperty(document, 'activeElement', { configurable: true,
      get(this: Document) { const focused = actual.get!.call(this) as Element | null; return blurred && focused === check ? this.body : focused; } });
    check.dispatchEvent(new FocusEvent('focusout', { bubbles: true, relatedTarget: null }));
    const refocused = vi.spyOn(check, 'focus').mockImplementation(() => { blurred = false; });
    await act(async () => { fail(new ApiClientError('network_error')); await Promise.resolve(); await Promise.resolve(); });
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    expect(check.disabled).toBe(false);
    expect(refocused).toHaveBeenCalled();
    expect(document.activeElement).toBe(check);
  } finally { Reflect.deleteProperty(document, 'activeElement'); session.dispose(); }
});

it('leaves focus outside Runtime alone when a session check settles', async () => {
  const data = runtimeFixture();
  const gateway = { bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')), exchange: vi.fn(), logout: vi.fn() };
  const session = createBrowserSession(gateway, '/');
  try {
    await session.initialize({ kind: 'absent' });
    render(<><header><button type="button">Header control</button></header>
      <Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} /></>);
    const outside = screen.getByRole('button', { name: 'Header control' });
    outside.focus();
    // Gemini round 3: a check started while header focus is held, which the reader then leaves for the document.
    const check = session.refresh();
    outside.blur();
    await act(async () => { await check; await Promise.resolve(); });
    expect(screen.getByText('Previously reported runtime details may be outdated. Use Refresh runtime report to read current details.')).toBeTruthy();
    expect(document.activeElement).toBe(document.body);
  } finally { session.dispose(); }
});
