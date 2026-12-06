import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen } from '@testing-library/preact';
import { afterEach, expect, it, vi } from 'vitest';
import { ApiClientError } from '../src/api/errors';
import type { Bootstrap } from '../src/api/generated';
import { SessionStatus } from '../src/session/SessionStatus';
import { createBrowserSession } from '../src/session/session';
import { createSessionGateway } from '../src/session/gateway';
import { takeBootstrapFragment } from '../src/session/fragment';
import Runtime from '../src/routes/Runtime';

const sample = JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap };
const sessions: ReturnType<typeof createBrowserSession>[] = [];
afterEach(() => { for (const session of sessions.splice(0)) session.dispose(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

/** Live paragraphs take text only after they have been in the document for a paint. */
async function liveReady() {
  await act(() => new Promise<void>(resolve => { setTimeout(resolve, 40); }));
}

function setup() {
  const data = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = {
    exchange: vi.fn(() => Promise.resolve({ csrfToken: data.csrfToken, expiresAt: data.sessionExpiresAt })),
    bootstrap: vi.fn(() => Promise.resolve(data)),
    logout: vi.fn(() => Promise.resolve()),
  };
  const session = createBrowserSession(gateway, '/');
  sessions.push(session);
  render(<SessionStatus session={session} />);
  return { session, gateway, data };
}


for (const variant of ['outer major', 'advertised versions'] as const) {
  it(`offers explicit version recovery after a real transport decoder rejects ${variant}`, async () => {
    const data: Bootstrap = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    const good = { apiVersion: 1, kind: 'bootstrap', requestId: '123e4567-e89b-42d3-a456-426614174000', data };
    const bad = { ...good, requestId: '123e4567-e89b-42d3-a456-426614174001',
      ...(variant === 'outer major' ? { apiVersion: 2 } : { data: { ...data, apiVersions: [2] } }) };
    const response = (value: typeof good) => new Response(JSON.stringify(value), {
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': value.requestId },
    });
    const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(response(good)).mockResolvedValueOnce(response(bad));
    vi.stubGlobal('fetch', fetcher);
    const session = createBrowserSession(createSessionGateway('/'), '/');
    sessions.push(session);
    await session.initialize({ kind: 'absent' });
    render(<>
      <SessionStatus session={session} />
      <Runtime identity={{ applicationVersion: '0.1.0', uiBuildId: data.uiBuildId }} session={session} />
    </>);
    expect(screen.getByText(data.applicationBuildId)).toBeTruthy();
    await act(async () => { await session.refresh(); });
    expect(await screen.findByText(/incompatible API formats/)).toBeTruthy();
    expect(screen.getByText(/browser’s Reload action/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Check session' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
    expect(screen.queryByText(data.applicationBuildId)).toBeNull();
    expect(screen.getByText('Runtime information is not connected')).toBeTruthy();
    expect(session.snapshot()).toEqual({ status: 'unavailable', reason: 'incompatible' });
    expect(session.csrf()).toBeNull();
    expect(document.body.textContent).not.toContain(data.csrfToken);
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher.mock.calls.map(([, settings]) => settings?.method)).toEqual(['GET', 'GET']);
  });
}

it('does not replay a one-shot exchange when version recovery reloads a scrubbed page', async () => {
  const token = 'synthetic_non_secret_bootstrap_fixture_1234567890';
  const data: Bootstrap = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const location = { hash: `#bootstrap=${token}`, pathname: '/', search: '' };
  const history = { state: null, replaceState: vi.fn(() => { location.hash = ''; }) };
  const sessionReply = { apiVersion: 2, kind: 'session', requestId: '123e4567-e89b-42d3-a456-426614174002',
    data: { csrfToken: data.csrfToken, expiresAt: data.sessionExpiresAt } };
  const bootstrapReply = { apiVersion: 1, kind: 'bootstrap', requestId: '123e4567-e89b-42d3-a456-426614174003',
    data: { ...data, apiVersions: [2] } };
  const response = (value: { requestId: string }) => new Response(JSON.stringify(value), {
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': value.requestId },
  });
  const fetcher = vi.fn<typeof fetch>().mockImplementationOnce((_url, settings) => {
    expect(location.hash).toBe('');
    expect(settings?.method).toBe('POST');
    expect(settings?.body).toBe(JSON.stringify({ token }));
    return Promise.resolve(response(sessionReply));
  }).mockResolvedValueOnce(response(bootstrapReply));
  vi.stubGlobal('fetch', fetcher);
  const first = createBrowserSession(createSessionGateway('/'), '/');
  sessions.push(first);
  await first.initialize(takeBootstrapFragment(location, history));
  render(<SessionStatus session={first} />);
  expect(await screen.findByText(/incompatible API formats/)).toBeTruthy();
  expect(first.csrf()).toBeNull();
  expect(location.hash).toBe('');
  expect(history.replaceState).toHaveBeenCalledOnce();
  expect(fetcher).toHaveBeenCalledOnce();
  expect(document.body.textContent).not.toContain(token);
  expect(document.body.textContent).not.toContain(data.csrfToken);
  // A new page lifecycle consumes the already scrubbed URL, so recovery can only read bootstrap.
  const reloaded = createBrowserSession(createSessionGateway('/'), '/');
  sessions.push(reloaded);
  await reloaded.initialize(takeBootstrapFragment(location, history));
  expect(reloaded.snapshot()).toEqual({ status: 'unavailable', reason: 'incompatible' });
  expect(reloaded.csrf()).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(2);
  expect(fetcher.mock.calls.map(([, settings]) => settings?.method)).toEqual(['POST', 'GET']);
  expect(history.replaceState).toHaveBeenCalledOnce();
});

it('renders connection and explicit logout without displaying or storing credentials', async () => {
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  const { session, gateway, data } = setup();
  await session.initialize({ kind: 'token', token: 'synthetic_non_secret_bootstrap_fixture_1234567890' });
  const signOut = await screen.findByRole('button', { name: 'Sign out' });
  expect(document.body.textContent).not.toContain(data.csrfToken);
  expect(document.body.textContent).not.toContain('synthetic_non_secret_bootstrap');
  expect(storage).not.toHaveBeenCalled();
  fireEvent.click(signOut);
  fireEvent.click(signOut);
  expect(await screen.findByText('You signed out of this browser. Public pages remain available.')).toBeTruthy();
  expect(gateway.logout).toHaveBeenCalledOnce();
  expect(session.csrf()).toBeNull();
});

it('disables Sign out only in the development fixture mode, without sending a logout', async () => {
  vi.stubEnv('MODE', 'fixtures');
  try {
    const { session, gateway } = setup();
    await session.initialize({ kind: 'token', token: 'synthetic_non_secret_bootstrap_fixture_1234567890' });
    const signOut = await screen.findByRole('button', { name: 'Sign out' });
    expect((signOut as HTMLButtonElement).disabled).toBe(true);
    expect(signOut.getAttribute('aria-describedby')).toBe('decomp-development-notice');
    fireEvent.click(signOut);
    expect(gateway.logout).not.toHaveBeenCalled();
    expect(session.snapshot().status).toBe('authenticated');
  } finally { vi.unstubAllEnvs(); }
});

it('keeps Sign out active outside fixture mode', async () => {
  expect(import.meta.env.MODE).not.toBe('fixtures');
  const { session } = setup();
  await session.initialize({ kind: 'token', token: 'synthetic_non_secret_bootstrap_fixture_1234567890' });
  const signOut = await screen.findByRole('button', { name: 'Sign out' });
  expect((signOut as HTMLButtonElement).disabled).toBe(false);
  expect(signOut.hasAttribute('aria-describedby')).toBe(false);
});

it('offers a read-only check after expiry without replaying an exchange', async () => {
  const { session, gateway } = setup();
  gateway.bootstrap.mockRejectedValueOnce(new ApiClientError('http_error', { serverCode: 'SESSION_EXPIRED', status: 401 }));
  await session.initialize({ kind: 'absent' });
  expect(await screen.findByText(/Your local session expired/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Check session' }));
  expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();
  expect(gateway.exchange).not.toHaveBeenCalled();
  expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
});

it('shows only a canonical reference for a failed session request', async () => {
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  const { session, gateway } = setup();
  gateway.bootstrap.mockRejectedValueOnce(new ApiClientError('http_error', {
    serverCode: 'SESSION_EXPIRED', status: 401, requestId,
  }));
  await session.initialize({ kind: 'absent' });
  expect((await screen.findByText(/Your local session expired/)).textContent).toContain(`Reference ID: ${requestId}.`);
  expect(session.snapshot()).toEqual({ status: 'required', reason: 'expired', referenceId: requestId });
});

it('contains a failed logout and gives an explicit check without automatic retries', async () => {
  const { session, gateway } = setup();
  await session.initialize({ kind: 'absent' });
  gateway.logout.mockRejectedValueOnce(new Error('private_test_transport_detail'));
  fireEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
  expect(await screen.findByText(/Sign-out could not be confirmed/)).toBeTruthy();
  expect(document.body.textContent).not.toContain('private_test_transport_detail');
  expect(gateway.logout).toHaveBeenCalledOnce();
  expect(gateway.bootstrap).toHaveBeenCalledOnce();
});

it('offers no request control when the bootstrap fragment could not be removed', async () => {
  const { session, gateway } = setup();
  await session.initialize({ kind: 'removal-failed' });
  expect(await screen.findByText(/sign-in link could not be cleared/)).toBeTruthy();
  expect(screen.queryByRole('button')).toBeNull();
  expect(gateway.bootstrap).not.toHaveBeenCalled();
  expect(gateway.exchange).not.toHaveBeenCalled();
});

it('keeps the connected session in header chrome and every other state in the page notice', async () => {
  const data = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = {
    exchange: vi.fn(() => Promise.resolve({ csrfToken: data.csrfToken, expiresAt: data.sessionExpiresAt })),
    bootstrap: vi.fn(() => Promise.resolve(data)),
    logout: vi.fn(() => Promise.resolve()),
  };
  const session = createBrowserSession(gateway, '/');
  sessions.push(session);
  render(<>
    <header data-testid="header"><SessionStatus session={session} placement="header" /></header>
    <div data-testid="page"><SessionStatus session={session} placement="page" /></div>
  </>);
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  expect(screen.getByTestId('header').textContent).toContain('Local session connected');
  expect(screen.getByTestId('page').textContent).toBe('');
  const connectedGroup = screen.getByRole('group', { name: 'Local session' });
  expect(connectedGroup.tagName).toBe('DIV');
  expect(screen.queryByRole('complementary', { name: 'Local session' })).toBeNull();
  expect(connectedGroup.closest('header')).toBe(screen.getByTestId('header'));
  // The quiet header keeps an empty, visually hidden live region ready for a later instance change.
  const headerStatus = connectedGroup.querySelector('[role="status"]');
  expect(headerStatus?.textContent).toBe('');
  expect(headerStatus?.classList.contains('sr-only')).toBe(true);
  expect(connectedGroup.querySelector('button')?.textContent).toBe('Sign out');
  const connectedAxe = await axeSummary(connectedGroup);
  expect(connectedAxe.violations).toEqual([]);
  expect(connectedAxe.incomplete).toEqual([]);
  expect(connectedAxe.passes).toEqual(expect.arrayContaining(['aria-allowed-role', 'aria-roles', 'aria-valid-attr', 'aria-valid-attr-value']));
  expect(connectedAxe.inapplicable).toContain('landmark-complementary-is-top-level');
  await act(async () => { await session.logout(); });
  expect(screen.getByTestId('header').textContent).toBe('');
  expect(screen.getByTestId('page').textContent).toContain('signed out');
  expect(screen.getAllByRole('button').map(button => button.textContent)).not.toContain('Sign out');
});

const SESSION_AXE_RULES = ['aria-allowed-role', 'aria-required-children', 'aria-valid-attr', 'aria-valid-attr-value',
  'aria-roles', 'nested-interactive', 'landmark-unique', 'landmark-complementary-is-top-level'];

async function axeSummary(root: Element) {
  const { default: axe } = await import('axe-core');
  const result = await axe.run(root, { runOnly: { type: 'rule', values: SESSION_AXE_RULES }, resultTypes: ['violations', 'passes', 'incomplete'] });
  return { violations: result.violations.map(item => item.id), passes: result.passes.map(item => item.id),
    incomplete: result.incomplete.map(item => item.id), inapplicable: result.inapplicable.map(item => item.id) };
}

async function axeViolations(root: Element) {
  return (await axeSummary(root)).violations;
}

/** Returns the non-empty live regions; idle placements keep an empty region in the tree. */
function expectStatusOnlyText() {
  const all = screen.getAllByRole('status');
  for (const status of all) {
    expect(status.tagName).toBe('P');
    expect(status.querySelector('button, a, input, [tabindex]')).toBeNull();
  }
  for (const aside of document.querySelectorAll('aside')) {
    if (aside.getAttribute('role') === 'none') expect(aside.hasAttribute('aria-label')).toBe(false);
    else {
      expect(aside.hasAttribute('role')).toBe(false);
      expect(aside.getAttribute('aria-label')).toBe('Local session');
    }
  }
  expect(document.querySelectorAll('[id]').length).toBe(0);
  return all.filter(status => status.textContent !== '');
}

it('keeps live status semantics on text-only regions through every session transition', async () => {
  let release!: () => void;
  const { session, gateway, data } = setup();
  gateway.bootstrap.mockImplementationOnce(() => new Promise(resolve => { release = () => resolve(data); }));
  await liveReady();
  expect(gateway.bootstrap).not.toHaveBeenCalled();
  expect(gateway.logout).not.toHaveBeenCalled();
  let pending!: Promise<void>;
  void act(() => { pending = session.initialize({ kind: 'absent' }); });
  expect(session.snapshot().status).toBe('checking');
  expect(expectStatusOnlyText().map(status => status.textContent)).toEqual(['Checking local session…']);
  expect(screen.queryByRole('button')).toBeNull();
  const pageNotice = screen.getByRole('complementary', { name: 'Local session' });
  expect(pageNotice).toBeTruthy();
  const pageAxe = await axeSummary(pageNotice);
  expect(pageAxe.violations).toEqual([]);
  expect(pageAxe.incomplete).toEqual([]);
  expect(pageAxe.passes).toEqual(expect.arrayContaining(['aria-allowed-role', 'aria-roles', 'aria-valid-attr',
    'aria-valid-attr-value', 'landmark-complementary-is-top-level']));
  expect(await axeViolations(document.body)).toEqual([]);
  await act(async () => { release(); await pending; });

  const signOut = screen.getByRole('button', { name: 'Sign out' });
  expect(signOut.closest('[role="status"]')).toBeNull();
  expect(expectStatusOnlyText()).toEqual([]);
  expect(gateway.logout).not.toHaveBeenCalled();
  expect(await axeViolations(document.body)).toEqual([]);
  signOut.focus();
  expect(document.activeElement).toBe(signOut);
  fireEvent.keyDown(signOut, { key: 'Enter' });
  fireEvent.click(signOut);
  expect(await screen.findByText(/You signed out of this browser/)).toBeTruthy();
  expect(gateway.logout).toHaveBeenCalledOnce();
  const [required] = expectStatusOnlyText();
  expect(required?.textContent).toContain('You signed out of this browser');
  const check = screen.getByRole('button', { name: 'Check session' });
  expect(check.closest('[role="status"]')).toBeNull();
  expect(await axeViolations(document.body)).toEqual([]);
  const before = gateway.bootstrap.mock.calls.length;
  check.focus();
  expect(document.activeElement).toBe(check);
  fireEvent.click(check);
  expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();
  expect(gateway.bootstrap).toHaveBeenCalledTimes(before + 1);
  expect(gateway.exchange).not.toHaveBeenCalled();
});

it('announces an application instance change as text only beside the Sign out action', async () => {
  const { session, gateway, data } = setup();
  await liveReady();
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  gateway.bootstrap.mockResolvedValueOnce({ ...data, serverInstanceId: `${data.serverInstanceId ?? 'instance'}-changed` });
  await act(async () => { await session.refresh(); });
  expect(session.snapshot()).toMatchObject({ status: 'authenticated', serverChanged: true });
  const [status] = expectStatusOnlyText();
  expect(status?.textContent).toMatch(/^Application instance changed\./);
  const connectedGroup = screen.getByRole('group', { name: 'Local session' });
  expect(connectedGroup.querySelector('[role="status"]')).toBe(status);
  expect(connectedGroup.querySelector('button')?.closest('[role="status"]')).toBeNull();
  const changedAxe = await axeSummary(connectedGroup);
  expect(changedAxe.violations).toEqual([]);
  expect(changedAxe.passes).toContain('aria-allowed-role');
  expect(screen.getByText('Local session connected.').getAttribute('role')).toBeNull();
  expect(screen.getByRole('button', { name: 'Sign out' }).closest('[role="status"]')).toBeNull();
  expect(gateway.logout).not.toHaveBeenCalled();
  expect(await axeViolations(document.body)).toEqual([]);
});

for (const reason of ['removal-failed', 'incompatible'] as const) {
  it(`suppresses the refresh action for ${reason} while keeping a valid text status`, async () => {
    const { session, gateway } = setup();
    if (reason === 'removal-failed') await act(async () => { await session.initialize({ kind: 'removal-failed' }); });
    else {
      gateway.bootstrap.mockRejectedValueOnce(new ApiClientError('unsupported_contract'));
      await act(async () => { await session.initialize({ kind: 'absent' }); });
    }
    expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason });
    expectStatusOnlyText();
    expect(screen.queryByRole('button')).toBeNull();
    expect(await axeViolations(document.body)).toEqual([]);
  });
}

it('permits an explicit refresh for a connection failure outside the status region', async () => {
  const { session, gateway } = setup();
  gateway.bootstrap.mockRejectedValueOnce(new ApiClientError('network_error'));
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  expect(session.snapshot()).toMatchObject({ status: 'unavailable', reason: 'connection' });
  expectStatusOnlyText();
  const check = screen.getByRole('button', { name: 'Check session' });
  expect(check.closest('[role="status"]')).toBeNull();
  expect(gateway.bootstrap).toHaveBeenCalledOnce();
  expect(await axeViolations(document.body)).toEqual([]);
  fireEvent.click(check);
  expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();
  expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
});

it('negative control: axe rejects the former aside[role=status] native-role override', async () => {
  const host = document.createElement('div');
  host.innerHTML = '<aside class="session-notice notice" aria-label="Local session" role="status"><p>Checking</p><button type="button">Check session</button></aside>';
  document.body.append(host);
  try {
    expect(await axeViolations(host)).toContain('aria-allowed-role');
  } finally { host.remove(); }
});

it('negative control: rejects a complementary session landmark nested inside the app banner', async () => {
  const host = document.createElement('div');
  host.innerHTML = '<header><aside class="session-notice is-connected" aria-label="Local session"><p>Local session connected.</p><button type="button">Sign out</button></aside></header>';
  document.body.append(host);
  try {
    expect(await axeViolations(host)).toContain('landmark-complementary-is-top-level');
  } finally { host.remove(); }
});

function shell() {
  const data = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = {
    exchange: vi.fn(() => Promise.resolve({ csrfToken: data.csrfToken, expiresAt: data.sessionExpiresAt })),
    bootstrap: vi.fn(() => Promise.resolve(data)),
    logout: vi.fn(() => Promise.resolve()),
  };
  const session = createBrowserSession(gateway, '/');
  sessions.push(session);
  const view = render(<>
    <header data-testid="header"><SessionStatus session={session} placement="header" /></header>
    <button type="button">Elsewhere</button>
    <div data-testid="page"><SessionStatus session={session} placement="page" /></div>
  </>);
  const region = (id: string) => screen.getByTestId(id).querySelector<HTMLElement>(`[role="status"][data-session-announcement="${id}"]`);
  return { session, gateway, data, view, region };
}

it('keeps the same live node in each placement across every transition, with text in exactly one', async () => {
  let releaseLogout!: () => void;
  const { session, gateway, data, region } = shell();
  await liveReady();
  const header = region('header'); const page = region('page');
  expect(header).not.toBeNull(); expect(page).not.toBeNull();
  const spoken = () => [header, page].filter(node => node?.textContent !== '').map(node => node?.textContent);
  expect(spoken()).toEqual([]);
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  expect(spoken()).toEqual([]);
  gateway.bootstrap.mockResolvedValueOnce({ ...data, serverInstanceId: `${data.serverInstanceId ?? 'instance'}-changed` });
  await act(async () => { await session.refresh(); });
  expect(spoken()).toEqual([expect.stringMatching(/^Application instance changed\./)]);
  expect(region('header')).toBe(header);
  expect(header?.classList.contains('sr-only')).toBe(false);
  gateway.logout.mockImplementationOnce(() => new Promise(resolve => { releaseLogout = () => resolve(); }));
  let pending!: Promise<void>;
  void act(() => { pending = session.logout(); });
  expect(spoken()).toEqual(['Signing out…']);
  expect(region('page')).toBe(page); expect(region('header')).toBe(header);
  expect([...document.querySelectorAll('.session-notice')]).toEqual([page?.parentElement]);
  expect(header?.parentElement?.className).toBe('sr-only');
  await act(async () => { releaseLogout(); await pending; });
  expect(spoken()).toEqual([expect.stringMatching(/^You signed out of this browser/)]);
  expect(region('page')).toBe(page); expect(region('header')).toBe(header);
  expect(page?.querySelector('button')).toBeNull();
  expect(screen.getAllByRole('button').map(button => button.textContent)).toEqual(['Elsewhere', 'Check session']);
  fireEvent.click(screen.getByRole('button', { name: 'Check session' }));
  await screen.findByRole('button', { name: 'Sign out' });
  expect(spoken()).toEqual([expect.stringMatching(/^Application instance changed\./)]); // fixture id reverted, so header alone speaks
  expect(region('page')).toBe(page); expect(region('header')).toBe(header);
  expect(screen.getAllByRole('button').map(button => button.textContent)).toEqual(['Sign out', 'Elsewhere']);
  expect(document.querySelectorAll('[id]').length).toBe(0);
  expect(screen.queryAllByRole('complementary')).toEqual([]);
  expect([...document.querySelectorAll('.session-notice')].map(node => node.className)).toEqual(['session-notice is-connected']);
  expect(page?.parentElement?.className).toBe('sr-only');
  expect([...document.querySelectorAll('[data-session-announcement]')]).toEqual([header, page]);
  expect(await axeViolations(document.body)).toEqual([]);
});

it('keeps both live paragraphs mounted when session transitions happen before the first paint', async () => {
  // Hold the live-region readiness frame so a connection and instance change must use
  // the visible fallback paragraph without repurposing the original live node.
  vi.stubGlobal('requestAnimationFrame', vi.fn(() => 1));
  vi.stubGlobal('cancelAnimationFrame', vi.fn());
  const { session, gateway, data, region } = shell();
  const header = region('header');
  const page = region('page');
  expect(header).not.toBeNull();
  expect(page).not.toBeNull();
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  gateway.bootstrap.mockResolvedValueOnce({ ...data, serverInstanceId: `${data.serverInstanceId ?? 'instance'}-changed` });
  await act(async () => { await session.refresh(); });
  expect(screen.getByText(/^Application instance changed\./)).toBeTruthy();
  expect(region('header')).toBe(header);
  expect(header?.textContent).toBe('');
  await act(async () => { await session.logout(); });
  expect(screen.getByText(/^You signed out of this browser/)).toBeTruthy();
  expect(region('header')).toBe(header);
  expect(region('page')).toBe(page);
  expect(page?.textContent).toBe('');
});

it('moves focus from an activated Sign out button to the page notice', async () => {
  const { session, gateway } = shell();
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  const signOut = screen.getByRole('button', { name: 'Sign out' });
  signOut.focus();
  fireEvent.click(signOut);
  const notice = screen.getByRole('complementary', { name: 'Local session' });
  expect(document.activeElement).toBe(notice);
  expect(notice.textContent).toBe('Signing out…');
  await screen.findByText(/You signed out of this browser/);
  expect(document.activeElement).toBe(screen.getByRole('complementary', { name: 'Local session' }));
  expect(gateway.logout).toHaveBeenCalledOnce();
  expect(await axeViolations(document.body)).toEqual([]);
});

it('preserves focus placed elsewhere and does not move focus on passive transitions', async () => {
  const { session } = shell();
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  const elsewhere = screen.getByRole('button', { name: 'Elsewhere' });
  elsewhere.focus();
  fireEvent.click(screen.getByRole('button', { name: 'Sign out' })); // pointer activation without focus
  await screen.findByText(/You signed out of this browser/);
  expect(document.activeElement).toBe(elsewhere);
  fireEvent.click(screen.getByRole('button', { name: 'Check session' }));
  await screen.findByRole('button', { name: 'Sign out' });
  (document.activeElement as HTMLElement | null)?.blur();
  await act(async () => { await session.logout(); }); // programmatic/other-tab style transition
  expect(document.activeElement).toBe(document.body);
});

it('negative control: a conditionally mounted status replaces the live node, which the identity check detects', () => {
  function Former({ text }: { text: string }) { return text ? <aside aria-label="Local session"><p role="status">{text}</p></aside> : null; }
  const view = render(<div data-testid="former"><Former text="" /></div>);
  expect(screen.getByTestId('former').querySelector('[role="status"]')).toBeNull();
  view.rerender(<div data-testid="former"><Former text="Signing out…" /></div>);
  const born = screen.getByTestId('former').querySelector('[role="status"]');
  expect(born?.textContent).toBe('Signing out…'); // region was born populated
});

for (const [kind, expected] of [['absent', 'Checking local session…'], ['invalid', /incomplete or invalid/], ['removal-failed', /could not be cleared/]] as const) {
  it(`cold startup (${kind}) inserts an empty live paragraph before giving it text`, async () => {
    const data = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    const gateway = {
      exchange: vi.fn(() => Promise.resolve({ csrfToken: data.csrfToken, expiresAt: data.sessionExpiresAt })),
      bootstrap: vi.fn(() => new Promise<typeof data>(() => {})),
      logout: vi.fn(() => Promise.resolve()),
    };
    const session = createBrowserSession(gateway, '/');
    sessions.push(session);
    // Same order as main.tsx: the session publishes its first state before the first App render.
    void session.initialize({ kind });
    const firstState = session.snapshot();
    render(<SessionStatus session={session} placement="page" />);
    const live = document.querySelector<HTMLElement>('[data-session-announcement="page"]');
    expect(live?.getAttribute('role')).toBe('status');
    expect(live?.textContent).toBe('');
    const notice = screen.getByRole('complementary', { name: 'Local session' });
    expect(notice.textContent).toMatch(expected); // first screen still shows the message
    await liveReady();
    expect(document.querySelector('[data-session-announcement="page"]')).toBe(live);
    expect(live?.textContent).toMatch(expected);
    expect(notice.textContent?.match(new RegExp(typeof expected === 'string' ? expected : expected.source, 'g'))?.length).toBe(1);
    expect(session.snapshot()).toEqual(firstState);
    expect(gateway.bootstrap).toHaveBeenCalledTimes(kind === 'absent' ? 1 : 0); // no extra checks
    expect(gateway.exchange).not.toHaveBeenCalled();
    expect(await axeViolations(document.body)).toEqual([]);
  });
}

async function checkFrom(outcome: 'connected' | 'expired' | 'connection', focus: 'button' | 'elsewhere' | 'programmatic') {
  const { session, gateway, data } = shell();
  gateway.bootstrap.mockRejectedValueOnce(new ApiClientError('http_error', { serverCode: 'SESSION_EXPIRED', status: 401 }));
  await act(async () => { await session.initialize({ kind: 'absent' }); });
  let release!: () => void;
  gateway.bootstrap.mockImplementationOnce(() => new Promise((resolve, reject) => {
    release = () => {
      if (outcome === 'connected') resolve(data);
      else reject(outcome === 'expired' ? new ApiClientError('http_error', { serverCode: 'SESSION_EXPIRED', status: 401 }) : new ApiClientError('network_error'));
    };
  }));
  const check = screen.getByRole('button', { name: 'Check session' });
  const elsewhere = screen.getByRole('button', { name: 'Elsewhere' });
  if (focus === 'programmatic') { check.focus(); check.blur(); void act(() => { void session.refresh(); }); }
  else { (focus === 'button' ? check : elsewhere).focus(); fireEvent.click(check); }
  const duringChecking = document.activeElement;
  const landmark = screen.getByRole('complementary', { name: 'Local session' }); // captured while checking
  await act(async () => { release(); await Promise.resolve(); await Promise.resolve(); });
  await screen.findByText(outcome === 'connected' ? 'Local session connected.' : outcome === 'expired' ? /Your local session expired/ : /could not be checked/);
  return { duringChecking, landmark, after: document.activeElement, elsewhere, gateway };
}

for (const outcome of ['connected', 'expired', 'connection'] as const) {
  it(`moves focus from an activated Check session button to a surviving target (${outcome})`, async () => {
    vi.stubEnv('MODE', 'production');
    const { duringChecking, landmark, after, gateway } = await checkFrom(outcome, 'button');
    expect(landmark.tagName).toBe('ASIDE');
    expect(duringChecking).toBe(landmark);
    if (outcome === 'connected') expect(after).toBe(screen.getByRole('button', { name: 'Sign out' }));
    else expect(after).toBe(screen.getByRole('complementary', { name: 'Local session' }));
    expect(gateway.bootstrap).toHaveBeenCalledTimes(2);
    expect(gateway.exchange).not.toHaveBeenCalled();
  });
}

it('moves focus to the connected session group when fixture mode disables Sign out', async () => {
  vi.stubEnv('MODE', 'fixtures');
  const { after } = await checkFrom('connected', 'button');
  const group = screen.getByRole('group', { name: 'Local session' });
  expect(screen.getByRole('button', { name: 'Sign out' })).toHaveProperty('disabled', true);
  expect(after).toBe(group);
  expect(group.textContent).toContain('Local session connected.');
});

it('keeps intentional focus elsewhere while a Check session request runs', async () => {
  const { duringChecking, after, elsewhere } = await checkFrom('connected', 'elsewhere');
  expect(duringChecking).toBe(elsewhere);
  expect(after).toBe(elsewhere);
});

it('does not move focus for a programmatic or peer-triggered check', async () => {
  const { duringChecking, after } = await checkFrom('connected', 'programmatic');
  expect(duringChecking).toBe(document.body);
  expect(after).toBe(document.body);
});

it('keeps focused page content in place when the page session notice expands above it', async () => {
  const data = { ...structuredClone(sample.data), sessionExpiresAt: new Date(Date.now() + 60_000).toISOString() };
  const gateway = { exchange: vi.fn(), logout: vi.fn(),
    bootstrap: vi.fn().mockResolvedValueOnce(data).mockRejectedValueOnce(new ApiClientError('network_error')) };
  const session = createBrowserSession(gateway, '/');
  sessions.push(session);
  await session.initialize({ kind: 'absent' });
  render(<><SessionStatus session={session} placement="page" /><main><button type="button">Page control</button></main></>);
  const control = screen.getByRole('button', { name: 'Page control' });
  const scroller = document.scrollingElement ?? document.documentElement;
  scroller.scrollTop = 150;
  // G-J1: the page notice leaves its out-of-flow sr-only wrapper and pushes <main> down.
  const rect = vi.spyOn(control, 'getBoundingClientRect').mockImplementation(() => {
    const top = 500 + (document.querySelector('aside.session-notice') ? 120 : 0) - scroller.scrollTop;
    return { x: 0, y: top, top, right: 200, bottom: top + 30, left: 0, width: 200, height: 30, toJSON: () => ({}) };
  });
  control.focus();
  const top = control.getBoundingClientRect().top;
  await act(async () => { await session.refresh(); });
  expect(document.querySelector('aside.session-notice')).toBeTruthy();
  expect(document.activeElement).toBe(control);
  expect(control.getBoundingClientRect().top).toBe(top);
  expect(scroller.scrollTop).toBe(270);
  rect.mockRestore();
  scroller.scrollTop = 0;
});
