import { ApiClientError, apiFailureReference } from '../api/errors';
import type { Bootstrap, Session } from '../api/generated';
import { normalizeBasePath } from '../app/paths';
import { createInvalidationChannel } from './invalidationChannel';
import { captureReceiptTime } from '../shared/receiptTime';
import type { ReceiptTime } from '../shared/receiptTime';
import { canRetainMetadata } from '../shared/retainMetadata';
import type { BootstrapFragment } from './fragment';

export type SessionGateway = {
  exchange: (token: string, signal: AbortSignal) => Promise<Session>;
  bootstrap: (signal: AbortSignal) => Promise<Bootstrap>;
  logout: (csrfToken: string, signal: AbortSignal) => Promise<void>;
};

export type RuntimeSnapshot = Pick<Bootstrap, 'applicationBuildId' | 'uiBuildId' | 'serverInstanceId' | 'readiness' | 'capabilities' | 'limits' | 'runtime'>;

export type SessionState =
  | { status: 'public' | 'checking' | 'signing-out'; runtime?: RuntimeSnapshot; runtimeReceipt?: ReceiptTime }
  | { status: 'authenticated'; expiresAt: string; generation: number; runtime: RuntimeSnapshot; runtimeReceipt?: ReceiptTime; serverChanged?: true }
  | { status: 'required'; reason: 'missing' | 'expired' | 'bootstrap-required' | 'bootstrap-expired' | 'invalid-link' | 'signed-out' | 'session-changed'; referenceId?: string }
  | { status: 'unavailable'; reason: 'connection' | 'configuration' | 'incompatible' | 'logout-unconfirmed' | 'removal-failed'; referenceId?: string; runtime?: RuntimeSnapshot; runtimeReceipt?: ReceiptTime };

/** Session/CSRF material stays in this page's closure and never enters UI snapshots. */
export function createBrowserSession(gateway: SessionGateway, basePath: string) {
  const expectedBase = normalizeBasePath(basePath);
  let state: SessionState = { status: 'public' };
  let csrfToken: string | null = null;
  let initialized = false;
  let disposed = false;
  let fragmentBlocked = false;
  let pending: Promise<void> | null = null;
  let pendingKind: 'read' | 'revalidate' | 'exchange' | 'logout' | null = null;
  let activeBootstrapToken: string | null = null;
  let queuedBootstrapToken: string | null = null;
  let queuedConnection: Promise<void> | null = null;
  let generation = 0;
  let lastRevalidationAt = Number.NEGATIVE_INFINITY;
  let previousInstanceId: string | null | undefined;
  let controller: AbortController | null = null;
  let expiry: ReturnType<typeof setTimeout> | null = null;
  // Runtime facts retained through a failed check stay bound to the session that read them (#527): `forget()` cancels the
  // session timer, so this separate deadline drops them once that session would have expired.
  let retainedDeadline: number | null = null;
  let retainedExpiry: ReturnType<typeof setTimeout> | null = null;
  const listeners = new Set<(state: SessionState) => void>();
  const invalidatedListeners = new Set<(remote: boolean) => void>();

  function notifyInvalidated(remote: boolean) {
    for (const listener of invalidatedListeners) listener(remote);
  }

  const invalidation = createInvalidationChannel(expectedBase, () => {
    if (disposed || !initialized) return;
    if (!['authenticated', 'checking', 'signing-out'].includes(state.status)) {
      // Expiry/connection loss can retain form context for an explicit reconnect. A peer
      // logout must still erase it, without changing authorization or starting any request.
      notifyInvalidated(true);
      if (state.status === 'unavailable' && state.reason === 'connection' && state.runtime) {
        publish({ status: 'unavailable', reason: 'connection',
          ...('referenceId' in state && state.referenceId ? { referenceId: state.referenceId } : {}) });
      }
      return;
    }
    invalidatePending(); forget();
    notifyInvalidated(true);
    publish({ status: 'required', reason: 'session-changed' });
  });

  function withoutRetainedRuntime(next: SessionState): SessionState {
    if (next.status === 'authenticated' || next.status === 'required' || !next.runtime) return next;
    const stripped = { ...next };
    delete stripped.runtime;
    delete stripped.runtimeReceipt;
    return stripped;
  }
  function syncRetainedExpiry() {
    const retains = state.status !== 'authenticated' && state.status !== 'required' && Boolean(state.runtime);
    if (!retains || retainedDeadline === null) {
      if (retainedExpiry !== null) clearTimeout(retainedExpiry);
      retainedExpiry = null;
      return;
    }
    if (retainedExpiry !== null) return;
    retainedExpiry = setTimeout(() => {
      retainedExpiry = null;
      publish(state);
    }, Math.min(Math.max(0, retainedDeadline - Date.now()), 2_147_483_647));
  }
  function publish(next: SessionState) {
    if (disposed) return;
    state = retainedDeadline !== null && Date.now() >= retainedDeadline ? withoutRetainedRuntime(next) : next;
    syncRetainedExpiry();
    for (const listener of listeners) listener(state);
  }
  function forget() {
    csrfToken = null;
    if (expiry !== null) clearTimeout(expiry);
    expiry = null;
  }
  function failed(error: unknown, logout = false) {
    forget();
    const code = error instanceof ApiClientError ? error.serverCode : undefined;
    const id = apiFailureReference(error);
    const reference = id ? { referenceId: id } : {};
    if (code === 'SESSION_REQUIRED') publish({ status: 'required', reason: 'missing', ...reference });
    else if (code === 'SESSION_EXPIRED') publish({ status: 'required', reason: 'expired', ...reference });
    else if (code === 'BOOTSTRAP_REQUIRED') publish({ status: 'required', reason: 'bootstrap-required', ...reference });
    else if (code === 'BOOTSTRAP_EXPIRED') publish({ status: 'required', reason: 'bootstrap-expired', ...reference });
    else if (code === 'HOST_DENIED' || code === 'ORIGIN_DENIED') publish({ status: 'unavailable', reason: 'configuration', ...reference });
    else if (!logout && error instanceof ApiClientError && error.code === 'unsupported_contract') {
      notifyInvalidated(false);
      publish({ status: 'unavailable', reason: 'incompatible', ...reference });
    } else if (!logout) {
      const retained = state.status === 'checking' || state.status === 'authenticated'
        || (state.status === 'unavailable' && state.reason === 'connection') ? state : null;
      publish({ status: 'unavailable', reason: 'connection', ...reference,
        ...(retained?.runtime && retained.runtimeReceipt && canRetainMetadata(error)
          ? { runtime: retained.runtime, runtimeReceipt: retained.runtimeReceipt } : {}) });
    }
    else publish({ status: 'unavailable', reason: 'logout-unconfirmed', ...reference });
  }
  function authenticated(bootstrap: Bootstrap, preserveViewGeneration = false) {
    if (disposed) return;
    const previous = state;
    const remaining = Date.parse(bootstrap.sessionExpiresAt) - Date.now();
    if (normalizeBasePath(bootstrap.basePath) !== expectedBase || !Number.isFinite(remaining)) {
      forget();
      publish({ status: 'unavailable', reason: 'configuration' });
    } else if (remaining <= 0) {
      forget();
      publish({ status: 'required', reason: 'expired' });
    } else {
      forget();
      const instanceId = bootstrap.serverInstanceId ?? null;
      const serverChanged = previousInstanceId !== undefined && previousInstanceId !== null
        && instanceId !== null && previousInstanceId !== instanceId;
      const viewGeneration = preserveViewGeneration && previous.status === 'authenticated'
        && instanceId !== null && previous.runtime.serverInstanceId === instanceId
        ? previous.generation : generation;
      // Missing older-server metadata is unknown; never reuse instance-bound state on that basis.
      if (previousInstanceId !== undefined && (instanceId === null || previousInstanceId !== instanceId)) notifyInvalidated(false);
      previousInstanceId = instanceId;
      csrfToken = bootstrap.csrfToken;
      // Explicit projection prevents session credentials from entering observable UI state.
      const runtime: RuntimeSnapshot = {
        applicationBuildId: bootstrap.applicationBuildId, uiBuildId: bootstrap.uiBuildId,
        ...(bootstrap.serverInstanceId === undefined ? {} : { serverInstanceId: bootstrap.serverInstanceId }),
        readiness: bootstrap.readiness, capabilities: structuredClone(bootstrap.capabilities),
        limits: { ...bootstrap.limits }, runtime: { ...bootstrap.runtime },
      };
      const runtimeReceipt = captureReceiptTime();
      retainedDeadline = Date.parse(bootstrap.sessionExpiresAt);
      // A new bootstrap generation replaces private views even when intermediate renders coalesce.
      publish({ status: 'authenticated', expiresAt: bootstrap.sessionExpiresAt, generation: viewGeneration, runtime, runtimeReceipt,
        ...(serverChanged ? { serverChanged: true as const } : {}) });
      expiry = setTimeout(() => {
        forget();
        publish({ status: 'required', reason: 'expired' });
      }, Math.min(remaining, 2_147_483_647));
    }
  }
  function invalidatePending() {
    generation += 1;
    controller?.abort();
    controller = null;
    pending = null;
    pendingKind = null;
    activeBootstrapToken = null;
    queuedBootstrapToken = null;
    queuedConnection = null;
  }
  function run(operation: (signal: AbortSignal) => Promise<void>, kind: 'read' | 'revalidate' | 'exchange' | 'logout'): Promise<void> {
    if (disposed) return Promise.resolve();
    if (pending) return pending;
    const operationGeneration = ++generation;
    pendingKind = kind;
    controller = new AbortController();
    const signal = controller.signal;
    pending = operation(signal).catch((error: unknown) => {
      if (generation === operationGeneration) failed(error, kind === 'logout');
    }).finally(() => {
      if (generation !== operationGeneration) return;
      pending = null;
      pendingKind = null;
      activeBootstrapToken = null;
      controller = null;
    });
    return pending;
  }
  function refresh(): Promise<void> {
    if (fragmentBlocked) return Promise.resolve();
    if (pending || disposed) return pending ?? Promise.resolve();
    const retained = state.status === 'authenticated' || (state.status === 'unavailable' && state.reason === 'connection')
      ? state : null;
    forget();
    publish({ status: 'checking', ...(retained?.runtime && retained.runtimeReceipt
      ? { runtime: retained.runtime, runtimeReceipt: retained.runtimeReceipt } : {}) });
    return run(async (signal) => {
      const bootstrap = await gateway.bootstrap(signal);
      if (!signal.aborted) authenticated(bootstrap);
    }, 'read');
  }
  function revalidate(): Promise<void> {
    if (fragmentBlocked || disposed || pending) return Promise.resolve();
    const connectionUnavailable = state.status === 'unavailable' && state.reason === 'connection';
    if (state.status !== 'authenticated' && !connectionUnavailable) return Promise.resolve();
    const now = Date.now();
    if (now - lastRevalidationAt < 5_000) return Promise.resolve();
    lastRevalidationAt = now;
    // Unlike an explicit refresh, this background GET does not publish `checking`
    // or discard the current CSRF/session view before the server confirms a change.
    const request = run(async (signal) => {
      const bootstrap = await gateway.bootstrap(signal);
      if (!signal.aborted) {
        const sameInstance = state.status === 'authenticated' && state.runtime.serverInstanceId !== undefined
          && state.runtime.serverInstanceId !== null && state.runtime.serverInstanceId === bootstrap.serverInstanceId;
        authenticated(bootstrap, sameInstance);
      }
    }, 'revalidate');
    return request.then(() => {
      // A failed connection check must not suppress a later activity recovery or
      // connectivity event that can now reach the server.
      if (state.status === 'unavailable' && state.reason === 'connection') lastRevalidationAt = Number.NEGATIVE_INFINITY;
    });
  }
  function connect(fragment: BootstrapFragment): Promise<void> {
    if (fragment.kind === 'absent' || disposed) return Promise.resolve();
    // A URL we could not scrub blocks every older completion and future read.
    // This takes priority even while another request is in flight.
    if (fragment.kind === 'removal-failed' || fragment.kind === 'invalid') {
      invalidatePending();
      forget();
      fragmentBlocked = fragment.kind === 'removal-failed';
      publish(fragmentBlocked ? { status: 'unavailable', reason: 'removal-failed' } : { status: 'required', reason: 'invalid-link' });
      return Promise.resolve();
    }
    fragmentBlocked = false;
    if (pendingKind === 'read' || pendingKind === 'revalidate') {
      // An explicit new sign-in intent supersedes an old read; stale results
      // cannot restore authorization after the new intent has begun.
      invalidatePending();
    } else if (pending) {
      if (pendingKind === 'exchange' && activeBootstrapToken === fragment.token) return pending;
      // At most one explicit newer link waits for a mutation to settle. A later
      // link replaces this queued intent; an old mutation is never replayed.
      queuedBootstrapToken = fragment.token;
      if (!queuedConnection) {
        const queuedGeneration = generation;
        queuedConnection = pending.then(() => {
          if (generation !== queuedGeneration) return;
          const token = queuedBootstrapToken;
          queuedBootstrapToken = null;
          queuedConnection = null;
          if (token !== null && !fragmentBlocked && !disposed) return connect({ kind: 'token', token });
        });
      }
      return queuedConnection;
    }
    forget();
    publish({ status: 'checking' });
    activeBootstrapToken = fragment.token;
    return run(async (signal) => {
      await gateway.exchange(fragment.token, signal);
      if (!signal.aborted) {
        const bootstrap = await gateway.bootstrap(signal);
        if (!signal.aborted) authenticated(bootstrap);
      }
    }, 'exchange');
  }
  return {
    snapshot: () => state,
    /** Bind denial handling to the session generation that issued the request. */
    observeRequestFailure() {
      const issuedGeneration = generation;
      const issuedAuthenticated = state.status === 'authenticated';
      return (error: ApiClientError) => {
        if (disposed || !issuedAuthenticated || generation !== issuedGeneration || state.status !== 'authenticated'
          || error.code !== 'http_error' || error.status !== 401
          || !['SESSION_REQUIRED', 'SESSION_EXPIRED'].includes(error.serverCode ?? '')) return;
        invalidatePending();
        forget();
        const id = apiFailureReference(error);
        publish({ status: 'required', reason: error.serverCode === 'SESSION_EXPIRED' ? 'expired' : 'missing', ...(id ? { referenceId: id } : {}) });
      };
    },
    subscribe(listener: (state: SessionState) => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    onInvalidated(listener: (remote: boolean) => void) {
      invalidatedListeners.add(listener);
      return () => { invalidatedListeners.delete(listener); };
    },
    initialize(fragment: BootstrapFragment): Promise<void> {
      if (initialized) return pending ?? Promise.resolve();
      initialized = true;
      return fragment.kind === 'absent' ? refresh() : connect(fragment);
    },
    connect,
    refresh,
    revalidate,
    csrf: () => state.status === 'authenticated' ? csrfToken : null,
    logout(): Promise<void> {
      if (pendingKind === 'revalidate' && state.status === 'authenticated') invalidatePending();
      else if (pending || state.status !== 'authenticated' || csrfToken === null) return pending ?? Promise.resolve();
      if (state.status !== 'authenticated' || csrfToken === null) return Promise.resolve();
      const token = csrfToken;
      forget();
      publish({ status: 'signing-out' });
      return run(async (signal) => {
        await gateway.logout(token, signal);
        if (!signal.aborted) {
          publish({ status: 'required', reason: 'signed-out' });
          notifyInvalidated(false);
          invalidation.notify();
        }
      }, 'logout');
    },
    dispose() {
      disposed = true;
      invalidation.close();
      forget();
      if (retainedExpiry !== null) clearTimeout(retainedExpiry);
      retainedExpiry = null;
      invalidatePending();
      listeners.clear();
      invalidatedListeners.clear();
    },
  };
}

export type BrowserSession = ReturnType<typeof createBrowserSession>;
