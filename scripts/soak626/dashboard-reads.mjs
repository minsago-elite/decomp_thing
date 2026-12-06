/** Track the dashboard's authenticated jobs and recovery reads by CDP request identity. */
const MAX_REQUESTS_PER_READ = 16;
const READS = ['jobs', 'recovery'];

export function createDashboardReadTracker({ cdp, sessionId, origin, basePath = '/nested', now = () => Date.now(),
  delay = (milliseconds) => new Promise(resolve => setTimeout(resolve, milliseconds)) } = {}) {
  if (!cdp || typeof cdp.on !== 'function' || typeof sessionId !== 'string' || !sessionId) {
    throw new TypeError('Dashboard read tracker requires a CDP session');
  }
  const expectedOrigin = new URL(origin).origin;
  const normalizedBasePath = `/${String(basePath).split('/').filter(Boolean).join('/')}`;
  const expectedPaths = new Map(READS.map(read => [`${normalizedBasePath}/api/v1/${read}`, read]));
  let active = null;

  function activity() {
    active.lastActivityAt = now();
    active.revision++;
  }

  const onRequest = (event) => {
    if (!active || event.request?.method !== 'GET' || typeof event.requestId !== 'string') return;
    let url;
    try { url = new URL(event.request.url); } catch { return; }
    const read = expectedPaths.get(url.pathname);
    if (url.origin !== expectedOrigin || !read) return;
    const requests = active.reads.get(read);
    if (!requests.has(event.requestId) && requests.size >= MAX_REQUESTS_PER_READ) {
      active.overflow = read;
      activity();
      return;
    }
    requests.set(event.requestId, { status: null, completed: false, failed: false });
    activity();
  };
  function observe(event, update) {
    if (!active) return;
    for (const requests of active.reads.values()) {
      const request = requests.get(event.requestId);
      if (!request) continue;
      update(request);
      activity();
    }
  }
  const onResponse = event => observe(event, request => { request.status = event.response?.status ?? null; });
  const onFinished = event => observe(event, request => { request.completed = true; });
  const onFailed = event => observe(event, request => { request.completed = true; request.failed = true; });
  cdp.on('Network.requestWillBeSent', onRequest, sessionId);
  cdp.on('Network.responseReceived', onResponse, sessionId);
  cdp.on('Network.loadingFinished', onFinished, sessionId);
  cdp.on('Network.loadingFailed', onFailed, sessionId);

  function requireActive(token) {
    if (!active || active.token !== token) throw new Error('Dashboard read observation is no longer active');
  }

  function assertUnchanged(token) {
    requireActive(token);
    if (active.completedRevision !== active.revision) {
      throw new Error('Dashboard read activity changed after the settle barrier');
    }
  }

  return {
    begin() {
      if (active) throw new Error('A dashboard read observation is already active');
      const startedAt = now();
      const token = { startedAt };
      active = { token, lastActivityAt: startedAt, reads: new Map(READS.map(read => [read, new Map()])),
        overflow: null, revision: 0, completedRevision: null };
      return token;
    },

    async waitForCompletion(token, { timeoutMs = 20_000, quietMs = 250, pollMs = 25 } = {}) {
      requireActive(token);
      if (![timeoutMs, quietMs, pollMs].every(Number.isSafeInteger) || timeoutMs < 1 || quietMs < 0 || pollMs < 1) {
        throw new TypeError('Dashboard read wait bounds are invalid');
      }
      const deadline = token.startedAt + timeoutMs;
      try {
        while (now() < deadline) {
          if (active.overflow) throw new Error(`Dashboard ${active.overflow} exceeded ${MAX_REQUESTS_PER_READ} requests`);
          const reads = [...active.reads].map(([read, requests]) => [read, [...requests.values()]]);
          const quiescent = reads.every(([, requests]) => requests.length > 0 && requests.every(request => request.completed)) &&
            now() - active.lastActivityAt >= quietMs;
          if (quiescent) {
            for (const [read, requests] of reads) {
              const failedCount = requests.filter(request => request.failed).length;
              const statuses = requests.map(request => request.status);
              if (failedCount || statuses.some(status => status !== 200)) {
                throw new Error(`Dashboard ${read} did not complete successfully (requests=${requests.length}, failed=${failedCount}, statuses=${statuses.join(',')})`);
              }
            }
            const durationMs = now() - token.startedAt;
            active.completedRevision = active.revision;
            return Object.fromEntries(reads.map(([read, requests]) => [read, {
              requestCount: requests.length, completedCount: requests.length,
              responseStatuses: requests.map(request => request.status), durationMs,
            }]));
          }
          await delay(Math.min(pollMs, Math.max(1, deadline - now())));
        }
        const summary = [...active.reads].map(([read, requests]) =>
          `${read}: requests=${requests.size}, pending=${[...requests.values()].filter(request => !request.completed).length}`).join('; ');
        throw new Error(`Dashboard reads did not settle before the deadline (${summary})`);
      } catch (error) {
        active = null;
        throw error;
      }
    },

    // Keep watching until both the UI settle and the post-GC sample finish. A new
    // read (even one already finished) invalidates the settled observation.
    assertUnchanged,
    finish(token) {
      assertUnchanged(token);
      active = null;
    },
  };
}
