import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { auditStepRequestEvidence } from './packaged-browser-audit.mjs';

// These predicates are passed as functions: string waitForFunction predicates use eval(),
// which the packaged document's CSP forbids. Keep them closure-free for browser execution.
export function engineContentReady(checks) {
  return checks.every(check => [...document.querySelectorAll(check.selector)].some(element =>
    element.getClientRects().length > 0 && (check.exact ? element.textContent === check.text : element.textContent.includes(check.text))));
}
export function enginePageReady({ rendered, checks = [] }) {
  return document.querySelector('main h1') !== null && document.querySelector('main [aria-busy="true"]') === null
    && document.body.innerText.includes(rendered) && !document.querySelector('main [role="alert"]')
    && checks.every(check => [...document.querySelectorAll(check.selector)].some(element =>
      element.getClientRects().length > 0 && (check.exact ? element.textContent === check.text : element.textContent.includes(check.text))));
}

/**
 * Playwright 1.58.2's WebKit screenshot path injects `body {}` in its isolated utility world
 * while synchronizing animations. The enforced CSP correctly blocks that driver-only style;
 * retain this exact signature separately instead of attributing it to packaged application code.
 */
export function isPlaywrightScreenshotCspViolation(violation) {
  if (violation?.effectiveDirective !== 'style-src-elem' || violation.blockedURI !== 'inline'
      || !violation.auditPhase?.startsWith('screenshot:') || violation.sourceFile !== null
      || violation.eventTarget?.kind !== '#document' || !Array.isArray(violation.styleOperations)
      || violation.styleOperations.length !== 0 || !Array.isArray(violation.styleMutations)) return false;
  const mutations = violation.styleMutations;
  return ['style-node-added', 'style-node-removed'].every(kind => mutations.some(mutation =>
    mutation.kind === kind && mutation.tag === 'style' && mutation.styleText === 'body {}'));
}

/** Every fresh layout/contrast/focus navigation must populate its explicit-read views. */
export async function openEngineAuditPage(target, { origin, page, fulfilled, context, prepare = true }) {
  await target.goto(origin + page.path);
  await target.waitForFunction(enginePageReady, { rendered: page.rendered }, { timeout: 30000 });
  const interactions = [];
  if (!prepare) return interactions; // Initial-route metadata timing is not explicit-read coverage.
  for (const [stepIndex, step] of (page.preparation ?? []).entries()) {
    const before = fulfilled.length;
    const started = Date.now();
    await target.getByRole('button', { name: step.action, exact: true }).click();
    await target.waitForFunction(engineContentReady, step.content, { timeout: 30000 });
    const requestEvidence = auditStepRequestEvidence(page, step, fulfilled.slice(before));
    interactions.push({ page: page.name, action: step.action, stepIndex, elapsedMs: Date.now() - started, reads: step.reads, context, ...requestEvidence });
  }
  await target.waitForFunction(enginePageReady, { rendered: page.rendered,
    checks: (page.preparation ?? []).flatMap(step => step.content) }, { timeout: 30000 });
  return interactions;
}

/**
 * Audit-only loopback HTTP boundary. WebKit's native attachment downloads bypass Playwright
 * route interception; they otherwise hit the real authenticated API and fail with 401.
 * Serve the same bound API fixtures here for ALL engines, including native downloads, and
 * stream documents/assets unchanged from the fixed packaged listener (CSP included).
 * The separate smoke journey still uses the real server and real session directly.
 */
export async function serveEngineAuditFixtures(packagedOrigin, fixtures, fulfilled, unmapped) {
  const upstream = new URL(packagedOrigin);
  assert.equal(upstream.protocol, 'http:');
  assert.equal(upstream.hostname, '127.0.0.1');
  let auditOrigin;
  const server = createServer((incoming, outgoing) => {
    const url = new URL(incoming.url, packagedOrigin);
    const pathname = url.pathname;
    if (pathname === '/nested/api/v1' || pathname.startsWith('/nested/api/v1/')) {
      const path = pathname.slice('/nested/api/v1'.length);
      const response = fixtures.respond(incoming.method, path, incoming.headers.accept ?? '');
      if (response.status === 404) unmapped.push(`${incoming.method} ${path}`);
      fulfilled.push({ method: incoming.method, path, status: response.status,
        ...(incoming.method === 'POST' ? { idempotencyKey: incoming.headers['idempotency-key'] ?? null,
          ifMatch: incoming.headers['if-match'] ?? null, csrf: incoming.headers['x-csrf-token'] === fixtures.csrfToken } : {}) });
      incoming.resume();
      const body = response.bytes ?? Buffer.from(JSON.stringify(response.document));
      outgoing.writeHead(response.status, { 'Content-Type': response.contentType ?? 'application/json; charset=utf-8',
        'Content-Length': body.length, 'X-Request-ID': response.document?.requestId ?? 'request_audit_download',
        'Cache-Control': 'no-store', ...(response.bytes ? { 'Content-Disposition': `attachment; filename="${fixtures.sourceName}"` } : {}),
        ...response.headers });
      outgoing.end(incoming.method === 'HEAD' ? undefined : body);
      return;
    }
      // Fixed upstream only; never proxy commands, arbitrary hosts or paths outside the deployment.
    if (!['GET', 'HEAD'].includes(incoming.method) || !pathname.startsWith('/nested/')) {
      incoming.resume(); outgoing.writeHead(404); outgoing.end(); return;
    }
    const headers = { ...incoming.headers, host: upstream.host };
    // The browser's same-origin Origin names this temporary audit proxy, not the packaged listener.
    // Translate only that exact origin; preserve foreign values so the upstream policy can deny them.
    if (headers.origin === auditOrigin) headers.origin = packagedOrigin;
    const pending = request({ hostname: upstream.hostname, port: upstream.port, method: incoming.method,
      path: pathname + url.search, headers }, response => {
      outgoing.writeHead(response.statusCode, response.headers);
      response.on('error', () => outgoing.destroy());
      response.pipe(outgoing);
    });
    pending.on('error', () => { if (!outgoing.headersSent) outgoing.writeHead(502); outgoing.end(); });
    outgoing.on('close', () => pending.destroy());
    incoming.pipe(pending);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  auditOrigin = `http://127.0.0.1:${server.address().port}`;
  return { origin: auditOrigin,
    close: () => new Promise((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    }) };
}

/** Exercise native same-document traversal after the router is mounted, with its Navigation API fallback. */
export async function checkActivityTraversalFocus(page, origin, activityPath) {
  await page.addInitScript(() => Object.defineProperty(window, 'navigation', { configurable: true, value: undefined }));
  const saved = origin + activityPath + '?after=incomplete';
  await page.goto(saved);
  assert.equal(await page.evaluate(() => window.navigation), undefined);
  const fresh = page.getByRole('link', { name: 'Open live activity explicitly' });
  await fresh.press('Enter');
  const live = page.getByRole('button', { name: 'Follow activity' });
  await live.focus();
  await page.goBack();
  await page.waitForFunction(() => document.activeElement?.matches('a[href]') && document.activeElement.textContent === 'Open live activity explicitly');
  assert.equal(page.url(), saved);
  await page.goForward();
  await page.waitForFunction(() => document.activeElement?.matches('button') && document.activeElement.textContent === 'Follow activity');
  assert.equal(page.url(), origin + activityPath);
}
