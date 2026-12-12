import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { publishReport } from './packaged-browser-restart.mjs';

const token = /^[A-Za-z0-9_-]{32,128}$/;
const credentialRoute = /^(?:\/nested)?\/api\/v1\/(?:session(?:\/csrf)?|bootstrap)$/;

class IncompleteCredentialObservation extends Error {
  constructor(message, summary) {
    super(message);
    this.summary = Object.freeze(summary);
  }
}

/** Collect credentials from the owned HTTP exchanges before any artifact can be retained. */
export function createCredentialObserver(sensitiveValues, recoverCsrf) {
  const cookieNames = new Set();
  const origins = new Set();
  const pending = new Map();
  const expectedCookies = new Set();
  const issuedCookies = new Map();
  const requestCookies = new Map();
  const observedBodies = new Set();
  const observedBindings = new Set();
  const recoveries = new Map();
  let terminalError;
  const cookieFor = key => issuedCookies.get(key) ?? requestCookies.get(key);
  const recordBinding = key => {
    const cookie = cookieFor(key);
    if (cookie && observedBodies.has(key)) observedBindings.add(cookie.value);
  };
  const register = value => {
    if (typeof value !== 'string' || !token.test(value)) return false;
    if (!sensitiveValues.includes(value)) sensitiveValues.push(value);
    return true;
  };
  const owns = url => {
    try { return origins.has(new URL(url).origin); } catch { return false; }
  };
  const recover = (key, item) => {
    const cookie = cookieFor(key);
    if (!recoverCsrf || !item?.outcome || !cookie ||
        observedBindings.has(cookie.value) || recoveries.has(cookie.value)) return;
    const recovery = Promise.resolve().then(() => recoverCsrf(cookie)).then(value => {
      if (register(value)) observedBindings.add(cookie.value);
    }).catch(() => {}); // A failed recovery leaves the observation incomplete.
    recoveries.set(cookie.value, recovery);
  };
  const headers = (values, url, key) => {
    if (!owns(url)) return;
    for (const [name, value] of Object.entries(values ?? {})) {
      if (typeof value !== 'string') continue;
      switch (name.toLowerCase()) {
        case 'cookie':
        case 'set-cookie':
          for (const field of value.split(/[;\r\n]/)) {
            const [cookieName, credential] = field.trim().split('=');
            if (cookieNames.has(cookieName) && register(credential) && key) {
              const cookies = name.toLowerCase() === 'set-cookie' ? issuedCookies : requestCookies;
              cookies.set(key, { name: cookieName, value: credential, url });
              recordBinding(key);
              recover(key, pending.get(key));
            }
          }
          break;
        case 'x-csrf-token':
          register(value);
      }
    }
  };
  const flush = async (timeoutMs = 15_000) => {
    if (terminalError) throw terminalError;
    const deadline = performance.now() + timeoutMs;
    while (true) {
      const expired = performance.now() >= deadline;
      // CSRF is stable for one cookie. A canceled or unobservable revalidation can
      // only be covered by a successful credential body bound to that exact cookie.
      for (const [key, item] of pending) {
        if ((item.outcome || expired) && observedBindings.has(cookieFor(key)?.value)) pending.delete(key);
        else recover(key, item);
      }
      const unreadable = [...pending.values()].filter(item => item.outcome === 'unreadable').length;
      const missingCookies = [...expectedCookies].filter(key => !issuedCookies.has(key)).length;
      if (!unreadable && !pending.size && !missingCookies) return;
      if (expired) {
        const responses = [...pending.values()];
        const routes = [...new Set(responses.map(item => `${item.method} ${item.path} ${item.outcome ?? 'pending'}`))];
        terminalError = new IncompleteCredentialObservation(
          `Owned session credential observation is incomplete (${unreadable} unreadable bodies, ${pending.size} pending responses, ${missingCookies} missing issued cookies${routes.length ? `; ${routes.join(', ')}` : ''})`,
          {
            pendingResponseBodies: responses.filter(item => !item.outcome).length,
            unreadableResponses: unreadable,
            canceledResponses: responses.filter(item => item.outcome === 'canceled').length,
            failedResponses: responses.filter(item => item.outcome === 'failed').length,
            missingIssuedCookies: missingCookies,
          },
        );
        throw terminalError;
      }
      await delay(25);
    }
  };
  return {
    addOrigin(origin, basePath) {
      origins.add(origin);
      cookieNames.add('decomp_session_' + createHash('sha256').update(origin + '\n' + basePath).digest('hex').slice(0, 16));
    },
    headers,
    response(key, response, method) {
      if (!owns(response.url)) return;
      headers(response.headers, response.url, key);
      const path = new URL(response.url).pathname;
      if (response.status === 200 && credentialRoute.test(path) && method === (path.endsWith('/session') ? 'POST' : 'GET')) {
        if (method === 'POST') expectedCookies.add(key);
        pending.set(key, { method, path });
      }
    },
    failed(key, canceled) {
      const item = pending.get(key);
      if (item) item.outcome = canceled ? 'canceled' : 'failed';
      recover(key, item);
    },
    finished(key, read) {
      const item = pending.get(key);
      if (!item || item.completion) return;
      item.completion = Promise.resolve().then(read).then(({ body, base64Encoded }) => {
        const json = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body);
        if (!register(json.data?.csrfToken)) {
          item.outcome = 'unreadable';
        } else {
          observedBodies.add(key);
          recordBinding(key);
          pending.delete(key);
        }
      }).catch(() => { item.outcome = 'unreadable'; });
    },
    flush,
  };
}

/** Preserve cleanup evidence even if credentials could not be verified. */
export async function publishCredentialFailure(root, report, flush) {
  try {
    await flush();
    return null;
  } catch (failure) {
    const entries = await fs.readdir(root, { withFileTypes: true });
    // Root files are evidence. Owned working directories are handled by cleanup.
    for (const entry of entries.filter(item => !item.isDirectory())) {
      await fs.rm(join(root, entry.name), { force: true });
    }
    return publishReport(root, {
      status: 'failed', mode: report.mode, driverCommit: report.driverCommit,
      error: 'Owned session credential observation is incomplete. Browser and server artifacts were withheld.',
      credentialObservationFailed: true,
      ...(failure instanceof IncompleteCredentialObservation ? { credentialObservation: failure.summary } : {}),
      shutdownConfirmed: report.shutdownConfirmed, workCleanupConfirmed: report.workCleanupConfirmed,
      workRetained: report.workRetained, residualProcessCount: report.residualProcesses.length,
      artifacts: ['report.json'],
    }, []);
  }
}

// Artifact-only redaction. Product canary checks must continue to inspect raw observations.
export function createArtifactSanitizer(sensitiveValues) {
  const safeDiagnostic = (value) => {
    let safe = String(value).replaceAll(/#bootstrap=[A-Za-z0-9_-]+/g, '#bootstrap=[redacted]');
    for (const sensitive of sensitiveValues) if (sensitive) safe = safe.replaceAll(sensitive, '[redacted]');
    return safe;
  };
  const safeEvidence = (value) => {
    if (Array.isArray(value)) return value.map(safeEvidence);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [safeDiagnostic(key), safeEvidence(item)]));
    return typeof value === 'string' ? safeDiagnostic(value) : value;
  };
  const safeText = (value, limit) => safeDiagnostic(value).slice(0, limit);
  return { safeDiagnostic, safeEvidence, safeText };
}

// A raw size-limited process ring can start inside a credential. Keep only complete
// leading lines before final redaction, once the credential registry is complete.
export function completeProcessTail(text, limit) {
  const tail = text.slice(-limit);
  if (text.length < limit) return text;
  const boundary = tail.indexOf('\n');
  return boundary === -1 ? '' : tail.slice(boundary + 1);
}

// Fail closed on unavailable DOM or credential text, even on successful journey captures.
// Editable values are inspected before hiding controls, since value properties need not be in HTML.
export function screenshotGuardExpression(sensitiveValues, { hideFields = true } = {}) {
  return `(() => {
    if ((location.hash !== '' && location.hash !== '#main') ||
        !document.body || !document.documentElement) return false;
    const fields = [...document.querySelectorAll('input, textarea, [contenteditable]')];
    const surfaces = [document.documentElement.outerHTML, document.body.innerText, ...fields.map(element => element.value ?? element.textContent ?? '')];
    if (${JSON.stringify(sensitiveValues)}.filter(Boolean).some(value => surfaces.some(text => text.includes(value)))) return false;
    if (${hideFields}) fields.forEach(element => { element.style.visibility = 'hidden'; });
    return true;
  })()`;
}

/** Keep fixed facts only. Alert text may contain credentials unknown to the artifact registry. */
export function libraryLoadDiagnosticExpression(libraryText) {
  return `({ pathname: location.pathname,
    alertPresent: document.querySelector('[role="alert"]') !== null,
    libraryVisible: document.body.innerText.includes(${JSON.stringify(libraryText)}) })`;
}
