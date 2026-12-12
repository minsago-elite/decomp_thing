import assert from 'node:assert/strict';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { completeProcessTail, createArtifactSanitizer, createCredentialObserver, libraryLoadDiagnosticExpression, publishCredentialFailure, screenshotGuardExpression } from './packaged-browser-artifacts.mjs';
import { createCanaryTracker } from './packaged-browser-canary.mjs';

const canary = 'synthetic-fixture-secret-negative-control';

test('incomplete credential capture publishes cleanup facts and discards earlier evidence', async t => {
  const build = new URL('../build/', import.meta.url).pathname;
  await fs.mkdir(build, { recursive: true });
  const root = await fs.mkdtemp(join(build, 'credential-failure-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(join(root, 'failure.png'), canary);
  await fs.writeFile(join(root, 'console.json'), canary);
  const origin = 'http://127.0.0.1:1234';
  const observer = createCredentialObserver([]);
  observer.addOrigin(origin, '/nested/');
  observer.response('exchange', { url: origin + '/nested/api/v1/session', status: 200 }, 'POST');
  const bootstrap = origin + '/nested/api/v1/bootstrap';
  observer.response('unreadable', { url: bootstrap, status: 200 }, 'GET');
  observer.finished('unreadable', async () => { throw new Error(canary); });
  observer.response('canceled', { url: bootstrap, status: 200 }, 'GET');
  observer.failed('canceled', true);
  observer.response('failed', { url: bootstrap, status: 200 }, 'GET');
  observer.failed('failed', false);
  observer.response('unowned', { url: 'http://127.0.0.1:4567/nested/api/v1/session', status: 200 }, 'POST');
  const report = { mode: 'workflow', driverCommit: 'test-head', shutdownConfirmed: true, workCleanupConfirmed: false,
    workRetained: true, residualProcesses: [{ detail: canary }], error: canary };
  const { primaryText } = await publishCredentialFailure(root, report, () => observer.flush(100));
  assert.deepEqual(await fs.readdir(root), ['report.json']);
  assert.equal(await fs.readFile(join(root, 'report.json'), 'utf8'), primaryText);
  assert.ok(!primaryText.includes(canary));
  const result = JSON.parse(primaryText);
  assert.deepEqual(result.credentialObservation, {
    pendingResponseBodies: 1, unreadableResponses: 1, canceledResponses: 1, failedResponses: 1, missingIssuedCookies: 1,
  });
  assert.deepEqual({ status: result.status, credentialObservationFailed: result.credentialObservationFailed,
    shutdownConfirmed: result.shutdownConfirmed, workCleanupConfirmed: result.workCleanupConfirmed,
    residualProcessCount: result.residualProcessCount, artifacts: result.artifacts }, {
    status: 'failed', credentialObservationFailed: true, shutdownConfirmed: true, workCleanupConfirmed: false,
    residualProcessCount: 1, artifacts: ['report.json'],
  });
});

function page({ html = '<html>safe</html>', text = 'safe', fields = [], hash = '' } = {}) {
  return { location: { hash }, document: {
    documentElement: { outerHTML: html }, body: { innerText: text }, querySelectorAll: () => fields,
  } };
}

test('failure text, report, console, server log and trace redact the fixture canary', () => {
  const values = [canary];
  const { safeDiagnostic, safeEvidence } = createArtifactSanitizer(values);
  const raw = {
    error: `leak detected: ${canary}`, applicationError: canary,
    console: [{ text: `console ${canary}` }], log: [{ text: canary }],
    serverLog: `server ${canary}`, trace: [{ label: canary }],
    nested: { [canary]: canary }, failureText: canary,
  };
  const artifact = JSON.stringify(safeEvidence(raw));
  assert.ok(!artifact.includes(canary));
  assert.equal((artifact.match(/\[redacted\]/g) ?? []).length, 9);
  assert.equal(safeDiagnostic(`diagnostic ${canary}`), 'diagnostic [redacted]');
  assert.equal(raw.error, `leak detected: ${canary}`, 'Raw leak observations must not be mutated');
  // The policy keeps the shared registry, including bootstrap credentials learned after launch.
  values.push('later-bootstrap-token');
  assert.equal(safeDiagnostic('later-bootstrap-token #bootstrap=unknown_token'), '[redacted] #bootstrap=[redacted]');
});

test('raw leak detection still rejects a product leak despite artifact-only sanitization', async () => {
  const rawView = { text: `<html>${canary}</html>`, storage: { local: '{}', session: '{}' }, injectedFlag: 'undefined', injectedImages: 0 };
  const { safeEvidence } = createArtifactSanitizer([canary]);
  assert.ok(!safeEvidence(rawView).text.includes(canary));
  await assert.rejects(createCanaryTracker(canary).observe({ console: [] }, async () => rawView, 'failed attempt'), /escaped redaction/);
});

test('failure screenshots exclude secrets in visible text, HTML attributes and editable values', () => {
  const guard = screenshotGuardExpression([canary]);
  for (const sandbox of [page({ text: canary }), page({ html: `<html title="${canary}">safe</html>` }),
    page({ fields: [{ value: canary, style: {} }] }), page({ fields: [{ textContent: canary, style: {} }] })]) {
    assert.equal(runInNewContext(guard, sandbox), false);
  }
  const field = { value: 'not sensitive', style: {} };
  assert.equal(runInNewContext(guard, page({ fields: [field] })), true);
  assert.equal(field.style.visibility, 'hidden');
});

test('screenshot guard fails closed on uncleared fragment, unavailable DOM and rejected reads', () => {
  const guard = screenshotGuardExpression([canary]);
  assert.equal(runInNewContext(guard, page({ hash: '#bootstrap=unconsumed' })), false);
  const sandbox = page();
  sandbox.document.body = null;
  assert.equal(runInNewContext(guard, sandbox), false);
  const unreadable = page();
  Object.defineProperty(unreadable.document.documentElement, 'outerHTML', { get() { throw new Error('unavailable'); } });
  assert.throws(() => runInNewContext(guard, unreadable), /unavailable/);
});

test('ordinary journey captures preserve the keyboard skip anchor and visible controls', () => {
  const guard = screenshotGuardExpression([canary], { hideFields: false });
  const field = { value: 'safe', style: {} };
  assert.equal(runInNewContext(guard, page({ hash: '#main', fields: [field] })), true);
  assert.equal(field.style.visibility, undefined);
  assert.equal(runInNewContext(guard, page({ hash: '#bootstrap=unconsumed' })), false);
  assert.equal(runInNewContext(guard, page({ hash: '#main', text: canary })), false);
});

test('failure capture admits only the exact keyboard skip anchor and hides editable controls', () => {
  const guard = screenshotGuardExpression([canary]);
  const field = { value: 'safe', style: {} };
  assert.equal(runInNewContext(guard, page({ hash: '#main', fields: [field] })), true);
  assert.equal(field.style.visibility, 'hidden');
  assert.equal(runInNewContext(guard, page({ hash: '#main-other' })), false);
  assert.equal(runInNewContext(guard, page({ hash: '#main', text: canary })), false);
});

test('collects HttpOnly session cookies and CSRF from owned traffic before redaction and truncation', async () => {
  const values = [];
  const observer = createCredentialObserver(values);
  const { safeEvidence, safeText } = createArtifactSanitizer(values);
  const origin = 'http://127.0.0.1:12345';
  observer.addOrigin(origin, '/nested/');
  const cookieName = 'decomp_session_' + createHash('sha256').update(origin + '\n/nested/').digest('hex').slice(0, 16);
  const cookie = 'fixture-session-cookie-'.padEnd(43, 'S');
  const csrf = 'fixture-csrf-token-'.padEnd(43, 'C');
  observer.headers({ 'Set-Cookie': `${cookieName}=${cookie}; Path=/nested/; HttpOnly` }, origin + '/nested/api/v1/session', 'exchange');
  observer.response('exchange', { status: 200, url: origin + '/nested/api/v1/session' }, 'POST');
  const flushing = observer.flush();
  observer.finished('exchange', async () => ({ body: JSON.stringify({ data: { csrfToken: csrf } }) }));
  await flushing;
  observer.headers({ 'X-CSRF-Token': 'e'.repeat(43), 'Cookie': `${cookieName}=${'e'.repeat(43)}` }, 'https://unowned.invalid/');
  assert.deepEqual(values, [cookie, csrf]);
  for (const credential of values) {
    const text = 'x'.repeat(1985) + credential;
    assert.equal(safeText(text, 2000), 'x'.repeat(1985) + '[redacted]');
    assert.equal(safeText('x'.repeat(185) + credential, 200), 'x'.repeat(185) + '[redacted]');
    assert.equal(safeEvidence({ server: credential, error: credential, [credential]: credential }).server, '[redacted]');
    assert.equal(completeProcessTail(credential + '\npublic line', 25), 'public line');
    assert.equal(runInNewContext(screenshotGuardExpression(values), page({ hash: '#main', text: credential })), false);
  }
});

test('a successful session exchange with absent cookie or unobservable CSRF fails closed', async () => {
  const origin = 'http://127.0.0.1:12345';
  for (const body of ['{}', '{"data":{"csrfToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}']) {
    const observer = createCredentialObserver([]);
    observer.addOrigin(origin, '/nested/');
    observer.response('exchange', { status: 200, url: origin + '/nested/api/v1/session' }, 'POST');
    observer.finished('exchange', async () => ({ body }));
    await assert.rejects(observer.flush(100), /credential observation is incomplete/);
  }
});

test('canceled bootstrap can only reuse the observed CSRF binding of the same cookie', async () => {
  const origin = 'http://127.0.0.1:12345';
  const session = origin + '/nested/api/v1/session';
  const bootstrap = origin + '/nested/api/v1/bootstrap';
  const observer = createCredentialObserver([]);
  observer.addOrigin(origin, '/nested/');
  const name = 'decomp_session_' + createHash('sha256').update(origin + '\n/nested/').digest('hex').slice(0, 16);
  const cookie = 'a'.repeat(43);
  observer.response('session', { status: 200, url: session, headers: { 'Set-Cookie': `${name}=${cookie}; HttpOnly` } }, 'POST');
  observer.finished('session', async () => ({ body: JSON.stringify({ data: { csrfToken: 'b'.repeat(43) } }) }));
  observer.headers({ Cookie: `${name}=${cookie}` }, bootstrap, 'same');
  observer.response('same', { status: 200, url: bootstrap }, 'GET');
  observer.failed('same', true);
  await observer.flush();
  observer.headers({ Cookie: `${name}=${'c'.repeat(43)}` }, bootstrap, 'different');
  observer.response('different', { status: 200, url: bootstrap }, 'GET');
  observer.failed('different', true);
  await assert.rejects(observer.flush(0), /GET \/nested\/api\/v1\/bootstrap canceled/);
});

test('a canceled newly issued cookie gets one credential read scoped to its owned exchange', async () => {
  const origin = 'http://127.0.0.1:12345';
  const url = origin + '/nested/api/v1/session';
  const name = 'decomp_session_' + createHash('sha256').update(origin + '\n/nested/').digest('hex').slice(0, 16);
  const value = 'x'.repeat(43);
  const csrf = 'y'.repeat(43);
  const recovered = [];
  const values = [];
  const observer = createCredentialObserver(values, async receipt => { recovered.push(receipt); return csrf; });
  observer.addOrigin(origin, '/nested/');
  observer.response('exchange', { status: 200, url, headers: { 'Set-Cookie': `${name}=${value}; HttpOnly` } }, 'POST');
  observer.failed('exchange', true);
  observer.failed('exchange', true);
  await observer.flush();
  assert.deepEqual(recovered, [{ name, value, url }]);
  assert.deepEqual(values, [value, csrf]);
});


test('library diagnostics never read a token crossing the former 240-character limit', () => {
  const token = 'test-session-credential-' + 'x'.repeat(40);
  const alert = { innerText: 'z'.repeat(233) + token };
  assert.ok(alert.innerText.slice(0, 240).endsWith(token.slice(0, 7)));
  const value = runInNewContext(libraryLoadDiagnosticExpression('expected library'), {
    location: { pathname: '/nested/' },
    document: { querySelector: () => alert, body: { innerText: alert.innerText } },
  });
  assert.equal(JSON.stringify(value), '{"pathname":"/nested/","alertPresent":true,"libraryVisible":false}');
});
