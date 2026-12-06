// Test-only loopback TLS edge. Runtime credentials live in the owned private work directory.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { mkdir, readFile, readlink, writeFile } from 'node:fs/promises';
import { get } from 'node:https';
import { join } from 'node:path';

export async function prepareTrustedProxy({ binary, work, repo, edgePort, python }) {
  const version = spawnSync(binary, ['-v'], { encoding: 'utf8' });
  assert.equal(version.status, 0, 'nginx -v failed');
  assert.equal(version.stderr.trim(), 'nginx version: nginx/1.30.8');
  const dir = join(work, 'nginx');
  await mkdir(dir, { mode: 0o700 });
  const secret = randomBytes(32).toString('hex');
  const password = randomBytes(24).toString('hex');
  const hashed = execFileSync('openssl', ['passwd', '-6', '-stdin'], { input: password + '\n', encoding: 'utf8' }).trim();
  const writePrivate = (name, value) => writeFile(join(dir, name), value, { mode: 0o600, flag: 'wx' });
  await writePrivate('operator.htpasswd', `operator:${hashed}\n`);
  await writePrivate('upstream-secret.conf', `proxy_set_header X-Decomp-Proxy-Secret "${secret}";\n`);
  await writePrivate('jvm.secret', secret);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', 'key.pem', '-out', 'cert.pem'], { cwd: dir, stdio: 'ignore' });
  const ca = await readFile(join(dir, 'cert.pem'));
  const spki = new X509Certificate(ca).publicKey.export({ type: 'spki', format: 'der' });
  const origin = `https://127.0.0.1:${edgePort}`;
  const authorization = 'Basic ' + Buffer.from('operator:' + password).toString('base64');
  return {
    upstreamPort: '8000', origin, password, secrets: [secret, password, authorization], ca, authorization,
    chromePin: '--ignore-certificate-errors-spki-list=' + createHash('sha256').update(spki).digest('base64'),
    jvmArgs: ['--public-origin', origin, '--trusted-proxy', '127.0.0.1', '--proxy-secret-file', join(dir, 'jvm.secret')],
    async launch(startOwned) {
      const template = await readFile(join(repo, 'scripts/fixtures/nginx-single-operator.conf.in'), 'utf8');
      await writePrivate('nginx.conf', template.replace('@EDGE_PORT@', String(edgePort)).replace('@JVM_PORT@', this.upstreamPort));
      return startOwned(python, ['-B', join(repo, 'scripts/fixtures/nginx-private-network.py'), String(edgePort), binary, dir],
        { cwd: dir, stdio: ['ignore', 'ignore', 'pipe'] });
    },
  };
}

function probeEdge(edge, headers) {
  return new Promise((resolve, reject) => {
    const request = get(edge.origin + '/nested/api/v1/bootstrap', { ca: edge.ca, headers, agent: false }, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', chunk => {
        body += chunk;
        if (body.length > 8192) response.destroy(new Error('nginx probe response exceeds its bound'));
      });
      response.on('error', reject);
      response.on('end', () => {
        try {
          const json = response.headers['content-type']?.startsWith('application/json');
          resolve({ status: response.statusCode, code: json ? JSON.parse(body).error.code : null,
            challenge: response.headers['www-authenticate'] ?? null });
        } catch (error) { reject(error); }
      });
    });
    request.setTimeout(5000, () => request.destroy(new Error('nginx TLS response deadline')));
    request.on('error', reject);
  });
}

export async function waitForPrivateEdge(edge, child, waitFor) {
  let startup = '';
  const collect = chunk => { startup = (startup + chunk).slice(-4096); };
  child.stderr.on('data', collect);
  try {
    await waitFor(async () => {
      if (child.exitCode !== null || child.signalCode !== null) throw new Error('nginx exited before TLS readiness');
      try {
        const response = await probeEdge(edge, {});
        assert.deepEqual(response, { status: 401, code: null, challenge: 'Basic realm="workbench"' });
        return true;
      }
      catch (error) { if (error.code !== 'ECONNREFUSED') throw error; return false; }
    }, 'nginx Basic authentication challenge');
  } catch (error) {
    // Only fixed labels can reach CI. nginx stderr can contain configuration or request data.
    const stage = ['starting nginx', 'bringing up loopback', 'creating namespaces']
      .find(label => startup.includes('fixture: ' + label)) ?? 'opening host socket';
    const reason = ['Operation not permitted', 'Permission denied', 'Address already in use',
      'No such file or directory', 'not found', 'cannot load certificate', 'unknown directive']
      .find(label => startup.includes(label)) ?? 'unclassified';
    throw new Error(`${error.message} (stage: ${stage}, reason: ${reason}, exit: ${child.exitCode}, signal: ${child.signalCode})`, { cause: error });
  } finally {
    child.stderr.off('data', collect);
    child.stderr.resume();
  }
  const privateNetwork = await readlink(`/proc/${child.pid}/ns/net`);
  assert.notEqual(privateNetwork, await readlink('/proc/self/ns/net'), 'nginx requires a dedicated network namespace');
  const devices = await readFile(`/proc/${child.pid}/net/dev`, 'utf8');
  assert.deepEqual(devices.trim().split('\n').slice(2).map(line => line.split(':')[0].trim()), ['lo']);
  return privateNetwork;
}

export async function checkUpstream(edge, status) {
  const response = await probeEdge(edge, { Authorization: edge.authorization, Accept: 'application/json' });
  assert.deepEqual(response, { status, code: status === 401 ? 'SESSION_REQUIRED' : null, challenge: null });
  return response.status;
}

export async function qualifyTrustedProxy({ edge, bootstrapUrl, cdp, tab, ready, evaluate }) {
  const auth = { Authorization: edge.authorization, Accept: 'application/json' };
  for (const [headers, status, code] of [
    [{ 'X-Forwarded-User': 'fixture' }, 403, 'FORWARDED_HEADERS_DENIED'],
    [{ Origin: 'https://other.invalid' }, 403, 'ORIGIN_DENIED'],
    [{ 'X-Decomp-Proxy-Secret': 'discard-at-edge' }, 401, 'SESSION_REQUIRED'],
  ]) {
    assert.deepEqual(await probeEdge(edge, { ...auth, ...headers }), { status, code, challenge: null });
  }
  const { sessionId } = tab;
  cdp.on('Fetch.requestPaused', event => {
    void cdp.call('Fetch.continueRequest', { requestId: event.requestId }, sessionId).catch(() => {});
  }, sessionId);
  cdp.on('Fetch.authRequired', event => {
    const allowed = event.authChallenge.origin === edge.origin && event.authChallenge.source === 'Server' &&
      event.authChallenge.scheme === 'basic' && event.authChallenge.realm === 'workbench';
    void cdp.call('Fetch.continueWithAuth', { requestId: event.requestId, authChallengeResponse: allowed
      ? { response: 'ProvideCredentials', username: 'operator', password: edge.password }
      : { response: 'CancelAuth' } }, sessionId).catch(() => {});
  }, sessionId);
  await cdp.call('Fetch.enable', { handleAuthRequests: true }, sessionId);
  await cdp.call('Page.navigate', { url: bootstrapUrl }, sessionId);
  await ready(tab, "document.body.innerText.includes('Local session connected.') && location.hash === ''", 'TLS session exchange');
  const { cookies } = await cdp.call('Network.getCookies', { urls: [edge.origin + '/nested/'] }, sessionId);
  const session = cookies.filter(cookie => cookie.name.startsWith('__Secure-decomp_session_'));
  assert.equal(session.length, 1);
  const { secure, httpOnly, sameSite, path, domain } = session[0];
  assert.deepEqual({ secure, httpOnly, sameSite, path, domain }, { secure: true, httpOnly: true, sameSite: 'Strict', path: '/nested/', domain: '127.0.0.1' });
  const statuses = await evaluate(tab, `(async () => {
    const read = () => fetch('/nested/api/v1/bootstrap', { headers: { Accept: 'application/json' } });
    const first = await read();
    const csrf = (await first.json()).data.csrfToken;
    const logout = headers => fetch('/nested/api/v1/session', { method: 'DELETE',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...headers } });
    return [first.status, (await logout({})).status, (await logout({ 'X-CSRF-Token': csrf })).status, (await read()).status];
  })()`);
  assert.deepEqual(statuses, [200, 403, 204, 401]);
  return { adapter: 'nginx/1.30.8 auth_basic', singleOperator: true, certificateTrust: 'fixture SPKI pin in Chromium, fixture CA in Node',
    secure, httpOnly, sameSite, path, domain, readMissingCsrfLogoutRevoked: statuses };
}
