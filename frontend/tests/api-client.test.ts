import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import { decodeContract } from '../src/api/decode';
import type { ErrorData, RevisionFile, WorkflowStart } from '../src/api/generated';

const fixture = (name: string) => readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8');
const response = (name = 'session', status = 200, headers: Record<string, string> = {}) => new Response(fixture(name), {
  status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Request-ID': 'request_example_1', ...headers },
});
afterEach(() => { vi.useRealTimers(); });

describe('bounded v1 fetch client', () => {
  it('explicitly negotiates manifest inventory while accepting an older server input-only response', async () => {
    for (const [name, kind] of [['revision-sources', 'revisionSources'], ['revision-directory-root', 'revisionDirectory'],
      ['revision-file-root', 'revisionFile']] as const) {
      const text = fixture(`${name}-legacy`);
      const document = JSON.parse(text) as { requestId: string };
      const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(text, { headers: {
        'Content-Type': 'application/json', 'X-Request-ID': document.requestId,
      } }));
      await expect(createApiClient({ basePath: '/', fetch: fetcher }).get(kind, '/source-fixture')).resolves.toEqual(JSON.parse(text));
      expect(new Headers(fetcher.mock.calls[0]?.[1]?.headers).get('X-Decomp-Source-Inventory')).toBe('manifest');
      expect(fetcher).toHaveBeenCalledOnce(); // No negotiation retry or mutation replay.
    }
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('session'));
    await createApiClient({ basePath: '/', fetch: fetcher }).get('session', '/session');
    expect(new Headers(fetcher.mock.calls[0]?.[1]?.headers).has('X-Decomp-Source-Inventory')).toBe(false);
  });
  it('submits explicit preflight with CSRF and no fabricated resource or replay guards', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('agent-preflight-inspecting', 202,
      { 'X-Request-ID': 'request_preflight_fixture' }));
    const client = createApiClient({ basePath: '/workbench/', fetch: fetcher });
    const data = { action: 'inspect' } as const;
    const path = '/agent/preflight';
    const csrfToken = 'a'.repeat(43);
    await expect(client.post('agentPreflight', path, 'agentPreflightRequest', data)).rejects.toMatchObject({ code: 'invalid_request' });
    for (const settings of [{ csrfToken, ifMatch: '"made_up_version"' }, { csrfToken, idempotencyKey: 'invented_preflight_key' }, { csrfToken, uploadId: 'a'.repeat(32) }]) {
      await expect(client.post('agentPreflight', path, 'agentPreflightRequest', data, settings)).rejects.toMatchObject({ code: 'invalid_request' });
    }
    await expect(client.post('agentPreflight', '/session', 'agentPreflightRequest', data, { csrfToken })).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(client.post('session', path, 'agentPreflightRequest', data, { csrfToken })).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(client.put('agentPreflight', path, 'agentPreflightRequest', data,
      { csrfToken, ifMatch: '"made_up_version"', idempotencyKey: 'invented_preflight_key' })).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).not.toHaveBeenCalled();
    await expect(client.post('agentPreflight', path, 'agentPreflightRequest', data, { csrfToken })).resolves.toMatchObject({ data: { status: 'inspecting' } });
    expect(fetcher).toHaveBeenCalledOnce();
    const [url, init] = fetcher.mock.calls[0] ?? [];
    expect(url).toBe('/workbench/api/v1/agent/preflight');
    expect(init).toMatchObject({ method: 'POST', body: '{"action":"inspect"}', credentials: 'same-origin', mode: 'same-origin' });
    const headers = new Headers(init?.headers);
    expect(headers.get('X-CSRF-Token')).toBe(csrfToken);
    expect(headers.has('If-Match')).toBe(false); expect(headers.has('Idempotency-Key')).toBe(false);
  });
  it('submits a digest-bound archive verification with CSRF and a key but never a fabricated version', async () => {
    const csrf = 'c'.repeat(32); const key = 'k'.repeat(16);
    const path = `/jobs/${'a'.repeat(32)}/runs/run_1/revisions/revision_1/archive-verifications`;
    const fetcher = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(response('operation-archive-verify-failed', 202,
      { 'X-Request-ID': 'request_archive_5' })));
    const client = createApiClient({ basePath: '/nested', fetch: fetcher });
    const body = { archiveSha256: 'a'.repeat(64) };
    await expect(client.post('operation', path, 'archiveVerificationRequest', body, { csrfToken: csrf, idempotencyKey: key }))
      .resolves.toHaveProperty('kind', 'operation');
    const sent = fetcher.mock.calls[0]?.[1]; const headers = new Headers(sent?.headers);
    expect(headers.get('X-CSRF-Token')).toBe(csrf); expect(headers.get('Idempotency-Key')).toBe(key); expect(headers.has('If-Match')).toBe(false);
    expect(sent?.body).toBe(JSON.stringify(body));
    for (const settings of [{ csrfToken: csrf }, { idempotencyKey: key }, { csrfToken: csrf, idempotencyKey: key, ifMatch: '"version_1"' }]) {
      await expect(client.post('operation', path, 'archiveVerificationRequest', body, settings)).rejects.toMatchObject({ code: 'invalid_request' });
    }
    await expect(client.post('operation', `${path}/extra`, 'archiveVerificationRequest', body, { csrfToken: csrf, idempotencyKey: key }))
      .rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('does not replay an ambiguous explicit preflight POST', async () => {
    const fetcher = vi.fn<typeof fetch>().mockRejectedValue(Error('private transport diagnostic'));
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    await expect(client.post('agentPreflight', '/agent/preflight', 'agentPreflightRequest', { action: 'inspect' },
      { csrfToken: 'a'.repeat(43) })).rejects.toMatchObject({ code: 'network_error' });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('submits an agent preflight with CSRF only and refuses versioned or mismatched forms', async () => {
    const csrf = 'c'.repeat(32);
    const fetcher = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(response('agent-preflight-idle', 202, { 'X-Request-ID': 'request_preflight_idle' })));
    const client = createApiClient({ basePath: '/nested', fetch: fetcher });
    await expect(client.post('agentPreflight', '/agent/preflight', 'agentPreflightRequest', { action: 'inspect' }, { csrfToken: csrf }))
      .resolves.toHaveProperty('kind', 'agentPreflight');
    const sent = fetcher.mock.calls[0]?.[1]; const headers = new Headers(sent?.headers);
    expect(sent?.method).toBe('POST'); expect(headers.get('X-CSRF-Token')).toBe(csrf);
    expect(headers.has('If-Match')).toBe(false); expect(headers.has('Idempotency-Key')).toBe(false);
    expect(fetcher.mock.calls[0]?.[0]).toContain('/nested/api/v1/agent/preflight');
    const refused = [
      client.post('agentPreflight', '/agent/preflight', 'agentPreflightRequest', { action: 'inspect' }),
      client.post('agentPreflight', '/agent/preflight', 'agentPreflightRequest', { action: 'inspect' }, { csrfToken: csrf, ifMatch: '"version_1"' }),
      client.post('agentPreflight', '/agent/preflight', 'agentPreflightRequest', { action: 'inspect' }, { csrfToken: csrf, idempotencyKey: 'k'.repeat(16) }),
      client.post('agentPreflight', '/jobs/example/runs', 'agentPreflightRequest', { action: 'inspect' }, { csrfToken: csrf }),
      client.post('run', '/agent/preflight', 'workflowCancelRequest', { action: 'cancel' }, { csrfToken: csrf, ifMatch: '"version_1"', idempotencyKey: 'k'.repeat(16) }),
    ];
    for (const attempt of refused) await expect(attempt).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('pins an explicit source digest HEAD to metadata before accepting its commitment headers', async () => {
    const metadata = (JSON.parse(fixture('revision-file-root')) as { data: RevisionFile }).data;
    metadata.binding.jobId = 'a'.repeat(32);
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 200, headers: {
      'Content-Type': 'application/octet-stream', 'Content-Length': metadata.item.sizeBytes!, 'X-Content-Type-Options': 'nosniff',
      'X-Request-ID': 'request_source_head_1', 'X-Decomp-Content-Verification': 'committed-digest',
      'X-Decomp-File-ID': metadata.item.fileId, 'X-Decomp-Source-SHA256': metadata.sourceSha256,
      'X-Decomp-Metadata-Version': metadata.metadataVersion, 'X-Decomp-Content-SHA256': metadata.item.sha256,
    } }));
    const result = await createApiClient({ basePath: '/nested', fetch: fetcher }).checkSourceFileDigest(metadata);
    expect(result.basis).toBe('committed-digest'); expect(fetcher).toHaveBeenCalledOnce();
    expect(fetcher.mock.calls[0]?.[0]).toContain(`/content?metadataVersion=${metadata.metadataVersion}`);
    expect(fetcher.mock.calls[0]?.[1]).toMatchObject({ method: 'HEAD', cache: 'no-store', credentials: 'same-origin' });
  });
  it('accepts the empty HEAD stream real browsers expose and refuses any delivered HEAD byte', async () => {
    const metadata = (JSON.parse(fixture('revision-file-root')) as { data: RevisionFile }).data;
    metadata.binding.jobId = 'a'.repeat(32);
    const size = metadata.item.sizeBytes;
    if (size === null) throw new Error('The source HEAD fixture must declare a file size');
    const headers = {
      'Content-Type': 'application/octet-stream', 'Content-Length': size, 'X-Content-Type-Options': 'nosniff',
      'X-Request-ID': 'request_source_head_2', 'X-Decomp-Content-Verification': 'committed-digest',
      'X-Decomp-File-ID': metadata.item.fileId, 'X-Decomp-Source-SHA256': metadata.sourceSha256,
      'X-Decomp-Metadata-Version': metadata.metadataVersion, 'X-Decomp-Content-SHA256': metadata.item.sha256,
    };
    // Chrome 149 returns a non-null, immediately closed body for HEAD (observed in the packaged workflow journey).
    const empty = () => new Response(new ReadableStream({ start(controller) { controller.close(); } }), { status: 200, headers });
    const result = await createApiClient({ basePath: '/nested', fetch: vi.fn<typeof fetch>().mockResolvedValue(empty()) }).checkSourceFileDigest(metadata);
    expect(result).toMatchObject({ basis: 'committed-digest', requestId: 'request_source_head_2', sha256: metadata.item.sha256 });
    const delivered = new Response(new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array([1])); controller.close(); } }), { status: 200, headers });
    await expect(createApiClient({ basePath: '/nested', fetch: vi.fn<typeof fetch>().mockResolvedValue(delivered) }).checkSourceFileDigest(metadata))
      .rejects.toMatchObject({ code: 'unexpected_response' });
  });
  it('uses a deployment prefix, negotiated JSON and correlated response identity', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response());
    const result = await createApiClient({ basePath: '/workbench/', fetch: fetcher }).get('session', '/session');
    expect(result.requestId).toBe('request_example_1');
    expect(fetcher).toHaveBeenCalledTimes(1);
    const [url, settings] = fetcher.mock.calls[0] ?? [];
    expect(url).toBe('/workbench/api/v1/session');
    expect(settings).toMatchObject({ method: 'GET', credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store' });
    expect(new Headers(settings?.headers).get('Accept')).toBe('application/json');
  });
  it('sends guarded typed pin PUT exactly once and validates its response', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('progress-pin', 200, { 'X-Request-ID': 'request_pin_fixture' }));
    const client = createApiClient({ basePath: '/workbench/', fetch: fetcher });
    const path = '/jobs/job_fixture/runs/run_fixture/progress-pin';
    await expect(client.put('progressPin', path, 'progressPinRequest', { pinned: true })).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).not.toHaveBeenCalled();
    const settings = { csrfToken: 'a'.repeat(43), idempotencyKey: 'pin_intent_example_1', ifMatch: '"version_before"' };
    const result = await client.put('progressPin', path, 'progressPinRequest', { pinned: true }, settings);
    expect(result.data.pinned).toBe(true);
    expect(fetcher).toHaveBeenCalledOnce();
    const [url, init] = fetcher.mock.calls[0] ?? [];
    expect(url).toBe('/workbench/api/v1' + path);
    expect(init?.method).toBe('PUT'); expect(init?.body).toBe('{"pinned":true}');
    const headers = new Headers(init?.headers);
    expect(headers.get('If-Match')).toBe(settings.ifMatch);
    expect(headers.get('Idempotency-Key')).toBe(settings.idempotencyKey);
    expect(headers.get('X-CSRF-Token')).toBe(settings.csrfToken);
    fetcher.mockRejectedValueOnce(Error('private transport detail'));
    await expect(client.put('progressPin', path, 'progressPinRequest', { pinned: false }, settings)).rejects.toMatchObject({ code: 'network_error' });
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('sends guarded cancellation intent once without retrying an ambiguous response', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(response('run-completed-unaccepted', 200))
      .mockRejectedValueOnce(Error('private cancellation diagnostic'));
    const client = createApiClient({ basePath: '/workbench/', fetch: fetcher });
    const path = '/jobs/1234567890abcdef1234567890abcdef/runs/run_example_1/cancel';
    const intent = { action: 'cancel' } as const;
    await expect(client.post('run', path, 'workflowCancelRequest', intent)).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).not.toHaveBeenCalled();
    const settings = { csrfToken: 'a'.repeat(43), idempotencyKey: 'cancel_intent_example_1', ifMatch: '"version_before"' };
    await expect(client.post('run', path, 'workflowCancelRequest', intent, settings)).resolves.toHaveProperty('kind', 'run');
    const [url, init] = fetcher.mock.calls[0] ?? [];
    expect(url).toBe('/workbench/api/v1' + path);
    expect(init?.method).toBe('POST'); expect(init?.body).toBe('{"action":"cancel"}');
    const headers = new Headers(init?.headers);
    expect(headers.get('If-Match')).toBe(settings.ifMatch);
    expect(headers.get('Idempotency-Key')).toBe(settings.idempotencyKey);
    expect(headers.get('X-CSRF-Token')).toBe(settings.csrfToken);
    expect(fetcher).toHaveBeenCalledOnce();
    await expect(client.post('run', path, 'workflowCancelRequest', intent, settings)).rejects.toMatchObject({ code: 'network_error' });
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('retains encoded queries through the shared API path helper', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('jobs-page'));
    const client = createApiClient({ basePath: '/tools/decomp/', fetch: fetcher });
    const route = '/jobs?q=two%20words%2B%252F&cursor=Cursor_9007199254740993';
    await client.get('jobs', route);
    expect(fetcher.mock.calls[0]?.[0]).toBe(`/tools/decomp/api/v1${route}`);
    await expect(client.get('jobs', '/jobs?cursor=one&cursor=two')).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('passes its deployment authority into response-link decoding', async () => {
    const decoded = decodeContract(fixture('artifact'));
    if (decoded.kind !== 'artifact') throw Error('Expected artifact fixture');
    const local = { ...decoded, data: { ...decoded.data, contentHref: `/nested${decoded.data.contentHref}` } };
    const headers = { 'Content-Type': 'application/json', 'X-Request-ID': local.requestId };
    const fetcher = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(JSON.stringify(local), { headers }))
      .mockResolvedValueOnce(response('artifact'));
    const client = createApiClient({ basePath: '/nested/', fetch: fetcher });
    const route = `/jobs/${local.data.binding.jobId}/artifacts/${local.data.artifactId}`;
    expect(await client.get('artifact', route)).toEqual(local);
    await expect(client.get('artifact', route)).rejects.toMatchObject({ code: 'invalid_response', requestId: local.requestId, status: 200 });
  });
  it('sends session data without fixture wrappers and logs out with in-memory CSRF', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(response()).mockResolvedValueOnce(new Response(null, { status: 204, headers: { 'X-Request-ID': 'logout_request' } }));
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    const document = decodeContract(fixture('request-session'));
    if (document.kind !== 'sessionStartRequest') throw Error('Unexpected fixture');
    const session = await client.post('session', '/session', document.kind, document.data);
    expect(fetcher.mock.calls[0]?.[1]?.body).toBe(JSON.stringify(document.data));
    await client.deleteSession({ csrfToken: session.data.csrfToken });
    expect(new Headers(fetcher.mock.calls[1]?.[1]?.headers).get('X-CSRF-Token')).toBe(session.data.csrfToken);
    expect(new Headers(fetcher.mock.calls[1]?.[1]?.headers).get('Content-Type')).toBe('application/json');
  });
  it('requires mutation guards and performs no automatic retries on ambiguous failure', async () => {
    const fetcher = vi.fn<typeof fetch>().mockRejectedValue(Error('private diagnostic'));
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    const document = decodeContract(fixture('request-workflow-start'));
    if (document.kind !== 'workflowStartRequest') throw Error('Unexpected fixture');
    await expect(client.post('run', '/jobs/example/runs', document.kind, document.data)).rejects.toMatchObject({ code: 'invalid_request' });
    expect(fetcher).not.toHaveBeenCalled();
    await expect(client.post('run', '/jobs/example/runs', document.kind, document.data, { csrfToken: 'a'.repeat(32), idempotencyKey: 'intent_example_123', ifMatch: '"version_1"' })).rejects.toMatchObject({ code: 'network_error', message: 'Web API request failed (network_error).' });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('replays an ambiguous mutation only when its caller supplies the retained key', async () => {
    const fetcher = vi.fn<typeof fetch>()
      .mockRejectedValueOnce(Error('private transport detail'))
      .mockResolvedValueOnce(response('progress-pin', 200, { 'X-Request-ID': 'request_pin_fixture' }))
      .mockImplementationOnce(() => new Promise(() => undefined));
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    const path = '/jobs/job_fixture/runs/run_fixture/progress-pin';
    const settings = {
      csrfToken: 'a'.repeat(43), idempotencyKey: 'retained_pin_intent_1', ifMatch: '"version_before"',
    };
    const mutate = (signal?: AbortSignal) => client.put('progressPin', path, 'progressPinRequest',
      { pinned: true }, { ...settings, ...(signal ? { signal } : {}) });
    await expect(mutate()).rejects.toMatchObject({ code: 'network_error' });
    expect(fetcher).toHaveBeenCalledOnce();
    await expect(mutate()).resolves.toMatchObject({ kind: 'progressPin' });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(new Headers(fetcher.mock.calls[0]?.[1]?.headers).get('Idempotency-Key')).toBe(settings.idempotencyKey);
    expect(new Headers(fetcher.mock.calls[1]?.[1]?.headers).get('Idempotency-Key')).toBe(settings.idempotencyKey);
    expect(fetcher.mock.calls[1]?.[1]?.body).toBe(fetcher.mock.calls[0]?.[1]?.body);
    const obsolete = new AbortController();
    const pending = mutate(obsolete.signal);
    obsolete.abort();
    await expect(pending).rejects.toMatchObject({ code: 'aborted' });
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(fetcher.mock.calls[2]?.[1]?.signal?.aborted).toBe(true);
  });
  it('returns safe HTTP error code/status/request ID without server body diagnostics', async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('error-validation', 422));
    await expect(createApiClient({ basePath: '/', fetch: fetcher }).get('job', '/jobs/example')).rejects.toMatchObject({ code: 'http_error', status: 422, requestId: 'request_example_1', serverCode: 'VALIDATION_FAILED', message: 'Web API request failed (http_error).' });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it.each([
    ['POST', 503, '/workflow', 'SANDBOX_HELPER_MISSING', 'SANDBOX_HELPER_MISSING'],
    ['POST', 503, '/workflow', 'FUTURE_PREREQUISITE', undefined],
    ['POST', 503, '/inputRevisionId', 'SANDBOX_HELPER_MISSING', undefined],
    ['POST', 422, '/workflow', 'SANDBOX_HELPER_MISSING', undefined],
    ['GET', 503, '/workflow', 'SANDBOX_HELPER_MISSING', undefined],
  ] as const)('preserves bounded details from a matching start refusal only (%s %s %s %s)', async (method, status, pointer, code, expected) => {
    const document = JSON.parse(fixture('error-validation')) as { requestId: string; error: ErrorData };
    document.error.code = 'CAPABILITY_UNAVAILABLE';
    document.error.details = [{ pointer, code, message: 'Private diagnostic canary.' }];
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify(document), {
      status, headers: { 'Content-Type': 'application/json', 'X-Request-ID': document.requestId },
    }));
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    const path = `/jobs/${'1'.repeat(32)}/runs`;
    const body: WorkflowStart = { workflow: 'explore', inputRevisionId: null, harnessCapabilityId: null,
      limits: { wallClockMs: '10', idleMs: '10', maxOutputBytes: '10', maxToolCalls: '0' } };
    const call = method === 'POST' ? client.post('run', path, 'workflowStartRequest', body, {
      ifMatch: '"version_1"', csrfToken: 'a'.repeat(43), idempotencyKey: 'b'.repeat(32),
    }) : client.get('runs', path);
    await expect(call).rejects.toMatchObject({ code: 'http_error', status, serverCode: 'CAPABILITY_UNAVAILABLE',
      startPrerequisite: expected, message: 'Web API request failed (http_error).' });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('rejects HTML, missing or conflicting request IDs and wrong success kinds', async () => {
    const cases = [
      new Response('<html/>', { headers: { 'Content-Type': 'text/html', 'X-Request-ID': 'valid_id' } }),
      new Response(fixture('session'), { headers: { 'Content-Type': 'application/json' } }),
      response('session', 200, { 'X-Request-ID': 'different_id' }),
      response('bootstrap'),
    ];
    for (const value of cases) {
      await expect(createApiClient({ basePath: '/', fetch: vi.fn<typeof fetch>().mockResolvedValue(value) }).get('session', '/session')).rejects.toHaveProperty('code');
    }
  });
  it('bounds declared and streamed body bytes and rejects malformed UTF-8', async () => {
    for (const value of [response('session', 200, { 'Content-Length': '100' }), new Response('x'.repeat(100), { headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'valid_id' } })]) {
      await expect(createApiClient({ basePath: '/', maxResponseBytes: 20, fetch: vi.fn<typeof fetch>().mockResolvedValue(value) }).get('session', '/session')).rejects.toMatchObject({ code: 'response_too_large' });
    }
    const invalid = new Response(new Uint8Array([0xc3, 0x28]), { headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'valid_id' } });
    await expect(createApiClient({ basePath: '/', fetch: vi.fn<typeof fetch>().mockResolvedValue(invalid) }).get('session', '/session')).rejects.toMatchObject({ code: 'invalid_json' });
  });
  it('applies the deadline to a pending fetch even when the transport ignores abort', async () => {
    vi.useFakeTimers();
    const fetcher = vi.fn<typeof fetch>().mockImplementation(() => new Promise(() => undefined));
    const pending = createApiClient({ basePath: '/', timeoutMs: 20, fetch: fetcher }).get('session', '/session');
    const assertion = expect(pending).rejects.toMatchObject({ code: 'timeout' });
    await vi.advanceTimersByTimeAsync(20);
    await assertion;
    expect(fetcher.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
  });
  it('applies the deadline to stalled body reads and releases the reader', async () => {
    vi.useFakeTimers();
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({ cancel });
    const value = new Response(body, { headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'valid_id' } });
    const pending = createApiClient({ basePath: '/', timeoutMs: 20, fetch: vi.fn<typeof fetch>().mockResolvedValue(value) }).get('session', '/session');
    const assertion = expect(pending).rejects.toMatchObject({ code: 'timeout', requestId: 'valid_id' });
    await vi.advanceTimersByTimeAsync(20);
    await assertion;
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(body.locked).toBe(false);
  });
  it('aborts obsolete navigation without a workflow cancellation request', async () => {
    const controller = new AbortController();
    const fetcher = vi.fn<typeof fetch>().mockImplementation(() => new Promise(() => undefined));
    const pending = createApiClient({ basePath: '/', fetch: fetcher }).get('session', '/session', { signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 'aborted' });
    expect(fetcher).toHaveBeenCalledTimes(1);
    await expect(createApiClient({ basePath: '/', fetch: fetcher }).get('session', '/session', { signal: controller.signal })).rejects.toMatchObject({ code: 'aborted' });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('rejects external URLs and unbounded configuration before fetching', async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = createApiClient({ basePath: '/', fetch: fetcher });
    for (const path of ['https://example.com/', '//example.com/', '/jobs/../session', '/jobs/%2e%2e/session', '/jobs#token']) {
      await expect(client.get('job', path)).rejects.toMatchObject({ code: 'invalid_request' });
    }
    expect(() => createApiClient({ basePath: '/', timeoutMs: Infinity, fetch: fetcher })).toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });
});

it('uploads browser multipart once with CSRF and retained intent but no resource precondition', async () => {
  const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response('job-lossless', 201));
  const client = createApiClient({ basePath: '/nested', fetch: fetcher, timeoutMs: 120_000 });
  const file = new File(['synthetic'], 'sample.elf');
  const settings = { csrfToken: 'c'.repeat(32), idempotencyKey: 'k'.repeat(32) };
  await client.upload(file, settings);
  const [url, init] = fetcher.mock.calls[0]!;
  expect(url).toBe('/nested/api/v1/jobs');
  expect(init).toMatchObject({ method: 'POST', redirect: 'error', mode: 'same-origin', credentials: 'same-origin' });
  const headers = new Headers(init?.headers);
  expect(headers.get('Content-Type')).toBeNull();
  expect(headers.get('If-Match')).toBeNull();
  expect(headers.get('X-CSRF-Token')).toBe(settings.csrfToken);
  expect(headers.get('Idempotency-Key')).toBe(settings.idempotencyKey);
  expect([...(init?.body as FormData).keys()]).toEqual(['binary']);
  expect(((init?.body as FormData).get('binary') as File).name).toBe(file.name);
  await expect(client.upload(file, { ...settings, ifMatch: '"old"' })).rejects.toMatchObject({ code: 'invalid_request' });
  await expect(client.upload(file, {})).rejects.toMatchObject({ code: 'invalid_request' });
  expect(fetcher).toHaveBeenCalledOnce();
});
