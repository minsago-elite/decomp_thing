import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import { ApiClientError } from '../src/api/errors';
import type * as ClientModule from '../src/api/client';
import type { Artifact } from '../src/api/generated';
import { ExplorationCases } from '../src/jobs/ExplorationCases';
import { bytePreview, MAX_RETAINED_CASES, MAX_RETAINED_CORPUS, parseRetainedCases, textPreview } from '../src/jobs/explorationCases';

const transport = vi.hoisted(() => ({ readArtifactText: vi.fn<(artifact: Artifact, expected: { jobId: string; runId: string }, options: { signal: AbortSignal }) => Promise<string>>() }));
vi.mock('../src/api/client', () => ({ createApiClient: () => transport }));
const artifact: Artifact = { artifactId: 'artifact_case', binding: { jobId: 'job_example', runId: 'run_example', revisionId: null },
  displayName: 'exploration.json', mediaType: 'application/json', sizeBytes: '2', sha256: 'a'.repeat(64),
  contentHref: '/nested/api/v1/jobs/job_example/artifacts/artifact_case/content', role: 'raw-evidence', derivedFromArtifactId: null };
function report(count = 1) {
  const candidates = Array.from({ length: count }, (_, index) => ({ id: `case_${index}`, source: index < 3 ? 'SEED' : 'MUTATION', args: ['<img src=x>', '\u001b[31m\u202e', 'a'.repeat(170)], stdinHex: '0041ff' }));
  const observations = candidates.map(value => ({ candidateId: value.id, signature: '124:68690a:1b', exitCode: 124,
    stdoutHex: '68690a', stderrHex: '1b', networkIsolated: false }));
  return { candidateCount: count, candidates, observations };
}
beforeEach(() => { transport.readArtifactText.mockReset(); });
const view = (value = artifact, basePath = '/nested') => <ExplorationCases artifact={value} jobId={value.binding.jobId} runId={value.binding.runId!} basePath={basePath} />;

it('joins the exact retained identities and leaves missing observations explicitly absent', () => {
  const value = report(2); value.observations.pop();
  const parsed = parseRetainedCases(JSON.stringify(value));
  expect(parsed.cases.map(value => value.id)).toEqual(['case_0', 'case_1']);
  expect(parsed.cases[0]?.observation?.exitCode).toBe(124);
  expect(parsed.cases[1]?.observation).toBeNull(); expect(parsed.observationCount).toBe(1);
  expect(parsed.sources).toEqual(['SEED']);
});

interface AgreementPatch { readonly path: readonly (string | number)[]; readonly value?: unknown; readonly delete?: boolean }
interface AgreementCase { readonly name: string; readonly patches: readonly AgreementPatch[]; readonly complete: string }
it('accepts exactly the version-two reports the server classifies as available', () => {
  // The corpus also drives WebExplorationReportTest, so the server and the SPA agree on every row type.
  const corpus = JSON.parse(readFileSync(resolve(process.cwd(), '../src/test/resources/web/exploration-v2-agreement.json'), 'utf8')) as
    { base: Record<string, unknown>; cases: AgreementCase[] };
  expect(corpus.cases.length).toBeGreaterThanOrEqual(30);
  for (const item of corpus.cases) {
    const root = structuredClone(corpus.base);
    for (const patch of item.patches) {
      let target = root as Record<string | number, unknown>;
      for (const key of patch.path.slice(0, -1)) target = target[key] as Record<string | number, unknown>;
      const last = patch.path[patch.path.length - 1]!;
      if (patch.delete) Reflect.deleteProperty(target, last); else target[last] = structuredClone(patch.value);
    }
    const read = () => parseRetainedCases(JSON.stringify(root), 2);
    if (item.complete === 'available') expect(read, item.name).not.toThrow();
    else expect(read, item.name).toThrow(ApiClientError);
  }
});

it('lists versioned retained regression inputs as display-only cases without observations', async () => {
  const value = { ...report(1), schema: 'decomp-exploration', schemaVersion: 2, state: 'complete',
    retainedInputs: [{ id: 'regression_a', args: ['known'], stdinHex: '00ff' }], retainedInputsOmitted: 2 };
  const parsed = parseRetainedCases(JSON.stringify(value), 2);
  expect(parsed.cases.map(item => [item.id, item.source, item.observation])).toEqual([
    ['case_0', 'SEED', expect.objectContaining({ exitCode: 124 })],
    ['retained:regression_a', 'RETAINED_REGRESSION', null],
  ]);
  expect(parsed.retainedInputsOmitted).toBe(2);
  transport.readArtifactText.mockResolvedValue(JSON.stringify(value));
  render(<ExplorationCases artifact={artifact} jobId="job_example" runId="run_example" basePath="/nested" producerSchemaVersion={2} />);
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  expect(await screen.findByText('1 retained regression input(s) are shown for inspection only; they were not run by this exploration.')).toBeTruthy();
  expect(screen.getByText('2 retained regression input(s) were omitted by the display budget. Download the report artifact for its bounded record.')).toBeTruthy();
  const retained = screen.getByRole<HTMLOptionElement>('option', { name: '"RETAINED_REGRESSION"' });
  fireEvent.change(screen.getByRole('combobox', { name: 'Filter reported source' }), { target: { value: retained.value } });
  expect(screen.getByText('Showing 1 of 1 matching retained cases, page 1. Filters cover this artifact only.')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Inspect case "retained:regression_a"' }));
  expect(screen.getByText(/No observation record is retained/)).toBeTruthy();
});

it('rejects observations that try to join a retained input identity', () => {
  const value = { ...report(1), schema: 'decomp-exploration', schemaVersion: 2, state: 'complete',
    retainedInputs: [{ id: 'regression_a', args: ['known'], stdinHex: '00ff' }], retainedInputsOmitted: 0,
    observations: [...report(1).observations, { candidateId: 'retained:regression_a', signature: '0::', exitCode: 0,
      stdoutHex: '', stderrHex: '', networkIsolated: true }] };
  expect(() => parseRetainedCases(JSON.stringify(value), 2)).toThrow();
});

it('accepts bounded display rows with the producer maximum retained corpus omission count', () => {
  const retainedInputs = Array.from({ length: MAX_RETAINED_CASES - 1 }, (_, index) => ({
    id: `regression_${index}`, args: [], stdinHex: '',
  }));
  const omitted = MAX_RETAINED_CORPUS - retainedInputs.length;
  const value = { ...report(1), schema: 'decomp-exploration', schemaVersion: 2, state: 'complete',
    retainedInputs, retainedInputsOmitted: omitted };
  const parsed = parseRetainedCases(JSON.stringify(value), 2);
  expect(parsed.cases).toHaveLength(MAX_RETAINED_CASES);
  expect(parsed.retainedInputsOmitted).toBe(omitted);
  expect(() => parseRetainedCases(JSON.stringify({ ...value, retainedInputsOmitted: omitted + 1 }), 2)).toThrow();
});

it('refuses duplicate, orphan, cross-paired and unsupported observation records', () => {
  const changes: Array<(value: ReturnType<typeof report>) => void> = [
    value => { value.candidates.push({ ...value.candidates[0]! }); value.candidateCount++; },
    value => { value.observations.push({ ...value.observations[0]! }); },
    value => { value.observations[0]!.candidateId = 'unrelated_case'; },
    value => { value.observations[0]!.signature = '0:substituted:'; },
    value => { value.observations[0]!.stdoutHex = 'ABC'; },
    value => { value.observations[0]!.exitCode = 0.5; },
    value => { value.candidates[0]!.stdinHex = '0'; },
    value => { value.candidates[0]!.stdinHex = '00\n'; },
    value => { value.candidateCount++; },
  ];
  for (const change of changes) { const value = report(); change(value); expect(() => parseRetainedCases(JSON.stringify(value))).toThrow(); }
  expect(() => parseRetainedCases(JSON.stringify({ ...report(), schemaVersion: 2 }))).toThrow();
  expect(() => parseRetainedCases(JSON.stringify({ ...report(), candidates: [{ ...report().candidates[0], unexpected: true }] }))).toThrow();
});

it('enforces complete-input byte, duplicate-key, argument and case limits before rendering', () => {
  expect(() => parseRetainedCases(JSON.stringify(report(MAX_RETAINED_CASES + 1)))).toThrow();
  expect(() => parseRetainedCases('{"candidateCount":0,"candidateCount":0,"candidates":[],"observations":[]}')).toThrow();
  expect(() => parseRetainedCases(' '.repeat(1048577))).toThrow();
  const value = report(); value.candidates[0]!.args = Array.from({ length: 257 }, () => 'x');
  expect(() => parseRetainedCases(JSON.stringify(value))).toThrow();
});

it('distinguishes retained-artifact read failures with sanitized request correlation', async () => {
  const requestId = '123e4567-e89b-42d3-a456-426614174000';
  const failures: [ApiClientError, string, boolean][] = [
    [new ApiClientError('http_error', { status: 401, requestId, serverCode: 'SESSION_EXPIRED' }), 'Reconnect the local session', true],
    [new ApiClientError('http_error', { status: 403, requestId, serverCode: 'ACCESS_DENIED' }), 'This session cannot read the retained case artifact', true],
    [new ApiClientError('http_error', { status: 404, requestId, serverCode: 'NOT_FOUND' }), 'unavailable for this job and attempt', true],
    [new ApiClientError('unsupported_contract', { serverCode: 'PRIVATE_DIAGNOSTIC' }), 'cannot read the retained case artifact format', false],
    [new ApiClientError('invalid_response', { serverCode: 'CORRUPT_WORKFLOW_STATE' }), 'could not be verified', false],
    [new ApiClientError('http_error', { status: 503, requestId, serverCode: 'INTERNAL_ERROR' }), 'Case details could not be read', true],
  ];
  const messages = new Set<string>();
  for (const [failure, expected, hasReference] of failures) {
    transport.readArtifactText.mockRejectedValueOnce(failure);
    const mounted = render(view());
    fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
    const alert = await screen.findByRole('alert');
    const text = alert.textContent ?? '';
    expect(text).toContain(expected);
    expect(text.includes(`Reference ID: ${requestId}.`)).toBe(hasReference);
    for (const leaked of ['SESSION_EXPIRED', 'ACCESS_DENIED', 'CORRUPT_WORKFLOW_STATE', 'INTERNAL_ERROR', 'PRIVATE_DIAGNOSTIC', 'ApiClientError', 'Web API request failed'])
      expect(text).not.toContain(leaked);
    messages.add(text.replace(` Reference ID: ${requestId}.`, ''));
    mounted.unmount();
  }
  expect(messages.size).toBe(failures.length);
  expect(transport.readArtifactText).toHaveBeenCalledTimes(failures.length);
});

it('shows viewer-limit guidance for an oversized descriptor without sending a network request', async () => {
  const { createApiClient } = await vi.importActual<typeof ClientModule>('../src/api/client');
  const fetcher = vi.fn<typeof fetch>();
  const client = createApiClient({ basePath: '/nested', fetch: fetcher });
  transport.readArtifactText.mockImplementation((descriptor, expected, options) => client.readArtifactText(descriptor, expected, options));
  render(view({ ...artifact, sizeBytes: '1048577' }));
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  expect(await screen.findByRole('alert')).toHaveProperty('textContent',
    'The retained case artifact could not be verified or exceeds this viewer’s format limits. Refresh the report or download its observed JSON.');
  expect(fetcher).not.toHaveBeenCalled();
  expect(screen.queryByRole('table')).toBeNull();
});

it('renders bounded byte and Unicode previews without control interpretation or split surrogate pairs', () => {
  expect(bytePreview('001b5c41ff')).toEqual({ hex: '00 1b 5c 41 ff', text: '\\x00\\x1b\\\\A\\xff', bytes: 5, truncated: false });
  const bytes = bytePreview('41'.repeat(129)); expect(bytes.bytes).toBe(129); expect(bytes.truncated).toBe(true); expect(bytes.text.length).toBe(128);
  expect(textPreview('\u001b\u202e')).toEqual({ text: '"\\u001b\\u202e"', truncated: false });
  const unicode = textPreview('🔒'.repeat(161)); expect(unicode.truncated).toBe(true); expect(JSON.parse(unicode.text)).toBe('🔒'.repeat(160));
});

it('performs only an explicit read and filters and pages records without any further transport', async () => {
  transport.readArtifactText.mockResolvedValue(JSON.stringify(report(23)));
  render(view()); expect(transport.readArtifactText).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  expect(await screen.findByText('Showing 20 of 23 matching retained cases, page 1. Filters cover this artifact only.')).toBeTruthy();
  expect(screen.getAllByRole('button', { name: /^Inspect case / }).length).toBe(20);
  fireEvent.click(screen.getByRole('button', { name: 'Next cases' }));
  expect(screen.getByText('Showing 3 of 23 matching retained cases, page 2. Filters cover this artifact only.')).toBeTruthy();
  const seed = screen.getByRole<HTMLOptionElement>('option', { name: '"SEED"' });
  fireEvent.change(screen.getByRole('combobox', { name: 'Filter reported source' }), { target: { value: seed.value } });
  expect(screen.getByText('Showing 3 of 3 matching retained cases, page 1. Filters cover this artifact only.')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Previous cases' })).toHaveProperty('disabled', true);
  expect(screen.getByRole('button', { name: 'Next cases' })).toHaveProperty('disabled', true);
  expect(transport.readArtifactText).toHaveBeenCalledOnce();
  expect(transport.readArtifactText.mock.calls[0]?.[1]).toEqual({ jobId: artifact.binding.jobId, runId: artifact.binding.runId });
});

it('keeps observed exit codes distinct from unreported timeout/failure and escapes byte and argument content', async () => {
  transport.readArtifactText.mockResolvedValue(JSON.stringify(report())); render(view());
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Inspect case "case_0"' }));
  expect(screen.getByText('Retained case details')).toBeTruthy();
  expect(screen.getAllByText('Observed exit code: 124').length).toBe(2);
  expect(screen.getByText(/does not record timeout or execution-failure classifications/)).toBeTruthy();
  expect(screen.getByText('00 41 ff')).toBeTruthy(); expect(screen.getByText('\\x00A\\xff')).toBeTruthy();
  expect(screen.getByText('"\\u001b[31m\\u202e"')).toBeTruthy();
  expect(document.querySelector('img')).toBeNull();
  expect(screen.getByText('(preview truncated)')).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Download the observed artifact containing this case' }).getAttribute('href')).toBe(artifact.contentHref);
});

it('shows absent observations without creating a zero exit code or empty successful output', async () => {
  const value = report(); value.observations = [];
  transport.readArtifactText.mockResolvedValue(JSON.stringify(value)); render(view());
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Inspect case "case_0"' }));
  expect(screen.getByText(/No observation record is retained/)).toBeTruthy();
  expect(screen.queryByText(/Observed exit code:/)).toBeNull(); expect(screen.queryByText('Standard output')).toBeNull();
});

it('retains one read for equivalent descriptors and clears data on a different artifact without automatic fetching', async () => {
  transport.readArtifactText.mockResolvedValue(JSON.stringify(report())); const mounted = render(view());
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  await screen.findByRole('button', { name: 'Inspect case "case_0"' });
  const signal = transport.readArtifactText.mock.calls[0]![2].signal;
  mounted.rerender(view({ ...artifact, binding: { ...artifact.binding } }));
  expect(transport.readArtifactText).toHaveBeenCalledOnce();
  mounted.rerender(view({ ...artifact, sha256: 'b'.repeat(64) }));
  expect(signal.aborted).toBe(true); expect(screen.queryByRole('button', { name: 'Inspect case "case_0"' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Read retained case details' })).toBeTruthy(); expect(transport.readArtifactText).toHaveBeenCalledOnce();
});

it('aborts obsolete reads and ignores their late content after navigation', async () => {
  let finish!: (value: string) => void;
  transport.readArtifactText.mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const mounted = render(view()); fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  await waitFor(() => { expect(transport.readArtifactText).toHaveBeenCalledOnce(); });
  const signal = transport.readArtifactText.mock.calls[0]![2].signal;
  mounted.rerender(view({ ...artifact, artifactId: 'another_artifact' })); expect(signal.aborted).toBe(true);
  await act(async () => { finish(JSON.stringify(report())); await Promise.resolve(); });
  expect(screen.queryByRole('button', { name: 'Inspect case "case_0"' })).toBeNull();
  expect(transport.readArtifactText).toHaveBeenCalledOnce();
});

it('turns malformed detail bytes into a bounded unavailable state while retaining the report download path', async () => {
  transport.readArtifactText.mockResolvedValue('{broken'); render(view());
  fireEvent.click(screen.getByRole('button', { name: 'Read retained case details' }));
  expect((await screen.findByRole('alert')).textContent).toBe('The retained case artifact could not be verified or exceeds this viewer’s format limits. Refresh the report or download its observed JSON.');
  expect(screen.queryByRole('table')).toBeNull(); expect(transport.readArtifactText).toHaveBeenCalledOnce();
});
