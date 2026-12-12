import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, fireEvent, render, screen } from '@testing-library/preact';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApiClient } from '../src/api/client';
import { decodeContract, decodeResponse } from '../src/api/decode';
import { ApiClientError } from '../src/api/errors';
import { contractSchema } from '../src/api/generated-schema';
import type { ResponseOf } from '../src/api/generated';
import { parseBoundedJson } from '../src/api/json';
import { validateSchema } from '../src/api/validate';
import { RecordedValidationEvidence } from '../src/jobs/RecordedValidationEvidence';
import { validationPageDownload } from '../src/jobs/recordedValidationExport';
import { checkSemantics as originalSemantics } from './support/original-v1-semantics';

// The three documents below are what the server serves for one retained receipt whose original output is cut,
// at the 128-byte preview boundary, four bytes into a configured non-ASCII credential (inside its second UTF-8
// character). RecordedRepairValidationCasesTest regenerates them from that receipt and fails if they differ.
const wire = (name: string) => readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8');
const declaredWire = wire('report-validation-withheld-previews');
const fallbackWire = wire('report-validation-withheld-previews-v1-fallback');
const historyWire = wire('validation-history-withheld-previews');
const cleanWire = wire('report-normal-cases');
const withheldText = 'Preview withheld by the server’s redaction policy';
// The credential, its cut bytes and the output around them, in every spelling a preview could show.
const recordedBytes = ['日', 'e6 97 a5', '41 41', 'AAAA', 'canary-for-validation'];

/**
 * A client deployed before withheld previews. Its schema closes the preview object without `withheld`, so its
 * additive response projection drops that property; its semantic checks are the original file, unchanged.
 */
function originalDecode(text: string): ResponseOf<'report'> {
  const schema = contractSchema.oneOf?.find(variant => variant.properties?.kind?.const === 'report');
  if (!schema) throw new Error('The report variant is absent from the generated contract');
  const document = validateSchema(parseBoundedJson(text), schema, true) as ResponseOf<'report'>;
  for (const item of document.data.validationCases?.items ?? []) {
    for (const preview of [item.originalStdoutPreview, item.rebuiltStdoutPreview, item.originalStderrPreview, item.rebuiltStderrPreview]) {
      if (preview) delete preview.withheld;
    }
  }
  originalSemantics(document, '/');
  return document;
}

function response(text: string) {
  const document = JSON.parse(text) as { requestId: string };
  return new Response(text, { status: 200, headers: { 'Content-Type': 'application/json', 'X-Request-ID': document.requestId } });
}
const history = () => JSON.parse(historyWire) as ResponseOf<'validationHistory'>;
function mount() {
  const { jobId, runId } = history().data.binding;
  return render(<RecordedValidationEvidence jobId={jobId} runId={runId} basePath="/nested" />);
}
async function inspect(text: string) {
  const fetcher = vi.fn<typeof fetch>().mockResolvedValueOnce(response(historyWire)).mockResolvedValueOnce(response(text));
  vi.stubGlobal('fetch', fetcher);
  const view = mount();
  fireEvent.click(screen.getByRole('button', { name: 'Read validation evidence' }));
  fireEvent.click(await screen.findByRole('button', { name: /^Inspect cases:/ }));
  await screen.findByText(/^Report state:/);
  return { view, fetcher };
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe('withheld validation previews across client versions', () => {
  it('serves nothing recorded in either representation of the cut receipt', () => {
    for (const text of [declaredWire, fallbackWire, historyWire]) for (const bytes of recordedBytes) expect(text).not.toContain(bytes);
    expect(fallbackWire).not.toContain('"withheld"');
  });

  it('is rejected whole by an original v1 decoder, which is why an undeclared client never receives it', () => {
    // The original decoder drops the marker and then finds a compared stream with no prefix bytes.
    expect(() => originalDecode(declaredWire)).toThrow(ApiClientError);
    // The same original decoder reads every report without a withheld prefix exactly as before.
    expect(originalDecode(cleanWire).data).toEqual(decodeResponse(cleanWire, 'report').data);
  });

  it('gives an original v1 decoder the same report without case detail, and says why', () => {
    const fallback = originalDecode(fallbackWire).data, declared = decodeResponse(declaredWire, 'report').data;
    expect(fallback.state).toBe('partial');
    expect(fallback.summary).toBeNull(); expect(fallback.validationCases).toBeNull(); expect(fallback.validationFailure).toBeNull();
    expect(fallback.limitations[0]).toContain('An output preview on this page is withheld by the server’s redaction policy, and this client did not declare that it can display one');
    expect(fallback.limitations[0]).toContain('forward the X-Decomp-Validation-Previews request header');
    expect(fallback.limitations[0]).toContain('The recorded validation is unchanged. Reload the workbench to read the other case facts; the withheld bytes are not served to any client.');
    expect(fallback.limitations.slice(1)).toEqual(declared.limitations);
    // Identity, binding and authority are those of the report a declaring client reads.
    for (const key of ['reportId', 'binding', 'reportType', 'adapterVersion', 'producerSchemaVersion', 'authority',
      'sourceArtifact', 'acceptance', 'acceptanceArtifactId'] as const) expect(fallback[key]).toEqual(declared[key]);
    // The current decoder and the shared producer check read that fallback identically.
    expect(decodeResponse(fallbackWire, 'report').data).toEqual(fallback);
    expect(() => decodeContract(fallbackWire, { mode: 'producer' })).not.toThrow();
  });

  it('shows an original consumer the stated reason instead of a failed read', async () => {
    // The consumer's admission of a report is unchanged since the original client; only the decoder differs.
    const { view } = await inspect(JSON.stringify(originalDecode(fallbackWire)));
    expect(screen.getByText('Report state: partial')).toBeTruthy();
    expect(screen.getByText(/^An output preview on this page is withheld by the server’s redaction policy, and this client did not declare that it can display one, so the page’s case rows and result summary are omitted here\./)).toBeTruthy();
    expect(screen.getByText('Verified case details are unavailable for this receipt. No case result is inferred.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('table', { name: 'Recorded validation cases' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Download this validation page JSON' })).toBeNull();
    for (const bytes of recordedBytes) expect(view.container.textContent).not.toContain(bytes);
  });

  it('declares withheld previews on the validation report read and nowhere else', async () => {
    const { fetcher } = await inspect(declaredWire);
    const sent = fetcher.mock.calls.map(([url, init]) => [typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
      new Headers(init?.headers).get('X-Decomp-Validation-Previews')]);
    expect(sent).toHaveLength(2);
    expect(sent[0]?.[0]).toContain('/validation-history'); expect(sent[0]?.[1]).toBeNull();
    expect(sent[1]?.[0]).toContain('/reports/revision-validation?'); expect(sent[1]?.[1]).toBe('withheld');
    const other = vi.fn<typeof fetch>().mockResolvedValue(response(wire('report-exploration')));
    const { jobId, runId } = history().data.binding;
    await createApiClient({ basePath: '/nested', fetch: other }).get('report', `/jobs/${jobId}/runs/${runId}/reports/exploration`).catch(() => undefined);
    expect(new Headers(other.mock.calls[0]?.[1]?.headers).has('X-Decomp-Validation-Previews')).toBe(false);
  });

  it('shows a declaring client every remaining fact of the page and exports the withheld previews as withheld', async () => {
    const declared = decodeResponse(declaredWire, 'report').data, cases = declared.validationCases!;
    const { view } = await inspect(declaredWire);
    expect(screen.getByText('Report state: available')).toBeTruthy();
    const table = screen.getByRole('table', { name: 'Recorded validation cases' });
    expect(table.querySelectorAll('tbody tr')).toHaveLength(2);
    // Case 1 recorded equal streams (both withheld); case 2 a withheld original against a clean rebuilt stream.
    expect(screen.getAllByText(`${withheldText}.`)).toHaveLength(3);
    expect(cases.items.map(item => [item.outcome, item.stdoutMatches])).toEqual([['matched', true], ['mismatch', false]]);
    expect(screen.getAllByText(/Observed bytes: 161\. Recorded prefix: 128 bytes\. Visible bytes: 0\. Prefix truncated\./)).toHaveLength(3);
    expect(screen.queryAllByLabelText('Original standard output: Hexadecimal prefix')).toHaveLength(0);
    expect(screen.getAllByLabelText('Rebuilt standard output: Escaped UTF-8 prefix').map(element => element.textContent))
      .toEqual(['clean rebuilt output\\n\n']);
    expect(screen.getAllByLabelText('Original standard error: Hexadecimal prefix')).toHaveLength(2);
    for (const bytes of recordedBytes) expect(view.container.textContent).not.toContain(bytes);

    const href = screen.getByRole('link', { name: 'Download this validation page JSON' }).getAttribute('href')!;
    const saved = JSON.parse(decodeURIComponent(href.slice(href.indexOf(',') + 1))) as Pick<typeof declared, 'reportId' | 'summary' | 'validationCases' | 'limitations'>;
    expect(saved.limitations).toContain('A withheld stream preview contains only size and truncation metadata. Its output bytes are omitted.');
    expect(saved.validationCases).toEqual(cases); expect(saved.summary).toEqual(declared.summary); expect(saved.reportId).toBe(declared.reportId);
    const withheld = { totalBytes: '161', prefixBytes: 128, hex: '', text: null, textBytes: null, truncated: true, withheld: true };
    expect(saved.validationCases!.items.map(item => [item.originalStdoutPreview, item.rebuiltStdoutPreview?.withheld ?? false]))
      .toEqual([[withheld, true], [withheld, false]]);
    for (const bytes of recordedBytes) expect(decodeURIComponent(href)).not.toContain(bytes);
    // An export is only ever built from a decoded observation: bytes placed back into a withheld preview refuse it.
    const owner = history().data.items.find(item => item.canInspect)!;
    const selection = { ...history().data.binding, graphSha256: cases.graphSha256, owner };
    expect(validationPageDownload(declared, selection)).not.toBeNull();
    const first = cases.items[0]!, refilled = { ...first.originalStdoutPreview!, hex: Array.from({ length: 128 }, (_, index) =>
      `${index === 0 ? '' : index % 16 === 0 ? '\n' : ' '}41`).join('') };
    expect(validationPageDownload({ ...declared, validationCases: { ...cases,
      items: [{ ...first, originalStdoutPreview: refilled, rebuiltStdoutPreview: refilled }, cases.items[1]!] } }, selection)).toBeNull();
  });

  it('refuses malformed pairs of withheld previews', () => {
    const document = JSON.parse(declaredWire) as ResponseOf<'report'>, cases = document.data.validationCases!;
    const [equal, differing] = cases.items as [typeof cases.items[number], typeof cases.items[number]];
    const withheld = equal.originalStdoutPreview!, shown = differing.rebuiltStdoutPreview!;
    const decode = (first: object, second: object = differing) => decodeContract(JSON.stringify({ ...document,
      data: { ...document.data, validationCases: { ...cases, items: [first, second] } } }));
    expect(() => decode(equal)).not.toThrow();
    const malformed: [string, object][] = [
      // Streams recorded as equal hold equal bytes: their previews are withheld together, with one size.
      ['equal streams, one side shown', { ...equal, rebuiltStdoutBytes: shown.totalBytes, rebuiltStdoutPreview: shown }],
      ['equal streams, one side shown at the same size', { ...equal, rebuiltStdoutPreview: { ...withheld, withheld: undefined } }],
      ['equal streams, different sizes', { ...equal, rebuiltStdoutBytes: '162', rebuiltStdoutPreview: { ...withheld, totalBytes: '162' } }],
      ['equal streams, different truncation', { ...equal, rebuiltStdoutPreview: { ...withheld, truncated: false } }],
      // A withheld preview keeps the stream's own size facts and no bytes in either spelling.
      ['size disagrees with the stream', { ...equal, originalStdoutPreview: { ...withheld, totalBytes: '160' }, rebuiltStdoutPreview: { ...withheld, totalBytes: '160' } }],
      ['short prefix count', { ...equal, originalStdoutPreview: { ...withheld, prefixBytes: 127 }, rebuiltStdoutPreview: { ...withheld, prefixBytes: 127 } }],
      ['hexadecimal kept', { ...equal, originalStdoutPreview: { ...withheld, hex: '41' }, rebuiltStdoutPreview: { ...withheld, hex: '41' } }],
      ['text kept', { ...equal, originalStdoutPreview: { ...withheld, text: 'A', textBytes: 1 }, rebuiltStdoutPreview: { ...withheld, text: 'A', textBytes: 1 } }],
      ['text count kept', { ...equal, originalStdoutPreview: { ...withheld, textBytes: 0 }, rebuiltStdoutPreview: { ...withheld, textBytes: 0 } }],
      ['marker not true', { ...equal, originalStdoutPreview: { ...withheld, withheld: false }, rebuiltStdoutPreview: { ...withheld, withheld: false } }],
      ['withheld preview absent', { ...equal, originalStdoutPreview: null }],
      ['outcome contradicts the recorded comparison', { ...equal, outcome: 'mismatch' }],
    ];
    for (const [name, item] of malformed) expect(() => decode(item), name).toThrow(ApiClientError);
    // Differing streams may be withheld on one side, on both, or on neither; the recorded comparison stays the authority.
    expect(() => decode(equal, { ...differing, rebuiltStdoutBytes: '161', rebuiltStdoutPreview: withheld })).not.toThrow();
  });
});
