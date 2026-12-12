import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Snapshot, WebEvent } from '../src/api/generated';
import { decodeContract } from '../src/api/decode';
import { Activity } from '../src/jobs/Activity';
import { controlledEventConnection as connection } from './fixtures/workflow';

const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
const fixture = <T,>(name: string): T => JSON.parse(readFileSync(resolve(`../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as T;
const snapshot = fixture<{ data: Snapshot }>('snapshot-progress-omissions');
const correlated = fixture<{ data: { items: WebEvent[] } }>('events-observation-correlated-poll').data.items;
type Observation = Extract<WebEvent, { type: 'workflow.observation' }>;
function decoded(value: unknown): Observation {
  const document = decodeContract(JSON.stringify(value));
  if (document.kind !== 'event' || document.type !== 'workflow.observation') throw new Error('Invalid fixture');
  return document;
}
const message = decoded(correlated[1]);
const completion = (sequence: number, task: string): Observation => {
  const row = structuredClone(decoded(correlated[3]));
  row.sequence = String(sequence); row.cursor = `cursor_stream_${sequence}`;
  row.payload.fields.taskIdSha256 = task;
  return row;
};
const fetcher = vi.fn<typeof fetch>();
beforeEach(() => {
  vi.useFakeTimers(); vi.setSystemTime(new Date('2026-09-08T00:00:00Z')); transport.get.mockReset(); fetcher.mockReset(); vi.stubGlobal('fetch', fetcher);
  vi.spyOn(Math, 'random').mockReturnValue(0.5);
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce({ data: { items: [message], nextCursor: message.cursor, hasMore: false } });
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); });
async function advance(ms: number) { await act(async () => { await Promise.resolve(); await vi.advanceTimersByTimeAsync(ms); }); }

it('never confirms a polled row from a streamed completion for another task of the same writer and turn (#513 J4)', async () => {
  const live = connection(); fetcher.mockResolvedValueOnce(live.response);
  render(<Activity jobId={snapshot.data.run.jobId} runId={snapshot.data.run.runId} basePath="/nested" />);
  await act(async () => { await Promise.resolve(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' })); });
  await advance(2500);
  const session = () => screen.getByText(`Sequence ${message.sequence}`).closest('li')!.querySelector('[data-correlation="session"]');
  expect(session()?.textContent).toBe('Session: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
  await act(async () => { await Promise.resolve(); live.send(completion(3, 'e'.repeat(64))); }); await advance(0);
  expect(screen.getAllByRole('listitem')).toHaveLength(2);
  expect(session()?.getAttribute('data-state')).toBe('awaiting-completion');
  expect(session()?.textContent).toBe('Session: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
  // The same task's completion, delivered later on the same stream, does confirm it.
  await act(async () => { await Promise.resolve(); live.send(completion(4, message.payload.fields.taskIdSha256!)); }); await advance(0);
  expect(session()?.getAttribute('data-state')).toBe('confirmed');
  expect(session()?.textContent).toBe('Session: Matches the completion row.');
});
