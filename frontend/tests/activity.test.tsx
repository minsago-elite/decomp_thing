import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import { ApiClientError } from '../src/api/client';
import type { Snapshot, WebEvent, ProgressObservation } from '../src/api/generated';
import { Activity } from '../src/jobs/Activity';

const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
vi.mock('../src/api/eventStream', () => ({ createEventStream: () => async function* () { await Promise.resolve(); yield* []; throw new ApiClientError('http_error', { status: 406 }); } }));
const fixture = <T,>(name: string): T => JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as T;
const snapshot = fixture<{ data: Snapshot }>('snapshot-progress-omissions');
const events = fixture<{ data: { items: (WebEvent & { type: 'workflow.observation'; payload: ProgressObservation })[]; nextCursor: string; hasMore: boolean } }>('events-observation-poll');
function mount() { return render(<Activity jobId={snapshot.data.run.jobId} runId={snapshot.data.run.runId} basePath="/nested" />); }
beforeEach(() => { transport.get.mockReset(); });

it('starts on request, preserves exact omissions and pause position, and deduplicates replay without focus changes', async () => {
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValue(events);
  mount(); expect(transport.get).not.toHaveBeenCalled();
  const follow = screen.getByRole('button', { name: 'Follow activity' }); follow.focus(); fireEvent.click(follow);
  expect(await screen.findByText('Sequence 9007199254740993')).toBeTruthy();
  expect(screen.getByText(/Retention omissions: 9007199254740990/)).toBeTruthy();
  expect(screen.getByText(/Acceptance at snapshot: not-evaluated/)).toBeTruthy();
  expect(document.activeElement).toBe(follow);
  fireEvent.click(screen.getByRole('button', { name: 'Pause activity' }));
  fireEvent.click(screen.getByRole('button', { name: 'Resume activity' }));
  await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(3));
  expect(transport.get.mock.calls[2]![1]).toContain('after=cursor_example_2');
  expect(transport.get.mock.calls[2]![1]).toContain('transport=poll');
  expect(screen.getAllByRole('listitem')).toHaveLength(1);
});

it('renders omission-only message metadata for every supported visibility role', async () => {
  const page = structuredClone(events);
  page.data.items = (['thought', 'system', 'assistant', 'user'] as const).map((role, index) => ({
    ...page.data.items[0]!, sequence: String(index), cursor: `cursor_${index}`,
    payload: { ...page.data.items[0]!.payload, observationKind: 'message', fields: { role, textOmitted: true, contentSha256: String(index).repeat(64) } },
  }));
  page.data.nextCursor = 'cursor_3';
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(4));
  expect(screen.getAllByText(/Producer omitted text/)).toHaveLength(4);
});

it('renders retained labels as text without creating active markup or links', async () => {
  const page = structuredClone(events);
  const marker = '<img src=x onerror="location.href=\'https://example.invalid\'">';
  const item = page.data.items[0]!;
  item.payload.writerId = marker;
  // Deliberately bypass the wire schema to exercise rendering of hostile retained data.
  item.payload.fields = { phase: marker, status: marker, taskIdSha256: marker, revisionIdSha256: marker } as unknown as ProgressObservation['fields'];
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);

  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));

  expect(await screen.findByText(`Observed workflow_run_state: ${marker}`)).toBeTruthy();
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('[onerror]')).toBeNull();
  expect(screen.getAllByRole('link')).toHaveLength(1);
  expect(screen.getByRole('link').getAttribute('href')).toBe(`/nested/jobs/${item.jobId}/runs/${item.runId}`);
});

it.each(['EVENT_GAP', 'PROGRESS_GAP'])('pauses on %s and explicitly resets history with a fresh snapshot', async serverCode => {
  transport.get.mockResolvedValueOnce(snapshot).mockRejectedValueOnce(new ApiClientError('http_error', { serverCode, status: 410 }));
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Retained history has a gap. Read a fresh history to establish a new position.');
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(events);
  fireEvent.click(screen.getByRole('button', { name: 'Read fresh activity history' }));
  expect(await screen.findByText('Sequence 9007199254740993')).toBeTruthy();
  expect(transport.get.mock.calls[2]![0]).toBe('snapshot');
  expect(screen.queryByRole('alert')).toBeNull();
});

it('refuses cross-attempt content and aborts requests when unmounted', async () => {
  const page = structuredClone(events); page.data.items[0]!.runId = 'other';
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  const view = mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  expect(await screen.findByRole('alert')).toBeTruthy(); expect(screen.queryAllByRole('listitem')).toHaveLength(0);
  transport.get.mockImplementationOnce(() => new Promise(() => undefined));
  fireEvent.click(screen.getByRole('button', { name: 'Read fresh activity history' }));
  await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(3));
  const signal = transport.get.mock.calls[2]![2].signal;
  view.unmount(); expect(signal.aborted).toBe(true);
});


it.each([200, 201])('preserves the display boundary and checks the next page starts contiguously (%s)', async nextSequence => {
  const page = structuredClone(events);
  const original = page.data.items[0]!;
  page.data.items = Array.from({ length: 200 }, (_, index) => ({ ...original, sequence: String(index), cursor: `cursor_${index}` }));
  page.data.nextCursor = 'cursor_199'; page.data.hasMore = true;
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  expect(await screen.findByText(/Display limit reached/)).toBeTruthy();
  expect(screen.getAllByRole('listitem')).toHaveLength(200);
  expect(transport.get).toHaveBeenCalledTimes(2);
  const next = structuredClone(events);
  next.data.items[0]!.sequence = String(nextSequence); next.data.items[0]!.cursor = 'cursor_200';
  next.data.nextCursor = 'cursor_200'; transport.get.mockResolvedValueOnce(next);
  const button = screen.getByRole('button', { name: 'Continue activity on next page' }); button.focus(); fireEvent.click(button);
  if (nextSequence === 200) {
    expect(await screen.findByText('Sequence 200')).toBeTruthy();
    expect(screen.getAllByRole('listitem')).toHaveLength(1);
  } else {
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.queryAllByRole('listitem')).toHaveLength(0);
  }
  expect(transport.get.mock.calls[2]![1]).toContain('after=cursor_199');
  if (nextSequence === 200) expect(document.activeElement).toBe(button);
});

it('rejects a discontinuous continuation without changing the displayed position', async () => {
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(events);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  expect(await screen.findByText('Sequence 9007199254740993')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Pause activity' }));
  const page = structuredClone(events);
  page.data.items[0]!.sequence = '9007199254740995'; page.data.items[0]!.cursor = 'cursor_gap';
  page.data.nextCursor = 'cursor_gap'; transport.get.mockResolvedValueOnce(page);
  fireEvent.click(screen.getByRole('button', { name: 'Resume activity' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(screen.getAllByRole('listitem')).toHaveLength(1);
  expect(screen.queryByText('Sequence 9007199254740995')).toBeNull();
});

it('filters categories and task digests locally without discarding rows or moving the cursor', async () => {
  const page = structuredClone(events);
  const original = page.data.items[0]!;
  page.data.items = (['workflow_phase', 'message', 'plan', 'tool', 'unknown'] as const).map((kind, index) => ({
    ...original, sequence: String(index), cursor: `cursor_${index}`,
    payload: { ...original.payload, observationKind: kind, fields: { taskIdSha256: index % 2 ? 'a'.repeat(64) : 'b'.repeat(64), textOmitted: true } },
  }));
  page.data.nextCursor = 'cursor_4';
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(5));
  fireEvent.click(screen.getByRole('button', { name: 'Pause activity' }));
  const select = screen.getByRole('combobox', { name: 'Observation category' }); select.focus();
  for (const [index, category] of ['stages', 'messages', 'plans', 'tools', 'other'].entries()) {
    fireEvent.change(select, { target: { value: category } });
    expect(screen.getAllByRole('listitem')).toHaveLength(1);
    expect(screen.getByText(`Sequence ${index}`)).toBeTruthy();
  }
  expect(document.activeElement).toBe(select);
  const task = screen.getByRole('textbox', { name: 'Task digest contains' });
  fireEvent.input(task, { target: { value: 'a'.repeat(64) } });
  expect(screen.queryAllByRole('listitem')).toHaveLength(0);
  expect(screen.getByText('No matching observations on this page. Other retained pages have not been searched.')).toBeTruthy();
  fireEvent.input(task, { target: { value: 'b'.repeat(64) } });
  expect(screen.getAllByRole('listitem')).toHaveLength(1);
  expect(transport.get).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'Clear activity filters' }));
  expect(screen.getAllByRole('listitem')).toHaveLength(5);
  transport.get.mockResolvedValueOnce({ data: { items: [], nextCursor: 'cursor_4', hasMore: false } });
  fireEvent.click(screen.getByRole('button', { name: 'Resume activity' }));
  await waitFor(() => expect(transport.get).toHaveBeenCalledTimes(3));
  expect(transport.get.mock.calls[2]![1]).toContain('after=cursor_4');
});

it('links the exact attempt and exposes digest-only correlation without inventing evidence links', async () => {
  const page = structuredClone(events);
  page.data.items[0]!.payload.fields.sessionIdSha256 = 'e'.repeat(64);
  page.data.items[0]!.payload.fields.toolCallIdSha256 = 'f'.repeat(64);
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  const link = await screen.findByRole('link', { name: `Attempt ${snapshot.data.run.runId}` });
  expect(link.getAttribute('href')).toBe(`/nested/jobs/${snapshot.data.run.jobId}/runs/${snapshot.data.run.runId}`);
  fireEvent.click(screen.getByText('Correlation details for sequence 9007199254740993'));
  // The session digest is also on the always-visible session line; wait for the disclosure itself.
  expect(await screen.findByText('f'.repeat(64))).toBeTruthy();
  expect(screen.getByText('e'.repeat(64), { selector: 'dd > code' })).toBeTruthy();
  expect(screen.getByText('b'.repeat(64))).toBeTruthy();
  expect(screen.getByText('d'.repeat(64))).toBeTruthy();
  expect(screen.getByText('turn_fixture_1')).toBeTruthy();
  expect(screen.getByText('Writer: writer_fixture_1.')).toBeTruthy();
  expect(screen.getByText(/Each one states whether this view links it/)).toBeTruthy();
  expect(await screen.findByText(/Does not match this attempt's input or result revision/)).toBeTruthy();
  expect(screen.getByText(/No session evidence page is published/)).toBeTruthy();
  expect(screen.getByText(/No task evidence page is published/)).toBeTruthy();
  expect(screen.getAllByRole('link')).toHaveLength(1);
});

it('does not infer an empty plan when count metadata is absent', async () => {
  const page = structuredClone(events);
  page.data.items[0]!.payload.observationKind = 'plan';
  page.data.items[0]!.payload.fields = {};
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(page);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  expect(await screen.findByText('Plan entries reported: Not recorded. Entry details are omitted from public activity.')).toBeTruthy();
});

it('resolves row correlation through Activity from every retained row, including a completion a filter hides (#513)', async () => {
  const correlated = fixture<typeof events>('events-observation-correlated-poll');
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(correlated);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  const message = (await screen.findByText('Sequence 2')).closest('li')!;
  const line = () => message.querySelector('[data-correlation="session"]');
  expect(line()?.getAttribute('data-state')).toBe('confirmed');
  expect(line()?.textContent).toBe('Session: Matches the completion row.');
  // Filters are presentation only: the hidden completion row still confirms the visible message row.
  fireEvent.change(screen.getByLabelText('Observation category'), { target: { value: 'messages' } });
  await waitFor(() => expect(screen.queryByText('Sequence 4')).toBeNull());
  const filtered = screen.getByText('Sequence 2').closest('li')!;
  expect(filtered.querySelector('[data-correlation="session"]')?.textContent).toBe('Session: Matches the completion row.');
  expect(filtered.querySelector('[data-correlation="revision"]')?.textContent).toBe('Repair revisions: Match the completion row.');
});

it('keeps a conflict reported before completion visible when a messages filter hides the reporting row (#513 A-G-J3)', async () => {
  const conflicted = fixture<typeof events>('events-observation-session-conflict');
  conflicted.data.items = conflicted.data.items.slice(0, 3);
  conflicted.data.nextCursor = conflicted.data.items.at(-1)!.cursor!;
  transport.get.mockResolvedValueOnce(snapshot).mockResolvedValueOnce(conflicted);
  mount(); fireEvent.click(screen.getByRole('button', { name: 'Follow activity' }));
  await screen.findByText('Sequence 3');
  fireEvent.change(screen.getByLabelText('Observation category'), { target: { value: 'messages' } });
  await waitFor(() => expect(screen.queryByText('Sequence 3')).toBeNull());
  const line = screen.getByText('Sequence 2').closest('li')!.querySelector('[data-correlation="session"]');
  expect(line?.getAttribute('data-state')).toBe('flagged');
  expect(line?.textContent).toBe('Session: Recorded; not yet confirmed, and another row of this turn reports that a second session was bound.');
});
