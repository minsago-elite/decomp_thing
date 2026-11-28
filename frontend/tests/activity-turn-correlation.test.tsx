import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, render } from '@testing-library/preact';
import { afterEach, describe, expect, it } from 'vitest';
import { decodeContract } from '../src/api/decode';
import type { WebEvent } from '../src/api/generated';
import { ActivityRow } from '../src/jobs/ActivityRow';
import { turnCompletions, turnCorrelation } from '../src/jobs/turnCorrelation';

const fixture = (name: string): unknown => JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}`), 'utf8'));
// Each document passes the same generated decoder the client applies to delivered events.
function page(name: string): WebEvent[] {
  const decoded = decodeContract(JSON.stringify(fixture(name)));
  if (decoded.kind !== 'events') throw new Error(`Invalid event page fixture ${name}`);
  return decoded.data.items;
}
function event(name: string): WebEvent {
  const decoded = decodeContract(JSON.stringify(fixture(name)));
  if (decoded.kind !== 'event') throw new Error(`Invalid event fixture ${name}`);
  return decoded;
}
const SESSION = '1'.repeat(64);
const BASELINE = '3'.repeat(64);

function renderRow(event: WebEvent, events: readonly WebEvent[]) {
  const { container } = render(<ul><ActivityRow event={event} basePath="/w" completions={turnCompletions(events)} /></ul>);
  const line = (kind: 'session' | 'revision') => container.querySelector(`[data-correlation="${kind}"]`);
  return { session: line('session'), revision: line('revision') };
}

afterEach(cleanup);

describe('Activity session and revision correlation through the turn (#513)', () => {
  it('confirms rows that agree with the loaded completion row', () => {
    const events = page('events-observation-correlated-poll.json');
    const message = events[1]!;
    const { session, revision } = renderRow(message, events);
    expect(session?.getAttribute('data-state')).toBe('confirmed');
    expect(session?.textContent).toBe(`Session: ${SESSION}, matches the completion row.`);
    expect(revision?.getAttribute('data-state')).toBe('confirmed');
    expect(revision?.textContent).toBe(`Revisions: ${BASELINE}, matches the completion row.`);
  });

  it('labels the completion row as recorded at completion', () => {
    const events = page('events-observation-correlated-poll.json');
    const { session, revision } = renderRow(events[3]!, events);
    expect(session?.textContent).toBe(`Session: ${SESSION}, recorded at completion.`);
    expect(revision?.textContent).toBe(`Revisions: ${BASELINE}, recorded at completion.`);
  });

  it('says a row recorded before binding did not know the session the completion row later records', () => {
    const events = page('events-observation-correlated-poll.json');
    const { session, revision } = renderRow(events[0]!, events);
    expect(session?.getAttribute('data-state')).toBe('known-at-completion');
    expect(session?.textContent).toBe(`Session: Not yet known when this row was recorded. The completion row records ${SESSION}.`);
    // The revisions were already named on the task's first row.
    expect(revision?.getAttribute('data-state')).toBe('confirmed');
  });

  it('marks replayed rows without their completion row as not yet confirmed', () => {
    const events = page('events-observation-correlated-replay-without-completion.json');
    const { session, revision } = renderRow(events[0]!, events);
    expect(session?.getAttribute('data-state')).toBe('awaiting-completion');
    expect(session?.textContent).toBe(`Session: ${SESSION}, not yet confirmed. The completion row for this turn is not loaded.`);
    expect(revision?.textContent).toBe(`Revisions: ${BASELINE}, not yet confirmed. The completion row for this turn is not loaded.`);
  });

  it('shows an explicit not yet known label when a task row has no commitment and no completion', () => {
    const events = page('events-observation-correlated-poll.json');
    const { session, revision } = renderRow(events[0]!, [events[0]!]);
    expect(session?.getAttribute('data-state')).toBe('not-yet-known');
    expect(session?.textContent).toBe('Session: Not yet known. No commitment was recorded on this row.');
    expect(revision?.getAttribute('data-state')).toBe('awaiting-completion');
  });

  it('surfaces a session mismatch on the earlier row and on the flagged completion row', () => {
    const events = page('events-observation-session-mismatch.json');
    const earlier = renderRow(events[0]!, events);
    expect(earlier.session?.getAttribute('data-state')).toBe('mismatch');
    expect(earlier.session?.textContent).toBe(`Session: Mismatch. ${SESSION} disagrees with the completion row; treat this turn's correlation as unverified.`);
    expect(earlier.revision?.getAttribute('data-state')).toBe('confirmed');
    cleanup();
    const completion = renderRow(events[1]!, events);
    expect(completion.session?.getAttribute('data-state')).toBe('mismatch');
    expect(completion.session?.textContent).toContain('2'.repeat(64));
  });

  it('surfaces a revision mismatch flagged by the completion row', () => {
    const events = page('events-observation-revision-mismatch.json');
    const { session, revision } = renderRow(events[0]!, events);
    expect(session?.getAttribute('data-state')).toBe('confirmed');
    expect(revision?.getAttribute('data-state')).toBe('mismatch');
    expect(revision?.textContent).toBe(`Revisions: Mismatch. ${BASELINE} disagrees with the completion row; treat this turn's correlation as unverified.`);
  });

  it('labels a flagged completion row without a session commitment', () => {
    const events = page('events-observation-session-mismatch.json');
    const completion = structuredClone(events[1]!) as Extract<WebEvent, { type: 'workflow.observation' }>;
    delete completion.payload.fields.sessionIdSha256;
    const { session } = renderRow(completion, [completion]);
    expect(session?.textContent).toBe('Session: Mismatch. The completion row disagrees with this turn\'s earlier rows; treat its correlation as unverified.');
  });

  it('never compares a row with another writer\'s completion of the same turn identifier', () => {
    const events = page('events-observation-correlated-poll.json');
    const foreign = structuredClone(events[3]!) as Extract<WebEvent, { type: 'workflow.observation' }>;
    foreign.payload.writerId = 'writer_fixture_2';
    const correlation = turnCorrelation(events[1]!, turnCompletions([foreign]));
    expect(correlation?.session.state).toBe('awaiting-completion');
  });

  it('shows recorded and not yet known correlation on the additive v1 variants', () => {
    const message = event('event-message-correlated.json');
    const correlated = renderRow(message, []);
    expect(correlated.session?.getAttribute('data-state')).toBe('recorded');
    expect(correlated.session?.textContent).toBe(`Session: ${SESSION}, recorded.`);
    expect(correlated.revision?.textContent).toBe('Revisions: Not yet known. No commitment was recorded on this row.');
    cleanup();
    const state = event('event-run-state.json');
    const unknown = renderRow(state, []);
    expect(unknown.session?.getAttribute('data-state')).toBe('not-yet-known');
    expect(unknown.revision?.getAttribute('data-state')).toBe('not-yet-known');
    cleanup();
    const evidence = event('event-evidence-correlation-unknown.json');
    const named = renderRow(evidence, []);
    expect(named.session?.getAttribute('data-state')).toBe('not-yet-known');
    expect(named.revision?.textContent).toBe('Revisions: revision_example_1, recorded.');
  });

  it('omits the correlation lines on rows that belong to no task turn', () => {
    const events = page('events-observation-poll.json');
    const phase = structuredClone(events[0]!) as Extract<WebEvent, { type: 'workflow.observation' }>;
    delete phase.payload.fields.turnId;
    const { session, revision } = renderRow(phase, [phase]);
    expect(session).toBeNull();
    expect(revision).toBeNull();
  });
});
