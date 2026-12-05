import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, fireEvent, render, screen } from '@testing-library/preact';
import { afterEach, describe, expect, it } from 'vitest';
import { decodeContract } from '../src/api/decode';
import type { ProgressObservation, WebEvent } from '../src/api/generated';
import { ActivityRow } from '../src/jobs/ActivityRow';
import { turnCompletions, turnCorrelation } from '../src/jobs/turnCorrelation';

type Observation = Extract<WebEvent, { type: 'workflow.observation' }>;
const fixture = (name: string): unknown => JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}`), 'utf8'));
// Each document passes the same generated decoder the client applies to delivered events.
function page(name: string): Observation[] {
  const decoded = decodeContract(JSON.stringify(fixture(name)));
  if (decoded.kind !== 'events') throw new Error(`Invalid event page fixture ${name}`);
  return decoded.data.items as Observation[];
}
function event(name: string): WebEvent {
  const decoded = decodeContract(JSON.stringify(fixture(name)));
  if (decoded.kind !== 'event') throw new Error(`Invalid event fixture ${name}`);
  return decoded;
}
const [started, message, tool, finished] = page('events-observation-correlated-poll.json') as [Observation, Observation, Observation, Observation];
const SESSION = '1'.repeat(64), OTHER_SESSION = '2'.repeat(64), BASELINE = '3'.repeat(64), PARENT = '4'.repeat(64);
const hex = /[a-f0-9]{64}/;

/** A copy of a row with fields replaced (undefined removes a field) and an optional sequence. */
function edit(row: Observation, fields: Partial<Record<keyof ProgressObservation['fields'], unknown>>, sequence?: number): Observation {
  const copy = structuredClone(row);
  for (const [key, value] of Object.entries(fields)) {
    const target = copy.payload.fields as Record<string, unknown>;
    if (value === undefined) delete target[key]; else target[key] = value;
  }
  if (sequence !== undefined) { copy.sequence = String(sequence); copy.cursor = `cursor_edit_${sequence}`; }
  return copy;
}

function lines(row: WebEvent, events: readonly WebEvent[]) {
  const { container } = render(<ul><ActivityRow event={row} basePath="/w" completions={turnCompletions(events)} /></ul>);
  const line = (kind: 'session' | 'revision') => container.querySelector<HTMLElement>(`[data-correlation="${kind}"]`);
  return { container, session: line('session'), revision: line('revision') };
}

afterEach(cleanup);

describe('Activity session and revision correlation through the turn (#513)', () => {
  it('shows legacy sessions as recorded and compares only rows with complete task identity', () => {
    const rows = page('events-observation-mixed-task-identity.json');
    for (const row of rows.slice(0, 2)) {
      expect(lines(row, rows).session?.textContent).toBe('Session: Recorded.');
      cleanup();
    }
    expect(lines(rows[2]!, rows).session?.textContent).toBe('Session: Matches the completion row.');
    expect(turnCorrelation(rows[2]!, turnCompletions(rows.slice(0, 3)))?.session.state).toBe('awaiting-completion');
  });

  it('compares polling rows only when both carry task and turn identity', () => {
    const base = fixture('events-observation-mixed-task-identity.json') as { data: { items: Observation[]; nextCursor: string } };
    const [messageRow, completionRow] = base.data.items as [Observation, Observation];
    const taskDigest = 'b'.repeat(64), otherTaskDigest = 'c'.repeat(64);
    const identities = ['absent', 'turn', 'task', 'both'] as const;
    for (const left of identities) for (const right of identities) {
      for (const conflict of ['none', 'session', 'task'] as const) {
        const row = edit(messageRow, {
          turnId: left === 'both' || left === 'turn' ? 'turn_fixture_1' : undefined,
          taskIdSha256: left === 'both' || left === 'task' ? taskDigest : undefined,
          sessionIdSha256: SESSION,
        });
        const completion = edit(completionRow, {
          turnId: right === 'both' || right === 'turn' ? 'turn_fixture_1' : undefined,
          taskIdSha256: right === 'both' || right === 'task' ? (conflict === 'task' ? otherTaskDigest : taskDigest) : undefined,
          sessionIdSha256: conflict === 'session' ? OTHER_SESSION : SESSION,
        });
        const items = [row, completion];
        const wire = JSON.stringify({ ...base, data: { ...base.data, items, nextCursor: completion.cursor } });
        const comparable = left === 'both' && right === 'both';
        if (comparable && conflict !== 'none') {
          expect(() => decodeContract(wire)).toThrow();
        } else {
          expect(decodeContract(wire).kind).toBe('events');
          const state = turnCorrelation(row, turnCompletions(items))?.session.state;
          expect(state).toBe(comparable ? 'confirmed' : left === 'both' ? 'awaiting-completion' : 'recorded');
        }
      }
    }
  });

  it('leads with the status, keeps digests out of the summary and confirms agreeing rows', () => {
    const { session, revision } = lines(message, [started, message, tool, finished]);
    expect(session?.textContent).toBe('Session: Matches the completion row.');
    expect(revision?.textContent).toBe('Repair revisions: Match the completion row.');
    expect(session?.getAttribute('data-state')).toBe('confirmed');
    expect(session?.textContent).not.toMatch(hex);
    expect(revision?.textContent).not.toMatch(hex);
  });

  it('labels the agreeing completion row as recorded at completion', () => {
    const { session, revision } = lines(finished, [started, message, finished]);
    expect(session?.textContent).toBe('Session: Recorded at completion.');
    expect(revision?.textContent).toBe('Repair revisions: Recorded at completion.');
  });

  it('says a row recorded before binding did not know the session the completion row records', () => {
    const { session, revision } = lines(started, [started, message, finished]);
    expect(session?.getAttribute('data-state')).toBe('known-at-completion');
    expect(session?.textContent).toBe('Session: Not recorded: not yet known when this row was written. The completion row records it.');
    expect(revision?.textContent).toBe('Repair revisions: Match the completion row.');
  });

  it('never presents a flagged completion as plain fact to a row recorded before binding (G-J3)', () => {
    const flagged = edit(finished, { sessionIdSha256: OTHER_SESSION, sessionCorrelationMismatch: true });
    const { session } = lines(started, [started, flagged]);
    expect(session?.getAttribute('data-state')).toBe('flagged');
    expect(session?.textContent).toBe('Session: Not recorded on this row; this turn is flagged as mismatched.');
  });

  it('says revisions are known only at completion for a row that named none', () => {
    const bare = edit(message, { baselineRevisionIdSha256: undefined, provisionalParentRevisionIdSha256: undefined });
    const { revision } = lines(bare, [bare, finished]);
    expect(revision?.getAttribute('data-state')).toBe('known-at-completion');
    expect(revision?.textContent).toBe('Repair revisions: Not recorded on this row. The completion row records them.');
  });

  it('marks replayed rows without their completion row as not yet confirmed', () => {
    const replay = page('events-observation-correlated-replay-without-completion.json');
    const { session, revision } = lines(replay[0]!, replay);
    expect(session?.textContent).toBe('Session: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
    expect(revision?.textContent).toBe('Repair revisions: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
  });

  it('shows an explicit not recorded label when a task row has no commitment and no completion', () => {
    const { session } = lines(started, [started]);
    expect(session?.getAttribute('data-state')).toBe('not-recorded');
    expect(session?.textContent).toBe('Session: Not recorded: not yet known when this row was written.');
  });

  describe('session mismatch causes (J1)', () => {
    it('reports a live rebind as a second binding, with or without the completion row', () => {
      const rebound = edit(tool, { sessionCorrelationMismatch: true });
      for (const events of [[rebound], [message, rebound, edit(finished, { sessionCorrelationMismatch: true })]]) {
        const { session } = lines(rebound, events);
        expect(session?.getAttribute('data-state')).toBe('mismatch');
        expect(session?.getAttribute('data-cause')).toBe('session-conflict');
        expect(session?.textContent).toBe('Session: Mismatch: a second session was bound during this turn.');
        cleanup();
      }
    });

    it('explains the flagged completion row by the conflict its earlier rows reported', () => {
      const rebound = edit(tool, { sessionCorrelationMismatch: true });
      const flagged = edit(finished, { sessionCorrelationMismatch: true });
      const { session } = lines(flagged, [message, rebound, flagged]);
      expect(session?.textContent).toBe('Session: Mismatch: a second session was bound during this turn.');
    });

    it('says the receipt differs on a flagged completion row naming another session, and the earlier row differs from it', () => {
      const events = page('events-observation-session-mismatch.json');
      expect(lines(events[1]!, events).session?.textContent)
        .toBe('Session: Mismatch: the receipt records a session that differs from this turn\'s earlier rows.');
      cleanup();
      expect(lines(events[0]!, events).session?.textContent).toBe('Session: Mismatch: differs from the session the completion row records.');
    });

    it('says the receipt records no session when the completion row lacks one', () => {
      const flagged = edit(finished, { sessionIdSha256: undefined, sessionCorrelationMismatch: true });
      expect(lines(flagged, [message, flagged]).session?.textContent)
        .toBe('Session: Mismatch: the receipt records no session, although this turn\'s earlier rows recorded one.');
      cleanup();
      expect(lines(message, [message, flagged]).session?.textContent).toBe('Session: Mismatch: the completion row records no session.');
    });

    it('never claims an equal-digest row disagrees when the turn is flagged', () => {
      const flagged = edit(finished, { sessionCorrelationMismatch: true });
      const row = lines(message, [message, flagged]);
      // A row that agrees within a flagged turn gets the quieter flagged marker, not the mismatch one.
      expect(row.session?.getAttribute('data-state')).toBe('flagged');
      expect(row.session?.textContent).toBe('Session: Matches the completion row, but this turn is flagged as mismatched.');
      cleanup();
      expect(lines(flagged, [message, flagged]).session?.textContent)
        .toBe('Session: Mismatch: this turn is flagged as mismatched, although its loaded rows record the same session as the receipt.');
      cleanup();
      expect(lines(flagged, [flagged]).session?.textContent)
        .toBe('Session: Mismatch: this turn is flagged as mismatched; no earlier row with a session is loaded.');
    });
  });

  describe('revision mismatch causes (J1)', () => {
    it('names only the provisional parent when it alone changed', () => {
      const moved = edit(finished, { provisionalParentRevisionIdSha256: '6'.repeat(64), revisionCorrelationMismatch: true });
      const live = lines(message, [message, moved]);
      expect(live.revision?.getAttribute('data-state')).toBe('mismatch');
      expect(live.revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The completion row records a different provisional parent.');
      cleanup();
      expect(lines(moved, [message, moved]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. At completion, the provisional parent differed from what its request named.');
    });

    it('names the canonical baseline when it alone changed, and both when both changed', () => {
      const events = page('events-observation-revision-mismatch.json');
      expect(lines(events[0]!, events).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The completion row records a different canonical baseline.');
      cleanup();
      const both = edit(events[1]!, { provisionalParentRevisionIdSha256: '6'.repeat(64) });
      expect(lines(both, [events[0]!, both]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. At completion, the canonical baseline and provisional parent differed from what its request named.');
    });

    it('does not guess which revision changed when the request rows are not loaded', () => {
      const moved = edit(finished, { baselineRevisionIdSha256: '5'.repeat(64), revisionCorrelationMismatch: true });
      expect(lines(moved, [moved]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references; its earlier rows are not loaded.');
    });
  });

  it('reports revisions the completion could not read as unverified, never as agreement (Sol P1)', () => {
    const events = page('events-observation-revision-unverified.json');
    const completion = lines(events[3]!, events);
    expect(completion.revision?.getAttribute('data-state')).toBe('unverified');
    expect(completion.revision?.textContent).toBe('Repair revisions: Not verified: the completion-time revisions could not be read.');
    cleanup();
    const live = lines(events[1]!, events);
    expect(live.revision?.getAttribute('data-state')).toBe('completion-unverified');
    expect(live.revision?.textContent).toBe('Repair revisions: Recorded; not verified because the completion row could not read the completion-time revisions.');
    expect(live.session?.textContent).toBe('Session: Matches the completion row.');
  });

  it('keeps the session on a page that begins at the attempt\'s validation status row (Sol P2)', () => {
    const [status] = page('events-observation-validation-status.json');
    const { session, revision } = lines(status!, [status!]);
    expect(session?.textContent).toBe('Session: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
    expect(revision?.textContent).toBe('Repair revisions: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
    cleanup();
    expect(lines(status!, [message, finished, status!]).session?.textContent).toBe('Session: Matches the completion row.');
  });

  it('keeps a conflict reported by a live row through its flagged completion (Sol P2)', () => {
    const events = page('events-observation-session-conflict.json');
    expect(lines(events[3]!, events).session?.textContent).toBe('Session: Mismatch: a second session was bound during this turn.');
    cleanup();
    const agreeing = lines(events[1]!, events);
    expect(agreeing.session?.getAttribute('data-state')).toBe('flagged');
    expect(agreeing.session?.textContent).toBe('Session: Matches the completion row, but another row of this turn reports that a second session was bound.');
  });

  describe('round 2 (#2055)', () => {
    const [status] = page('events-observation-validation-status.json') as [Observation];
    const flaggedFinished = edit(finished, { sessionCorrelationMismatch: true });

    it('never counts status rows written after the completion as agreeing earlier rows (O-J5)', () => {
      for (const events of [[flaggedFinished, status], [started, flaggedFinished, status]]) {
        expect(lines(flaggedFinished, events).session?.textContent)
          .toBe('Session: Mismatch: this turn is flagged as mismatched; no earlier row with a session is loaded.');
        cleanup();
        const row = lines(status, events);
        expect(row.session?.getAttribute('data-state')).toBe('flagged');
        expect(row.session?.textContent).toBe('Session: Matches the completion row, but this turn is flagged as mismatched.');
        cleanup();
      }
    });

    it('describes duplicate completions with identical digests and opposite flags as a disagreement (A-J1)', () => {
      const opposite = edit(finished, { sessionCorrelationMismatch: true }, 9);
      expect(lines(message, [message, finished, opposite]).session?.textContent)
        .toBe('Session: Mismatch: this turn has more than one completion row, and they disagree about its session correlation.');
      cleanup();
      const revisionFlag = edit(finished, { revisionCorrelationMismatch: true }, 9);
      expect(lines(finished, [message, finished, revisionFlag]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn has more than one completion row, and they disagree about its revision correlation.');
    });

    it('shows a conflict another row reported before any completion is loaded (A-G-J3)', () => {
      const prefix = page('events-observation-session-conflict.json').slice(0, 3);
      const unrecorded = lines(prefix[0]!, prefix);
      // Rows that do not themselves disagree share the quieter flagged marker, recorded or not.
      expect(unrecorded.session?.getAttribute('data-state')).toBe('flagged');
      expect(unrecorded.session?.textContent)
        .toBe('Session: Not recorded on this row; another row of this turn reports that a second session was bound.');
      cleanup();
      const row = lines(prefix[1]!, prefix);
      expect(row.session?.getAttribute('data-state')).toBe('flagged');
      expect(row.session?.textContent).toBe('Session: Recorded; not yet confirmed, and another row of this turn reports that a second session was bound.');
      cleanup();
      // The reporting row itself keeps the mismatch marker.
      expect(lines(prefix[2]!, prefix).session?.getAttribute('data-state')).toBe('mismatch');
    });

    it('claims agreement only when every earlier row agrees, naming each part any row differs in (A-J6)', () => {
      const flagged = edit(finished, { sessionCorrelationMismatch: true, revisionCorrelationMismatch: true });
      // Row 2 matches the flagged completion; row 3 differs in both session and canonical baseline.
      const differing = edit(tool, { sessionIdSha256: OTHER_SESSION, baselineRevisionIdSha256: '5'.repeat(64) });
      const events = [started, message, differing, flagged];
      const completion = lines(flagged, events);
      expect(completion.session?.textContent)
        .toBe('Session: Mismatch: the receipt records a session that differs from this turn\'s earlier rows.');
      expect(completion.revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. At completion, the canonical baseline differed from what its request named.');
      cleanup();
      const row = lines(differing, events);
      expect(row.session?.textContent).toBe('Session: Mismatch: differs from the session the completion row records.');
      expect(row.revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The completion row records a different canonical baseline.');
      cleanup();
      const parentOnly = edit(tool, { provisionalParentRevisionIdSha256: '6'.repeat(64) });
      expect(lines(flagged, [message, parentOnly, flagged]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. At completion, the provisional parent differed from what its request named.');
    });

    it('describes split differences row by row instead of attributing both to one request (A-J7)', () => {
      const A = '3'.repeat(64), B = '5'.repeat(64), X = '4'.repeat(64), Y = '6'.repeat(64);
      // Earlier pairs (A, Y) and (B, X); the flagged completion (A, X) matches each on one reference.
      const first = edit(message, { baselineRevisionIdSha256: A, provisionalParentRevisionIdSha256: Y });
      const second = edit(tool, { baselineRevisionIdSha256: B, provisionalParentRevisionIdSha256: X });
      const flagged = edit(finished, { baselineRevisionIdSha256: A, provisionalParentRevisionIdSha256: X, revisionCorrelationMismatch: true });
      const split = lines(flagged, [first, second, flagged]);
      expect(split.revision?.getAttribute('data-state')).toBe('mismatch');
      expect(split.revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The canonical baseline differs from one earlier row, and the provisional parent differs from another.');
      cleanup();
      expect(lines(first, [first, second, flagged]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The completion row records a different provisional parent.');
      cleanup();
      expect(lines(second, [first, second, flagged]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. The completion row records a different canonical baseline.');
      cleanup();
      // When one earlier row differs on both references, the request wording stays.
      const both = edit(tool, { baselineRevisionIdSha256: B, provisionalParentRevisionIdSha256: Y });
      expect(lines(flagged, [first, both, flagged]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn recorded conflicting revision references. At completion, the canonical baseline and provisional parent differed from what its request named.');
    });

    it('resolves a turn the same way whatever order the rows arrive in', () => {
      const flagged = edit(finished, { sessionCorrelationMismatch: true });
      const status = edit(page('events-observation-validation-status.json')[0]!, {});
      const ordered = [started, message, flagged, status];
      for (const row of ordered) {
        const expected = turnCorrelation(row, turnCompletions(ordered));
        expect(turnCorrelation(row, turnCompletions([...ordered].reverse()))).toEqual(expected);
        expect(turnCorrelation(row, turnCompletions([status, flagged, message, started]))).toEqual(expected);
      }
      // The status row after the completion still never counts as an agreeing earlier row.
      expect(turnCorrelation(flagged, turnCompletions([status, flagged]))?.session)
        .toEqual({ state: 'completion-flagged', rowsAgree: false });
    });

    it('says an unflagged completion whose receipt has no session records none', () => {
      const bare = edit(finished, { sessionIdSha256: undefined, sessionCorrelationMismatch: undefined });
      expect(lines(bare, [started, bare]).session?.textContent).toBe('Session: Not recorded: the receipt records no session.');
    });

    it('reads the unverified flag from the completion row itself', () => {
      const [, , , unverified] = page('events-observation-revision-unverified.json');
      expect(lines(unverified!, []).revision?.textContent).toBe('Repair revisions: Not verified: the completion-time revisions could not be read.');
    });
  });

  it('scopes the revisions line to repair revisions and points to the separately recorded revision digest (J3)', async () => {
    const runState = page('events-observation-poll.json')[0]!;
    const { session, revision } = lines(runState, [runState]);
    expect(session?.textContent).toBe('Session: Not recorded: not yet known when this row was written.');
    expect(revision?.textContent).toBe('Repair revisions: Not recorded: no repair baseline or provisional parent was named on this row. Its revision digest is listed under Correlation details.');
    fireEvent.click(screen.getByText('Correlation details for sequence 9007199254740993'));
    await screen.findByText('Revision digest');
    const facts = [...document.querySelectorAll('dt')].map(term => [term.textContent, term.nextElementSibling?.textContent]);
    expect(facts).toContainEqual(['Revision digest', `${'d'.repeat(64)}Not compared: this attempt's identities are not loaded.`]);
    expect(facts).toContainEqual(['Canonical baseline revision digest', 'Not recordedNot recorded: this observation has no correlation for this reference.']);
  });

  it('lists baseline and provisional parent as revision references in the disclosure', async () => {
    lines(message, [message, finished]);
    fireEvent.click(screen.getByText(`Correlation details for sequence ${message.sequence}`));
    await screen.findByText('Canonical baseline revision digest');
    const facts = new Map([...document.querySelectorAll('dt')].map(term => [term.textContent, term.nextElementSibling]));
    expect(facts.get('Canonical baseline revision digest')?.textContent).toBe(`${BASELINE}Not compared: this attempt's identities are not loaded.`);
    expect(facts.get('Provisional parent revision digest')?.textContent).toBe(`${PARENT}Not compared: this attempt's identities are not loaded.`);
    expect(facts.get('Canonical baseline revision digest')?.querySelector('code')?.textContent).toBe(BASELINE);
    expect(facts.get('Session digest')?.querySelector('code')?.textContent).toBe(SESSION);
    // A missing reference is plain text, never presented as code.
    expect(facts.get('Tool call digest')?.querySelector('code')).toBeNull();
  });

  it('never confirms a row against another task\'s completion of the same writer and turn (J4)', () => {
    const foreign = edit(finished, { taskIdSha256: 'e'.repeat(64) });
    expect(turnCorrelation(message, turnCompletions([message, foreign]))?.session.state).toBe('awaiting-completion');
    expect(lines(message, [message, foreign]).session?.textContent)
      .toBe('Session: Recorded; not yet confirmed because the completion row for this turn is not loaded.');
    cleanup();
    const otherWriter = structuredClone(finished); otherWriter.payload.writerId = 'writer_fixture_2';
    expect(turnCorrelation(message, turnCompletions([otherWriter]))?.session.state).toBe('awaiting-completion');
  });

  describe('duplicate completion rows (G-J4)', () => {
    it('keeps agreeing duplicates confirmed', () => {
      const again = edit(finished, {}, 9);
      expect(lines(message, [message, finished, again]).session?.textContent).toBe('Session: Matches the completion row.');
      cleanup();
      expect(lines(again, [message, finished, again]).revision?.textContent).toBe('Repair revisions: Recorded at completion.');
    });

    it('marks every row of the turn when duplicates disagree instead of keeping the last', () => {
      const session = edit(finished, { sessionIdSha256: OTHER_SESSION }, 9);
      for (const row of [message, finished, session]) {
        const line = lines(row, [message, finished, session]);
        expect(line.session?.getAttribute('data-state')).toBe('mismatch');
        expect(line.session?.textContent).toBe('Session: Mismatch: this turn has more than one completion row, and they disagree about its session correlation.');
        expect(line.revision?.textContent).not.toContain('Mismatch');
        cleanup();
      }
      const revision = edit(finished, { baselineRevisionIdSha256: '5'.repeat(64) }, 9);
      expect(lines(message, [message, finished, revision]).revision?.textContent)
        .toBe('Repair revisions: Mismatch: this turn has more than one completion row, and they disagree about its revision correlation.');
    });
  });

  it('marks mismatches with a presentation state and no alert role', () => {
    const rebound = edit(tool, { sessionCorrelationMismatch: true });
    const { container, session } = lines(rebound, [rebound]);
    expect(session?.classList.contains('activity-correlation')).toBe(true);
    expect(session?.getAttribute('data-state')).toBe('mismatch');
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(session?.getAttribute('role')).toBeNull();
  });

  describe('additive v1 variants', () => {
    it('shows recorded commitments with plain wording and their digests only in a disclosure', async () => {
      const { session, revision } = lines(event('event-message-correlated.json'), []);
      expect(session?.textContent).toBe('Session: Recorded.');
      expect(revision?.textContent).toBe('Revision: Not recorded.');
      // The summary carries the sequence, so each row's disclosure has a unique accessible name.
      fireEvent.click(screen.getByText('Correlation details for sequence 9007199254740993'));
      await screen.findByText('Session digest');
      const facts = [...document.querySelectorAll('dt')].map(term => [term.textContent, term.nextElementSibling?.textContent]);
      expect(facts).toEqual([['Session digest', SESSION]]);
    });

    it('presents an evidence revision as an ID, not a digest', () => {
      const { session, revision } = lines(event('event-evidence-correlation-unknown.json'), []);
      expect(session?.textContent).toBe('Session: Not recorded.');
      expect(revision?.textContent).toBe('Evidence revision: Names revision ID revision_example_1.');
    });

    it('hides both lines when nothing is recorded', () => {
      const { session, revision } = lines(event('event-run-state.json'), []);
      expect(session).toBeNull();
      expect(revision).toBeNull();
    });
  });

  it('omits the correlation lines on rows that belong to no task turn', () => {
    const phase = edit(page('events-observation-poll.json')[0]!, { turnId: undefined });
    const { session, revision } = lines(phase, [phase]);
    expect(session).toBeNull();
    expect(revision).toBeNull();
  });
});
