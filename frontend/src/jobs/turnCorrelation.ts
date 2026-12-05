import type { WebEvent } from '../api/generated';

/**
 * Session and revision correlation of one Activity row, resolved through its turn. The journal
 * stamps a task's rows with the session the harness bound and the revisions its request named;
 * the turn's completion row states the receipt's session and the completion-time revisions.
 * A row never borrows a commitment from another row: an absent value stays "not recorded".
 * Each mismatch state names its own cause, so a row is never described as disagreeing with a
 * value it actually shares.
 */
export type RevisionPart = 'baseline' | 'parent' | 'both';

export type SessionCorrelation =
  | { state: 'not-recorded' }
  | { state: 'known-at-completion' }
  | { state: 'awaiting-completion' }
  | { state: 'confirmed' }
  | { state: 'completion' }
  | { state: 'recorded' }
  /** A live row whose writer saw a second session bound during this turn. */
  | { state: 'session-conflict' }
  /** The completion row's session differs from (or is absent beside) the earlier rows' session. */
  | { state: 'receipt-differs'; receiptRecorded: boolean }
  /** The flagged completion row, whose earlier rows are not loaded or do not explain the flag. */
  | { state: 'completion-flagged'; rowsAgree: boolean }
  /** A live row whose session differs from the completion row's. */
  | { state: 'row-differs'; completionRecorded: boolean }
  /** A row that does not itself disagree, in a turn its completion row flags. */
  | { state: 'turn-flagged'; recorded: boolean }
  /** Another row of this turn reported a second session binding; this row does not itself disagree. */
  | { state: 'turn-conflict'; recorded: boolean; completionLoaded: boolean }
  /** The unflagged completion row's receipt records no session. */
  | { state: 'receipt-unrecorded' }
  /** The turn has more than one completion row and they disagree about the session. */
  | { state: 'duplicate-completion' };

export type RevisionCorrelation =
  | { state: 'not-recorded'; separateRevision: boolean }
  | { state: 'known-at-completion' }
  | { state: 'awaiting-completion' }
  | { state: 'confirmed' }
  | { state: 'completion' }
  | { state: 'recorded' }
  | { state: 'evidence-revision'; revisionId: string }
  /** The completion row's revisions differ from those the request named (part known when loaded). */
  /**
   * `split`: different earlier rows each differ from the completion on a different reference, and no
   * single row differs on both, so no one request is said to differ on both.
   */
  | { state: 'completion-differs'; part: RevisionPart | 'split' | 'missing' | null; rowsAgree: boolean }
  | { state: 'row-differs'; part: RevisionPart; completionRecorded: boolean }
  | { state: 'turn-flagged'; recorded: boolean }
  | { state: 'duplicate-completion' }
  /** The completion could not read its revisions, so agreement is not established either way. */
  | { state: 'unverified' }
  | { state: 'completion-unverified' };

export type RevisionScope = 'repair' | 'revision' | 'evidence';

export interface TurnCorrelation { session: SessionCorrelation; revision: RevisionCorrelation; revisionScope: RevisionScope }

const mismatchStates = new Set(['session-conflict', 'receipt-differs', 'completion-flagged', 'row-differs', 'completion-differs',
  'duplicate-completion']);
/** A row that agrees itself but belongs to a turn flagged as mismatched. */
export function isFlagged(correlation: SessionCorrelation | RevisionCorrelation): boolean {
  return correlation.state === 'turn-flagged' || correlation.state === 'turn-conflict';
}
/** Every mismatch cause shares one presentation state; the cause stays in the copy. */
export function isMismatch(correlation: SessionCorrelation | RevisionCorrelation): boolean {
  return mismatchStates.has(correlation.state);
}

interface Revisions { baseline: string; parent: string | undefined }

interface Turn {
  completion?: {
    session: string | undefined; revisions: Revisions | undefined; sessionFlagged: boolean; revisionFlagged: boolean;
    revisionUnverified: boolean;
    /** Another completion row for this turn disagreed; its value is never silently replaced. */
    sessionDuplicate: boolean; revisionDuplicate: boolean;
  };
  /** Every session carried by rows written before the turn's completion, and whether any reported a second binding. */
  rowSessions: Set<string>;
  conflictSeen: boolean;
  /** Every revision pair carried by rows written before the turn's completion (the request names one). */
  requested: Map<string, Revisions>;
}

/** The loaded page's turns, keyed by writer, turn and task. */
export type TurnCompletions = ReadonlyMap<string, Turn>;

type Fields = Extract<WebEvent, { type: 'workflow.observation' }>['payload']['fields'];

const sha256 = /^[a-f0-9]{64}$/;
function digest(value: unknown): string | undefined {
  return typeof value === 'string' && sha256.test(value) ? value : undefined;
}

function revisions(fields: Fields): Revisions | undefined {
  const baseline = digest(fields.baselineRevisionIdSha256);
  return baseline ? { baseline, parent: digest(fields.provisionalParentRevisionIdSha256) } : undefined;
}

function differingPart(left: Revisions, right: Revisions | undefined): RevisionPart | null {
  const baseline = left.baseline !== right?.baseline, parent = left.parent !== right?.parent;
  return baseline && parent ? 'both' : baseline ? 'baseline' : parent ? 'parent' : null;
}

function sameRevisions(left: Revisions | undefined, right: Revisions | undefined): boolean {
  return left?.baseline === right?.baseline && left?.parent === right?.parent;
}

/** A match requires the same writer, turn and task; a turn identifier alone never links two tasks. */
function turnKey(event: WebEvent): string | undefined {
  if (event.type !== 'workflow.observation') return undefined;
  const { turnId, taskIdSha256 } = event.payload.fields;
  return turnId && taskIdSha256 ? `${event.payload.writerId}\n${turnId}\n${taskIdSha256}` : undefined;
}

/** Journal order; the client delivers ascending pages, and this guard keeps the result order-independent. */
function inJournalOrder(events: readonly WebEvent[]): readonly WebEvent[] {
  const sequence = (event: WebEvent) => event.sequence === null ? -1n : BigInt(event.sequence);
  for (let index = 1; index < events.length; index += 1) {
    if (sequence(events[index - 1]!) > sequence(events[index]!)) {
      return [...events].sort((left, right) => { const a = sequence(left), b = sequence(right); return a < b ? -1 : a > b ? 1 : 0; });
    }
  }
  return events;
}

export function turnCompletions(events: readonly WebEvent[]): TurnCompletions {
  const turns = new Map<string, Turn>();
  for (const event of inJournalOrder(events)) {
    const key = turnKey(event);
    if (!key || event.type !== 'workflow.observation') continue;
    const fields = event.payload.fields;
    const turn = turns.get(key) ?? { rowSessions: new Set<string>(), conflictSeen: false, requested: new Map<string, Revisions>() };
    turns.set(key, turn);
    if (event.payload.observationKind === 'agent_finished') {
      const next = {
        session: digest(fields.sessionIdSha256), revisions: revisions(fields),
        sessionFlagged: fields.sessionCorrelationMismatch === true, revisionFlagged: fields.revisionCorrelationMismatch === true,
        revisionUnverified: fields.revisionCorrelationUnverified === true,
      };
      const previous = turn.completion;
      if (!previous) {
        turn.completion = { ...next, sessionDuplicate: false, revisionDuplicate: false };
      } else {
        // A repeated completion (another page, a replay or a stream) that agrees changes nothing;
        // one that disagrees makes that dimension of the whole turn a mismatch.
        if (previous.session !== next.session || previous.sessionFlagged !== next.sessionFlagged) previous.sessionDuplicate = true;
        if (!sameRevisions(previous.revisions, next.revisions) || previous.revisionFlagged !== next.revisionFlagged
          || previous.revisionUnverified !== next.revisionUnverified) previous.revisionDuplicate = true;
      }
      continue;
    }
    // Pages ascend. Rows after the completion (validation status rows) copy its values, so they
    // never count as independent evidence that earlier rows agree with it.
    if (turn.completion) continue;
    const session = digest(fields.sessionIdSha256);
    if (session) turn.rowSessions.add(session);
    const named = revisions(fields);
    if (named) turn.requested.set(`${named.baseline}/${named.parent ?? ''}`, named);
    if (fields.sessionCorrelationMismatch === true) turn.conflictSeen = true;
  }
  return turns;
}

function completionSession(own: string | undefined, turn: Turn | undefined, flagged: boolean): SessionCorrelation {
  if (turn?.completion?.sessionDuplicate) return { state: 'duplicate-completion' };
  if (turn?.conflictSeen) return { state: 'session-conflict' };
  // Agreement is claimed only when every earlier recorded session equals the receipt's.
  const sessions = [...turn?.rowSessions ?? []];
  if (sessions.some(session => session !== own)) return { state: 'receipt-differs', receiptRecorded: own !== undefined };
  if (!flagged) return own ? { state: 'completion' } : { state: 'receipt-unrecorded' };
  return { state: 'completion-flagged', rowsAgree: sessions.length > 0 };
}

function rowSession(own: string | undefined, turn: Turn | undefined, flagged: boolean): SessionCorrelation {
  if (flagged) return { state: 'session-conflict' };
  const completion = turn?.completion;
  if (completion?.sessionDuplicate) return { state: 'duplicate-completion' };
  if (completion && own && own !== completion.session) return { state: 'row-differs', completionRecorded: completion.session !== undefined };
  // A conflict another row already reported is shown even before any completion is loaded.
  if (turn?.conflictSeen) return { state: 'turn-conflict', recorded: own !== undefined, completionLoaded: completion !== undefined };
  if (!completion) return own ? { state: 'awaiting-completion' } : { state: 'not-recorded' };
  if (completion.sessionFlagged) return { state: 'turn-flagged', recorded: own !== undefined };
  if (!own) return completion.session ? { state: 'known-at-completion' } : { state: 'not-recorded' };
  return { state: 'confirmed' };
}

function completionRevision(own: Revisions | undefined, turn: Turn | undefined, flagged: boolean, unverified: boolean,
  separate: boolean): RevisionCorrelation {
  if (turn?.completion?.revisionDuplicate) return { state: 'duplicate-completion' };
  if (unverified) return { state: 'unverified' };
  // Name every part that any earlier row's revisions differ in; agreement needs all of them equal.
  const requested = [...turn?.requested.values() ?? []];
  if (!own && requested.length > 0) return { state: 'completion-differs', part: 'missing', rowsAgree: false };
  const parts = own ? requested.map(named => differingPart(named, own)).filter(part => part !== null) : [];
  const baseline = parts.some(part => part !== 'parent'), parent = parts.some(part => part !== 'baseline');
  const part: RevisionPart | 'split' | null = baseline && parent ? parts.includes('both') ? 'both' : 'split'
    : baseline ? 'baseline' : parent ? 'parent' : null;
  if (!flagged && part === null) return own ? { state: 'completion' } : { state: 'not-recorded', separateRevision: separate };
  return { state: 'completion-differs', part, rowsAgree: part === null && own !== undefined && requested.length > 0 };
}

function rowRevision(own: Revisions | undefined, turn: Turn | undefined, separate: boolean): RevisionCorrelation {
  const completion = turn?.completion;
  if (completion?.revisionDuplicate) return { state: 'duplicate-completion' };
  if (!completion) return own ? { state: 'awaiting-completion' } : { state: 'not-recorded', separateRevision: separate };
  if (completion.revisionUnverified) return own ? { state: 'completion-unverified' } : { state: 'not-recorded', separateRevision: separate };
  const part = own ? differingPart(own, completion.revisions) : null;
  if (own && part) return { state: 'row-differs', part, completionRecorded: completion.revisions !== undefined };
  if (completion.revisionFlagged) return { state: 'turn-flagged', recorded: own !== undefined };
  if (!own) return completion.revisions ? { state: 'known-at-completion' } : { state: 'not-recorded', separateRevision: separate };
  return { state: 'confirmed' };
}

/** Correlation for a row, or null when the row belongs to no task turn or records nothing to show. */
export function turnCorrelation(event: WebEvent, completions: TurnCompletions): TurnCorrelation | null {
  if (event.type === 'agent.message' || event.type === 'run.state' || event.type === 'evidence.available') {
    // Additive v1 correlation on non-journal variants: null or absent is not recorded.
    const payload: { sessionIdSha256?: string | null; revisionIdSha256?: string | null; revisionId?: string | null } = event.payload;
    const session: SessionCorrelation = digest(payload.sessionIdSha256) ? { state: 'recorded' } : { state: 'not-recorded' };
    // Evidence names its revision by opaque ID, which is not a commitment and is presented as an ID.
    const revision: RevisionCorrelation = event.type === 'evidence.available'
      ? payload.revisionId ? { state: 'evidence-revision', revisionId: payload.revisionId } : { state: 'not-recorded', separateRevision: false }
      : digest(payload.revisionIdSha256) ? { state: 'recorded' } : { state: 'not-recorded', separateRevision: false };
    if (session.state === 'not-recorded' && revision.state === 'not-recorded') return null;
    return { session, revision, revisionScope: event.type === 'evidence.available' ? 'evidence' : 'revision' };
  }
  if (event.type !== 'workflow.observation') return null;
  const fields = event.payload.fields;
  const ownSession = digest(fields.sessionIdSha256);
  const separate = digest(fields.revisionIdSha256) !== undefined;
  const key = turnKey(event);
  if (!key) {
    if (!ownSession) return null;
    return { session: { state: 'recorded' }, revision: { state: 'not-recorded', separateRevision: separate }, revisionScope: 'repair' };
  }
  const turn = completions.get(key);
  const own = revisions(fields);
  if (event.payload.observationKind === 'agent_finished') {
    return {
      session: completionSession(ownSession, turn, fields.sessionCorrelationMismatch === true),
      revision: completionRevision(own, turn, fields.revisionCorrelationMismatch === true,
        fields.revisionCorrelationUnverified === true, separate),
      revisionScope: 'repair',
    };
  }
  return {
    session: rowSession(ownSession, turn, fields.sessionCorrelationMismatch === true),
    revision: rowRevision(own, turn, separate),
    revisionScope: 'repair',
  };
}
