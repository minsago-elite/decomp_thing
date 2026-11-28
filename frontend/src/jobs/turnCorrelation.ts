import type { WebEvent } from '../api/generated';

/**
 * Session and revision correlation of one Activity row, resolved through its turn. The journal
 * stamps a task's rows with the session the harness bound and the revisions its request named;
 * the turn's completion row states the receipt's session and the completion-time revisions.
 * A row never borrows a commitment from another row: an absent value stays "not yet known".
 */
export type TurnCorrelationState =
  | { state: 'not-yet-known' }
  | { state: 'known-at-completion'; digest: string }
  | { state: 'awaiting-completion'; digest: string }
  | { state: 'confirmed'; digest: string }
  | { state: 'completion'; digest: string }
  | { state: 'recorded'; digest: string }
  | { state: 'mismatch'; digest: string | null };

export interface TurnCorrelation { session: TurnCorrelationState; revision: TurnCorrelationState }

/** A compared value: `key` is what must agree, `shown` is the commitment a reader sees. */
interface Value { key: string; shown: string }

interface Completion {
  session: Value | undefined;
  revision: Value | undefined;
  sessionMismatch: boolean;
  revisionMismatch: boolean;
}

/** Completion rows among the loaded events, keyed by their writer and turn. */
export type TurnCompletions = ReadonlyMap<string, Completion>;

type Fields = Extract<WebEvent, { type: 'workflow.observation' }>['payload']['fields'];

const sha256 = /^[a-f0-9]{64}$/;
function digest(value: unknown): string | undefined {
  return typeof value === 'string' && sha256.test(value) ? value : undefined;
}

function sessionValue(fields: Fields): Value | undefined {
  const session = digest(fields.sessionIdSha256);
  return session ? { key: session, shown: session } : undefined;
}

/** The baseline is shown; it must agree together with the provisional parent when one is named. */
function revisionValue(fields: Fields): Value | undefined {
  const baseline = digest(fields.baselineRevisionIdSha256);
  if (!baseline) return undefined;
  const parent = digest(fields.provisionalParentRevisionIdSha256);
  return { key: parent ? `${baseline}/${parent}` : baseline, shown: baseline };
}

function turnKey(event: WebEvent): string | undefined {
  if (event.type !== 'workflow.observation') return undefined;
  const turn = event.payload.fields.turnId;
  return turn ? `${event.payload.writerId}\n${turn}` : undefined;
}

export function turnCompletions(events: readonly WebEvent[]): TurnCompletions {
  const completions = new Map<string, Completion>();
  for (const event of events) {
    if (event.type !== 'workflow.observation' || event.payload.observationKind !== 'agent_finished') continue;
    const key = turnKey(event);
    if (!key) continue;
    const fields = event.payload.fields;
    completions.set(key, {
      session: sessionValue(fields),
      revision: revisionValue(fields),
      sessionMismatch: fields.sessionCorrelationMismatch === true,
      revisionMismatch: fields.revisionCorrelationMismatch === true,
    });
  }
  return completions;
}

function resolve(
  own: Value | undefined,
  completion: { value: Value | undefined; mismatch: boolean } | undefined,
  isCompletion: boolean,
  flagged: boolean,
): TurnCorrelationState {
  if (flagged) return { state: 'mismatch', digest: own?.shown ?? null };
  if (isCompletion) return own ? { state: 'completion', digest: own.shown } : { state: 'not-yet-known' };
  if (!completion) return own ? { state: 'awaiting-completion', digest: own.shown } : { state: 'not-yet-known' };
  if (!own) return completion.value ? { state: 'known-at-completion', digest: completion.value.shown } : { state: 'not-yet-known' };
  if (completion.mismatch || own.key !== completion.value?.key) return { state: 'mismatch', digest: own.shown };
  return { state: 'confirmed', digest: own.shown };
}

/** Correlation for a row, or null when the row belongs to no task turn. */
export function turnCorrelation(event: WebEvent, completions: TurnCompletions): TurnCorrelation | null {
  if (event.type === 'agent.message' || event.type === 'run.state' || event.type === 'evidence.available') {
    // Additive v1 correlation on non-journal variants: null or absent is not yet known.
    const payload: { sessionIdSha256?: string | null; revisionIdSha256?: string | null; revisionId?: string | null } = event.payload;
    const session = digest(payload.sessionIdSha256);
    // Evidence names its revision by opaque ID; the other variants commit to it.
    const revision = event.type === 'evidence.available' ? payload.revisionId ?? undefined : digest(payload.revisionIdSha256);
    return {
      session: session ? { state: 'recorded', digest: session } : { state: 'not-yet-known' },
      revision: revision ? { state: 'recorded', digest: revision } : { state: 'not-yet-known' },
    };
  }
  const key = turnKey(event);
  if (event.type !== 'workflow.observation' || !key) return null;
  const fields = event.payload.fields;
  const isCompletion = event.payload.observationKind === 'agent_finished';
  const completion = isCompletion ? undefined : completions.get(key);
  return {
    session: resolve(sessionValue(fields),
      completion && { value: completion.session, mismatch: completion.sessionMismatch }, isCompletion,
      fields.sessionCorrelationMismatch === true),
    revision: resolve(revisionValue(fields),
      completion && { value: completion.revision, mismatch: completion.revisionMismatch }, isCompletion,
      fields.revisionCorrelationMismatch === true),
  };
}
