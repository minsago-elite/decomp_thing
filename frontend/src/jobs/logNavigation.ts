import { AddressTooLong, MAX_ADDRESS_QUERY, ownsQuery } from '../shared/addressLength';

/**
 * A build-log position saved in the attempt Build log address (#495): the recording's SHA-256 and a one-based line.
 * Only these public identities enter history, never log text or search input. Restoring reads that exact
 * recording; other bytes are reported, never shown in its place.
 */
export type LogPosition = { sourceSha256: string; line: bigint };

const DIGEST_KEY = 'log', LINE_KEY = 'logLine';
const SHA = /^[a-f0-9]{64}$/;
// The server addresses log lines with at most nine digits; a saved line outside that range can never be read.
const LINE = /^[1-9][0-9]{0,8}$/;

function invalidPosition(): never { throw new Error('The saved build-log position is invalid.'); }

/** Read only the log keys; null means the newest lines. Throws for malformed keys and AddressTooLong when unread. */
export function logLocation(search: string): LogPosition | null {
  const params = ownsQuery(search, key => key === DIGEST_KEY || key === LINE_KEY);
  if (params === null) return null;
  const digests = params.getAll(DIGEST_KEY), lines = params.getAll(LINE_KEY);
  const [sourceSha256] = digests, [line] = lines;
  if (digests.length !== 1 || lines.length !== 1 || sourceSha256 === undefined || line === undefined
    || !SHA.test(sourceSha256) || !LINE.test(line)) return invalidPosition();
  return { sourceSha256, line: BigInt(line) };
}

export function samePosition(first: LogPosition | null, second: LogPosition | null): boolean {
  return first === null || second === null ? first === second
    : first.sourceSha256 === second.sourceSha256 && first.line === second.line;
}

/** Replace only the log keys; a position that would take the query past the shared limit throws AddressTooLong. */
export function logRouteSearch(current: string, next: LogPosition | null): string {
  const params = new URLSearchParams(current);
  params.delete(DIGEST_KEY); params.delete(LINE_KEY);
  if (next !== null) { params.set(DIGEST_KEY, next.sourceSha256); params.set(LINE_KEY, next.line.toString()); }
  const encoded = params.toString(), search = encoded ? `?${encoded}` : '';
  if (next !== null && search.length > MAX_ADDRESS_QUERY) throw new AddressTooLong();
  if (!samePosition(logLocation(search), next)) return invalidPosition();
  return search;
}
