/** Every owner of attempt query state reads and writes at most this many characters of query text (#495). */
export const MAX_ADDRESS_QUERY = 4096;

/** The query is longer than every owner reads, so this owner's saved keys are not interpreted. */
export class AddressTooLong extends Error {
  override name = 'AddressTooLong';
}

/** Rewrite one panel's keys without re-encoding the rest of the browser address. */
export function replaceOwnedQuery(current: string, owns: (key: string) => boolean, next: URLSearchParams): string {
  const query = current.replace(/^\?/, '');
  const fields = query ? query.split('&') : [];
  const retained = fields.filter(field => {
    const [rawKey = ''] = field.split('=', 1);
    // Use the reader's form decoding for aliases, including malformed percent escapes.
    const key = /[%+]/.test(rawKey) ? new URLSearchParams('key=' + rawKey).get('key') ?? '' : rawKey;
    return !owns(key);
  });
  const replacement = next.toString();
  if (replacement) retained.push(replacement);
  const encoded = retained.join('&');
  const search = encoded ? '?' + encoded : '';
  if (search.length > MAX_ADDRESS_QUERY) throw new AddressTooLong();
  return search;
}

/**
 * An over-long query is explained only by an owner whose keys it carries; for every other owner it is simply absent
 * state, never an invalid selection. Throws AddressTooLong for an owner with keys in an over-long query.
 */
export function ownsQuery(search: string, keys: (key: string) => boolean): URLSearchParams | null {
  const params = new URLSearchParams(search);
  if (![...params.keys()].some(keys)) return null;
  if (search.length > MAX_ADDRESS_QUERY) throw new AddressTooLong();
  return params;
}
