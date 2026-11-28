/** Every owner of attempt query state reads and writes at most this many characters of query text (#495). */
export const MAX_ADDRESS_QUERY = 4096;

/** The query is longer than every owner reads, so this owner's saved keys are not interpreted. */
export class AddressTooLong extends Error {
  override name = 'AddressTooLong';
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
