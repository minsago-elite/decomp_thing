import { createContext } from 'preact';

/** The shell's popstate listener runs before LocationProvider renders. Lazy panels subscribe here. */
export const TraversalCapture = createContext<Set<() => void> | null>(null);

export function listenForTraversal(captures: Set<() => void> | null, listener: () => void) {
  if (captures) {
    captures.add(listener);
    return () => { captures.delete(listener); };
  }
  window.addEventListener('popstate', listener, true);
  return () => window.removeEventListener('popstate', listener, true);
}
