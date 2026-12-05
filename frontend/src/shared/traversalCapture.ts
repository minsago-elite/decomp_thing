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

/** A duplicate history entry can commit without popstate or a router render. Deliver that traversal on success. */
export function listenForEntryTraversal(captures: Set<() => void> | null, listener: () => void, reset?: () => void) {
  const navigation = window.navigation;
  let duplicate: string | null = null;
  const clear = () => { duplicate = null; reset?.(); };
  const onNavigate = (event: NavigateEvent) => {
    clear();
    if (event.navigationType === 'traverse' && event.destination.url === window.location.href)
      duplicate = event.destination.url;
  };
  const onSuccess = () => {
    const committed = duplicate === window.location.href;
    duplicate = null;
    if (committed) listener();
  };
  const unsubscribe = listenForTraversal(captures, () => {
    duplicate = null;
    listener();
  });
  navigation?.addEventListener('navigate', onNavigate);
  navigation?.addEventListener('navigateerror', clear);
  navigation?.addEventListener('navigatesuccess', onSuccess);
  return () => {
    unsubscribe();
    navigation?.removeEventListener('navigate', onNavigate);
    navigation?.removeEventListener('navigateerror', clear);
    navigation?.removeEventListener('navigatesuccess', onSuccess);
  };
}
