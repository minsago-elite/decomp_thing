import { useLayoutEffect, useRef } from 'preact/hooks';
import { useLocation } from 'preact-iso/router';
import type { RefObject } from 'preact';

/**
 * Back and Forward between entries of one route re-render it in place; the shell moves focus only when the pathname
 * changes (#495). When such a traversal removes or disables the control focused inside `root`, focus moves to the
 * control `destination` chooses from the address left (`from`) and the address restored (`to`), and that control is
 * scrolled into view. Focus that survives is kept, and restored to that control if the browser unfocused it for the
 * traversal; focus that something else already moved is left alone.
 *
 * `ready` is false while the restored entry is still being read; the check waits until its content has settled, so a
 * control disabled or removed by that read is handled too.
 */
export function useTraversalFocus(root: RefObject<Element>, location: string,
  destination: (from: string, to: string) => HTMLElement | null | undefined, ready = true) {
  const rendered = useRef(location);
  const pending = useRef<{ from: string; focused: Element } | null>(null);
  // The control inside `root` that last lost focus to nothing. In Chrome the router's own popstate listener, registered
  // before this one, has already rendered the restored entry and removed or replaced that control by the time this
  // hook sees popstate, so the document is focused then; this remembered control stands in for it.
  const unfocused = useRef<Element | null>(null);
  const choose = useRef(destination); choose.current = destination;
  useLayoutEffect(() => {
    // A deliberate press on the page decides where focus goes; it is never remembered as focus to restore.
    let pressing = false;
    const press = () => { pressing = true; pending.current = null; unfocused.current = null; setTimeout(() => { pressing = false; }, 0); };
    const into = () => {
      // A reader can move to another control and blur it again before a slow read settles.
      pending.current = null;
      unfocused.current = null;
    };
    const out = (event: FocusEvent) => {
      const target = event.target;
      unfocused.current = !pressing && event.relatedTarget === null && target instanceof Element && root.current?.contains(target)
        ? target : null;
    };
    // Capture before the router renders the restored entry, while the departing control is still in the document.
    const capture = () => {
      const active = document.activeElement;
      const focused = active instanceof Element && active !== document.body ? active : unfocused.current;
      pending.current = focused && root.current?.contains(focused) ? { from: rendered.current, focused } : null;
    };
    // In Chrome the router's earlier popstate listener has rendered the restored entry before this one runs, so the
    // address left is no longer the rendered one here. The Navigation API traverse event precedes that render and is
    // the capture point where available; popstate is the fallback and is then skipped for that traversal.
    const navigation = (window as { navigation?: EventTarget }).navigation;
    let navigated = false;
    const onNavigate = (event: Event) => {
      if ((event as Event & { navigationType?: string }).navigationType !== 'traverse') return;
      navigated = true; capture();
    };
    const onPopstate = () => {
      if (navigated) navigated = false; else capture();
      // A traversal that leaves this owner's address unchanged has nothing to restore; it must not linger and act on a
      // later, unrelated change.
      if (pending.current?.from === window.location.search) pending.current = null;
    };
    document.addEventListener('pointerdown', press, true);
    document.addEventListener('mousedown', press, true);
    document.addEventListener('focusin', into, true);
    document.addEventListener('focusout', out, true);
    navigation?.addEventListener('navigate', onNavigate);
    window.addEventListener('popstate', onPopstate, true);
    return () => {
      document.removeEventListener('pointerdown', press, true);
      document.removeEventListener('mousedown', press, true);
      document.removeEventListener('focusin', into, true);
      document.removeEventListener('focusout', out, true);
      navigation?.removeEventListener('navigate', onNavigate);
      window.removeEventListener('popstate', onPopstate, true);
    };
  }, [root]);
  useLayoutEffect(() => {
    rendered.current = location;
    const traversal = pending.current;
    if (traversal === null || traversal.from === location || !ready) return;
    pending.current = null;
    const { focused } = traversal, active = document.activeElement;
    const unowned = active === null || active === document.body;
    if (!unowned && active !== focused && active.isConnected) return;
    // A control that survives keeps focus, and gets it back if the browser unfocused it for the traversal.
    if (focused.isConnected && !focused.matches(':disabled')) {
      if (unowned && focused instanceof HTMLElement) focused.focus();
      return;
    }
    choose.current(traversal.from, location)?.focus();
  });
}

/**
 * Back and Forward between entries of one attempt route restore each entry's scroll position, which can leave the
 * surviving focused element, such as the route heading, off screen. Once the traversal settles this brings the focused
 * element back into view with the least scrolling (#495). A pathname traversal keeps the shell's own heading policy.
 */
export function useFocusInViewAfterTraversal() {
  const { path, url } = useLocation();
  // What this view last rendered, so a traversal can be recognized as staying on it, whenever its event arrives.
  const rendered = useRef({ path, url }); rendered.current = { path, url };
  const pending = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reveal = () => {
    const active = document.activeElement;
    if (!(active instanceof HTMLElement) || active === document.body || !active.isConnected) return;
    const rect = active.getBoundingClientRect();
    if (rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight) return;
    active.scrollIntoView?.({ block: 'nearest' });
  };
  // Check after the restored render, and once more after the traversal's task for a viewport restored after it.
  const settle = () => {
    reveal();
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = setTimeout(() => { timer.current = null; reveal(); }, 0);
  };
  const settleRef = useRef(settle); settleRef.current = settle;
  useLayoutEffect(() => {
    const here = () => window.location.pathname.replace(/\/+$/g, '') || '/';
    const navigation = (window as { navigation?: EventTarget }).navigation;
    let navigated = false;
    const onNavigate = (event: Event) => {
      const traversal = event as Event & { navigationType?: string; destination?: { url: string } };
      if (traversal.navigationType !== 'traverse' || !traversal.destination) return;
      navigated = true;
      // The destination is known before the router renders it; the check runs once that render commits.
      if ((new URL(traversal.destination.url).pathname.replace(/\/+$/g, '') || '/') === here()) pending.current = true;
    };
    const settleIfRendered = () => {
      if (rendered.current.url !== window.location.pathname + window.location.search) return;
      pending.current = false;
      settleRef.current();
    };
    const onPopstate = () => {
      if (navigated) {
        navigated = false;
        if (!pending.current) return;
      }
      if (here() !== rendered.current.path) return;
      pending.current = true;
      settleIfRendered();
    };
    // A duplicate entry need not change router state or dispatch popstate. Its committed
    // navigation still restores scroll, so check the existing focused element afterwards.
    const onSuccess = () => {
      navigated = false;
      if (pending.current && here() === rendered.current.path) settleIfRendered();
    };
    navigation?.addEventListener('navigate', onNavigate);
    navigation?.addEventListener('navigatesuccess', onSuccess);
    window.addEventListener('popstate', onPopstate, true);
    return () => {
      navigation?.removeEventListener('navigate', onNavigate);
      navigation?.removeEventListener('navigatesuccess', onSuccess);
      window.removeEventListener('popstate', onPopstate, true);
      if (timer.current !== null) clearTimeout(timer.current);
    };
  }, []);
  useLayoutEffect(() => {
    if (!pending.current) return;
    pending.current = false;
    settle();
  }, [url]);
}
