import { listenForTraversal, TraversalCapture } from './traversalCapture';
import { useContext, useLayoutEffect, useRef } from 'preact/hooks';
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
  const captures = useContext(TraversalCapture);
  const rendered = useRef(location);
  const pending = useRef<{ from: string; to: string; focused: Element } | null>(null);
  // A browser may blur the departing control before dispatching popstate.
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
      const from = rendered.current, to = window.location.search;
      pending.current = from !== to && focused && root.current?.contains(focused) ? { from, to, focused } : null;
    };
    document.addEventListener('pointerdown', press, true);
    document.addEventListener('mousedown', press, true);
    document.addEventListener('focusin', into, true);
    document.addEventListener('focusout', out, true);
    const unsubscribe = listenForTraversal(captures, capture);
    return () => {
      document.removeEventListener('pointerdown', press, true);
      document.removeEventListener('mousedown', press, true);
      document.removeEventListener('focusin', into, true);
      document.removeEventListener('focusout', out, true);
      unsubscribe();
    };
  }, [captures, root]);
  useLayoutEffect(() => {
    rendered.current = location;
    const traversal = pending.current;
    if (!traversal) return;
    if (window.location.search !== traversal.to) { pending.current = null; return; }
    if (location !== traversal.to) return;
    if (!ready) return;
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
  const captures = useContext(TraversalCapture);
  const { path, url } = useLocation();
  // What this view last rendered, so a traversal can be recognized as staying on it, whenever its event arrives.
  const rendered = useRef({ path, url }); rendered.current = { path, url };
  const hash = useRef(window.location.hash);
  const pending = useRef<string | null>(null);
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
    // A committed duplicate entry can restore scroll without a popstate or a router render.
    let duplicate: string | null = null;
    const clear = () => {
      duplicate = null;
      pending.current = null;
      if (timer.current !== null) clearTimeout(timer.current);
    };
    const rememberHash = () => { hash.current = window.location.hash; };
    const onNavigate = (event: Event) => {
      clear();
      const traversal = event as Event & { navigationType?: string; destination?: { url: string } };
      if (traversal.navigationType === 'traverse' && traversal.destination?.url === window.location.href)
        duplicate = window.location.href;
    };
    const onPopstate = () => {
      clear();
      if (here() !== rendered.current.path) return;
      const target = window.location.pathname + window.location.search;
      if (target !== rendered.current.url) pending.current = target;
      else if (window.location.hash === hash.current) settleRef.current();
      rememberHash();
    };
    const onSuccess = () => {
      if (duplicate === window.location.href) settleRef.current();
      duplicate = null;
    };
    navigation?.addEventListener('navigate', onNavigate);
    navigation?.addEventListener('navigatesuccess', onSuccess);
    navigation?.addEventListener('navigateerror', clear);
    window.addEventListener('hashchange', rememberHash);
    const unsubscribe = listenForTraversal(captures, onPopstate);
    return () => {
      navigation?.removeEventListener('navigate', onNavigate);
      navigation?.removeEventListener('navigatesuccess', onSuccess);
      navigation?.removeEventListener('navigateerror', clear);
      window.removeEventListener('hashchange', rememberHash);
      unsubscribe();
      if (timer.current !== null) clearTimeout(timer.current);
    };
  }, [captures]);
  useLayoutEffect(() => {
    hash.current = window.location.hash;
    const target = pending.current;
    pending.current = null;
    if (target === url) settle();
  }, [url]);
}
