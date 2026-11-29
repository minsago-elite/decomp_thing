import { useLayoutEffect, useRef } from 'preact/hooks';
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
  // The control inside `root` that last lost focus to nothing. Chrome unfocuses the focused control before it
  // dispatches popstate for the toolbar's Back or Forward, so the document is already focused by then.
  const unfocused = useRef<Element | null>(null);
  const choose = useRef(destination); choose.current = destination;
  useLayoutEffect(() => {
    const into = () => { unfocused.current = null; };
    const out = (event: FocusEvent) => {
      const target = event.target;
      unfocused.current = event.relatedTarget === null && target instanceof Element && root.current?.contains(target) ? target : null;
    };
    // Capture before the router renders the restored entry, while the departing control is still in the document.
    const capture = () => {
      const active = document.activeElement;
      const focused = active instanceof Element && active !== document.body ? active : unfocused.current;
      pending.current = focused && root.current?.contains(focused) ? { from: rendered.current, focused } : null;
    };
    // Chrome renders the restored entry before popstate, so its Navigation API traverse event, which precedes that
    // render, is the capture point where available; popstate is the fallback and is then skipped for that traversal.
    const navigation = (window as { navigation?: EventTarget }).navigation;
    let navigated = false;
    const onNavigate = (event: Event) => {
      if ((event as Event & { navigationType?: string }).navigationType !== 'traverse') return;
      navigated = true; capture();
    };
    const onPopstate = () => { if (navigated) { navigated = false; return; } capture(); };
    document.addEventListener('focusin', into, true);
    document.addEventListener('focusout', out, true);
    navigation?.addEventListener('navigate', onNavigate);
    window.addEventListener('popstate', onPopstate, true);
    return () => {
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
