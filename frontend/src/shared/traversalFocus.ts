import { useLayoutEffect, useRef } from 'preact/hooks';
import type { RefObject } from 'preact';

/**
 * Back and Forward between entries of one route re-render it in place; the shell moves focus only when the pathname
 * changes (#495). When such a traversal removes or disables the control focused inside `root`, focus moves to the
 * control `destination` chooses from the address left (`from`) and the address restored (`to`), and that control is
 * scrolled into view. Focus that survives, or that something else already moved, is left alone.
 *
 * `ready` is false while the restored entry is still being read; the check waits until its content has settled, so a
 * control disabled or removed by that read is handled too.
 */
export function useTraversalFocus(root: RefObject<Element>, location: string,
  destination: (from: string, to: string) => HTMLElement | null | undefined, ready = true) {
  const rendered = useRef(location);
  const pending = useRef<{ from: string; focused: Element } | null>(null);
  const choose = useRef(destination); choose.current = destination;
  useLayoutEffect(() => {
    // Capture before the router renders the restored entry, while the departing control is still in the document.
    const traversed = () => {
      const focused = document.activeElement;
      pending.current = focused instanceof Element && focused !== document.body && root.current?.contains(focused)
        ? { from: rendered.current, focused } : null;
    };
    window.addEventListener('popstate', traversed, true);
    return () => window.removeEventListener('popstate', traversed, true);
  }, [root]);
  useLayoutEffect(() => {
    rendered.current = location;
    const traversal = pending.current;
    if (traversal === null || traversal.from === location || !ready) return;
    pending.current = null;
    const { focused } = traversal, active = document.activeElement;
    if (focused.isConnected && !focused.matches(':disabled') && active === focused) return;
    if (active instanceof Element && active !== document.body && active !== focused && active.isConnected) return;
    choose.current(traversal.from, location)?.focus();
  });
}
