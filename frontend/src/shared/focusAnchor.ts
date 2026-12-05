import { useLayoutEffect, useRef } from 'preact/hooks';

type Anchor = { target: HTMLElement; top: number };

function focusedAnchor(): Anchor | null {
  const active = document.activeElement;
  if (!(active instanceof HTMLElement) || active === document.body || !active.isConnected) return null;
  return { target: active, top: active.getBoundingClientRect().top };
}

/**
 * Keeps the focused element at the same viewport position when `key` changes, so read-status,
 * failure and stale-snapshot notices inserted or removed above it do not move the reader's place
 * (#527). The position is sampled while rendering, before the commit that changes those notices.
 * Nothing happens when focus moved or its element left the page.
 */
export function useFocusedPositionAnchor(key: string) {
  const observed = useRef(key);
  const anchor = useRef<Anchor | null>(null);
  if (observed.current !== key) {
    observed.current = key;
    anchor.current = focusedAnchor();
  }
  useLayoutEffect(() => {
    const retained = anchor.current;
    anchor.current = null;
    if (!retained || !retained.target.isConnected || document.activeElement !== retained.target) return;
    const delta = retained.target.getBoundingClientRect().top - retained.top;
    if (!Number.isFinite(delta) || Math.abs(delta) <= 1) return;
    const scroller = document.scrollingElement ?? document.documentElement;
    scroller.scrollTop += delta;
  }, [key]);
}
