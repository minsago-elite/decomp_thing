import { useMemo, useRef } from 'preact/hooks';

/** Focus the reader can no longer use: nothing, the document, a removed node or a disabled control. */
export function focusIsLost(active: Element | null = document.activeElement) {
  return !(active instanceof HTMLElement) || active === document.body || !active.isConnected || active.matches(':disabled');
}

type Pending = { trigger: Element | null; background: boolean; hadFocus: boolean };

/**
 * A pending focus move for a read that replaces or refuses the displayed content (#527).
 *
 * When the read settles, focus moves to the destination only if the reader has not placed it elsewhere:
 * - a read the reader started moves focus when it is lost or still on the control that started the read
 *   (Chrome drops focus from a control the read disabled; jsdom keeps it there);
 * - a background read moves focus only when it took away focus the reader had.
 * Focus still where an earlier handoff put it counts as the page's, not the reader's.
 * Focus the reader moved to any other enabled, connected element stays where it is.
 */
export function useFocusHandoff() {
  const pending = useRef<Pending | null>(null);
  const placed = useRef<Element | null>(null);
  return useMemo(() => ({
    begin(trigger: Element | null) { pending.current = { trigger, background: false, hadFocus: true }; },
    beginBackground() { pending.current = { trigger: null, background: true, hadFocus: !focusIsLost() }; },
    cancel() { pending.current = null; },
    isPending() { return pending.current !== null; },
    /** Ends the pending handoff; returns whether focus moved to `destination`. */
    settle(destination: HTMLElement | null) {
      const handoff = pending.current;
      pending.current = null;
      if (!handoff || !destination) return false;
      const active = document.activeElement;
      const move = focusIsLost(active) ? !handoff.background || handoff.hadFocus
        : !handoff.background && active !== null && (active === handoff.trigger || active === placed.current);
      if (move) { destination.focus(); placed.current = destination; }
      return move;
    },
  }), []);
}
