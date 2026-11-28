import { useEffect, useMemo, useRef } from 'preact/hooks';

/** Focus the reader can no longer use: nothing, the document, a removed node or a disabled control. */
export function focusIsLost(active: Element | null = document.activeElement) {
  return !(active instanceof HTMLElement) || active === document.body || !active.isConnected || active.matches(':disabled');
}

/** Focus the page owned when a read began without any focused element (a programmatic activation). */
const PAGE = Symbol('page');

type Pending = {
  trigger: Element | null;
  background: boolean;
  // What the reader holds while the read is outstanding: the last element they focused, kept when the page itself
  // disabled or removed it, and null once they deliberately moved focus to the document.
  held: Element | typeof PAGE | null;
};

/**
 * A pending focus move for a read that replaces or refuses the displayed content (#527).
 *
 * `settle` runs after the settling render has committed and decides from what that update displaced:
 * - focus that is lost moves to the destination unless the reader deliberately left it on the document;
 *   that covers a focused row the new page removed and a control the read disabled (Chrome blurs it);
 * - focus on a usable element stays, except on the control that started the read (jsdom keeps focus on a
 *   disabled control) or where an earlier handoff put it; a background read never takes usable focus.
 */
export function useFocusHandoff() {
  const pending = useRef<Pending | null>(null);
  const placed = useRef<Element | null>(null);
  const handoff = useMemo(() => {
    const focusIn = (event: FocusEvent) => {
      if (pending.current && event.target instanceof Element) pending.current.held = event.target;
    };
    const focusOut = (event: FocusEvent) => {
      const target = event.target;
      if (!pending.current || !(target instanceof Element) || target !== pending.current.held) return;
      // The page disabling or removing the focused element is not the reader leaving it.
      if (target.isConnected && !target.matches(':disabled')) pending.current.held = null;
    };
    const watch = (next: Pending | null) => {
      if (pending.current === null && next !== null) {
        document.addEventListener('focusin', focusIn, true);
        document.addEventListener('focusout', focusOut, true);
      } else if (pending.current !== null && next === null) {
        document.removeEventListener('focusin', focusIn, true);
        document.removeEventListener('focusout', focusOut, true);
      }
      pending.current = next;
    };
    const active = () => {
      const element = document.activeElement;
      return element && element !== document.body ? element : null;
    };
    return {
      begin(trigger: Element | null) { watch({ trigger, background: false, held: active() ?? PAGE }); },
      // A background read never downgrades a pending read the reader started (Chromium may already have blurred its trigger).
      beginBackground() { if (!pending.current || pending.current.background) watch({ trigger: null, background: true, held: active() }); },
      cancel() { watch(null); },
      isPending() { return pending.current !== null; },
      /**
       * Ends the pending handoff after the settling commit; returns whether focus moved to `destination`.
       * `onlyDisplaced` moves focus only when the update removed the element the reader held.
       */
      settle(destination: HTMLElement | null, { onlyDisplaced = false }: { onlyDisplaced?: boolean } = {}) {
        const state = pending.current;
        watch(null);
        if (!state || !destination) return false;
        const focused = document.activeElement;
        const displaced = state.held instanceof Element && !state.held.isConnected;
        const move = onlyDisplaced ? displaced && focusIsLost(focused)
          : focusIsLost(focused) ? state.held !== null
          : !state.background && focused !== null
            && (focused === state.trigger || focused === placed.current);
        if (move) { destination.focus(); placed.current = destination; }
        return move;
      },
    };
  }, []);
  useEffect(() => () => { handoff.cancel(); }, [handoff]);
  return handoff;
}
