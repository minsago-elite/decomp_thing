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
  // What the reader holds while the read is outstanding: the last element they focused (PAGE when the read began
  // without one, null when a background read began on the document).
  held: Element | typeof PAGE | null;
  // How `held` lost focus, if it did. 'page' when the page disabled it (Chromium then blurs it). 'blurred' is a candidate
  // for one microtask only: Chromium fires focusout while synchronously removing a focused node that is still connected,
  // and that node is gone by the next microtask. One still connected then was left by the reader, who keeps the document
  // even if a later update removes that element (#527 R4-J1).
  blur: 'none' | 'page' | 'blurred';
};

/** Who holds focus once the settling update has committed: the page, the reader's displaced element, or the reader. */
function holder(state: Pending): 'page' | 'displaced' | 'reader' {
  const { held } = state;
  if (held === PAGE) return 'page';
  if (!(held instanceof Element)) return 'reader';
  if (!held.isConnected) return 'displaced';
  return state.blur === 'blurred' ? 'reader' : 'page';
}

/**
 * A pending focus move for a read that replaces or refuses the displayed content (#527).
 *
 * `settle` runs after the settling render has committed and decides from what that update displaced:
 * - focus that is lost moves to the destination unless the reader deliberately left it on the document (their element
 *   lost focus yet is still connected); that covers a focused row the new page removed, even though Chromium reports
 *   that removal as an ordinary focusout first, and a control the read disabled (Chromium blurs it);
 * - focus on a usable element stays, except on the control that started the read (jsdom keeps focus on a
 *   disabled control) or where an earlier handoff put it; a background read never takes usable focus.
 */
export function useFocusHandoff() {
  const pending = useRef<Pending | null>(null);
  const placed = useRef<Element | null>(null);
  const handoff = useMemo(() => {
    const focusIn = (event: FocusEvent) => {
      if (pending.current && event.target instanceof Element) { pending.current.held = event.target; pending.current.blur = 'none'; }
    };
    const focusOut = (event: FocusEvent) => {
      const target = event.target;
      if (!pending.current || !(target instanceof Element) || target !== pending.current.held) return;
      // Disabling it is the page's doing. Any other blur is resolved at the next microtask: removed in the same task means
      // displaced; still connected means the reader moved on.
      if (target.matches(':disabled')) { pending.current.blur = 'page'; return; }
      const state = pending.current;
      state.blur = 'blurred';
      queueMicrotask(() => {
        if (pending.current === state && state.held === target && state.blur === 'blurred' && target.isConnected) state.held = null;
      });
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
      begin(trigger: Element | null) { watch({ trigger, background: false, held: active() ?? PAGE, blur: 'none' }); },
      // A background read joins any pending handoff instead of replacing it: the reader's read keeps its trigger, and an
      // earlier read keeps the element it made Chromium disable and blur.
      beginBackground() { if (!pending.current) watch({ trigger: null, background: true, held: active(), blur: 'none' }); },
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
        const owner = holder(state);
        const move = onlyDisplaced ? owner === 'displaced' && focusIsLost(focused)
          : focusIsLost(focused) ? owner !== 'reader'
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
