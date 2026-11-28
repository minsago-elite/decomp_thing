import { receiptCopy as copy } from '../copy/receipts';
import { receiptAge } from '../copy/receiptAge';
import { formatExactTimestamp } from '../copy/format';
import { commonCopy } from '../copy/common';
import { useBrowserAvailability } from '../session/useBrowserAvailability';
import { message } from './messages';
import type { ReceiptTime } from './receiptTime';
import { useReceiptAge } from './useReceiptAge';
import { useId, useLayoutEffect, useRef } from 'preact/hooks';

function ReceiptText({ receipt, visible }: { receipt: ReceiptTime; visible: boolean }) {
  const age = receiptAge(useReceiptAge(receipt, visible, true));
  return <>{message(copy.received, {
    time: <span data-received-at={receipt.at} title={receipt.at}>{formatExactTimestamp(receipt.at)}</span>, age,
  })}</>;
}

type ReceiptKind = keyof typeof copy.labels;

/** A local display clock never refreshes data or announces repeated live-region updates. */
export function MetadataReceipt({ kind, receipt }: { kind: ReceiptKind; receipt: ReceiptTime | undefined }) {
  const { visible } = useBrowserAvailability();
  const id = useId();
  return <p class="metadata-receipt" id={id} data-receipt-kind={kind} aria-label={copy.labels[kind]}>{message(commonCopy.labeledValue, { label: copy.labels[kind], value: receipt
    ? <ReceiptText receipt={receipt} visible={visible} /> : copy.unknown })}</p>;
}

/**
 * A consistent, non-live-region warning for a verified snapshot kept after a transient read failure.
 * Each view names its own resource and the control that reads it again. The warning references the nearest
 * receipt of the same kind with aria-describedby; on this plain, non-focusable paragraph screen readers may
 * expose that only on request, not read it with the warning, so the visible receipt age stays the primary cue.
 */
export function StaleMetadataNotice({ kind, message: text }: { kind: ReceiptKind; message: string }) {
  const notice = useRef<HTMLParagraphElement>(null);
  // Receipt ids come from useId, so find the receipt this view rendered nearest to the warning after each commit.
  useLayoutEffect(() => {
    const element = notice.current;
    if (!element) return;
    let receipt: Element | null = null;
    for (let scope = element.parentElement; scope && !receipt; scope = scope.parentElement) {
      receipt = scope.querySelector(`.metadata-receipt[data-receipt-kind="${kind}"]`);
    }
    if (receipt?.id) element.setAttribute('aria-describedby', receipt.id);
    else element.removeAttribute('aria-describedby');
  });
  return <p ref={notice} class="metadata-stale">{text}</p>;
}
