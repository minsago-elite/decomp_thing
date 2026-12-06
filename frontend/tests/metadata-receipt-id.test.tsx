import { render, screen } from '@testing-library/preact';
import { expect, it } from 'vitest';
import { MetadataReceipt, StaleMetadataNotice } from '../src/shared/MetadataReceipt';
import { captureReceiptTime } from '../src/shared/receiptTime';

// Opus round 2: receipt ids are generated, so two receipts of one kind on a page never share an id.
it('gives each receipt its own id and points a stale notice at the receipt nearest to it', () => {
  const receipt = captureReceiptTime();
  render(<>
    <section data-testid="first"><StaleMetadataNotice kind="runtime" message="First stale" /><MetadataReceipt kind="runtime" receipt={receipt} /></section>
    <section data-testid="second"><MetadataReceipt kind="runtime" receipt={receipt} /><StaleMetadataNotice kind="runtime" message="Second stale" /></section>
  </>);
  const [first, second] = screen.getAllByLabelText('Runtime report');
  expect(first!.id).not.toBe('');
  expect(second!.id).not.toBe(first!.id);
  expect(screen.getByText('First stale').getAttribute('aria-describedby')).toBe(first!.id);
  expect(screen.getByText('Second stale').getAttribute('aria-describedby')).toBe(second!.id);
});

it('leaves a stale notice undescribed when its view shows no receipt of that kind', () => {
  render(<section><StaleMetadataNotice kind="job" message="Alone" /></section>);
  expect(screen.getByText('Alone').hasAttribute('aria-describedby')).toBe(false);
});
