import { act, render } from '@testing-library/preact';
import { afterEach, expect, it, vi } from 'vitest';
import { useFocusedPositionAnchor } from '../src/shared/focusAnchor';

function View({ notices }: { notices: number }) {
  useFocusedPositionAnchor(String(notices));
  return <>
    {Array.from({ length: notices }, (_, index) => <p key={index} class="notice-above">Notice {index}</p>)}
    <a href="#row" data-testid="row">Retained row</a>
    <button type="button" data-testid="other">Other</button>
  </>;
}

const scroller = () => document.scrollingElement ?? document.documentElement;

// jsdom has no layout: each notice above the row pushes it 60px down the page.
function layout(row: HTMLElement) {
  return vi.spyOn(row, 'getBoundingClientRect').mockImplementation(() => {
    const top = 800 + document.querySelectorAll('.notice-above').length * 60 - scroller().scrollTop;
    return { x: 0, y: top, top, right: 300, bottom: top + 30, left: 0, width: 300, height: 30, toJSON: () => ({}) };
  });
}

afterEach(() => { scroller().scrollTop = 0; });

it('keeps the focused row at its viewport position while notices appear and disappear above it', async () => {
  const view = render(<View notices={0} />);
  const row = view.getByTestId('row');
  const rect = layout(row);
  scroller().scrollTop = 300;
  row.focus();
  const top = row.getBoundingClientRect().top;
  await act(() => { view.rerender(<View notices={2} />); });
  expect(row.getBoundingClientRect().top).toBe(top);
  expect(scroller().scrollTop).toBe(420);
  await act(() => { view.rerender(<View notices={1} />); });
  expect(row.getBoundingClientRect().top).toBe(top);
  await act(() => { view.rerender(<View notices={0} />); });
  expect(row.getBoundingClientRect().top).toBe(top);
  expect(scroller().scrollTop).toBe(300);
  expect(document.activeElement).toBe(row);
  rect.mockRestore();
});

it('leaves scrolling alone when nothing the reader placed is focused', async () => {
  const view = render(<View notices={0} />);
  const rect = layout(view.getByTestId('row'));
  scroller().scrollTop = 300;
  (document.activeElement as HTMLElement | null)?.blur();
  await act(() => { view.rerender(<View notices={2} />); });
  expect(scroller().scrollTop).toBe(300);
  rect.mockRestore();
});

it('does not move a focused element whose position did not change', async () => {
  const view = render(<View notices={0} />);
  const other = view.getByTestId('other');
  const rect = vi.spyOn(other, 'getBoundingClientRect').mockImplementation(() =>
    ({ x: 0, y: 40, top: 40, right: 300, bottom: 70, left: 0, width: 300, height: 30, toJSON: () => ({}) }));
  scroller().scrollTop = 300;
  other.focus();
  await act(() => { view.rerender(<View notices={2} />); });
  expect(scroller().scrollTop).toBe(300);
  rect.mockRestore();
});
