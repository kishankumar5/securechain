import { describe, expect, it, vi } from 'vitest';
import { render } from 'vitest-browser-react';
import { TagField } from './TagField.tsx';

async function renderInForm() {
  const outerSubmit = vi.fn((event: { preventDefault: () => void }) => event.preventDefault());
  const scanned = vi.fn();
  const screen = await render(
    <form onSubmit={outerSubmit}>
      <TagField label="Tag ID" value="" onChange={() => {}} onScanned={scanned} />
    </form>,
  );
  await screen.getByRole('button', { name: /Scan the tag/ }).click();
  return { screen, outerSubmit, scanned };
}

describe('TagField scanner fallback', () => {
  it('opens the scanner outside the surrounding form', async () => {
    const { screen } = await renderInForm();
    await expect.element(screen.getByRole('heading', { name: 'Scan a tag' })).toBeVisible();
    expect(document.querySelectorAll('form form')).toHaveLength(0);
  });

  it('returns a typed tag without submitting the surrounding form', async () => {
    const { screen, outerSubmit, scanned } = await renderInForm();
    await screen.getByLabelText('Or type the tag').fill('TAG-0042');
    await screen.getByRole('button', { name: 'Use tag' }).click();
    expect(scanned).toHaveBeenCalledWith('TAG-0042');
    expect(outerSubmit).not.toHaveBeenCalled();
  });

  it('extracts the tag from a pasted verify URL and rejects anything else', async () => {
    const { screen, scanned } = await renderInForm();
    const input = screen.getByLabelText('Or type the tag');
    await input.fill('not a tag');
    await screen.getByRole('button', { name: 'Use tag' }).click();
    await expect.element(screen.getByText('That doesn’t look like a tag ID.')).toBeVisible();
    expect(scanned).not.toHaveBeenCalled();

    await input.fill('https://securechain.example/verify/TAG-7');
    await screen.getByRole('button', { name: 'Use tag' }).click();
    expect(scanned).toHaveBeenCalledWith('TAG-7');
  });
});
