import { describe, expect, it } from 'vitest';
import { render } from 'vitest-browser-react';
import { checkCustody } from '../lib/custody.ts';
import type { CustodyRecord } from '../lib/types.ts';
import { anomaly, honestRecord, TAG_ID } from '../test/fixtures.ts';
import { CustodyTimeline } from './CustodyTimeline.tsx';
import { VerdictPanel } from './VerdictPanel.tsx';

async function renderRecord(record: CustodyRecord) {
  const report = checkCustody(record, TAG_ID);
  const names = new Map(record.devices.map((d) => [d.id, d]));
  return render(
    <>
      <VerdictPanel report={report} />
      <CustodyTimeline report={report} names={names} />
    </>,
  );
}

describe('custody record view', () => {
  it('shows a verified verdict and a timeline from newest to genesis', async () => {
    const screen = await renderRecord(honestRecord(3));
    await expect.element(screen.getByRole('heading', { level: 1, name: 'Verified' })).toBeVisible();
    await expect
      .element(screen.getByText(/All 3 entries are signed by registered devices/))
      .toBeVisible();

    const entries = screen.getByRole('article').elements();
    expect(entries.map((e) => e.getAttribute('aria-label'))).toEqual([
      'Entry 3: Verified',
      'Entry 2: Verified',
      'Entry 1: Verified',
      null, // genesis anchor
    ]);
    await expect.element(screen.getByRole('link', { name: /Genesis/ })).toBeVisible();
    await expect.element(screen.getByRole('heading', { name: 'Genesis anchor' })).toBeVisible();
  });

  it('shows a broken chain, the failed entry, and what follows it', async () => {
    const record = honestRecord(3);
    record.entries[1]!.payload.nonce = 'f'.repeat(32);
    const screen = await renderRecord(record);
    await expect
      .element(screen.getByRole('heading', { level: 1, name: 'Chain broken' }))
      .toBeVisible();
    await expect.element(screen.getByText(/Entry #2 failed verification/)).toBeVisible();
    await expect.element(screen.getByRole('article', { name: 'Entry 2: Failed' })).toBeVisible();
    await expect
      .element(screen.getByRole('article', { name: 'Entry 3: After a break' }))
      .toBeVisible();
    await expect.element(screen.getByText('Signature doesn’t verify')).toBeVisible();
    // "Last seen" comes only from an entry that verified, not the tampered one.
    expect(document.querySelector('.facts')?.textContent).toContain('Checkpoint site 1');
    expect(document.querySelector('.facts')?.textContent).not.toContain('Checkpoint site 3');
  });

  it('shows a flagged verdict with anomalies inline', async () => {
    const record = honestRecord(3);
    record.item.status = 'flagged';
    record.open_anomalies = [anomaly({ ledger_entry_id: record.entries[2]!.id })];
    const screen = await renderRecord(record);
    await expect.element(screen.getByRole('heading', { level: 1, name: 'Flagged' })).toBeVisible();
    await expect.element(screen.getByText(/1 open anomaly needs review/)).toBeVisible();
    const entry = screen.getByRole('article', { name: 'Entry 3: Verified' });
    await expect.element(entry.getByText('Skipped checkpoint')).toBeVisible();
  });

  it('shows an item with no scans yet', async () => {
    const screen = await renderRecord(honestRecord(0));
    await expect.element(screen.getByText(/no custody scans yet/)).toBeVisible();
    await expect.element(screen.getByText('Not scanned yet')).toBeVisible();
  });
});
