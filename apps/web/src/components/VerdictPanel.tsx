import { useState } from 'react';
import { type CustodyReport, describeIssue } from '../lib/custody.ts';
import { formatDateTime, formatRelative, plural } from '../lib/format.ts';
import { HashChip } from './HashChip.tsx';
import { Icon } from './Icon.tsx';
import { Seal } from './Seal.tsx';

const TITLE = { verified: 'Verified', flagged: 'Flagged', broken: 'Chain broken' } as const;

function summary(report: CustodyReport): string {
  const n = report.entries.length;
  if (report.verdict === 'broken') {
    const failed =
      report.firstFailedIndex === null ? undefined : report.entries[report.firstFailedIndex];
    if (failed) {
      const issue = failed.issues[0];
      return `Entry #${failed.entry.seq} failed verification${issue ? `: ${describeIssue(issue.code).toLowerCase()}` : ''}. Don’t rely on this record from that entry on.`;
    }
    return report.itemProblems[0] ?? 'This record failed verification.';
  }
  if (report.verdict === 'flagged') {
    const open = report.openAnomalies.length;
    return open > 0
      ? `The custody chain checks out, but ${plural(open, 'open anomaly', 'open anomalies')} ${open === 1 ? 'needs' : 'need'} review.`
      : 'The custody chain checks out, but the item is flagged for review.';
  }
  return n === 0
    ? 'Registered, with no custody scans yet. Its genesis anchor checks out.'
    : `All ${plural(n, 'entry', 'entries')} are signed by registered devices and link unbroken back to the item’s genesis anchor.`;
}

export function VerdictPanel({ report }: { report: CustodyReport }) {
  const { item, verdict } = report;
  // Only an entry that verified (with everything before it) says where the item really was.
  const latest = report.entries.findLast((e) => e.state === 'verified');
  const [copied, setCopied] = useState(false);

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable; the address bar still has the link.
    }
  };

  return (
    <>
      <section className={`verdict verdict--${verdict}`} aria-labelledby="verdict-title">
        <Seal verdict={verdict} head={item.current_head_hash} entries={report.entries.length} />
        <div className="verdict__main">
          <p className="eyebrow">Custody record · checked in your browser</p>
          <h1 className="verdict__title" id="verdict-title">
            {TITLE[verdict]}
          </h1>
          <p className="verdict__summary">{summary(report)}</p>
          <dl className="facts">
            <div className="facts__item">
              <dt>Tag</dt>
              <dd className="mono">{item.tag_id}</dd>
            </div>
            <div className="facts__item facts__item--wide">
              <dt>Item</dt>
              <dd>{item.description}</dd>
            </div>
            <div className="facts__item">
              <dt>Last seen</dt>
              <dd>
                {latest ? (
                  <>
                    {latest.device?.location ?? 'Unknown checkpoint'}
                    <span className="muted"> · {formatRelative(latest.entry.created_at)}</span>
                  </>
                ) : (
                  <span className="muted">
                    {report.entries.length > 0 ? 'No verified scans' : 'Not scanned yet'}
                  </span>
                )}
              </dd>
            </div>
            <div className="facts__item">
              <dt>Registered</dt>
              <dd>{formatDateTime(item.created_at)}</dd>
            </div>
          </dl>
          <div className="verdict__actions">
            <button type="button" className="button button--small" onClick={copyLink}>
              <Icon name={copied ? 'check' : 'link'} size={16} />
              {copied ? 'Link copied' : 'Copy link'}
            </button>
          </div>
        </div>
      </section>

      <details className="checks" open={verdict === 'broken'}>
        <summary className="checks__summary">
          <Icon name="shield" />
          What your browser checked
          <Icon name="chevron" className="checks__chevron" />
        </summary>
        <ul className="checks__list">
          {report.checks.map((check) => (
            <li key={check.id} className={check.ok ? 'checks__ok' : 'checks__fail'}>
              <Icon name={check.ok ? 'check' : 'x'} size={16} />
              <span>{check.label}</span>
            </li>
          ))}
        </ul>
        {report.itemProblems.length > 0 && (
          <ul className="checks__problems">
            {report.itemProblems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        )}
        <div className="checks__foot">
          <span>Chain head</span>
          <HashChip value={item.current_head_hash} label="Chain head" />
        </div>
        <p className="checks__note">
          Hashes and signatures were recomputed here with the same open-source library the server
          uses; the server’s own verdict was ignored. A check like this proves the entries shown are
          authentic and in order. It can’t prove that nothing was cut from the end of the record.
          Checkpoint names and locations come from the device registry: they’re fixed once a device
          has scanned, but they aren’t covered by the signatures.
        </p>
      </details>
    </>
  );
}
