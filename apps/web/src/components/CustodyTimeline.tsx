import { useState } from 'react';
import { type CheckedEntry, type CustodyReport, describeIssue } from '../lib/custody.ts';
import { formatDateTime, formatRelative, plural, shortHash, shortId } from '../lib/format.ts';
import type { DeviceNames } from '../lib/types.ts';
import { AnomalyNote } from './AnomalyNote.tsx';
import { HashChip } from './HashChip.tsx';
import { Icon } from './Icon.tsx';

const STATE_LABEL = {
  verified: 'Verified',
  failed: 'Failed',
  'after-break': 'After a break',
} as const;

function seqLabel(seq: number): string {
  return `#${String(seq).padStart(2, '0')}`;
}

function scrollToEntry(seq: number): boolean {
  const target = document.getElementById(`entry-${seq}`);
  if (!target) return false;
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' });
  target.focus({ preventScroll: true });
  return true;
}

function EntryCard({
  checked,
  names,
  highlighted,
  onFollow,
}: {
  checked: CheckedEntry;
  names: DeviceNames;
  highlighted: boolean;
  onFollow: (seq: number) => void;
}) {
  const { entry, device, state, issues, linked, prevSeq, anomalies } = checked;
  const payload = entry.payload;
  return (
    <li
      className={`entry entry--${state}${highlighted ? ' entry--highlight' : ''}`}
      id={`entry-${entry.seq}`}
      tabIndex={-1}
    >
      <div className="entry__rail" aria-hidden="true">
        <span className="entry__node">
          <Icon
            name={state === 'verified' ? 'check' : state === 'failed' ? 'x' : 'alert'}
            size={14}
          />
        </span>
      </div>
      <article className="entry__card" aria-label={`Entry ${entry.seq}: ${STATE_LABEL[state]}`}>
        <header className="entry__head">
          <span className="entry__seq mono">{seqLabel(entry.seq)}</span>
          <div className="entry__where">
            <h3 className="entry__checkpoint">{device?.location ?? 'Unknown checkpoint'}</h3>
            <p className="entry__device">
              <Icon name="scanner" size={14} />
              {device ? device.name : `Device ${shortId(entry.device_id)}`}
              {device && <span className="muted"> · checkpoint {device.sequence_order}</span>}
              {device?.status === 'revoked' && (
                <span className="entry__revoked">Device since revoked</span>
              )}
            </p>
          </div>
          <span className={`state-chip state-chip--${state}`}>{STATE_LABEL[state]}</span>
        </header>

        <dl className="entry__meta">
          <div>
            <dt>Recorded</dt>
            <dd>
              <time dateTime={entry.created_at}>{formatDateTime(entry.created_at, true)}</time>
              <span className="muted"> · {formatRelative(entry.created_at)}</span>
            </dd>
          </div>
          <div>
            <dt>Entry hash</dt>
            <dd>
              <HashChip value={entry.entry_hash} label={`Entry ${entry.seq} hash`} />
            </dd>
          </div>
          <div>
            <dt>Links to</dt>
            <dd>
              <a
                className={`link-chip${linked ? '' : ' link-chip--broken'}`}
                href={`#entry-${prevSeq}`}
                title={entry.prev_hash}
                onClick={(event) => {
                  if (scrollToEntry(prevSeq)) {
                    event.preventDefault();
                    onFollow(prevSeq);
                  }
                }}
              >
                <Icon name={linked ? 'link' : 'unlink'} size={14} />
                {prevSeq === 0 ? 'Genesis' : seqLabel(prevSeq)}
                <span className="mono">{shortHash(entry.prev_hash)}</span>
              </a>
            </dd>
          </div>
        </dl>

        {issues.length > 0 && (
          <ul className="entry__issues">
            {issues.map((issue) => (
              <li key={issue.code}>
                <Icon name="x" size={14} />
                {describeIssue(issue.code)}
              </li>
            ))}
          </ul>
        )}
        {state === 'after-break' && (
          <p className="entry__after">
            This entry is signed correctly, but it comes after a failed entry, so its place in the
            history can’t be trusted.
          </p>
        )}

        {anomalies.length > 0 && (
          <div className="entry__anomalies">
            {anomalies.map((a) => (
              <AnomalyNote key={a.id} anomaly={a} names={names} />
            ))}
          </div>
        )}

        <details className="entry__details">
          <summary>Signature and payload</summary>
          <dl>
            <div>
              <dt>Device clock</dt>
              <dd className="mono">{String(payload.timestamp ?? '—')}</dd>
            </div>
            <div>
              <dt>Nonce</dt>
              <dd className="mono">{String(payload.nonce ?? '—')}</dd>
            </div>
            <div>
              <dt>Signature</dt>
              <dd>
                <HashChip value={entry.signature} label={`Entry ${entry.seq} signature`} />
              </dd>
            </div>
            <div>
              <dt>Device key</dt>
              <dd>
                {device ? (
                  <HashChip value={device.public_key} label={`${device.name} public key`} />
                ) : (
                  '—'
                )}
              </dd>
            </div>
          </dl>
        </details>
      </article>
    </li>
  );
}

export function CustodyTimeline({ report, names }: { report: CustodyReport; names: DeviceNames }) {
  const [highlight, setHighlight] = useState<number | null>(null);
  const newestFirst = [...report.entries].reverse();
  const follow = (seq: number) => {
    setHighlight(seq);
    window.setTimeout(() => setHighlight((h) => (h === seq ? null : h)), 1600);
  };

  return (
    <section className="timeline" aria-labelledby="timeline-title">
      <div className="section-head">
        <h2 className="section-head__title" id="timeline-title">
          Custody timeline
        </h2>
        <span className="section-head__meta">
          {plural(report.entries.length, 'entry', 'entries')} · newest first
        </span>
      </div>

      {report.itemAnomalies.length > 0 && (
        <div className="timeline__alerts">
          {report.itemAnomalies.map((a) => (
            <AnomalyNote key={a.id} anomaly={a} names={names} />
          ))}
        </div>
      )}

      <ol className="timeline__list">
        {newestFirst.map((checked) => (
          <EntryCard
            key={checked.entry.id}
            checked={checked}
            names={names}
            highlighted={highlight === checked.entry.seq}
            onFollow={follow}
          />
        ))}
        <li
          className={`entry entry--genesis${highlight === 0 ? ' entry--highlight' : ''}`}
          id="entry-0"
          tabIndex={-1}
        >
          <div className="entry__rail" aria-hidden="true">
            <span className="entry__node" />
          </div>
          <article className="entry__card entry__card--genesis">
            <header className="entry__head">
              <span className="entry__seq mono">#00</span>
              <div className="entry__where">
                <h3 className="entry__checkpoint">Genesis anchor</h3>
                <p className="entry__device">Registered {formatDateTime(report.item.created_at)}</p>
              </div>
            </header>
            <p className="entry__genesis-text">
              The first entry links here. The anchor is derived from the item’s id and tag, so this
              chain can’t be moved onto another item.
            </p>
            <HashChip value={report.item.genesis_hash} label="Genesis anchor" />
          </article>
        </li>
      </ol>
    </section>
  );
}
