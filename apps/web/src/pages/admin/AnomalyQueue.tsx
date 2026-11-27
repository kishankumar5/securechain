import { useState } from 'react';
import { Link } from 'react-router';
import { SeverityBadge } from '../../components/Badge.tsx';
import { Dialog } from '../../components/Dialog.tsx';
import { Icon } from '../../components/Icon.tsx';
import { EmptyState, ErrorState, Notice, SkeletonList, Spinner } from '../../components/States.tsx';
import { useAsync } from '../../hooks/useAsync.ts';
import { describeAnomaly } from '../../lib/anomalyText.ts';
import { ApiError, describeError } from '../../lib/api.ts';
import {
  fetchDevices,
  fetchOpenAnomalies,
  fetchResolvedAnomalies,
  resolveAnomaly,
} from '../../lib/data.ts';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { verifyPath } from '../../lib/tag.ts';
import type { Anomaly, DeviceNames } from '../../lib/types.ts';

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 } as const;

function ReviewCard({
  anomaly,
  names,
  onResolve,
}: {
  anomaly: Anomaly;
  names: DeviceNames;
  onResolve?: () => void;
}) {
  const text = describeAnomaly(anomaly, names);
  const tag = anomaly.item?.tag_id;
  return (
    <article className={`review-card review-card--${anomaly.severity}`}>
      <header className="review-card__head">
        <SeverityBadge severity={anomaly.severity} />
        <h3 className="review-card__title">{text.title}</h3>
        <span className="review-card__when muted" title={formatDateTime(anomaly.created_at, true)}>
          {formatRelative(anomaly.created_at)}
        </span>
      </header>
      <p className="review-card__summary">{text.summary}</p>
      <dl className="review-card__meta">
        <div>
          <dt>Item</dt>
          <dd>
            {tag ? (
              <Link className="mono" to={verifyPath(tag)}>
                {tag}
              </Link>
            ) : (
              '—'
            )}
          </dd>
        </div>
        <div>
          <dt>Entry</dt>
          <dd>{anomaly.entry ? `#${anomaly.entry.seq}` : 'Not in chain (rejected)'}</dd>
        </div>
        <div>
          <dt>Occurrences</dt>
          <dd>
            {anomaly.occurrences}
            {anomaly.occurrences > 1 && (
              <span className="muted"> · last {formatRelative(anomaly.last_seen_at)}</span>
            )}
          </dd>
        </div>
        {anomaly.status === 'resolved' && (
          <div className="review-card__resolution">
            <dt>Resolved</dt>
            <dd>
              {anomaly.resolved_at ? formatDateTime(anomaly.resolved_at) : '—'}
              {anomaly.resolution_note && (
                <q className="review-card__note">{anomaly.resolution_note}</q>
              )}
            </dd>
          </div>
        )}
      </dl>
      {onResolve && (
        <div className="review-card__actions">
          <button
            type="button"
            className="button button--small"
            onClick={onResolve}
            aria-label={`Resolve ${text.title}${tag ? ` on ${tag}` : ''}`}
          >
            <Icon name="check" size={16} /> Resolve
          </button>
        </div>
      )}
    </article>
  );
}

function ResolveDialog({
  anomaly,
  names,
  onClose,
  onResolved,
}: {
  anomaly: Anomaly | null;
  names: DeviceNames;
  onClose: () => void;
  onResolved: (anomaly: Anomaly, message: string) => void;
}) {
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const text = anomaly ? describeAnomaly(anomaly, names) : null;

  const close = () => {
    setNote('');
    setError(null);
    onClose();
  };

  return (
    <Dialog
      open={anomaly !== null}
      onClose={close}
      dismissible={!busy}
      title={`Resolve: ${text?.title ?? ''}`}
      description={anomaly?.item?.tag_id ? `On ${anomaly.item.tag_id}` : undefined}
      footer={
        <>
          <button type="button" className="button button--quiet" onClick={close} disabled={busy}>
            Cancel
          </button>
          <button
            type="submit"
            form="resolve-form"
            className="button button--primary"
            disabled={busy}
          >
            {busy ? <Spinner label="Resolving…" /> : 'Resolve anomaly'}
          </button>
        </>
      }
    >
      {anomaly && (
        <form
          id="resolve-form"
          className="form"
          onSubmit={async (event) => {
            event.preventDefault();
            setBusy(true);
            setError(null);
            try {
              const resolved = await resolveAnomaly(anomaly.id, note);
              onResolved(
                { ...anomaly, ...resolved },
                `Resolved “${text?.title}” on ${anomaly.item?.tag_id ?? 'the item'}.`,
              );
              setNote('');
            } catch (e) {
              if (e instanceof ApiError && e.code === 'anomaly_already_resolved') {
                onResolved(anomaly, 'Someone else already resolved that anomaly.');
              } else {
                setError(describeError(e));
              }
            } finally {
              setBusy(false);
            }
          }}
        >
          <p className="muted">{text?.summary}</p>
          <div className="field">
            <label className="field__label" htmlFor="resolve-note">
              Resolution note <span className="muted">(optional)</span>
            </label>
            <textarea
              id="resolve-note"
              className="input textarea"
              rows={3}
              maxLength={1000}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="What did you check, and what did you find?"
            />
          </div>
          <p className="field__hint">
            The item goes back to OK once its last open anomaly is resolved. The ledger itself never
            changes.
          </p>
          {error && <Notice tone="danger">{error}</Notice>}
        </form>
      )}
    </Dialog>
  );
}

export function AnomalyQueuePage() {
  const [view, setView] = useState<'open' | 'resolved'>('open');
  const open = useAsync('anomalies:open', fetchOpenAnomalies);
  const resolved = useAsync(`anomalies:resolved:${view}`, () =>
    view === 'resolved' ? fetchResolvedAnomalies() : Promise.resolve<Anomaly[]>([]),
  );
  const devices = useAsync('admin-devices', fetchDevices);
  const [resolving, setResolving] = useState<Anomaly | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const names: DeviceNames =
    devices.state.status === 'ready'
      ? new Map(devices.state.data.map((d) => [d.id, d]))
      : new Map();
  const list = view === 'open' ? open : resolved;

  return (
    <section className="admin-section" aria-labelledby="queue-title">
      <div className="section-head">
        <h2 className="section-head__title" id="queue-title">
          Anomaly review
        </h2>
        <div className="segmented" role="group" aria-label="Show">
          <button
            type="button"
            className={view === 'open' ? 'is-active' : ''}
            aria-pressed={view === 'open'}
            onClick={() => setView('open')}
          >
            Open{open.state.status === 'ready' && ` · ${open.state.data.length}`}
          </button>
          <button
            type="button"
            className={view === 'resolved' ? 'is-active' : ''}
            aria-pressed={view === 'resolved'}
            onClick={() => {
              setView('resolved');
              resolved.reload();
            }}
          >
            Resolved
          </button>
        </div>
      </div>

      {message && <Notice tone="success">{message}</Notice>}

      {list.state.status === 'loading' ? (
        <SkeletonList rows={3} label="Loading anomalies" />
      ) : list.state.status === 'error' ? (
        <ErrorState
          title="Couldn’t load anomalies"
          error={list.state.error}
          onRetry={list.reload}
        />
      ) : list.state.data.length === 0 ? (
        view === 'open' ? (
          <EmptyState icon="shield" title="Nothing to review">
            New anomalies appear here as scans come in. Every scan is checked against the anomaly
            rules.
          </EmptyState>
        ) : (
          <EmptyState icon="check" title="No resolved anomalies yet" />
        )
      ) : (
        <div className="review-list">
          {[...list.state.data]
            .sort((a, b) =>
              view === 'open'
                ? SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
                  b.last_seen_at.localeCompare(a.last_seen_at)
                : 0,
            )
            .map((anomaly) => (
              <ReviewCard
                key={anomaly.id}
                anomaly={anomaly}
                names={names}
                {...(view === 'open' && {
                  onResolve: () => {
                    setMessage(null);
                    setResolving(anomaly);
                  },
                })}
              />
            ))}
        </div>
      )}

      <ResolveDialog
        anomaly={resolving}
        names={names}
        onClose={() => setResolving(null)}
        onResolved={(done, text) => {
          open.mutate((items) => items.filter((a) => a.id !== done.id));
          setResolving(null);
          setMessage(text);
        }}
      />
    </section>
  );
}
