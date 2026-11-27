import { describeAnomaly } from '../lib/anomalyText.ts';
import { formatRelative } from '../lib/format.ts';
import type { Anomaly, DeviceNames } from '../lib/types.ts';
import { SeverityBadge } from './Badge.tsx';
import { Icon } from './Icon.tsx';

/** An open anomaly as shown on the public record (no operator identity exists in it). */
export function AnomalyNote({ anomaly, names }: { anomaly: Anomaly; names: DeviceNames }) {
  const text = describeAnomaly(anomaly, names);
  return (
    <div className={`anomaly-note anomaly-note--${anomaly.severity}`}>
      <Icon name="alert" className="anomaly-note__icon" />
      <div className="anomaly-note__body">
        <div className="anomaly-note__head">
          <strong>{text.title}</strong>
          <SeverityBadge severity={anomaly.severity} />
          {anomaly.occurrences > 1 && (
            <span className="anomaly-note__count">{anomaly.occurrences} attempts</span>
          )}
        </div>
        <p className="anomaly-note__summary">{text.summary}</p>
        <p className="anomaly-note__meta">
          Raised {formatRelative(anomaly.created_at)}
          {anomaly.occurrences > 1 && ` · last seen ${formatRelative(anomaly.last_seen_at)}`} ·
          awaiting review
        </p>
      </div>
    </div>
  );
}
