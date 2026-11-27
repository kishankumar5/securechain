import type { ReactNode } from 'react';

export type BadgeTone = 'neutral' | 'ok' | 'warn' | 'danger' | 'info';

export function Badge({ tone = 'neutral', children }: { tone?: BadgeTone; children: ReactNode }) {
  return <span className={`badge badge--${tone}`}>{children}</span>;
}

export function ItemStatusBadge({ status }: { status: 'ok' | 'flagged' }) {
  return status === 'flagged' ? <Badge tone="warn">Flagged</Badge> : <Badge tone="ok">OK</Badge>;
}

const SEVERITY_TONE = {
  low: 'neutral',
  medium: 'warn',
  high: 'danger',
  critical: 'danger',
} as const;

export function SeverityBadge({ severity }: { severity: keyof typeof SEVERITY_TONE }) {
  return (
    <span
      className={`badge badge--${SEVERITY_TONE[severity]} badge--severity`}
      data-severity={severity}
    >
      {severity}
    </span>
  );
}
