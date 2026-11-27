import type { ReactNode } from 'react';
import { describeError } from '../lib/api.ts';
import { Icon, type IconName } from './Icon.tsx';

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner" role="status">
      <span className="spinner__ring" aria-hidden="true" />
      {label && <span className="spinner__label">{label}</span>}
    </span>
  );
}

export function PageLoading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="page page--narrow">
      <div className="state state--quiet">
        <Spinner label={label} />
      </div>
    </div>
  );
}

/** Placeholder rows while a list loads. */
export function SkeletonList({ rows = 3, label = 'Loading…' }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton-list" aria-busy="true" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton-row">
          <span className="skeleton skeleton--dot" />
          <span className="skeleton-row__lines">
            <span className="skeleton skeleton--line" style={{ width: `${62 - i * 9}%` }} />
            <span
              className="skeleton skeleton--line skeleton--thin"
              style={{ width: `${40 + i * 7}%` }}
            />
          </span>
        </div>
      ))}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  children,
  action,
}: {
  icon: IconName;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="state">
      <div className="state__icon" aria-hidden="true">
        <Icon name={icon} size={22} />
      </div>
      <h2 className="state__title">{title}</h2>
      {children && <p className="state__body">{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({
  title = 'Something went wrong',
  error,
  onRetry,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
}) {
  return (
    <div className="state" role="alert">
      <div className="state__icon state__icon--danger" aria-hidden="true">
        <Icon name="alert" size={22} />
      </div>
      <h2 className="state__title">{title}</h2>
      <p className="state__body">{describeError(error)}</p>
      {onRetry && (
        <button type="button" className="button" onClick={onRetry}>
          <Icon name="refresh" /> Try again
        </button>
      )}
    </div>
  );
}

export type NoticeTone = 'info' | 'success' | 'warn' | 'danger';

const NOTICE_ICON: Record<NoticeTone, IconName> = {
  info: 'shield',
  success: 'check',
  warn: 'alert',
  danger: 'alert',
};

export function Notice({
  tone = 'info',
  title,
  children,
}: {
  tone?: NoticeTone;
  title?: string;
  children?: ReactNode;
}) {
  return (
    <div className={`notice notice--${tone}`} role={tone === 'danger' ? 'alert' : 'status'}>
      <Icon name={NOTICE_ICON[tone]} className="notice__icon" />
      <div className="notice__body">
        {title && <strong className="notice__title">{title}</strong>}
        {children && <div className="notice__text">{children}</div>}
      </div>
    </div>
  );
}
