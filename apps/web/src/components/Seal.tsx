import { useId } from 'react';
import type { Verdict } from '../lib/custody.ts';
import { Icon } from './Icon.tsx';

const LABEL: Record<Verdict, string> = {
  verified: 'Custody verified',
  flagged: 'Custody flagged',
  broken: 'Chain broken',
};

/**
 * The verdict as a seal. Its ring carries the chain head this browser just
 * checked, so the seal is tied to one specific state of the record.
 */
export function Seal({
  verdict,
  head,
  entries,
}: {
  verdict: Verdict;
  head: string;
  entries: number;
}) {
  const id = useId();
  const ring = `${LABEL[verdict]} · head ${head.slice(0, 16)} · ${entries} ${entries === 1 ? 'entry' : 'entries'} · `;
  const r = 47;
  const circumference = 2 * Math.PI * r;
  return (
    <div className={`seal seal--${verdict}`} aria-hidden="true">
      <svg viewBox="0 0 120 120" className="seal__svg">
        <defs>
          <path
            id={`${id}-ring`}
            d={`M60,60 m-${r},0 a${r},${r} 0 1,1 ${r * 2},0 a${r},${r} 0 1,1 -${r * 2},0`}
          />
        </defs>
        <circle className="seal__outer" cx="60" cy="60" r="57" />
        <circle className="seal__inner" cx="60" cy="60" r="38" />
        <text className="seal__text">
          <textPath href={`#${id}-ring`} textLength={circumference - 2} lengthAdjust="spacing">
            {ring.toUpperCase()}
          </textPath>
        </text>
      </svg>
      <span className="seal__icon">
        <Icon
          name={verdict === 'verified' ? 'check' : verdict === 'flagged' ? 'flag' : 'unlink'}
          size={34}
        />
      </span>
    </div>
  );
}
