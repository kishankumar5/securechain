import { useState } from 'react';
import { shortHash } from '../lib/format.ts';
import { Icon } from './Icon.tsx';

/** A shortened hash in monospace; click to copy the full value. */
export function HashChip({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      // Clipboard can be unavailable (permissions, insecure context); the full value is in the title.
    }
  };
  return (
    <button
      type="button"
      className="hash-chip"
      onClick={copy}
      title={value}
      aria-label={`${label} ${value}. Copy`}
    >
      <span className="mono">{shortHash(value)}</span>
      <Icon name={copied ? 'check' : 'copy'} size={14} />
    </button>
  );
}
