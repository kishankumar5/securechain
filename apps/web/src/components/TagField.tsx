import { type ReactNode, useId, useState } from 'react';
import { Icon } from './Icon.tsx';
import { QrScannerDialog } from './QrScanner.tsx';

/** A tag input with a camera button. `onScanned` gets a tag read from a QR code. */
export function TagField({
  value,
  onChange,
  onScanned,
  label,
  error,
  size = 'md',
  autoFocus = false,
  disabled = false,
  children,
}: {
  value: string;
  onChange: (value: string) => void;
  onScanned: (tag: string) => void;
  label: string;
  error?: string | null;
  size?: 'md' | 'lg';
  autoFocus?: boolean;
  disabled?: boolean;
  /** Extra controls placed after the camera button (e.g. a submit button). */
  children?: ReactNode;
}) {
  const id = useId();
  const [scanning, setScanning] = useState(false);
  return (
    <div className={`tag-field tag-field--${size}`}>
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
      <div className="tag-field__row">
        <div className="tag-field__control">
          <Icon name="box" className="tag-field__icon" />
          <input
            id={id}
            className="input input--mono tag-field__input"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="TAG-0001"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            enterKeyHint="go"
            autoFocus={autoFocus}
            disabled={disabled}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? `${id}-error` : undefined}
          />
          <button
            type="button"
            className="tag-field__scan"
            onClick={() => setScanning(true)}
            disabled={disabled}
            aria-label="Scan the tag's QR code with the camera"
          >
            <Icon name="camera" />
            <span className="tag-field__scan-label">Scan</span>
          </button>
        </div>
        {children}
      </div>
      {error && (
        <p className="field__error" id={`${id}-error`}>
          {error}
        </p>
      )}
      <QrScannerDialog
        open={scanning}
        onClose={() => setScanning(false)}
        onResult={(tag) => {
          setScanning(false);
          onScanned(tag);
        }}
      />
    </div>
  );
}
