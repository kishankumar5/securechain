import { useId, useRef, useState } from 'react';
import { Link } from 'react-router';
import { useAuth } from '../auth/context.ts';
import { AnomalyNote } from '../components/AnomalyNote.tsx';
import { Badge, ItemStatusBadge } from '../components/Badge.tsx';
import { HashChip } from '../components/HashChip.tsx';
import { Icon } from '../components/Icon.tsx';
import { EmptyState, ErrorState, Notice, SkeletonList, Spinner } from '../components/States.tsx';
import { TagField } from '../components/TagField.tsx';
import { useAsync } from '../hooks/useAsync.ts';
import { anomalyDeviceIds } from '../lib/anomalyText.ts';
import { ApiError, describeError } from '../lib/api.ts';
import { fetchAssignedDevices, fetchDevicesById } from '../lib/data.ts';
import { formatDateTime } from '../lib/format.ts';
import {
  importDeviceKeyFile,
  KeystoreError,
  keystoreSupport,
  listDeviceKeyIds,
  type KeystoreErrorCode,
} from '../lib/keystore.ts';
import { type ScanOutcome, type ScanStage, submitScan } from '../lib/scan.ts';
import { readTag, verifyPath } from '../lib/tag.ts';
import type { Device, DeviceNames } from '../lib/types.ts';

const STAGE_LABEL: Record<ScanStage, string> = {
  head: 'Reading the chain head…',
  signing: 'Signing with the device key…',
  submitting: 'Submitting…',
};

const SELECTED_KEY = 'securechain.operator.device';

function readSelected(): string | null {
  try {
    return localStorage.getItem(SELECTED_KEY);
  } catch {
    return null;
  }
}

function storeSelected(id: string) {
  try {
    localStorage.setItem(SELECTED_KEY, id);
  } catch {
    // Remembering the device is a convenience only.
  }
}

function supportProblem(code: KeystoreErrorCode): string {
  return code === 'insecure_context'
    ? 'This page isn’t on a secure connection, so the browser can’t hold device keys. Open it over HTTPS (or on localhost).'
    : 'This browser can’t create Ed25519 keys. Use a current version of Chrome, Edge, Firefox, or Safari.';
}

type Result =
  | {
      kind: 'outcome';
      outcome: ScanOutcome;
      tag: string;
      device: Device;
      names: DeviceNames;
      at: string;
    }
  | { kind: 'error'; error: unknown; tag: string; device: Device; at: string };

async function loadKeys() {
  const support = await keystoreSupport();
  const ids = support === 'ok' ? await listDeviceKeyIds() : new Set<string>();
  return { support, ids };
}

function DeviceOption({
  device,
  hasKey,
  checked,
  onSelect,
  name,
}: {
  device: Device;
  hasKey: boolean;
  checked: boolean;
  onSelect: () => void;
  name: string;
}) {
  const revoked = device.status === 'revoked';
  return (
    <label
      className={`device-option${checked ? ' is-selected' : ''}${revoked ? ' is-disabled' : ''}`}
    >
      <input
        type="radio"
        name={name}
        value={device.id}
        checked={checked}
        disabled={revoked}
        onChange={onSelect}
        aria-label={`${device.name}, ${device.location}, checkpoint ${device.sequence_order}`}
        className="device-option__radio"
      />
      <span
        className="device-option__order mono"
        aria-label={`Checkpoint ${device.sequence_order}`}
      >
        {device.sequence_order}
      </span>
      <span className="device-option__text">
        <strong>{device.name}</strong>
        <span className="muted">{device.location}</span>
      </span>
      <span className="device-option__status">
        {revoked ? (
          <Badge tone="danger">Revoked</Badge>
        ) : hasKey ? (
          <Badge tone="ok">
            <Icon name="key" size={13} /> Key here
          </Badge>
        ) : (
          <Badge>No key here</Badge>
        )}
      </span>
    </label>
  );
}

function KeyImport({ device, onImported }: { device: Device; onImported: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="key-import">
      <Notice tone="warn" title="This browser doesn’t hold this device’s key">
        Import the device’s key file (.pem), or ask an admin to register a new device on this
        browser. An imported key is checked against the registered public key and stored so it can’t
        be read back out.
      </Notice>
      <input
        ref={input}
        type="file"
        accept=".pem,application/x-pem-file,text/plain"
        hidden
        onChange={async (event) => {
          const file = event.target.files?.[0];
          event.target.value = '';
          if (!file) return;
          setBusy(true);
          setError(null);
          try {
            if (file.size > 4096)
              throw new KeystoreError('bad_key_file', 'That file is too large to be a key.');
            await importDeviceKeyFile(device.id, await file.text(), device.public_key);
            onImported();
          } catch (e) {
            setError(describeError(e));
          } finally {
            setBusy(false);
          }
        }}
      />
      <button
        type="button"
        className="button"
        onClick={() => input.current?.click()}
        disabled={busy}
      >
        {busy ? (
          <Spinner label="Importing…" />
        ) : (
          <>
            <Icon name="file" /> Import key file
          </>
        )}
      </button>
      {error && <p className="field__error">{error}</p>}
    </div>
  );
}

function ResultCard({ result }: { result: Result }) {
  const where = `${result.tag} at ${result.device.location}`;
  if (result.kind === 'error') {
    const code =
      result.error instanceof ApiError || result.error instanceof KeystoreError
        ? result.error.code
        : null;
    return (
      <section className="result result--danger" aria-live="polite">
        <header className="result__head">
          <span className="result__icon">
            <Icon name="x" />
          </span>
          <div>
            <h2 className="result__title">Scan refused</h2>
            <p className="result__sub">{where}</p>
          </div>
        </header>
        <p className="result__text">{describeError(result.error)}</p>
        {code && <p className="result__code mono">{code}</p>}
      </section>
    );
  }

  const { outcome } = result;
  if (outcome.kind === 'duplicate') {
    return (
      <section className="result result--info" aria-live="polite">
        <header className="result__head">
          <span className="result__icon">
            <Icon name="clock" />
          </span>
          <div>
            <h2 className="result__title">Already recorded as entry #{outcome.entry.seq}</h2>
            <p className="result__sub">{where}</p>
          </div>
        </header>
        <p className="result__text">
          {outcome.reason === 'scanned_within_window'
            ? 'This device scanned the item less than a minute ago, so the earlier entry stands and nothing new was added.'
            : 'This exact scan was already recorded.'}
        </p>
        <Link className="button button--small" to={verifyPath(result.tag)}>
          View public record <Icon name="chevron" size={16} />
        </Link>
      </section>
    );
  }

  const raised = outcome.anomalies.length > 0;
  return (
    <section className={`result ${raised ? 'result--warn' : 'result--ok'}`} aria-live="polite">
      <header className="result__head">
        <span className="result__icon">
          <Icon name={raised ? 'alert' : 'check'} />
        </span>
        <div>
          <h2 className="result__title">Recorded as entry #{outcome.entry.seq}</h2>
          <p className="result__sub">{where}</p>
        </div>
        <ItemStatusBadge status={outcome.itemStatus} />
      </header>
      <dl className="result__meta">
        <div>
          <dt>Entry hash</dt>
          <dd>
            <HashChip value={outcome.entry.entry_hash} label="Entry hash" />
          </dd>
        </div>
        <div>
          <dt>Recorded</dt>
          <dd>{formatDateTime(outcome.entry.created_at, true)}</dd>
        </div>
      </dl>
      {raised && (
        <div className="result__anomalies">
          <p className="result__text">
            This scan raised{' '}
            {outcome.anomalies.length === 1
              ? 'an anomaly'
              : `${outcome.anomalies.length} anomalies`}
            . It was still recorded, and an admin will review it.
          </p>
          {outcome.anomalies.map((a) => (
            <AnomalyNote key={a.id} anomaly={a} names={result.names} />
          ))}
        </div>
      )}
      {outcome.anomalyCheck === 'failed' && (
        <Notice tone="warn">
          Anomaly checks couldn’t run for this scan. It was still recorded.
        </Notice>
      )}
      <Link className="button button--small" to={verifyPath(result.tag)}>
        View public record <Icon name="chevron" size={16} />
      </Link>
    </section>
  );
}

export function OperatorPage() {
  const { state } = useAuth();
  const operatorId = state.status === 'signed-in' ? state.session.user.id : '';
  const devices = useAsync(`assigned:${operatorId}`, () => fetchAssignedDevices(operatorId));
  const keys = useAsync('device-keys', loadKeys);
  const radioName = useId();

  const [chosen, setChosen] = useState<string | null>(readSelected);
  const [tagInput, setTagInput] = useState('');
  const [tagError, setTagError] = useState<string | null>(null);
  const [stage, setStage] = useState<ScanStage | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [history, setHistory] = useState<Result[]>([]);
  // Set synchronously, so a double click can't start a second submission
  // before the first one has rendered its busy state.
  const inFlight = useRef(false);

  if (devices.state.status === 'loading' || keys.state.status === 'loading') {
    return (
      <div className="page operator">
        <OperatorHead />
        <SkeletonList rows={3} label="Loading your devices" />
      </div>
    );
  }
  if (devices.state.status === 'error') {
    return (
      <div className="page operator">
        <OperatorHead />
        <ErrorState
          title="Couldn’t load your devices"
          error={devices.state.error}
          onRetry={devices.reload}
        />
      </div>
    );
  }
  if (keys.state.status === 'error') {
    return (
      <div className="page operator">
        <OperatorHead />
        <ErrorState
          title="Couldn’t open this browser’s key storage"
          error={keys.state.error}
          onRetry={keys.reload}
        />
      </div>
    );
  }

  const assigned = devices.state.data;
  const { support, ids: keyIds } = keys.state.data;
  const usable = assigned.filter((d) => d.status === 'active');
  const selected =
    usable.find((d) => d.id === chosen) ??
    usable.find((d) => keyIds.has(d.id)) ??
    usable[0] ??
    null;
  const ready = support === 'ok' && selected !== null && keyIds.has(selected.id);
  const busy = stage !== null;

  const names: Map<string, Device> = new Map(assigned.map((d) => [d.id, d]));

  const scan = async (rawTag: string) => {
    const [tag, problem] = readTag(rawTag);
    setTagError(problem);
    if (!tag || !selected || !ready || busy || inFlight.current) return;
    inFlight.current = true;
    const at = new Date().toISOString();
    let next: Result;
    try {
      const outcome = await submitScan({
        deviceId: selected.id,
        publicKey: selected.public_key,
        tagId: tag,
        onStage: setStage,
      });
      const resultNames = new Map(names);
      if (outcome.kind === 'recorded') {
        const missing = [...new Set(outcome.anomalies.flatMap(anomalyDeviceIds))].filter(
          (id) => !resultNames.has(id),
        );
        try {
          for (const d of await fetchDevicesById(missing)) resultNames.set(d.id, d);
        } catch {
          // Names are cosmetic.
        }
      }
      next = { kind: 'outcome', outcome, tag, device: selected, names: resultNames, at };
      setTagInput('');
    } catch (error) {
      next = { kind: 'error', error, tag, device: selected, at };
    } finally {
      setStage(null);
      inFlight.current = false;
    }
    setResult(next);
    setHistory((h) => [next, ...h].slice(0, 6));
  };

  return (
    <div className="page operator">
      <OperatorHead />

      {support !== 'ok' && (
        <Notice tone="danger" title="Scanning isn’t available here">
          {supportProblem(support)}
        </Notice>
      )}

      {assigned.length === 0 ? (
        <EmptyState icon="scanner" title="No devices are assigned to you yet">
          An admin has to assign a checkpoint device to your account before you can scan.
        </EmptyState>
      ) : (
        <form
          className="scan-form"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            void scan(tagInput);
          }}
        >
          <fieldset className="scan-form__devices" disabled={busy}>
            <legend className="step-label">
              <span className="step-label__n">1</span> Checkpoint device
            </legend>
            <div className="device-options">
              {assigned.map((device) => (
                <DeviceOption
                  key={device.id}
                  device={device}
                  name={radioName}
                  hasKey={keyIds.has(device.id)}
                  checked={selected?.id === device.id}
                  onSelect={() => {
                    setChosen(device.id);
                    storeSelected(device.id);
                  }}
                />
              ))}
            </div>
            {selected && support === 'ok' && !keyIds.has(selected.id) && (
              <KeyImport device={selected} onImported={keys.reload} />
            )}
          </fieldset>

          <div className="scan-form__tag">
            <span className="step-label">
              <span className="step-label__n">2</span> Item
            </span>
            <TagField
              label="Tag ID"
              value={tagInput}
              onChange={(v) => {
                setTagInput(v);
                if (tagError) setTagError(null);
              }}
              onScanned={(tag) => {
                setTagInput(tag);
                setTagError(null);
              }}
              error={tagError}
              size="lg"
              disabled={busy}
            />
          </div>

          <div className="scan-form__submit">
            <button
              type="submit"
              className="button button--primary button--block button--large"
              disabled={!ready || busy}
            >
              {stage ? (
                <Spinner label={STAGE_LABEL[stage]} />
              ) : (
                <>
                  <Icon name="shield" /> Sign and submit scan
                </>
              )}
            </button>
            {selected && ready && (
              <p className="scan-form__hint muted">
                Signs as <strong>{selected.name}</strong> with the key held in this browser.
              </p>
            )}
          </div>
        </form>
      )}

      {result && <ResultCard result={result} />}

      {history.length > 1 && (
        <section className="history" aria-labelledby="history-title">
          <h2 className="section-head__title" id="history-title">
            This session
          </h2>
          <ul className="history__list">
            {history.map((h) => (
              <li key={h.at + h.tag} className="history__row">
                <span className="mono">{h.tag}</span>
                <span className="muted">{h.device.name}</span>
                <span className="history__outcome">
                  {h.kind === 'error' ? (
                    <Badge tone="danger">Refused</Badge>
                  ) : h.outcome.kind === 'duplicate' ? (
                    <Badge>Duplicate</Badge>
                  ) : h.outcome.anomalies.length > 0 ? (
                    <Badge tone="warn">#{h.outcome.entry.seq} · anomaly</Badge>
                  ) : (
                    <Badge tone="ok">#{h.outcome.entry.seq}</Badge>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function OperatorHead() {
  return (
    <header className="page-head">
      <p className="eyebrow">Operator</p>
      <h1 className="page-head__title">Scan station</h1>
      <p className="page-head__lede">
        Pick the checkpoint device you’re scanning with, then enter or scan the item’s tag. The scan
        is signed in this browser and added to the item’s custody chain.
      </p>
    </header>
  );
}
