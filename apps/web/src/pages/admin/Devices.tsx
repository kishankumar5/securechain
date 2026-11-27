import { useState } from 'react';
import { Badge } from '../../components/Badge.tsx';
import { Dialog } from '../../components/Dialog.tsx';
import { HashChip } from '../../components/HashChip.tsx';
import { Icon } from '../../components/Icon.tsx';
import { EmptyState, ErrorState, Notice, SkeletonList, Spinner } from '../../components/States.tsx';
import { useAsync } from '../../hooks/useAsync.ts';
import { describeError } from '../../lib/api.ts';
import {
  type AdminDevice,
  assignDevice,
  fetchDevices,
  fetchOperators,
  type Profile,
  registerDevice,
  revokeDevice,
  updateAssignments,
} from '../../lib/data.ts';
import { formatCoordinates, formatDateTime, shortId } from '../../lib/format.ts';
import {
  createDeviceKey,
  deleteDeviceKey,
  keystoreSupport,
  listDeviceKeyIds,
  saveDeviceKey,
} from '../../lib/keystore.ts';
import type { Device } from '../../lib/types.ts';

type Stage = 'key' | 'register' | 'store' | 'assign';
const STAGE_LABEL: Record<Stage, string> = {
  key: 'Generating the key pair…',
  register: 'Registering the public key…',
  store: 'Storing the private key in this browser…',
  assign: 'Assigning operators…',
};

interface Draft {
  name: string;
  location: string;
  order: string;
  lat: string;
  lon: string;
  operators: string[];
}

const EMPTY: Draft = { name: '', location: '', order: '', lat: '', lon: '', operators: [] };

/** Validates the form; returns the request fields or an error per field. */
function parseDraft(draft: Draft) {
  const errors: Partial<Record<keyof Draft, string>> = {};
  const name = draft.name.trim();
  const location = draft.location.trim();
  if (!name) errors.name = 'Give the device a name.';
  else if (name.length > 100) errors.name = 'Use at most 100 characters.';
  if (!location) errors.location = 'Say where the checkpoint is.';
  else if (location.length > 200) errors.location = 'Use at most 200 characters.';
  const order = Number(draft.order);
  if (!Number.isSafeInteger(order) || order < 1)
    errors.order = 'Use a whole number from 1 (the first checkpoint).';

  let coords: { lat_e6: number; lon_e6: number } | undefined;
  const lat = draft.lat.trim();
  const lon = draft.lon.trim();
  if (lat || lon) {
    const latN = Number(lat);
    const lonN = Number(lon);
    if (!lat || !Number.isFinite(latN) || Math.abs(latN) > 90)
      errors.lat = 'Latitude is −90 to 90.';
    if (!lon || !Number.isFinite(lonN) || Math.abs(lonN) > 180)
      errors.lon = 'Longitude is −180 to 180.';
    if (!errors.lat && !errors.lon)
      coords = { lat_e6: Math.round(latN * 1e6), lon_e6: Math.round(lonN * 1e6) };
  }
  return { errors, value: { name, location, sequence_order: order, ...coords } };
}

function RegisterDeviceDialog({
  open,
  operators,
  onClose,
  onRegistered,
}: {
  open: boolean;
  operators: Profile[];
  onClose: () => void;
  onRegistered: (device: AdminDevice) => void;
}) {
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [errors, setErrors] = useState<Partial<Record<keyof Draft, string>>>({});
  const [stage, setStage] = useState<Stage | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [done, setDone] = useState<{ device: Device; assignError: string | null } | null>(null);

  const set = (key: keyof Draft) => (event: { target: { value: string } }) =>
    setDraft((d) => ({ ...d, [key]: event.target.value }));

  const close = () => {
    setDraft(EMPTY);
    setErrors({});
    setFailure(null);
    setDone(null);
    onClose();
  };

  const submit = async () => {
    const parsed = parseDraft(draft);
    setErrors(parsed.errors);
    if (Object.keys(parsed.errors).length > 0) return;
    setFailure(null);
    let device: Device | null = null;
    try {
      setStage('key');
      const pending = await createDeviceKey();
      setStage('register');
      device = await registerDevice({ ...parsed.value, public_key: pending.publicKey });
      setStage('store');
      await saveDeviceKey(device.id, pending);
    } catch (error) {
      setStage(null);
      setFailure(
        device
          ? `${device.name} was registered, but its key couldn’t be stored in this browser (${describeError(error)}). Revoke it and register again.`
          : describeError(error),
      );
      return;
    }
    let assignError: string | null = null;
    try {
      setStage('assign');
      await assignDevice(device.id, draft.operators);
    } catch (error) {
      assignError = describeError(error);
    }
    setStage(null);
    setDone({ device, assignError });
    onRegistered({ ...device, operatorIds: assignError ? [] : draft.operators });
  };

  const busy = stage !== null;
  return (
    <Dialog
      open={open}
      onClose={close}
      dismissible={!busy}
      size="lg"
      title={done ? 'Device registered' : 'Register a checkpoint device'}
      description={
        done
          ? undefined
          : 'This browser generates the device’s Ed25519 key pair. Only the public key is sent; the private key stays here and can’t be exported.'
      }
      footer={
        done ? (
          <button type="button" className="button button--primary" onClick={close}>
            Done
          </button>
        ) : (
          <>
            <button type="button" className="button button--quiet" onClick={close} disabled={busy}>
              Cancel
            </button>
            <button
              type="submit"
              form="register-device-form"
              className="button button--primary"
              disabled={busy}
            >
              {stage ? (
                <Spinner label={STAGE_LABEL[stage]} />
              ) : (
                <>
                  <Icon name="key" size={16} /> Generate key and register
                </>
              )}
            </button>
          </>
        )
      }
    >
      {done ? (
        <div className="registered">
          <Notice tone="success" title={`${done.device.name} is ready`}>
            Its private key is stored in this browser as a non-extractable key. Scans from this
            device can only be signed here.
          </Notice>
          {done.assignError && (
            <Notice tone="warn" title="Operators weren’t assigned">
              {done.assignError}
            </Notice>
          )}
          <dl className="kv">
            <div>
              <dt>Device id</dt>
              <dd className="mono">{done.device.id}</dd>
            </div>
            <div>
              <dt>Public key</dt>
              <dd>
                <HashChip value={done.device.public_key} label="Public key" />
              </dd>
            </div>
          </dl>
        </div>
      ) : (
        <form
          id="register-device-form"
          className="form form--grid"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <fieldset className="form__fieldset" disabled={busy}>
            <div className="field field--span">
              <label className="field__label" htmlFor="dev-name">
                Name
              </label>
              <input
                id="dev-name"
                className="input"
                value={draft.name}
                onChange={set('name')}
                placeholder="Dock 3 scanner"
                maxLength={100}
                aria-invalid={errors.name ? true : undefined}
              />
              {errors.name && <p className="field__error">{errors.name}</p>}
            </div>
            <div className="field field--span">
              <label className="field__label" htmlFor="dev-location">
                Checkpoint location
              </label>
              <input
                id="dev-location"
                className="input"
                value={draft.location}
                onChange={set('location')}
                placeholder="Reno, NV, US"
                maxLength={200}
                aria-invalid={errors.location ? true : undefined}
              />
              {errors.location && <p className="field__error">{errors.location}</p>}
            </div>
            <div className="field">
              <label className="field__label" htmlFor="dev-order">
                Route position
              </label>
              <input
                id="dev-order"
                className="input"
                inputMode="numeric"
                value={draft.order}
                onChange={set('order')}
                placeholder="3"
                aria-invalid={errors.order ? true : undefined}
                aria-describedby="dev-order-hint"
              />
              <p className="field__hint" id="dev-order-hint">
                1 is the first checkpoint on the route.
              </p>
              {errors.order && <p className="field__error">{errors.order}</p>}
            </div>
            <div className="field">
              <span className="field__label">
                Coordinates <span className="muted">(optional)</span>
              </span>
              <div className="input-pair">
                <input
                  className="input"
                  inputMode="decimal"
                  value={draft.lat}
                  onChange={set('lat')}
                  placeholder="39.5296"
                  aria-label="Latitude"
                  aria-invalid={errors.lat ? true : undefined}
                />
                <input
                  className="input"
                  inputMode="decimal"
                  value={draft.lon}
                  onChange={set('lon')}
                  placeholder="-119.8138"
                  aria-label="Longitude"
                  aria-invalid={errors.lon ? true : undefined}
                />
              </div>
              <p className="field__hint">Used to spot impossible travel times.</p>
              {(errors.lat || errors.lon) && (
                <p className="field__error">{errors.lat ?? errors.lon}</p>
              )}
            </div>
            <div className="field field--span">
              <span className="field__label">Operators who may scan with it</span>
              {operators.length === 0 ? (
                <p className="field__hint">
                  No operator accounts exist yet. You can assign the device later.
                </p>
              ) : (
                <div className="checks-grid">
                  {operators.map((op) => (
                    <label key={op.id} className="check-option">
                      <input
                        type="checkbox"
                        checked={draft.operators.includes(op.id)}
                        onChange={(e) =>
                          setDraft((d) => ({
                            ...d,
                            operators: e.target.checked
                              ? [...d.operators, op.id]
                              : d.operators.filter((id) => id !== op.id),
                          }))
                        }
                      />
                      {op.display_name ?? `Operator ${shortId(op.id)}`}
                    </label>
                  ))}
                </div>
              )}
            </div>
          </fieldset>
          {failure && <Notice tone="danger">{failure}</Notice>}
        </form>
      )}
    </Dialog>
  );
}

function RevokeDialog({
  device,
  hasKey,
  onClose,
  onRevoked,
}: {
  device: AdminDevice | null;
  hasKey: boolean;
  onClose: () => void;
  onRevoked: (device: AdminDevice, message: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = () => {
    setError(null);
    onClose();
  };
  return (
    <Dialog
      open={device !== null}
      onClose={close}
      dismissible={!busy}
      size="sm"
      title={`Revoke ${device?.name ?? 'device'}?`}
      footer={
        <>
          <button type="button" className="button button--quiet" onClick={close} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className="button button--danger"
            disabled={busy}
            onClick={async () => {
              if (!device) return;
              setBusy(true);
              setError(null);
              try {
                const revoked = await revokeDevice(device.id);
                let note = '';
                if (hasKey) {
                  try {
                    await deleteDeviceKey(device.id);
                    note = ' This browser’s copy of its key was deleted.';
                  } catch {
                    note =
                      ' Its key is still stored in this browser, but it can no longer be used.';
                  }
                }
                onRevoked({ ...device, ...revoked }, `${device.name} is revoked.${note}`);
              } catch (e) {
                setError(describeError(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? <Spinner label="Revoking…" /> : 'Revoke permanently'}
          </button>
        </>
      }
    >
      <div className="form">
        <p>Revocation is permanent and can’t be undone.</p>
        <ul className="plain-list">
          <li>Every future scan signed by this device is refused.</li>
          <li>Entries it recorded before now stay in the ledger and still verify.</li>
          {hasKey && <li>This browser’s copy of its private key is deleted.</li>}
        </ul>
        {error && <Notice tone="danger">{error}</Notice>}
      </div>
    </Dialog>
  );
}

function AssignDialog({
  device,
  operators,
  onClose,
  onSaved,
}: {
  device: AdminDevice | null;
  operators: Profile[];
  onClose: () => void;
  onSaved: (device: AdminDevice) => void;
}) {
  const [picked, setPicked] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const selected = picked ?? device?.operatorIds ?? [];
  const close = () => {
    setPicked(null);
    setError(null);
    onClose();
  };
  return (
    <Dialog
      open={device !== null}
      onClose={close}
      dismissible={!busy}
      size="sm"
      title={`Operators for ${device?.name ?? 'device'}`}
      description="Operators can only submit scans from devices assigned to them."
      footer={
        <>
          <button type="button" className="button button--quiet" onClick={close} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className="button button--primary"
            disabled={busy || picked === null}
            onClick={async () => {
              if (!device) return;
              const add = selected.filter((id) => !device.operatorIds.includes(id));
              const remove = device.operatorIds.filter((id) => !selected.includes(id));
              setBusy(true);
              setError(null);
              try {
                await updateAssignments(device.id, add, remove);
                setPicked(null);
                onSaved({ ...device, operatorIds: selected });
              } catch (e) {
                setError(describeError(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? <Spinner label="Saving…" /> : 'Save'}
          </button>
        </>
      }
    >
      {operators.length === 0 ? (
        <p className="muted">No operator accounts exist yet.</p>
      ) : (
        <div className="checks-grid">
          {operators.map((op) => (
            <label key={op.id} className="check-option">
              <input
                type="checkbox"
                checked={selected.includes(op.id)}
                disabled={busy}
                onChange={(e) =>
                  setPicked(
                    e.target.checked ? [...selected, op.id] : selected.filter((id) => id !== op.id),
                  )
                }
              />
              {op.display_name ?? `Operator ${shortId(op.id)}`}
            </label>
          ))}
        </div>
      )}
      {error && <Notice tone="danger">{error}</Notice>}
    </Dialog>
  );
}

async function loadAll() {
  const [devices, operators, support] = await Promise.all([
    fetchDevices(),
    fetchOperators(),
    keystoreSupport(),
  ]);
  const keyIds =
    support === 'ok' ? await listDeviceKeyIds().catch(() => new Set<string>()) : new Set<string>();
  return { devices, operators, support, keyIds };
}

export function DevicesPage() {
  const data = useAsync('admin-devices-page', loadAll);
  const [registering, setRegistering] = useState(false);
  const [revoking, setRevoking] = useState<AdminDevice | null>(null);
  const [assigning, setAssigning] = useState<AdminDevice | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  if (data.state.status === 'loading') return <SkeletonList rows={4} label="Loading devices" />;
  if (data.state.status === 'error') {
    return (
      <ErrorState title="Couldn’t load devices" error={data.state.error} onRetry={data.reload} />
    );
  }

  const { devices, operators, support, keyIds } = data.state.data;
  const operatorName = new Map(
    operators.map((op) => [op.id, op.display_name ?? `Operator ${shortId(op.id)}`]),
  );

  return (
    <section className="admin-section" aria-labelledby="devices-title">
      <div className="section-head">
        <h2 className="section-head__title" id="devices-title">
          Checkpoint devices <span className="section-head__meta">{devices.length}</span>
        </h2>
        <button
          type="button"
          className="button button--primary"
          onClick={() => {
            setMessage(null);
            setRegistering(true);
          }}
          disabled={support !== 'ok'}
        >
          <Icon name="plus" size={16} /> Register device
        </button>
      </div>

      {support !== 'ok' && (
        <Notice tone="warn" title="Registering devices isn’t available here">
          {support === 'insecure_context'
            ? 'This page isn’t on a secure connection, so the browser can’t generate device keys. Open it over HTTPS (or on localhost).'
            : 'This browser can’t create Ed25519 keys. Use a current version of Chrome, Edge, Firefox, or Safari.'}
        </Notice>
      )}
      {message && <Notice tone="success">{message}</Notice>}

      {devices.length === 0 ? (
        <EmptyState icon="scanner" title="No devices yet">
          Register a checkpoint device to start recording custody scans.
        </EmptyState>
      ) : (
        <div className="table" role="table" aria-label="Checkpoint devices">
          <div className="table__row table__row--head" role="row">
            <span role="columnheader">#</span>
            <span role="columnheader">Device</span>
            <span role="columnheader">Operators</span>
            <span role="columnheader">Key</span>
            <span role="columnheader">Status</span>
            <span role="columnheader">
              <span className="visually-hidden">Actions</span>
            </span>
          </div>
          {devices.map((device) => {
            const coords = formatCoordinates(device.lat_e6, device.lon_e6);
            const revoked = device.status === 'revoked';
            return (
              <div key={device.id} className={`table__row${revoked ? ' is-muted' : ''}`} role="row">
                <span role="cell" className="table__order mono">
                  {device.sequence_order}
                </span>
                <span role="cell" className="table__main">
                  <strong>{device.name}</strong>
                  <span className="muted">
                    {device.location}
                    {coords && ` · ${coords}`}
                  </span>
                  <span className="table__sub">
                    <HashChip value={device.public_key} label={`${device.name} public key`} />
                  </span>
                </span>
                <span role="cell" className="table__cell" data-label="Operators">
                  <span className="table__operators">
                    {device.operatorIds.length === 0 ? (
                      <span className="muted">None</span>
                    ) : (
                      device.operatorIds.map((id) => operatorName.get(id) ?? shortId(id)).join(', ')
                    )}
                    {!revoked && (
                      <button
                        type="button"
                        className="text-button"
                        onClick={() => {
                          setMessage(null);
                          setAssigning(device);
                        }}
                        aria-label={`Change operators for ${device.name}`}
                      >
                        Change
                      </button>
                    )}
                  </span>
                </span>
                <span role="cell" className="table__cell" data-label="Key">
                  {keyIds.has(device.id) ? (
                    <Badge tone="ok">
                      <Icon name="key" size={13} /> This browser
                    </Badge>
                  ) : (
                    <span className="muted">Elsewhere</span>
                  )}
                </span>
                <span role="cell" className="table__cell" data-label="Status">
                  {revoked ? (
                    <Badge tone="danger">
                      Revoked {device.revoked_at && formatDateTime(device.revoked_at)}
                    </Badge>
                  ) : (
                    <Badge tone="ok">Active</Badge>
                  )}
                </span>
                <span role="cell" className="table__actions">
                  {!revoked && (
                    <button
                      type="button"
                      className="button button--small button--danger-quiet"
                      aria-label={`Revoke ${device.name}`}
                      onClick={() => {
                        setMessage(null);
                        setRevoking(device);
                      }}
                    >
                      Revoke
                    </button>
                  )}
                </span>
              </div>
            );
          })}
        </div>
      )}

      <RegisterDeviceDialog
        open={registering}
        operators={operators}
        onClose={() => setRegistering(false)}
        onRegistered={(device) =>
          data.mutate((d) => ({
            ...d,
            devices: [...d.devices, device].sort((a, b) => a.sequence_order - b.sequence_order),
            keyIds: new Set([...d.keyIds, device.id]),
          }))
        }
      />
      <AssignDialog
        device={assigning}
        operators={operators}
        onClose={() => setAssigning(null)}
        onSaved={(device) => {
          data.mutate((d) => ({
            ...d,
            devices: d.devices.map((x) => (x.id === device.id ? device : x)),
          }));
          setAssigning(null);
          setMessage(`Operators for ${device.name} saved.`);
        }}
      />
      <RevokeDialog
        device={revoking}
        hasKey={revoking ? keyIds.has(revoking.id) : false}
        onClose={() => setRevoking(null)}
        onRevoked={(device, text) => {
          data.mutate((d) => {
            const ids = new Set(d.keyIds);
            ids.delete(device.id);
            return {
              ...d,
              devices: d.devices.map((x) => (x.id === device.id ? device : x)),
              keyIds: ids,
            };
          });
          setRevoking(null);
          setMessage(text);
        }}
      />
    </section>
  );
}
