import { useState } from 'react';
import { Link } from 'react-router';
import { ItemStatusBadge } from '../../components/Badge.tsx';
import { Dialog } from '../../components/Dialog.tsx';
import { Icon } from '../../components/Icon.tsx';
import { QrCode } from '../../components/QrCode.tsx';
import { EmptyState, ErrorState, Notice, SkeletonList, Spinner } from '../../components/States.tsx';
import { useAsync } from '../../hooks/useAsync.ts';
import { describeError } from '../../lib/api.ts';
import { fetchItems, registerItem } from '../../lib/data.ts';
import { formatDateTime } from '../../lib/format.ts';
import { readTag, verifyPath, verifyUrl } from '../../lib/tag.ts';
import type { Item } from '../../lib/types.ts';

function LabelDialog({
  item,
  fresh,
  onClose,
}: {
  item: Item | null;
  fresh: boolean;
  onClose: () => void;
}) {
  const url = item ? verifyUrl(item.tag_id) : '';
  return (
    <Dialog
      open={item !== null}
      onClose={onClose}
      size="sm"
      title={fresh ? 'Item registered' : 'QR label'}
      description={fresh ? 'Print this label and attach it to the item.' : undefined}
      footer={
        <>
          <button type="button" className="button button--quiet" onClick={onClose}>
            Done
          </button>
          <button type="button" className="button button--primary" onClick={() => window.print()}>
            <Icon name="printer" size={16} /> Print label
          </button>
        </>
      }
    >
      {item && (
        <div className="print-label">
          <QrCode
            value={url}
            size={208}
            label={`QR code linking to the custody record for ${item.tag_id}`}
          />
          <div className="print-label__text">
            <p className="print-label__tag mono">{item.tag_id}</p>
            <p className="print-label__desc">{item.description}</p>
            <p className="print-label__hint">Scan to verify custody</p>
            <p className="print-label__url mono">{url}</p>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function RegisterItemForm({ onRegistered }: { onRegistered: (item: Item) => void }) {
  const [tag, setTag] = useState('');
  const [description, setDescription] = useState('');
  const [errors, setErrors] = useState<{ tag?: string; description?: string }>({});
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  return (
    <form
      className="card register-item"
      noValidate
      onSubmit={async (event) => {
        event.preventDefault();
        const [tagId, tagProblem] = readTag(tag);
        const desc = description.trim();
        const next = {
          ...(tagProblem && { tag: tagProblem }),
          ...(!desc
            ? { description: 'Describe the item.' }
            : desc.length > 500
              ? { description: 'Use at most 500 characters.' }
              : {}),
        };
        setErrors(next);
        if (!tagId || Object.keys(next).length > 0) return;
        setBusy(true);
        setFailure(null);
        try {
          const item = await registerItem(tagId, desc);
          setTag('');
          setDescription('');
          onRegistered(item);
        } catch (e) {
          setFailure(describeError(e));
        } finally {
          setBusy(false);
        }
      }}
    >
      <h3 className="card__title">Register an item</h3>
      <div className="register-item__fields">
        <div className="field">
          <label className="field__label" htmlFor="item-tag">
            Tag ID
          </label>
          <input
            id="item-tag"
            className="input input--mono"
            value={tag}
            onChange={(e) => setTag(e.target.value)}
            placeholder="TAG-0042"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={128}
            aria-invalid={errors.tag ? true : undefined}
            disabled={busy}
          />
          {errors.tag && <p className="field__error">{errors.tag}</p>}
        </div>
        <div className="field field--grow">
          <label className="field__label" htmlFor="item-desc">
            Description
          </label>
          <input
            id="item-desc"
            className="input"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Smartwatch, batch C"
            maxLength={500}
            aria-invalid={errors.description ? true : undefined}
            disabled={busy}
          />
          {errors.description && <p className="field__error">{errors.description}</p>}
        </div>
        <button
          type="submit"
          className="button button--primary register-item__submit"
          disabled={busy}
        >
          {busy ? (
            <Spinner label="Registering…" />
          ) : (
            <>
              <Icon name="plus" size={16} /> Register
            </>
          )}
        </button>
      </div>
      <p className="field__hint">
        Registering creates the item’s genesis anchor, derived from its id and tag. The tag can’t be
        changed later.
      </p>
      {failure && <Notice tone="danger">{failure}</Notice>}
    </form>
  );
}

export function ItemsPage() {
  const items = useAsync('admin-items', fetchItems);
  const [label, setLabel] = useState<{ item: Item; fresh: boolean } | null>(null);

  return (
    <section className="admin-section" aria-labelledby="items-title">
      <div className="section-head">
        <h2 className="section-head__title" id="items-title">
          Items{' '}
          {items.state.status === 'ready' && (
            <span className="section-head__meta">{items.state.data.length}</span>
          )}
        </h2>
      </div>

      <RegisterItemForm
        onRegistered={(item) => {
          items.mutate((list) => [item, ...list]);
          setLabel({ item, fresh: true });
        }}
      />

      {items.state.status === 'loading' ? (
        <SkeletonList rows={4} label="Loading items" />
      ) : items.state.status === 'error' ? (
        <ErrorState title="Couldn’t load items" error={items.state.error} onRetry={items.reload} />
      ) : items.state.data.length === 0 ? (
        <EmptyState icon="box" title="No items yet">
          Register an item above to print its QR label.
        </EmptyState>
      ) : (
        <div className="table table--items" role="table" aria-label="Items">
          <div className="table__row table__row--head" role="row">
            <span role="columnheader">Tag</span>
            <span role="columnheader">Item</span>
            <span role="columnheader">Entries</span>
            <span role="columnheader">Status</span>
            <span role="columnheader">
              <span className="visually-hidden">Actions</span>
            </span>
          </div>
          {items.state.data.map((item) => (
            <div key={item.id} className="table__row" role="row">
              <span role="cell" className="table__tag mono">
                <Link to={verifyPath(item.tag_id)}>{item.tag_id}</Link>
              </span>
              <span role="cell" className="table__main">
                <strong>{item.description}</strong>
                <span className="muted">Registered {formatDateTime(item.created_at)}</span>
              </span>
              <span role="cell" className="table__cell mono" data-label="Entries">
                {item.current_seq}
              </span>
              <span role="cell" className="table__cell" data-label="Status">
                <ItemStatusBadge status={item.status} />
              </span>
              <span role="cell" className="table__actions">
                <button
                  type="button"
                  className="button button--small"
                  onClick={() => setLabel({ item, fresh: false })}
                  aria-label={`QR label for ${item.tag_id}`}
                >
                  <Icon name="qr" size={16} /> Label
                </button>
              </span>
            </div>
          ))}
        </div>
      )}

      <LabelDialog
        item={label?.item ?? null}
        fresh={label?.fresh ?? false}
        onClose={() => setLabel(null)}
      />
    </section>
  );
}
