import { Link, useParams } from 'react-router';
import { CustodyTimeline } from '../components/CustodyTimeline.tsx';
import { Icon } from '../components/Icon.tsx';
import { EmptyState, ErrorState, SkeletonList } from '../components/States.tsx';
import { TagSearch } from '../components/TagSearch.tsx';
import { VerdictPanel } from '../components/VerdictPanel.tsx';
import { useAsync } from '../hooks/useAsync.ts';
import { anomalyDeviceIds } from '../lib/anomalyText.ts';
import { ApiError } from '../lib/api.ts';
import { checkCustody, type CustodyReport } from '../lib/custody.ts';
import { fetchCustodyRecord, fetchDevicesById } from '../lib/data.ts';
import { parseTagInput } from '../lib/tag.ts';
import type { DeviceNames } from '../lib/types.ts';

async function load(
  tag: string,
  signal: AbortSignal,
): Promise<{ report: CustodyReport; names: DeviceNames }> {
  const record = await fetchCustodyRecord(tag, signal);
  const report = checkCustody(record, tag);
  const names = new Map(record.devices.map((d) => [d.id, d]));
  // Anomalies can mention devices that never signed this chain (e.g. a rejected
  // forgery). Their names come from the public device registry; best effort.
  const missing = [
    ...new Set(record.open_anomalies.flatMap(anomalyDeviceIds).filter((id) => !names.has(id))),
  ];
  if (missing.length > 0) {
    try {
      for (const d of await fetchDevicesById(missing)) names.set(d.id, d);
    } catch {
      // Names are cosmetic; the anomaly text falls back to a short device id.
    }
  }
  return { report, names };
}

function LoadingRecord() {
  return (
    <div className="record-loading" aria-busy="true">
      <div className="verdict verdict--loading">
        <span className="skeleton skeleton--seal" />
        <div className="verdict__main">
          <span className="skeleton skeleton--line" style={{ width: '40%' }} />
          <span className="skeleton skeleton--title" />
          <span className="skeleton skeleton--line" style={{ width: '80%' }} />
        </div>
      </div>
      <SkeletonList rows={3} label="Fetching and checking the custody record" />
    </div>
  );
}

export function VerifyItemPage() {
  const params = useParams();
  const tag = parseTagInput(params.tag ?? '');
  const { state, reload } = useAsync(`verify:${tag ?? ''}`, (signal) =>
    tag ? load(tag, signal) : Promise.reject(new ApiError(400, 'invalid_tag', '')),
  );

  return (
    <div className="page record">
      <nav className="record__nav" aria-label="Breadcrumb">
        <Link to="/" className="back-link">
          <Icon name="back" size={16} /> Verify another item
        </Link>
      </nav>

      {!tag ? (
        <EmptyState icon="search" title="That isn’t a valid tag ID">
          Tags use letters, digits, and . _ : - only.
        </EmptyState>
      ) : state.status === 'loading' ? (
        <LoadingRecord />
      ) : state.status === 'error' ? (
        state.error instanceof ApiError && state.error.code === 'item_not_found' ? (
          <EmptyState icon="box" title={`No item is registered as ${tag}`}>
            Check the tag printed on the item and try again.
          </EmptyState>
        ) : (
          <ErrorState title="Couldn’t load this record" error={state.error} onRetry={reload} />
        )
      ) : (
        <>
          <VerdictPanel report={state.data.report} />
          <CustodyTimeline report={state.data.report} names={state.data.names} />
        </>
      )}

      {(!tag || state.status === 'error') && (
        <div className="record__retry">
          <TagSearch label="Try another tag" />
        </div>
      )}
    </div>
  );
}
