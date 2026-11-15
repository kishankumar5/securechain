// Maps append_ledger_entry's SQLSTATE codes (docs/FORMATS.md) to API errors.

import { ApiError } from './http.ts';

export interface PostgrestError {
  code?: string;
  message: string;
  details?: string | null;
}

export function mapAppendError(error: PostgrestError): ApiError {
  switch (error.code) {
    case 'SC400':
      return new ApiError(400, 'invalid_scan', error.message);
    case 'SC403':
      return new ApiError(403, 'scan_not_permitted', error.message);
    case 'SC404':
      return new ApiError(404, 'not_found', error.message);
    case 'SC409': {
      const head = /current_seq=(\d+) current_head_hash=([0-9a-f]{64})/.exec(error.details ?? '');
      return new ApiError(
        409,
        'stale_head',
        'The chain has moved on. Fetch the item head, sign again, and resubmit.',
        head ? { current_seq: Number(head[1]), current_head_hash: head[2] } : undefined,
      );
    }
    case 'SCDUP':
      return new ApiError(409, 'duplicate_scan', error.message);
    default:
      return new ApiError(500, 'internal_error', 'Something went wrong on our side.');
  }
}
