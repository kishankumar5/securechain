// HTTP plumbing shared by every function: one JSON error shape, CORS, body
// limits, and routing helpers.
//
// Every error response is:
//   { "error": { "code": "snake_case_code", "message": "...", "details": { ... } } }

export class ApiError extends Error {
  override name = 'ApiError';
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | undefined;
  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
};

export function json(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS_HEADERS, ...headers },
  });
}

function errorResponse(error: ApiError): Response {
  const body = {
    error: {
      code: error.code,
      message: error.message,
      ...(error.details !== undefined && { details: error.details }),
    },
  };
  const headers: Record<string, string> =
    error.status === 405 && typeof error.details?.allow === 'string'
      ? { Allow: error.details.allow }
      : {};
  return json(error.status, body, headers);
}

export type Handler = (req: Request) => Promise<Response>;

/** Wraps a handler with CORS preflight and the shared error format. */
export function serve(handler: Handler): Handler {
  return async (req) => {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });
    try {
      return await handler(req);
    } catch (error) {
      if (error instanceof ApiError) return errorResponse(error);
      // Log the failure, never the request body (it may hold tokens or payloads).
      console.error('unhandled error', error instanceof Error ? error.stack : error);
      return errorResponse(
        new ApiError(500, 'internal_error', 'Something went wrong on our side.'),
      );
    }
  };
}

export function requireMethod(req: Request, ...allowed: string[]): void {
  if (!allowed.includes(req.method)) {
    throw new ApiError(405, 'method_not_allowed', `Use ${allowed.join(' or ')}.`, {
      allow: allowed.join(', '),
    });
  }
}

/** Reads a JSON object body of at most maxBytes. */
export async function readJsonObject(
  req: Request,
  maxBytes = 16_384,
): Promise<Record<string, unknown>> {
  const tooLarge = () =>
    new ApiError(413, 'payload_too_large', `Request body must be at most ${maxBytes} bytes.`);
  if (Number(req.headers.get('content-length') ?? '0') > maxBytes) throw tooLarge();

  // Read at most maxBytes + 1, whatever Content-Length claims (or if it's absent).
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (req.body) {
    const reader = req.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw tooLarge();
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new ApiError(400, 'invalid_json', 'Request body is not valid JSON.');
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new ApiError(400, 'invalid_request', 'Request body must be a JSON object.');
  }
  return body as Record<string, unknown>;
}

/** Path segments after the function name: /anomalies/<id>/resolve -> ['<id>', 'resolve']. */
export function routeSegments(req: Request): string[] {
  const segments = new URL(req.url).pathname.split('/').filter(Boolean);
  const start = segments[0] === 'functions' && segments[1] === 'v1' ? 3 : 1;
  return segments.slice(start);
}

/** Rejects any key not in `allowed`, so typos and unexpected fields never pass silently. */
export function assertOnlyKeys(body: Record<string, unknown>, allowed: readonly string[]): void {
  const unexpected = Object.keys(body).filter((k) => !allowed.includes(k));
  if (unexpected.length > 0) {
    throw new ApiError(400, 'invalid_request', `Unexpected field(s): ${unexpected.join(', ')}.`, {
      unexpected,
      allowed,
    });
  }
}
