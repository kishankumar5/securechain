// One scan by one simulated device, logged as a single line.

import { type RouteContext, deviceLabel } from './context.ts';
import type { SimDevice } from './keystore.ts';
import { anomalyRules, errorCode, type Head, type ScanOutcome, submitScan } from './ledger.ts';
import { color, ms } from './output.ts';

export async function scanStep(
  ctx: RouteContext,
  device: SimDevice,
  tagId: string,
  options: { signWith?: Uint8Array; head?: Head; note?: string } = {},
): Promise<ScanOutcome> {
  const res = await submitScan(
    ctx.cfg,
    ctx.operator.token,
    device,
    ctx.keys.get(device.id)!,
    tagId,
    {
      ...(options.signWith && { signWith: options.signWith, maxAttempts: 1 }),
      ...(options.head && { head: options.head }),
    },
  );
  const rules = anomalyRules(res);
  const outcome =
    res.status === 201
      ? color.ok(`recorded #${res.body.entry.seq}`)
      : res.status === 200 && res.body?.duplicate
        ? color.warn(`duplicate (${res.body.reason}) → #${res.body.entry.seq}`)
        : color.bad(`${res.status} ${errorCode(res) ?? ''}`.trim());
  const flags = rules.length > 0 ? color.warn(` ⚑ ${rules.join(', ')}`) : '';
  const note = options.note ? color.dim(` ${options.note}`) : '';
  ctx.log(`  ${deviceLabel(device).padEnd(28)} ${outcome}${flags} ${color.dim(ms(res.ms))}${note}`);
  return res;
}
