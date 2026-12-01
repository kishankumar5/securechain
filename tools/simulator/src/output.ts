// Console output and latency statistics.

import { styleText } from 'node:util';

type Style = Parameters<typeof styleText>[0];

// styleText drops the colors when stdout isn't a terminal or NO_COLOR is set.
const paint = (style: Style) => (text: string) => styleText(style, text);

export const color = {
  ok: paint('green'),
  bad: paint('red'),
  warn: paint('yellow'),
  dim: paint('gray'),
  bold: paint('bold'),
  accent: paint('cyan'),
};

export type Log = (line?: string) => void;
export const consoleLog: Log = (line = '') => console.log(line);
export const silentLog: Log = () => {};

export function heading(log: Log, text: string): void {
  log();
  log(color.bold(text));
}

/** "✓ text" or "✗ text"; returns ok so callers can collect results. */
export function check(log: Log, ok: boolean, text: string): boolean {
  log(`  ${ok ? color.ok('✓') : color.bad('✗')} ${text}`);
  return ok;
}

export function ms(value: number): string {
  return `${Math.round(value)} ms`;
}

export function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, milliseconds)));
}

/** Nearest-rank percentile of an ascending list (p in 0..100). */
export function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return Number.NaN;
  const rank = Math.ceil((p / 100) * sorted.length);
  return sorted[Math.min(sorted.length, Math.max(1, rank)) - 1]!;
}

export interface Summary {
  count: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  mean: number;
}

export function summarize(values: readonly number[]): Summary {
  const sorted = [...values].sort((a, b) => a - b);
  return {
    count: sorted.length,
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
    max: sorted.at(-1) ?? Number.NaN,
    mean: sorted.length ? sorted.reduce((sum, v) => sum + v, 0) / sorted.length : Number.NaN,
  };
}
