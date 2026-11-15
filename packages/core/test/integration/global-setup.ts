// Reads the local Supabase URL and keys from `supabase status` and hands them
// to the integration tests. Keys never touch disk or the repo.
import { execFileSync } from 'node:child_process';
import type { TestProject } from 'vitest/node';

export interface LocalSupabase {
  url: string;
  publishableKey: string;
  secretKey: string;
}

declare module 'vitest' {
  export interface ProvidedContext {
    supabase: LocalSupabase;
  }
}

export default function setup(project: TestProject): void {
  let output: string;
  try {
    output = execFileSync('npx', ['supabase', 'status', '-o', 'env'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    throw new Error('Local Supabase is not running. Start it with `npm run db:start`.');
  }
  const env = new Map<string, string>();
  for (const line of output.split('\n')) {
    const match = /^([A-Z_]+)="?(.*?)"?$/.exec(line.trim());
    if (match) env.set(match[1]!, match[2]!);
  }
  const url = env.get('API_URL');
  const publishableKey = env.get('PUBLISHABLE_KEY');
  const secretKey = env.get('SECRET_KEY');
  if (!url || !publishableKey || !secretKey) {
    throw new Error(
      '`supabase status -o env` did not report API_URL, PUBLISHABLE_KEY and SECRET_KEY.',
    );
  }
  project.provide('supabase', { url, publishableKey, secretKey });
}
