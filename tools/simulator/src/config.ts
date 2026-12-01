// Where the simulator points and who it signs in as.
//
// The simulator is a client: it needs the project URL, the publishable key,
// and an admin and an operator account, never the secret key. Against the
// local stack it defaults to the seed accounts from supabase/seed.sql;
// anywhere else, credentials must be given explicitly.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const DEFAULT_KEYSTORE_DIR = fileURLToPath(new URL('../.keys/', import.meta.url));

export class ConfigError extends Error {
  override name = 'ConfigError';
}

export interface Credentials {
  email: string;
  password: string;
}

export interface SimConfig {
  url: string;
  publishableKey: string;
  /** Direct Postgres URL; only used by the tamper-db attack, and only if local. */
  dbUrl: string | null;
  admin: Credentials;
  operator: Credentials;
  keystoreDir: string;
  /** Base URL of the web app, for links to the public verifier. */
  webUrl: string;
  local: boolean;
}

/** Local seed accounts (supabase/seed.sql). Never valid anywhere but the local stack. */
const LOCAL_SEED = {
  admin: { email: 'admin@example.com', password: 'local-dev-admin' },
  operator: { email: 'operator@example.com', password: 'local-dev-operator' },
};

export function isLocalUrl(value: string): boolean {
  try {
    const { hostname } = new URL(value);
    return ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(hostname);
  } catch {
    return false;
  }
}

/** True for a key that bypasses RLS (secret or service role); the simulator must never use one. */
export function isServerSideKey(value: string): boolean {
  if (value.startsWith('sb_secret_')) return true;
  const parts = value.split('.');
  if (parts.length !== 3) return false;
  try {
    return JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')).role === 'service_role';
  } catch {
    return false;
  }
}

type Env = Record<string, string | undefined>;

/** Builds the config from environment variables and `supabase status` output. Pure. */
export function resolveConfig(
  env: Env,
  status: ReadonlyMap<string, string> | null,
  keystoreDir: string = DEFAULT_KEYSTORE_DIR,
): SimConfig {
  const url = (env.SUPABASE_URL ?? env.VITE_SUPABASE_URL ?? status?.get('API_URL'))?.replace(
    /\/+$/,
    '',
  );
  const publishableKey =
    env.SUPABASE_PUBLISHABLE_KEY ??
    env.VITE_SUPABASE_PUBLISHABLE_KEY ??
    status?.get('PUBLISHABLE_KEY');
  if (!url || !publishableKey) {
    throw new ConfigError(
      'No Supabase URL and publishable key. Start the local stack (`npm run db:start`) or set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY.',
    );
  }
  if (isServerSideKey(publishableKey)) {
    throw new ConfigError(
      'The configured publishable key is a secret (service role) key. The simulator is a client and must use the publishable key.',
    );
  }
  const local = isLocalUrl(url);

  const account = (role: 'admin' | 'operator'): Credentials => {
    const prefix = `SIM_${role.toUpperCase()}`;
    const email = env[`${prefix}_EMAIL`];
    const password = env[`${prefix}_PASSWORD`];
    if (email && password) return { email, password };
    if (local) return LOCAL_SEED[role];
    throw new ConfigError(
      `${url} isn't the local stack, so set ${prefix}_EMAIL and ${prefix}_PASSWORD for an ${role} account.`,
    );
  };

  const dbUrl = env.SIM_DB_URL ?? (local ? (status?.get('DB_URL') ?? null) : null);
  return {
    url,
    publishableKey,
    dbUrl,
    admin: account('admin'),
    operator: account('operator'),
    keystoreDir,
    webUrl: (env.SIM_WEB_URL ?? 'http://127.0.0.1:5173').replace(/\/+$/, ''),
    local,
  };
}

function readDotEnv(file: string): Env {
  if (!existsSync(file)) return {};
  const env: Env = {};
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const match = /^\s*([A-Z0-9_]+)\s*=\s*"?([^"\n]*?)"?\s*$/.exec(line);
    if (match) env[match[1]!] = match[2]!;
  }
  return env;
}

function supabaseStatus(): Map<string, string> | null {
  try {
    const output = execFileSync('npx', ['supabase', 'status', '-o', 'env'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const status = new Map<string, string>();
    for (const line of output.split('\n')) {
      const match = /^([A-Z_]+)="?(.*?)"?$/.exec(line.trim());
      if (match) status.set(match[1]!, match[2]!);
    }
    return status;
  } catch {
    return null;
  }
}

/** Process env wins over the repo's .env.local; `supabase status` fills any gaps for the local stack. */
export function loadConfig(options: { keystoreDir?: string } = {}): SimConfig {
  const env: Env = { ...readDotEnv(`${REPO_ROOT}.env.local`), ...process.env };
  const configured = env.SUPABASE_URL ?? env.VITE_SUPABASE_URL;
  const needsStatus = !configured || isLocalUrl(configured);
  return resolveConfig(env, needsStatus ? supabaseStatus() : null, options.keystoreDir);
}
