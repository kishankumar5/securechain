import { describe, expect, it } from 'vitest';
import { ConfigError, isLocalUrl, isServerSideKey, resolveConfig } from '../src/config.ts';

const status = new Map([
  ['API_URL', 'http://127.0.0.1:54321'],
  ['PUBLISHABLE_KEY', 'sb_publishable_local'],
  ['DB_URL', 'postgresql://postgres:postgres@127.0.0.1:54322/postgres'],
]);

describe('resolveConfig', () => {
  it('uses `supabase status` and the seed accounts for the local stack', () => {
    const cfg = resolveConfig({}, status, '/tmp/keys');
    expect(cfg).toMatchObject({
      url: 'http://127.0.0.1:54321',
      publishableKey: 'sb_publishable_local',
      dbUrl: 'postgresql://postgres:postgres@127.0.0.1:54322/postgres',
      admin: { email: 'admin@example.com' },
      operator: { email: 'operator@example.com' },
      local: true,
      keystoreDir: '/tmp/keys',
    });
  });

  it('prefers explicit settings and trims trailing slashes', () => {
    const cfg = resolveConfig(
      {
        VITE_SUPABASE_URL: 'http://localhost:54321/',
        VITE_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_env',
        SIM_OPERATOR_EMAIL: 'op@example.org',
        SIM_OPERATOR_PASSWORD: 'pw',
        SIM_WEB_URL: 'http://127.0.0.1:4173/',
      },
      status,
    );
    expect(cfg.url).toBe('http://localhost:54321');
    expect(cfg.publishableKey).toBe('sb_publishable_env');
    expect(cfg.operator).toEqual({ email: 'op@example.org', password: 'pw' });
    expect(cfg.webUrl).toBe('http://127.0.0.1:4173');
  });

  it('needs explicit accounts and never offers a database URL for a hosted project', () => {
    const hosted = {
      SUPABASE_URL: 'https://abc.supabase.co',
      SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_hosted',
    };
    expect(() => resolveConfig(hosted, null)).toThrow(/SIM_ADMIN_EMAIL/);
    const cfg = resolveConfig(
      {
        ...hosted,
        SIM_ADMIN_EMAIL: 'a@x.org',
        SIM_ADMIN_PASSWORD: 'a',
        SIM_OPERATOR_EMAIL: 'o@x.org',
        SIM_OPERATOR_PASSWORD: 'o',
      },
      status,
    );
    expect(cfg.local).toBe(false);
    expect(cfg.dbUrl).toBeNull();
  });

  it('refuses a secret key and a missing project', () => {
    expect(() =>
      resolveConfig(
        { SUPABASE_URL: 'http://127.0.0.1:54321', SUPABASE_PUBLISHABLE_KEY: 'sb_secret_x' },
        null,
      ),
    ).toThrow(/secret/);
    expect(() => resolveConfig({}, null)).toThrow(ConfigError);
  });
});

describe('helpers', () => {
  it('recognizes local hosts only', () => {
    expect(isLocalUrl('http://127.0.0.1:54321')).toBe(true);
    expect(isLocalUrl('postgresql://postgres:postgres@localhost:54322/postgres')).toBe(true);
    expect(isLocalUrl('https://abc.supabase.co')).toBe(false);
    expect(isLocalUrl('postgresql://u:p@db.abc.supabase.co:5432/postgres')).toBe(false);
    expect(isLocalUrl('not a url')).toBe(false);
  });

  it('spots secret and service-role keys', () => {
    const jwt = (role: string) =>
      `e30.${Buffer.from(JSON.stringify({ role })).toString('base64url')}.sig`;
    expect(isServerSideKey('sb_secret_abc')).toBe(true);
    expect(isServerSideKey(jwt('service_role'))).toBe(true);
    expect(isServerSideKey(jwt('anon'))).toBe(false);
    expect(isServerSideKey('sb_publishable_abc')).toBe(false);
  });
});

describe('assertLocalDatabase (tamper-db guard)', () => {
  it('allows only a local postgres URL that names no other host', async () => {
    const { assertLocalDatabase, TamperRefused } = await import('../src/tamper.ts');
    expect(() =>
      assertLocalDatabase('postgresql://postgres:postgres@127.0.0.1:54322/postgres'),
    ).not.toThrow();
    for (const url of [
      'postgresql://u:p@db.abc.supabase.co:5432/postgres',
      'postgresql://u:p@127.0.0.1:54322/postgres?host=db.abc.supabase.co',
      'postgresql://u:p@localhost/postgres?hostaddr=10.0.0.5',
      'http://127.0.0.1:54322/postgres',
      'not a url',
    ]) {
      expect(() => assertLocalDatabase(url), url).toThrow(TamperRefused);
    }
  });
});
