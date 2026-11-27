import { useState } from 'react';
import { Navigate, useSearchParams } from 'react-router';
import { homeFor, safeNext, useAuth } from '../auth/context.ts';
import { BrandMark } from '../components/Layout.tsx';
import { Notice, Spinner } from '../components/States.tsx';
import { describeError } from '../lib/api.ts';

export function LoginPage() {
  const { state, signIn } = useAuth();
  const [params] = useSearchParams();
  const next = safeNext(params.get('next'));
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (state.status === 'signed-in' && state.profile) {
    return <Navigate to={next ?? homeFor(state.profile.role)} replace />;
  }

  return (
    <div className="page page--narrow login">
      <div className="card login__card">
        <div className="login__brand">
          <BrandMark size={36} />
          <div>
            <h1 className="login__title">Sign in</h1>
            <p className="muted">
              For checkpoint operators and admins. Verifying an item needs no account.
            </p>
          </div>
        </div>
        <form
          className="form"
          onSubmit={async (event) => {
            event.preventDefault();
            setBusy(true);
            setError(null);
            try {
              await signIn(email.trim(), password);
            } catch (e) {
              setError(describeError(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="field">
            <label className="field__label" htmlFor="login-email">
              Email
            </label>
            <input
              id="login-email"
              className="input"
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="field">
            <label className="field__label" htmlFor="login-password">
              Password
            </label>
            <input
              id="login-password"
              className="input"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          {error && <Notice tone="danger">{error}</Notice>}
          <button type="submit" className="button button--primary button--block" disabled={busy}>
            {busy ? <Spinner label="Signing in…" /> : 'Sign in'}
          </button>
        </form>
        {import.meta.env.DEV && (
          <p className="login__dev">
            Local seed accounts: <span className="mono">admin@example.com</span> /{' '}
            <span className="mono">local-dev-admin</span> and{' '}
            <span className="mono">operator@example.com</span> /{' '}
            <span className="mono">local-dev-operator</span>. Shown only in development builds.
          </p>
        )}
      </div>
    </div>
  );
}
