import type { ReactNode } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router';
import { ErrorState, PageLoading } from '../components/States.tsx';
import type { Role } from '../lib/types.ts';
import { homeFor, useAuth } from './context.ts';

const ROLE_NAME: Record<Role, string> = { operator: 'operators', admin: 'admins' };

/** Renders children only for a signed-in user with `role`. */
export function RequireRole({ role, children }: { role: Role; children: ReactNode }) {
  const { state, reloadProfile, signOut } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  if (state.status === 'loading') return <PageLoading label="Checking your session…" />;
  if (state.status === 'signed-out') {
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?next=${next}`} replace />;
  }
  if (!state.profile) {
    return (
      <ErrorState
        title="Couldn't load your account"
        error={state.profileError}
        onRetry={reloadProfile}
      />
    );
  }
  if (state.profile.role !== role) {
    return (
      <div className="page page--narrow">
        <div className="state">
          <div className="state__icon state__icon--warn" aria-hidden="true">
            !
          </div>
          <h1 className="state__title">This area is for {ROLE_NAME[role]}</h1>
          <p className="state__body">
            You're signed in as {state.profile.role === 'admin' ? 'an admin' : 'an operator'}.
          </p>
          <div className="state__actions">
            <Link className="button" to={homeFor(state.profile.role)}>
              Go to your dashboard
            </Link>
            <button
              type="button"
              className="button button--quiet"
              onClick={async () => {
                const next = encodeURIComponent(location.pathname + location.search);
                await signOut();
                navigate(`/login?next=${next}`, { replace: true });
              }}
            >
              Sign in as someone else
            </button>
          </div>
        </div>
      </div>
    );
  }
  return children;
}
