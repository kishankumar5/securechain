import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { useAuth } from '../auth/context.ts';
import { Icon } from './Icon.tsx';

export function BrandMark({ size = 28 }: { size?: number }) {
  return (
    <svg className="brand__mark" width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="8" className="brand__mark-bg" />
      <path d="M16 9.5v13" className="brand__mark-line" />
      <circle cx="16" cy="9" r="3" className="brand__mark-dot" />
      <circle cx="16" cy="16" r="3" className="brand__mark-dot" />
      <circle cx="16" cy="23" r="3.6" className="brand__mark-head" />
    </svg>
  );
}

export function Layout() {
  const { state, signOut } = useAuth();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const profile = state.status === 'signed-in' ? state.profile : null;
  const verifyActive = pathname === '/' || pathname.startsWith('/verify');

  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="topbar">
        <div className="topbar__inner">
          <Link to="/" className="brand" aria-label="SecureChain, verify an item">
            <BrandMark />
            <span className="brand__name">SecureChain</span>
          </Link>
          <nav className="nav" aria-label="Main">
            <Link
              to="/"
              className={`nav__link${verifyActive ? ' is-active' : ''}`}
              aria-current={verifyActive ? 'page' : undefined}
            >
              <Icon name="search" />
              <span>Verify</span>
            </Link>
            {profile?.role === 'operator' && (
              <NavLink
                to="/operator"
                className={({ isActive }) => `nav__link${isActive ? ' is-active' : ''}`}
              >
                <Icon name="scanner" />
                <span>Scan</span>
              </NavLink>
            )}
            {profile?.role === 'admin' && (
              <NavLink
                to="/admin"
                className={({ isActive }) => `nav__link${isActive ? ' is-active' : ''}`}
              >
                <Icon name="shield" />
                <span>Admin</span>
              </NavLink>
            )}
          </nav>
          <div className="account">
            {state.status === 'signed-in' ? (
              <>
                <span className="account__who">
                  <span className="account__name">
                    {profile?.display_name ?? state.session.user.email}
                  </span>
                  {profile && <span className="account__role">{profile.role}</span>}
                </span>
                <button
                  type="button"
                  className="icon-button"
                  onClick={async () => {
                    // Leave any signed-in page first, so its guard doesn't send us to sign-in.
                    navigate('/');
                    await signOut();
                  }}
                  aria-label="Sign out"
                  title="Sign out"
                >
                  <Icon name="logout" />
                </button>
              </>
            ) : state.status === 'signed-out' ? (
              <Link className="button button--small button--quiet" to="/login">
                Sign in
              </Link>
            ) : null}
          </div>
        </div>
      </header>
      <main id="main" className="main">
        <Outlet />
      </main>
      <footer className="footer">
        <div className="footer__inner">
          <span>
            <strong>SecureChain</strong> · a hash-chained custody ledger
          </span>
          <span className="muted">
            Every record is re-verified in your browser, not taken on the server’s word.
          </span>
        </div>
      </footer>
    </div>
  );
}
