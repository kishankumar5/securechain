import { lazy, Suspense, type ReactNode } from 'react';
import { createBrowserRouter, Navigate, useRouteError } from 'react-router';
import { RouterProvider } from 'react-router/dom';
import { AuthProvider } from './auth/AuthProvider.tsx';
import { RequireRole } from './auth/RequireRole.tsx';
import { Layout } from './components/Layout.tsx';
import { ErrorState, PageLoading } from './components/States.tsx';
import { configProblem } from './lib/env.ts';
import { LoginPage } from './pages/Login.tsx';
import { NotFoundPage } from './pages/NotFound.tsx';
import { VerifyHomePage } from './pages/VerifyHome.tsx';
import { VerifyItemPage } from './pages/VerifyItem.tsx';

// Signed-in areas load on demand, so the public verifier stays small.
const OperatorPage = lazy(() =>
  import('./pages/Operator.tsx').then((m) => ({ default: m.OperatorPage })),
);
const AdminLayout = lazy(() =>
  import('./pages/admin/AdminLayout.tsx').then((m) => ({ default: m.AdminLayout })),
);
const AnomalyQueuePage = lazy(() =>
  import('./pages/admin/AnomalyQueue.tsx').then((m) => ({ default: m.AnomalyQueuePage })),
);
const DevicesPage = lazy(() =>
  import('./pages/admin/Devices.tsx').then((m) => ({ default: m.DevicesPage })),
);
const ItemsPage = lazy(() =>
  import('./pages/admin/Items.tsx').then((m) => ({ default: m.ItemsPage })),
);

function Lazy({ children }: { children: ReactNode }) {
  return <Suspense fallback={<PageLoading />}>{children}</Suspense>;
}

function RouteError() {
  const error = useRouteError();
  return (
    <div className="page page--narrow">
      <ErrorState
        title="This page failed to load"
        error={error}
        onRetry={() => window.location.reload()}
      />
    </div>
  );
}

const router = createBrowserRouter([
  {
    element: <Layout />,
    errorElement: <RouteError />,
    children: [
      { index: true, element: <VerifyHomePage /> },
      { path: 'verify/:tag', element: <VerifyItemPage /> },
      { path: 'login', element: <LoginPage /> },
      {
        path: 'operator',
        element: (
          <RequireRole role="operator">
            <Lazy>
              <OperatorPage />
            </Lazy>
          </RequireRole>
        ),
      },
      {
        path: 'admin',
        element: (
          <RequireRole role="admin">
            <Lazy>
              <AdminLayout />
            </Lazy>
          </RequireRole>
        ),
        children: [
          { index: true, element: <Navigate to="anomalies" replace /> },
          {
            path: 'anomalies',
            element: (
              <Lazy>
                <AnomalyQueuePage />
              </Lazy>
            ),
          },
          {
            path: 'devices',
            element: (
              <Lazy>
                <DevicesPage />
              </Lazy>
            ),
          },
          {
            path: 'items',
            element: (
              <Lazy>
                <ItemsPage />
              </Lazy>
            ),
          },
        ],
      },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
]);

function SetupProblem({ problem }: { problem: string }) {
  return (
    <main className="page page--narrow">
      <div className="state" role="alert">
        <h1 className="state__title">SecureChain isn’t configured</h1>
        <p className="state__body">{problem}</p>
      </div>
    </main>
  );
}

export function App() {
  if (configProblem) return <SetupProblem problem={configProblem} />;
  return (
    <AuthProvider>
      <RouterProvider router={router} />
    </AuthProvider>
  );
}
