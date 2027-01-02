import { AuthProvider, FransHubProvider, useMe } from '@franshub/ui-shell';
import { Notifications } from '@mantine/notifications';
import { QueryClientProvider } from '@tanstack/react-query';
import { lazy, Suspense, useState, type ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { makeQueryClient } from './api/queryClient';
import { Loading } from './components/QueryState';
import { cspNonce } from './lib/cspNonce';
import { SSO_NOT_CONFIGURED_PATH } from './lib/links';
import { Shell } from './Shell';

const SessionsPage = lazy(() => import('./pages/Sessions'));
const SessionPage = lazy(() => import('./pages/Session'));
const TeamsPage = lazy(() => import('./pages/Teams'));
const TokensPage = lazy(() => import('./pages/Tokens'));
const AboutPage = lazy(() => import('./pages/About'));
const NotFoundPage = lazy(() => import('./pages/NotFound'));
const SignInFailedPage = lazy(() => import('./pages/SignInFailed'));
const SsoNotConfiguredPage = lazy(() => import('./pages/SsoNotConfigured'));

const nonce = cspNonce();
const styleNonce = nonce ? () => nonce : undefined;

export function AppRoutes() {
  return (
    <Suspense fallback={<Loading />}>
      <Routes>
        <Route index element={<Navigate to="/sessions" replace />} />
        <Route path="sessions" element={<SessionsPage />} />
        <Route path="sessions/:id" element={<SessionPage />} />
        <Route path="teams" element={<TeamsPage />} />
        <Route path="tokens" element={<TokensPage />} />
        <Route path="about" element={<AboutPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </Suspense>
  );
}

function SignedIn({ children }: { children: ReactNode }) {
  const { me, error } = useMe();
  if (!me && !error) return <Loading />;
  return children;
}

/**
 * Without OIDC the broker sends browsers that need to sign in here instead of answering `sso_disabled`. The page
 * needs no principal, so it is shown without loading one (which would send the browser back to sign in).
 */
export function SignInUnavailable() {
  return (
    <Suspense fallback={<Loading />}>
      <SsoNotConfiguredPage />
    </Suspense>
  );
}

export function App() {
  const [client] = useState(makeQueryClient);
  if (window.location.pathname === SSO_NOT_CONFIGURED_PATH) {
    return (
      <FransHubProvider {...(styleNonce ? { getStyleNonce: styleNonce } : {})}>
        <SignInUnavailable />
      </FransHubProvider>
    );
  }
  const loginError = new URLSearchParams(window.location.search).get('loginError');
  if (loginError !== null) {
    return (
      <FransHubProvider {...(styleNonce ? { getStyleNonce: styleNonce } : {})}>
        <Suspense fallback={<Loading />}>
          <SignInFailedPage code={loginError} />
        </Suspense>
      </FransHubProvider>
    );
  }
  return (
    <QueryClientProvider client={client}>
      <FransHubProvider {...(styleNonce ? { getStyleNonce: styleNonce } : {})}>
        <Notifications position="top-right" />
        <AuthProvider>
          <SignedIn>
            <BrowserRouter>
              <Shell>
                <AppRoutes />
              </Shell>
            </BrowserRouter>
          </SignedIn>
        </AuthProvider>
      </FransHubProvider>
    </QueryClientProvider>
  );
}
