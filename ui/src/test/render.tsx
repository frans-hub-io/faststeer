import { AuthProvider, FransHubProvider } from '@franshub/ui-shell';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, type RenderResult } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router';
import { beforeAll } from 'vitest';
import { AppRoutes } from '../App';
import { Shell } from '../Shell';

const pages = import.meta.glob(['../pages/*.tsx', '!../pages/*.test.tsx']);
beforeAll(async () => {
  await Promise.all(Object.values(pages).map((load) => load()));
}, 120_000);

export function testClient(): QueryClient {
  return new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity }, mutations: { retry: false } } });
}

export function Providers({ children, route = '/' }: { children: ReactNode; route?: string }) {
  return (
    <QueryClientProvider client={testClient()}>
      <FransHubProvider env="test">
        <AuthProvider redirect={() => undefined}>
          <MemoryRouter initialEntries={[route]}>{children}</MemoryRouter>
        </AuthProvider>
      </FransHubProvider>
    </QueryClientProvider>
  );
}

export function renderApp(route: string): RenderResult {
  return render(
    <Providers route={route}>
      <Shell>
        <AppRoutes />
      </Shell>
    </Providers>,
  );
}
