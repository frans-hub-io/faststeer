import { AppShellLayout, type CommandItem, type NavItem } from '@franshub/ui-shell';
import { IconBrowser, IconInfoCircle, IconKey, IconUsers } from '@tabler/icons-react';
import { useMemo, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { Anchor } from '@mantine/core';
import { useInfo } from './api/hooks';
import { DOCS_URL } from './lib/links';

function Footer() {
  const info = useInfo();
  return (
    <footer className="fs-footer" data-testid="footer">
      {info.data ? `FastSteer ${info.data.version} · ` : ''}
      <Anchor href={DOCS_URL} target="_blank" rel="noopener noreferrer" size="xs" underline="always">
        Documentation
      </Anchor>
    </footer>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const path = useLocation().pathname;

  const navItems = useMemo<NavItem[]>(
    () => [
      { label: 'Sessions', href: '/sessions', icon: <IconBrowser size={18} />, active: path.startsWith('/sessions') },
      { label: 'Teams', href: '/teams', icon: <IconUsers size={18} />, active: path === '/teams' },
      { label: 'API tokens', href: '/tokens', icon: <IconKey size={18} />, active: path === '/tokens' },
      { label: 'About', href: '/about', icon: <IconInfoCircle size={18} />, active: path === '/about' },
    ],
    [path],
  );

  const commands = useMemo<CommandItem[]>(
    () => [
      { id: 'docs', label: 'Open the documentation', group: 'Help', keywords: ['help', 'docs'], onSelect: () => void window.open(DOCS_URL, '_blank', 'noopener,noreferrer') },
      { id: 'mine', label: 'My sessions', group: 'Sessions', keywords: ['owner'], onSelect: () => void navigate('/sessions?owner=me') },
    ],
    [navigate],
  );

  return (
    <AppShellLayout productName="FastSteer" logo={<img src="/favicon.svg" alt="" width={28} height={28} />} navItems={navItems} commands={commands} onNavigate={(href) => void navigate(href)} homeHref="/sessions">
      {children}
      <Footer />
    </AppShellLayout>
  );
}
