'use client';

import * as React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import {
  LayoutDashboard,
  Activity,
  BarChart3,
  Shield,
  Building2,
  FileText,
  Search,
  Monitor,
  Settings,
  FileCheck,
  ClipboardList,
  Users,
  Key,
  Globe,
  Bell,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/lib/store';

const navigation = [
  { name: 'dashboard', href: '/dashboard', icon: LayoutDashboard },
  { name: 'sessions', href: '/dashboard/sessions', icon: Activity },
  { name: 'analytics', href: '/dashboard/analytics', icon: BarChart3 },
  { name: 'webauthn', href: '/dashboard/webauthn', icon: Shield },
  { name: 'organizations', href: '/dashboard/organizations', icon: Building2 },
  { name: 'compliance', href: '/dashboard/compliance', icon: FileCheck },
  { name: 'threatIntel', href: '/dashboard/threat-intel', icon: Search },
  { name: 'devices', href: '/dashboard/devices', icon: Monitor },
  { name: 'policies', href: '/dashboard/policies', icon: ClipboardList },
  { name: 'audit', href: '/dashboard/audit', icon: FileText },
  { name: 'settings', href: '/dashboard/settings', icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();
  const { t } = useTranslation('common');
  const { ui, toggleSidebar } = useAppStore();
  const [collapsed, setCollapsed] = React.useState(false);

  return (
    <aside
      className={cn(
        'fixed left-0 top-0 z-40 h-screen border-r bg-card transition-all duration-300 flex flex-col',
        collapsed ? 'w-16' : 'w-64'
      )}
      aria-label="Main navigation"
    >
      <div className="flex h-16 items-center justify-between px-4 border-b">
        {!collapsed && (
          <Link href="/dashboard" className="flex items-center space-x-2">
            <Shield className="h-8 w-8 text-primary" />
            <span className="font-bold text-xl">SessionLock</span>
          </Link>
        )}
        <Button
          variant="ghost"
          size="icon"
          onClick={() => setCollapsed(!collapsed)}
          aria-label={collapsed ? t('nav.expand') : t('nav.collapse')}
          className={cn(collapsed && 'mx-auto')}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </Button>
      </div>

      <nav className="flex-1 overflow-y-auto p-4 space-y-1" aria-label="Navigation">
        {navigation.map((item) => {
          const isActive = pathname === item.href || pathname.startsWith(item.href + '/');
          const Icon = item.icon;
          return (
            <Link
              key={item.name}
              href={item.href}
              className={cn(
                'flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-primary text-primary-foreground shadow-sm'
                  : 'text-muted-foreground hover:bg-accent hover:text-accent-foreground',
                collapsed && 'justify-center'
              )}
              aria-current={isActive ? 'page' : undefined}
              title={collapsed ? t(`nav.${item.name}`) : undefined}
            >
              <Icon className="h-5 w-5 flex-shrink-0" aria-hidden="true" />
              {!collapsed && <span>{t(`nav.${item.name}`)}</span>}
            </Link>
          );
        })}
      </nav>

      <div className="border-t p-4">
        {!collapsed && (
          <div className="text-xs text-muted-foreground text-center">
            SessionLock Enterprise v1.0.0
          </div>
        )}
      </div>
    </aside>
  );
}