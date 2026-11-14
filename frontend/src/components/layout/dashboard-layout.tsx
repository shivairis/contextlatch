'use client';

import * as React from 'react';
import { Sidebar } from './sidebar';
import { Header } from './header';
import { cn } from '@/lib/utils';
import { useAppStore } from '@/lib/store';
import { ToastProvider, ToastViewport } from '@/components/ui/toast';
import { TooltipProvider } from '@/components/ui/tooltip';

interface DashboardLayoutProps {
  children: React.ReactNode;
}

export function DashboardLayout({ children }: DashboardLayoutProps) {
  const { ui } = useAppStore();

  return (
    <TooltipProvider>
      <ToastProvider>
        <div className={cn('min-h-screen bg-background', ui.theme === 'dark' && 'dark')}>
          <Sidebar />
          <div className={cn('transition-all duration-300', 'lg:pl-64')}>
            <Header />
            <main className="pt-16 min-h-screen">
              <div className="p-6">{children}</div>
            </main>
          </div>
          <ToastViewport />
        </div>
      </ToastProvider>
    </TooltipProvider>
  );
}