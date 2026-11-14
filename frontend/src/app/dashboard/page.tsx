'use client';

import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import {
  LayoutDashboard,
  Users,
  Activity,
  AlertTriangle,
  Shield,
  TrendingUp,
  TrendingDown,
  ExternalLink,
  RefreshCw,
} from 'lucide-react';
import { formatRelativeTime, getDecisionColor, getDecisionIcon, cn } from '@/lib/utils';
import { useTranslation } from 'react-i18next';
import { AnalyticsOverview, Session } from '@/lib/store';

interface StatCardProps {
  title: string;
  value: string | number;
  change?: string;
  changeType?: 'increase' | 'decrease' | 'neutral';
  icon: React.ReactNode;
  href?: string;
}

function StatCard({ title, value, change, changeType, icon, href }: StatCardProps) {
  const { t } = useTranslation('common');

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{title}</CardTitle>
        <span className="text-2xl">{icon}</span>
      </CardHeader>
      <CardContent>
        <div className="text-2xl font-bold">{value}</div>
        {change && (
          <p className={cn('text-xs mt-1', changeType === 'increase' ? 'text-success' : changeType === 'decrease' ? 'text-destructive' : 'text-muted-foreground')}>
            {changeType === 'increase' && <TrendingUp className="inline h-3 w-3 mr-1" />}
            {changeType === 'decrease' && <TrendingDown className="inline h-3 w-3 mr-1" />}
            {change}
          </p>
        )}
        {href && (
          <Button variant="ghost" size="sm" className="mt-2" asChild>
            <a href={href}>{t('common.viewAll')} <ExternalLink className="inline h-3 w-3 ml-1" /></a>
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function RecentSessionsTable({ sessions }: { sessions: Session[] }) {
  const { t } = useTranslation('common');

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('dashboard.recentSessions')}</CardTitle>
        <CardDescription>{t('dashboard.recentSessionsDesc')}</CardDescription>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('common.user')}</TableHead>
              <TableHead>{t('common.ip')}</TableHead>
              <TableHead>{t('common.location')}</TableHead>
              <TableHead>{t('common.riskScore')}</TableHead>
              <TableHead>{t('common.decision')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead>{t('common.lastActivity')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sessions.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="text-center py-8 text-muted-foreground">
                  {t('common.noData')}
                </TableCell>
              </TableRow>
            ) : (
              sessions.slice(0, 10).map((session) => (
                <TableRow key={session.id}>
                  <TableCell className="font-medium">{session.user_id}</TableCell>
                  <TableCell>{session.ip_address}</TableCell>
                  <TableCell>
                    {session.country || 'Unknown'} {session.city ? `, ${session.city}` : ''}
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <div className="h-2 w-20 bg-muted rounded-full overflow-hidden">
                        <div
                          className="h-full bg-primary"
                          style={{ width: `${session.risk_score * 100}%` }}
                        />
                      </div>
                      <span className="text-sm font-mono">{(session.risk_score * 100).toFixed(1)}%</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant={session.decision.toLowerCase() as any}>
                      {t(`decisions.${session.decision}`)}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant={session.status === 'active' ? 'success' : session.status === 'revoked' ? 'destructive' : 'warning'}>
                      {session.status.replace('_', ' ')}
                    </Badge>
                  </TableCell>
                  <TableCell>{formatRelativeTime(session.last_activity)}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

export default function DashboardPage() {
  const { t } = useTranslation('dashboard');

  const { data: overview, isLoading: overviewLoading } = useQuery({
    queryKey: ['analytics', 'overview'],
    queryFn: () => api.get<AnalyticsOverview>('/api/v1/analytics/overview'),
    refetchInterval: 30000,
  });

  const { data: sessions, isLoading: sessionsLoading } = useQuery({
    queryKey: ['sessions', 'recent'],
    queryFn: () => api.get<Session[]>('/api/v1/sessions', { limit: 50 }),
    refetchInterval: 30000,
  });

  const { data: riskDistribution } = useQuery({
    queryKey: ['analytics', 'risk-distribution'],
    queryFn: () => api.get('/api/v1/analytics/risk-distribution'),
  });

  if (overviewLoading) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <Card key={i}><CardContent><div className="h-8 bg-muted animate-pulse rounded w-3/4" /><div className="h-4 bg-muted animate-pulse rounded w-1/2 mt-2" /></CardContent></Card>
          ))}
        </div>
        <Card><CardContent><div className="h-64 bg-muted animate-pulse rounded" /></CardContent></Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
          <p className="text-muted-foreground">{t('subtitle')}</p>
        </div>
        <Button variant="outline" size="icon" onClick={() => window.location.reload()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title={t('overview.totalSessions')}
          value={overview?.total_sessions || 0}
          change="+12%"
          changeType="increase"
          icon={<Users className="h-6 w-6 text-primary" />}
          href="/dashboard/sessions"
        />
        <StatCard
          title={t('overview.activeSessions')}
          value={overview?.active_sessions || 0}
          change="+5%"
          changeType="increase"
          icon={<Activity className="h-6 w-6 text-success" />}
          href="/dashboard/sessions?status=active"
        />
        <StatCard
          title={t('overview.stepUpSessions')}
          value={overview?.step_up_sessions || 0}
          change="-3%"
          changeType="decrease"
          icon={<AlertTriangle className="h-6 w-6 text-warning" />}
          href="/dashboard/sessions?status=step_up_required"
        />
        <StatCard
          title={t('overview.revokedSessions')}
          value={overview?.revoked_sessions || 0}
          change="+2%"
          changeType="neutral"
          icon={<Shield className="h-6 w-6 text-destructive" />}
          href="/dashboard/sessions?status=revoked"
        />
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-7">
        <StatCard
          title={t('overview.avgRiskScore')}
          value={`${((overview?.avg_risk_score || 0) * 100).toFixed(1)}%`}
          icon={<TrendingUp className="h-6 w-6 text-info" />}
        />
        <StatCard
          title={t('overview.totalUsers')}
          value={overview?.total_users || 0}
          icon={<Users className="h-6 w-6 text-primary" />}
        />
        <StatCard
          title={t('overview.totalOrganizations')}
          value={overview?.total_organizations || 0}
          icon={<LayoutDashboard className="h-6 w-6 text-secondary-foreground" />}
        />
        <StatCard
          title={t('overview.threatIntelHits')}
          value={overview?.threat_intel_hits || 0}
          change="+8"
          changeType="increase"
          icon={<AlertTriangle className="h-6 w-6 text-warning" />}
          href="/dashboard/threat-intel"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <RecentSessionsTable sessions={sessions || []} />
        <Card>
          <CardHeader>
            <CardTitle>{t('widgets.quickActions')}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            <Button variant="outline" className="h-auto py-4 flex flex-col items-start gap-2" asChild>
              <a href="/dashboard/sessions">
                <Activity className="h-6 w-6" />
                <span className="font-medium">{t('quickActions.viewAllSessions')}</span>
                <p className="text-sm text-muted-foreground">{t('quickActions.viewAllSessionsDesc')}</p>
              </a>
            </Button>
            <Button variant="outline" className="h-auto py-4 flex flex-col items-start gap-2" asChild>
              <a href="/dashboard/compliance">
                <Shield className="h-6 w-6" />
                <span className="font-medium">{t('quickActions.runComplianceCheck')}</span>
                <p className="text-sm text-muted-foreground">{t('quickActions.runComplianceCheckDesc')}</p>
              </a>
            </Button>
            <Button variant="outline" className="h-auto py-4 flex flex-col items-start gap-2" asChild>
              <a href="/dashboard/webauthn">
                <Shield className="h-6 w-6" />
                <span className="font-medium">{t('quickActions.manageWebAuthn')}</span>
                <p className="text-sm text-muted-foreground">{t('quickActions.manageWebAuthnDesc')}</p>
              </a>
            </Button>
            <Button variant="outline" className="h-auto py-4 flex flex-col items-start gap-2" asChild>
              <a href="/dashboard/audit">
                <LayoutDashboard className="h-6 w-6" />
                <span className="font-medium">{t('quickActions.viewAuditLogs')}</span>
                <p className="text-sm text-muted-foreground">{t('quickActions.viewAuditLogsDesc')}</p>
              </a>
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}