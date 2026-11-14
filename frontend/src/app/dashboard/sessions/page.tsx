'use client';

import * as React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
} from '@/components/ui/dropdown-menu';
import { Search, Filter, ChevronDown, RefreshCw, Eye, AlertTriangle, Shield, XCircle, Lock } from 'lucide-react';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { formatRelativeTime, getDecisionColor, cn } from '@/lib/utils';
import { useTranslation } from 'react-i18next';
import { Session } from '@/lib/store';
import { useDebounce } from '@/lib/hooks';

export default function SessionsPage() {
  const { t } = useTranslation('sessions');
  const queryClient = useQueryClient();
  const [search, setSearch] = React.useState('');
  const [statusFilter, setStatusFilter] = React.useState('all');
  const [decisionFilter, setDecisionFilter] = React.useState('all');
  const [page, setPage] = React.useState(1);
  const pageSize = 25;
  const debouncedSearch = useDebounce(search, 300);

  const { data, isLoading, error } = useQuery({
    queryKey: ['sessions', { search: debouncedSearch, status: statusFilter, decision: decisionFilter, page, pageSize }],
    queryFn: () =>
      api.get<{ sessions: Session[]; total: number }>('/api/v1/sessions', {
        search: debouncedSearch,
        status: statusFilter !== 'all' ? statusFilter : undefined,
        decision: decisionFilter !== 'all' ? decisionFilter : undefined,
        limit: pageSize,
        offset: (page - 1) * pageSize,
      }),
    placeholderData: (previousData) => previousData,
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/sessions/${id}/revoke`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sessions'] }),
  });

  const stepUpMutation = useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/sessions/${id}/step-up`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sessions'] }),
  });

  const handleRevoke = (id: string) => {
    if (confirm(t('confirmRevoke'))) {
      revokeMutation.mutate(id);
    }
  };

  const handleStepUp = (id: string) => {
    if (confirm(t('confirmStepUp'))) {
      stepUpMutation.mutate(id);
    }
  };

  const totalPages = Math.ceil((data?.total || 0) / pageSize);

  if (isLoading) {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
            <p className="text-muted-foreground">{t('subtitle')}</p>
          </div>
        </div>
        <Card><CardContent><div className="h-64 bg-muted animate-pulse rounded" /></CardContent></Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
          <p className="text-muted-foreground">{t('subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['sessions'] })}>
            <RefreshCw className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <Card>
        <CardContent className="pt-6">
          <div className="flex flex-col sm:flex-row gap-4 mb-6">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder={t('searchPlaceholder')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="pl-10"
              />
            </div>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-[180px]">
                <SelectValue placeholder={t('filter.status')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('filter.allStatus')}</SelectItem>
                <SelectItem value="active">{t('filter.active')}</SelectItem>
                <SelectItem value="revoked">{t('filter.revoked')}</SelectItem>
                <SelectItem value="expired">{t('filter.expired')}</SelectItem>
                <SelectItem value="step_up_required">{t('filter.stepUpRequired')}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={decisionFilter} onValueChange={setDecisionFilter}>
              <SelectTrigger className="w-[180px]">
                <SelectValue placeholder={t('filter.decision')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('filter.allDecisions')}</SelectItem>
                <SelectItem value="ALLOW">{t('filter.allow')}</SelectItem>
                <SelectItem value="STEP_UP">{t('filter.stepUp')}</SelectItem>
                <SelectItem value="RESTRICT">{t('filter.restrict')}</SelectItem>
                <SelectItem value="REVOKE">{t('filter.revoke')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('columns.user')}</TableHead>
                <TableHead>{t('columns.ip')}</TableHead>
                <TableHead>{t('columns.location')}</TableHead>
                <TableHead>{t('columns.device')}</TableHead>
                <TableHead>{t('columns.riskScore')}</TableHead>
                <TableHead>{t('columns.decision')}</TableHead>
                <TableHead>{t('columns.status')}</TableHead>
                <TableHead>{t('columns.lastActivity')}</TableHead>
                <TableHead className="text-right">{t('columns.actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data?.sessions.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={9} className="text-center py-12 text-muted-foreground">
                    {t('common.noData')}
                  </TableCell>
                </TableRow>
              ) : (
                data?.sessions.map((session) => (
                  <TableRow key={session.id}>
                    <TableCell className="font-medium">{session.user_id}</TableCell>
                    <TableCell>{session.ip_address}</TableCell>
                    <TableCell>
                      {session.country || 'Unknown'} {session.city ? `, ${session.city}` : ''}
                    </TableCell>
                    <TableCell>
                      <span className="text-sm text-muted-foreground">
                        {session.user_agent?.split(' ').slice(0, 2).join(' ') || 'Unknown'}
                      </span>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <div className="h-2 w-24 bg-muted rounded-full overflow-hidden">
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
                        {t(`decisions.${session.decision.toLowerCase()}`)}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={session.status === 'active' ? 'success' : session.status === 'revoked' ? 'destructive' : 'warning'}>
                        {session.status.replace('_', ' ')}
                      </Badge>
                    </TableCell>
                    <TableCell>{formatRelativeTime(session.last_activity)}</TableCell>
                    <TableCell className="text-right">
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon">
                            <ChevronDown className="h-4 w-4" />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem onClick={() => {}} icon={<Eye className="h-4 w-4" />}>
                            {t('actions.viewDetails')}
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          {session.status === 'active' && (
                            <>
                              <DropdownMenuItem
                                onClick={() => handleStepUp(session.id)}
                                icon={<AlertTriangle className="h-4 w-4" />}
                                disabled={stepUpMutation.isPending}
                              >
                                {t('actions.stepUp')}
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => handleRevoke(session.id)}
                                icon={<XCircle className="h-4 w-4" />}
                                className="text-destructive"
                                disabled={revokeMutation.isPending}
                              >
                                {t('actions.revoke')}
                              </DropdownMenuItem>
                            </>
                          )}
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          {totalPages > 1 && (
            <div className="flex items-center justify-between mt-4">
              <p className="text-sm text-muted-foreground">
                {t('pagination.showing')} {(page - 1) * pageSize + 1}{' '}
                {t('pagination.to')} {Math.min(page * pageSize, data?.total || 0)}{' '}
                {t('pagination.of')} {data?.total} {t('pagination.results')}
              </p>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page === 1}
                >
                  {t('pagination.previous')}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={page === totalPages}
                >
                  {t('pagination.next')}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}