'use client';

import * as React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { FileText, Download, RefreshCw, Eye, Search, Filter, Calendar, Clock, User, Shield, Globe, Settings } from 'lucide-react';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { useDebounce } from '@/lib/hooks';
import { formatRelativeTime } from '@/lib/utils';

interface AuditLog {
  id: string;
  organization_id: string;
  user_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  ip_address: string;
  user_agent: string;
  created_at: string;
}

export default function AuditPage() {
  const { t } = useTranslation('audit');
  const queryClient = useQueryClient();
  const [search, setSearch] = React.useState('');
  const [actionFilter, setActionFilter] = React.useState('all');
  const [resourceFilter, setResourceFilter] = React.useState('all');
  const [dateFrom, setDateFrom] = React.useState('');
  const [dateTo, setDateTo] = React.useState('');
  const [page, setPage] = React.useState(1);
  const pageSize = 50;
  const debouncedSearch = useDebounce(search, 300);

  const { data, isLoading } = useQuery({
    queryKey: ['audit', { search: debouncedSearch, action: actionFilter, resource: resourceFilter, dateFrom, dateTo, page, pageSize }],
    queryFn: () => api.get<{ logs: AuditLog[]; total: number }>('/api/v1/audit', {
      search: debouncedSearch,
      action: actionFilter !== 'all' ? actionFilter : undefined,
      resource_type: resourceFilter !== 'all' ? resourceFilter : undefined,
      start_date: dateFrom || undefined,
      end_date: dateTo || undefined,
      limit: pageSize,
      offset: (page - 1) * pageSize,
    }),
    placeholderData: (previousData) => previousData,
  });

  const exportMutation = useMutation({
    mutationFn: (format: 'csv' | 'pdf' | 'xlsx') =>
      api.post('/api/v1/audit/export', { format, start_date: dateFrom, end_date: dateTo }, { responseType: 'blob' }),
    onSuccess: (blob, format) => {
      const url = window.URL.createObjectURL(new Blob([blob]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `audit-logs.${format}`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    },
  });

  const totalPages = Math.ceil((data?.total || 0) / pageSize);

  const getActionBadge = (action: string) => {
    const actionLower = action.toLowerCase();
    if (actionLower.includes('create') || actionLower.includes('add')) return <Badge variant="success">{action}</Badge>;
    if (actionLower.includes('update') || actionLower.includes('edit') || actionLower.includes('modify')) return <Badge variant="info">{action}</Badge>;
    if (actionLower.includes('delete') || actionLower.includes('remove') || actionLower.includes('revoke')) return <Badge variant="destructive">{action}</Badge>;
    if (actionLower.includes('login') || actionLower.includes('auth')) return <Badge variant="outline">{action}</Badge>;
    return <Badge variant="secondary">{action}</Badge>;
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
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
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
          <p className="text-muted-foreground">{t('subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['audit'] })}>
            <RefreshCw className="h-4 w-4" />
          </Button>
          <Button variant="outline" onClick={() => exportMutation.mutate('csv')}>
            <Download className="h-4 w-4 mr-2" />
            {t('export.csv')}
          </Button>
          <Button variant="outline" onClick={() => exportMutation.mutate('pdf')}>
            <Download className="h-4 w-4 mr-2" />
            {t('export.pdf')}
          </Button>
          <Button variant="outline" onClick={() => exportMutation.mutate('xlsx')}>
            <Download className="h-4 w-4 mr-2" />
            {t('export.xlsx')}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t('audit.title')}</CardTitle>
          <CardDescription>{t('audit.description')}</CardDescription>
        </CardHeader>
        <CardContent>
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
            <Select value={actionFilter} onValueChange={setActionFilter}>
              <SelectTrigger className="w-[160px]">
                <SelectValue placeholder={t('filter.action')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('filter.allActions')}</SelectItem>
                <SelectItem value="create">{t('actions.create')}</SelectItem>
                <SelectItem value="update">{t('actions.update')}</SelectItem>
                <SelectItem value="delete">{t('actions.delete')}</SelectItem>
                <SelectItem value="login">{t('actions.login')}</SelectItem>
                <SelectItem value="logout">{t('actions.logout')}</SelectItem>
                <SelectItem value="step_up">{t('actions.stepUp')}</SelectItem>
                <SelectItem value="revoke">{t('actions.revoke')}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={resourceFilter} onValueChange={setResourceFilter}>
              <SelectTrigger className="w-[160px]">
                <SelectValue placeholder={t('filter.resource')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('filter.allResources')}</SelectItem>
                <SelectItem value="session">{t('resources.session')}</SelectItem>
                <SelectItem value="user">{t('resources.user')}</SelectItem>
                <SelectItem value="organization">{t('resources.organization')}</SelectItem>
                <SelectItem value="policy">{t('resources.policy')}</SelectItem>
                <SelectItem value="webauthn">{t('resources.webauthn')}</SelectItem>
                <SelectItem value="device">{t('resources.device')}</SelectItem>
              </SelectContent>
            </Select>
            <div className="flex items-center gap-2">
              <Input
                type="date"
                value={dateFrom}
                onChange={(e) => setDateFrom(e.target.value)}
                placeholder={t('filter.dateFrom')}
                className="w-[160px]"
              />
              <Input
                type="date"
                value={dateTo}
                onChange={(e) => setDateTo(e.target.value)}
                placeholder={t('filter.dateTo')}
                className="w-[160px]"
              />
            </div>
          </div>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('audit.columns.timestamp')}</TableHead>
                <TableHead>{t('audit.columns.user')}</TableHead>
                <TableHead>{t('audit.columns.action')}</TableHead>
                <TableHead>{t('audit.columns.resource')}</TableHead>
                <TableHead>{t('audit.columns.resourceId')}</TableHead>
                <TableHead>{t('audit.columns.ip')}</TableHead>
                <TableHead>{t('audit.columns.details')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data?.logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center py-12 text-muted-foreground">
                    {t('common.noData')}
                  </TableCell>
                </TableRow>
              ) : (
                data?.logs.map((log) => (
                  <TableRow key={log.id}>
                    <TableCell className="font-mono text-sm whitespace-nowrap">{formatRelativeTime(log.created_at)}</TableCell>
                    <TableCell>{log.user_id}</TableCell>
                    <TableCell>{getActionBadge(log.action)}</TableCell>
                    <TableCell><Badge variant="outline">{log.resource_type}</Badge></TableCell>
                    <TableCell><code>{log.resource_id}</code></TableCell>
                    <TableCell>{log.ip_address}</TableCell>
                    <TableCell>
                      <Button variant="ghost" size="icon" onClick={() => alert(JSON.stringify(log.details, null, 2))}>
                        <Eye className="h-4 w-4" />
                      </Button>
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