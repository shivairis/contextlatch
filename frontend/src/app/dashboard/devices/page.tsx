'use client';

import * as React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
} from '@/components/ui/dropdown-menu';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { Monitor, Smartphone, Tablet, Shield, CheckCircle, XCircle, RefreshCw, Eye, Search, Filter } from 'lucide-react';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { useDebounce } from '@/lib/hooks';

interface Device {
  id: string;
  fingerprint: string;
  user_id: string;
  organization_id: string;
  device_type: 'desktop' | 'mobile' | 'tablet' | 'unknown';
  os: string;
  browser: string;
  browser_version: string;
  trusted: boolean;
  revoked: boolean;
  first_seen: string;
  last_seen: string;
  session_count: number;
}

interface DeviceStats {
  total_devices: number;
  trusted_devices: number;
  revoked_devices: number;
  unique_fingerprints: number;
  avg_sessions_per_device: number;
  top_device_types: Array<{ type: string; count: number }>;
  top_os: Array<{ os: string; count: number }>;
  top_browsers: Array<{ browser: string; count: number }>;
}

export default function DevicesPage() {
  const { t } = useTranslation('devices');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'devices' | 'stats'>('devices');
  const [search, setSearch] = React.useState('');
  const [typeFilter, setTypeFilter] = React.useState('all');
  const [statusFilter, setStatusFilter] = React.useState('all');
  const debouncedSearch = useDebounce(search, 300);

  const { data: devices, isLoading } = useQuery({
    queryKey: ['devices', { search: debouncedSearch, type: typeFilter, status: statusFilter }],
    queryFn: () => api.get<Device[]>('/api/v1/devices', {
      search: debouncedSearch,
      type: typeFilter !== 'all' ? typeFilter : undefined,
      status: statusFilter !== 'all' ? statusFilter : undefined,
    }),
  });

  const { data: stats } = useQuery({
    queryKey: ['devices', 'stats'],
    queryFn: () => api.get<DeviceStats>('/api/v1/devices/stats'),
  });

  const trustMutation = useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/devices/${id}/trust`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['devices'] }),
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/devices/${id}/revoke`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['devices'] }),
  });

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'desktop':
        return <Monitor className="h-4 w-4" />;
      case 'mobile':
        return <Smartphone className="h-4 w-4" />;
      case 'tablet':
        return <Tablet className="h-4 w-4" />;
      default:
        return <Shield className="h-4 w-4" />;
    }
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
        <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['devices'] })}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="devices">{t('tabs.devices')}</TabsTrigger>
          <TabsTrigger value="stats">{t('tabs.stats')}</TabsTrigger>
        </TabsList>

        <TabsContent value="devices">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t('devices.title')}</CardTitle>
                <CardDescription>{t('devices.description')}</CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Select value={typeFilter} onValueChange={setTypeFilter}>
                  <SelectTrigger className="w-[160px]">
                    <SelectValue placeholder={t('filter.deviceType')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('filter.allTypes')}</SelectItem>
                    <SelectItem value="desktop">{t('deviceTypes.desktop')}</SelectItem>
                    <SelectItem value="mobile">{t('deviceTypes.mobile')}</SelectItem>
                    <SelectItem value="tablet">{t('deviceTypes.tablet')}</SelectItem>
                    <SelectItem value="unknown">{t('deviceTypes.unknown')}</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger className="w-[160px]">
                    <SelectValue placeholder={t('filter.status')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('filter.allStatus')}</SelectItem>
                    <SelectItem value="trusted">{t('filter.trusted')}</SelectItem>
                    <SelectItem value="revoked">{t('filter.revoked')}</SelectItem>
                    <SelectItem value="untrusted">{t('filter.untrusted')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardHeader>
            <CardContent>
              <div className="relative mb-4">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder={t('searchPlaceholder')}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="pl-10 max-w-md"
                />
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('devices.columns.fingerprint')}</TableHead>
                    <TableHead>{t('devices.columns.type')}</TableHead>
                    <TableHead>{t('devices.columns.os')}</TableHead>
                    <TableHead>{t('devices.columns.browser')}</TableHead>
                    <TableHead>{t('devices.columns.user')}</TableHead>
                    <TableHead>{t('devices.columns.status')}</TableHead>
                    <TableHead>{t('devices.columns.sessions')}</TableHead>
                    <TableHead>{t('devices.columns.firstSeen')}</TableHead>
                    <TableHead>{t('devices.columns.lastSeen')}</TableHead>
                    <TableHead className="text-right">{t('devices.columns.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {devices?.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={10} className="text-center py-12 text-muted-foreground">
                        {t('common.noData')}
                      </TableCell>
                    </TableRow>
                  ) : (
                    devices?.map((device) => (
                      <TableRow key={device.id}>
                        <TableCell><code>{device.fingerprint.slice(0, 16)}...</code></TableCell>
                        <TableCell>
                          <Badge variant="outline" className="gap-1">
                            {getDeviceIcon(device.device_type)}
                            {t(`deviceTypes.${device.device_type}`)}
                          </Badge>
                        </TableCell>
                        <TableCell>{device.os}</TableCell>
                        <TableCell>{device.browser} {device.browser_version}</TableCell>
                        <TableCell>{device.user_id}</TableCell>
                        <TableCell>
                          {device.revoked ? (
                            <Badge variant="destructive"><XCircle className="h-3 w-3 mr-1" /> {t('deviceStatus.revoked')}</Badge>
                          ) : device.trusted ? (
                            <Badge variant="success"><CheckCircle className="h-3 w-3 mr-1" /> {t('deviceStatus.trusted')}</Badge>
                          ) : (
                            <Badge variant="warning"><Shield className="h-3 w-3 mr-1" /> {t('deviceStatus.untrusted')}</Badge>
                          )}
                        </TableCell>
                        <TableCell>{device.session_count}</TableCell>
                        <TableCell>{new Date(device.first_seen).toLocaleDateString()}</TableCell>
                        <TableCell>{new Date(device.last_seen).toLocaleDateString()}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Eye className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => {}} icon={<Eye className="h-4 w-4" />}>
                                {t('actions.viewDetails')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => {}} icon={<Shield className="h-4 w-4" />}>
                                {t('actions.viewSessions')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              {!device.trusted && !device.revoked && (
                                <DropdownMenuItem onClick={() => trustMutation.mutate(device.id)} icon={<CheckCircle className="h-4 w-4" />}>
                                  {t('actions.trust')}
                                </DropdownMenuItem>
                              )}
                              {!device.revoked && (
                                <DropdownMenuItem onClick={() => { if (confirm(t('confirmRevoke'))) revokeMutation.mutate(device.id); }} icon={<XCircle className="h-4 w-4" />} className="text-destructive">
                                  {t('actions.revoke')}
                                </DropdownMenuItem>
                              )}
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="stats">
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4 mb-6">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.totalDevices')}</CardTitle>
                <Monitor className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{stats?.total_devices || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.trustedDevices')}</CardTitle>
                <CheckCircle className="h-4 w-4 text-success" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-success">{stats?.trusted_devices || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.revokedDevices')}</CardTitle>
                <XCircle className="h-4 w-4 text-destructive" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-destructive">{stats?.revoked_devices || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.uniqueFingerprints')}</CardTitle>
                <Shield className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{stats?.unique_fingerprints || 0}</div>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader>
                <CardTitle>{t('stats.topDeviceTypes')}</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {stats?.top_device_types.map((item, index) => (
                    <div key={index} className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <span className="text-sm font-medium text-muted-foreground w-6">{index + 1}</span>
                        <Badge variant="outline" className="gap-1">
                          {getDeviceIcon(item.type)}
                          {t(`deviceTypes.${item.type}`)}
                        </Badge>
                      </div>
                      <span className="font-medium">{item.count}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>{t('stats.topOS')}</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {stats?.top_os.map((item, index) => (
                    <div key={index} className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <span className="text-sm font-medium text-muted-foreground w-6">{index + 1}</span>
                        <span className="font-medium">{item.os}</span>
                      </div>
                      <span className="font-medium">{item.count}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>{t('stats.topBrowsers')}</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {stats?.top_browsers.map((item, index) => (
                    <div key={index} className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <span className="text-sm font-medium text-muted-foreground w-6">{index + 1}</span>
                        <span className="font-medium">{item.browser}</span>
                      </div>
                      <span className="font-medium">{item.count}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}