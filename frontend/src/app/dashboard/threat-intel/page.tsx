'use client';

import * as React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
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
import { Dialog, DialogTrigger, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { Search, Plus, RefreshCw, Eye, Trash2, Shield, AlertTriangle, Globe, Hash, Wifi, Download, Filter } from 'lucide-react';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';
import { useDebounce } from '@/lib/hooks';

interface Feed {
  id: string;
  name: string;
  url: string;
  type: 'stix' | 'misp' | 'otx' | 'custom';
  enabled: boolean;
  last_sync?: string;
  indicator_count: number;
}

interface Indicator {
  id: string;
  feed_id: string;
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email';
  value: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  tags: string[];
  first_seen: string;
  last_seen: string;
}

interface EnrichmentResult {
  ip?: string;
  domain?: string;
  hash?: string;
  malicious: boolean;
  threat_types: string[];
  confidence: number;
  sources: string[];
  details: Record<string, unknown>;
}

const feedSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  url: z.string().url('Invalid URL'),
  type: z.enum(['stix', 'misp', 'otx', 'custom']),
  api_key: z.string().optional(),
});

type FeedForm = z.infer<typeof feedSchema>;

export default function ThreatIntelPage() {
  const { t } = useTranslation('threatIntel');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'feeds' | 'indicators' | 'enrich'>('feeds');
  const [feedDialogOpen, setFeedDialogOpen] = React.useState(false);
  const [enrichType, setEnrichType] = React.useState<'ip' | 'domain' | 'hash'>('ip');
  const [enrichValue, setEnrichValue] = React.useState('');
  const [enrichResult, setEnrichResult] = React.useState<EnrichmentResult | null>(null);
  const [search, setSearch] = React.useState('');
  const [typeFilter, setTypeFilter] = React.useState('all');
  const [severityFilter, setSeverityFilter] = React.useState('all');
  const debouncedSearch = useDebounce(search, 300);

  const { data: feeds, isLoading: feedsLoading } = useQuery({
    queryKey: ['threat-intel', 'feeds'],
    queryFn: () => api.get<Feed[]>('/api/v1/threat-intel/feeds'),
  });

  const { data: indicators, isLoading: indicatorsLoading } = useQuery({
    queryKey: ['threat-intel', 'indicators', { search: debouncedSearch, type: typeFilter, severity: severityFilter }],
    queryFn: () => api.get<Indicator[]>('/api/v1/threat-intel/indicators', {
      search: debouncedSearch,
      type: typeFilter !== 'all' ? typeFilter : undefined,
      severity: severityFilter !== 'all' ? severityFilter : undefined,
      limit: 100,
    }),
  });

  const { data: stats } = useQuery({
    queryKey: ['threat-intel', 'stats'],
    queryFn: () => api.get('/api/v1/threat-intel/stats'),
  });

  const createFeedMutation = useMutation({
    mutationFn: (data: FeedForm) => api.post('/api/v1/threat-intel/feeds', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['threat-intel', 'feeds'] });
      setFeedDialogOpen(false);
    },
  });

  const deleteFeedMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/threat-intel/feeds/${id}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['threat-intel', 'feeds'] }),
  });

  const enrichMutation = useMutation({
    mutationFn: async () => {
      if (enrichType === 'ip') return api.get(`/api/v1/threat-intel/enrich/ip/${enrichValue}`);
      if (enrichType === 'domain') return api.get(`/api/v1/threat-intel/enrich/domain/${enrichValue}`);
      return api.get(`/api/v1/threat-intel/enrich/hash/${enrichValue}`);
    },
    onSuccess: (data) => setEnrichResult(data),
  });

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<FeedForm>({
    resolver: zodResolver(feedSchema),
  });

  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case 'critical':
        return <Badge variant="destructive">{t(`severity.${severity}`)}</Badge>;
      case 'high':
        return <Badge variant="destructive">{t(`severity.${severity}`)}</Badge>;
      case 'medium':
        return <Badge variant="warning">{t(`severity.${severity}`)}</Badge>;
      case 'low':
        return <Badge variant="success">{t(`severity.${severity}`)}</Badge>;
      default:
        return <Badge variant="outline">{severity}</Badge>;
    }
  };

  const getTypeIcon = (type: string) => {
    switch (type) {
      case 'ip':
        return <Wifi className="h-3 w-3" />;
      case 'domain':
        return <Globe className="h-3 w-3" />;
      case 'hash':
        return <Hash className="h-3 w-3" />;
      case 'url':
        return <Globe className="h-3 w-3" />;
      case 'email':
        return <Mail className="h-3 w-3" />;
      default:
        return <Shield className="h-3 w-3" />;
    }
  };

  if (feedsLoading) {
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
          <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['threat-intel'] })}>
            <RefreshCw className="h-4 w-4" />
          </Button>
          {activeTab === 'feeds' && (
            <Button onClick={() => setFeedDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" />
              {t('addFeed')}
            </Button>
          )}
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="feeds">{t('tabs.feeds')}</TabsTrigger>
          <TabsTrigger value="indicators">{t('tabs.indicators')}</TabsTrigger>
          <TabsTrigger value="enrich">{t('tabs.enrich')}</TabsTrigger>
        </TabsList>

        <TabsContent value="feeds">
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4 mb-6">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.totalFeeds')}</CardTitle>
                <Shield className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{stats?.total_feeds || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.activeFeeds')}</CardTitle>
                <Shield className="h-4 w-4 text-success" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-success">{stats?.active_feeds || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.totalIndicators')}</CardTitle>
                <AlertTriangle className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{stats?.total_indicators || 0}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">{t('stats.matches24h')}</CardTitle>
                <AlertTriangle className="h-4 w-4 text-destructive" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-destructive">{stats?.matches_last_24h || 0}</div>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>{t('feeds.title')}</CardTitle>
              <CardDescription>{t('feeds.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {feeds?.length === 0 ? (
                <div className="text-center py-12">
                  <Shield className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-medium mb-2">{t('feeds.emptyTitle')}</h3>
                  <p className="text-muted-foreground mb-4">{t('feeds.emptyDesc')}</p>
                  <Button onClick={() => setFeedDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    {t('addFeed')}
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('feeds.columns.name')}</TableHead>
                      <TableHead>{t('feeds.columns.type')}</TableHead>
                      <TableHead>{t('feeds.columns.status')}</TableHead>
                      <TableHead>{t('feeds.columns.indicators')}</TableHead>
                      <TableHead>{t('feeds.columns.lastSync')}</TableHead>
                      <TableHead className="text-right">{t('feeds.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {feeds?.map((feed) => (
                      <TableRow key={feed.id}>
                        <TableCell className="font-medium">{feed.name}</TableCell>
                        <TableCell><Badge variant="outline">{feed.type.toUpperCase()}</Badge></TableCell>
                        <TableCell>
                          <Badge variant={feed.enabled ? 'success' : 'secondary'}>
                            {feed.enabled ? t('feeds.status.enabled') : t('feeds.status.disabled')}
                          </Badge>
                        </TableCell>
                        <TableCell>{feed.indicator_count}</TableCell>
                        <TableCell>{feed.last_sync ? new Date(feed.last_sync).toLocaleString() : t('common.never')}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => {}} icon={<Eye className="h-4 w-4" />}>
                                {t('actions.viewDetails')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => {}} icon={<RefreshCw className="h-4 w-4" />}>
                                {t('actions.syncNow')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => { if (confirm(t('confirmDeleteFeed'))) deleteFeedMutation.mutate(feed.id); }} icon={<Trash2 className="h-4 w-4" />} className="text-destructive">
                                {t('actions.delete')}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="indicators">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t('indicators.title')}</CardTitle>
                <CardDescription>{t('indicators.description')}</CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Select value={typeFilter} onValueChange={setTypeFilter}>
                  <SelectTrigger className="w-[140px]">
                    <SelectValue placeholder={t('filter.type')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('filter.allTypes')}</SelectItem>
                    <SelectItem value="ip">{t('indicatorTypes.ip')}</SelectItem>
                    <SelectItem value="domain">{t('indicatorTypes.domain')}</SelectItem>
                    <SelectItem value="hash">{t('indicatorTypes.hash')}</SelectItem>
                    <SelectItem value="url">{t('indicatorTypes.url')}</SelectItem>
                    <SelectItem value="email">{t('indicatorTypes.email')}</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="w-[140px]">
                    <SelectValue placeholder={t('filter.severity')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('filter.allSeverities')}</SelectItem>
                    <SelectItem value="critical">{t('severity.critical')}</SelectItem>
                    <SelectItem value="high">{t('severity.high')}</SelectItem>
                    <SelectItem value="medium">{t('severity.medium')}</SelectItem>
                    <SelectItem value="low">{t('severity.low')}</SelectItem>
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
                    <TableHead>{t('indicators.columns.type')}</TableHead>
                    <TableHead>{t('indicators.columns.value')}</TableHead>
                    <TableHead>{t('indicators.columns.severity')}</TableHead>
                    <TableHead>{t('indicators.columns.confidence')}</TableHead>
                    <TableHead>{t('indicators.columns.tags')}</TableHead>
                    <TableHead>{t('indicators.columns.firstSeen')}</TableHead>
                    <TableHead>{t('indicators.columns.lastSeen')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {indicators?.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="text-center py-12 text-muted-foreground">
                        {t('common.noData')}
                      </TableCell>
                    </TableRow>
                  ) : (
                    indicators?.map((indicator) => (
                      <TableRow key={indicator.id}>
                        <TableCell>
                          <Badge variant="outline" className="gap-1">
                            {getTypeIcon(indicator.type)}
                            {t(`indicatorTypes.${indicator.type}`)}
                          </Badge>
                        </TableCell>
                        <TableCell><code>{indicator.value}</code></TableCell>
                        <TableCell>{getSeverityBadge(indicator.severity)}</TableCell>
                        <TableCell>{Math.round(indicator.confidence * 100)}%</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {indicator.tags.slice(0, 3).map((tag) => (
                              <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                            ))}
                            {indicator.tags.length > 3 && <Badge variant="outline" className="text-xs">+{indicator.tags.length - 3}</Badge>}
                          </div>
                        </TableCell>
                        <TableCell>{new Date(indicator.first_seen).toLocaleDateString()}</TableCell>
                        <TableCell>{new Date(indicator.last_seen).toLocaleDateString()}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="enrich">
          <div className="grid gap-4 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>{t('enrich.title')}</CardTitle>
                <CardDescription>{t('enrich.description')}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Select value={enrichType} onValueChange={setEnrichType}>
                  <SelectTrigger>
                    <SelectValue placeholder={t('enrich.type')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ip">{t('enrich.ip')}</SelectItem>
                    <SelectItem value="domain">{t('enrich.domain')}</SelectItem>
                    <SelectItem value="hash">{t('enrich.hash')}</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  placeholder={enrichType === 'ip' ? '192.168.1.1' : enrichType === 'domain' ? 'example.com' : 'sha256...'}
                  value={enrichValue}
                  onChange={(e) => setEnrichValue(e.target.value)}
                />
                <Button onClick={() => enrichMutation.mutate()} loading={enrichMutation.isPending} className="w-full">
                  {enrichMutation.isPending ? t('enrich.enriching') : t('enrich.enrich')}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>{t('enrich.results')}</CardTitle>
              </CardHeader>
              <CardContent>
                {enrichResult ? (
                  <div className="space-y-4">
                    <div className="flex items-center gap-4 p-4 rounded-lg bg-muted">
                      <div className={cn('p-3 rounded-full', enrichResult.malicious ? 'bg-destructive/10' : 'bg-success/10')}>
                        {enrichResult.malicious ? (
                          <AlertTriangle className="h-6 w-6 text-destructive" />
                        ) : (
                          <Shield className="h-6 w-6 text-success" />
                        )}
                      </div>
                      <div>
                        <p className="text-lg font-medium">{enrichResult.malicious ? t('enrich.malicious') : t('enrich.clean')}</p>
                        <p className="text-sm text-muted-foreground">{t('enrich.confidence')}: {Math.round(enrichResult.confidence * 100)}%</p>
                      </div>
                    </div>
                    {enrichResult.threat_types.length > 0 && (
                      <div>
                        <p className="text-sm font-medium mb-2">{t('enrich.threatTypes')}</p>
                        <div className="flex flex-wrap gap-2">
                          {enrichResult.threat_types.map((type) => (
                            <Badge key={type} variant="outline">{type}</Badge>
                          ))}
                        </div>
                      </div>
                    )}
                    {enrichResult.sources.length > 0 && (
                      <div>
                        <p className="text-sm font-medium mb-2">{t('enrich.sources')}</p>
                        <p className="text-sm text-muted-foreground">{enrichResult.sources.join(', ')}</p>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <Shield className="h-12 w-12 mx-auto mb-4" />
                    <p>{t('enrich.noResults')}</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      <Dialog open={feedDialogOpen} onOpenChange={setFeedDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('feeds.createTitle')}</DialogTitle>
            <DialogDescription>{t('feeds.createDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSubmit(createFeedMutation.mutate)} className="space-y-4">
            <Input {...register('name')} label={t('feeds.name')} placeholder="Threat Feed Name" error={errors.name?.message} />
            <Input {...register('url')} label={t('feeds.url')} placeholder="https://example.com/feed" error={errors.url?.message} />
            <Select onValueChange={register('type').onChange} defaultValue={register('type').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('feeds.type')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="stix">STIX/TAXII</SelectItem>
                <SelectItem value="misp">MISP</SelectItem>
                <SelectItem value="otx">AlienVault OTX</SelectItem>
                <SelectItem value="custom">Custom</SelectItem>
              </SelectContent>
            </Select>
            <Input {...register('api_key')} label={t('feeds.apiKey')} placeholder="API Key (optional)" type="password" error={errors.api_key?.message} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setFeedDialogOpen(false)}>{t('common.cancel')}</Button>
              <Button type="submit">{t('common.create')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}