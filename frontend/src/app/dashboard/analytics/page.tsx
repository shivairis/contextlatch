'use client';

import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { Button } from '@/components/ui/button';
import { Download, RefreshCw, BarChart3, PieChart, MapPin, Monitor, AlertTriangle } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useTranslation } from 'react-i18next';
import {
  LineChart,
  Line,
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart as RechartsPieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  ComposedChart,
} from 'recharts';

const COLORS = ['#3b82f6', '#f59e0b', '#06b6d4', '#ef4444', '#8b5cf6', '#ec4899'];

export default function AnalyticsPage() {
  const { t } = useTranslation('analytics');
  const [timeRange, setTimeRange] = React.useState('24h');

  const { data: overview, isLoading: overviewLoading } = useQuery({
    queryKey: ['analytics', 'overview', timeRange],
    queryFn: () => api.get('/api/v1/analytics/overview', { time_range: timeRange }),
  });

  const { data: riskDistribution } = useQuery({
    queryKey: ['analytics', 'risk-distribution', timeRange],
    queryFn: () => api.get('/api/v1/analytics/risk-distribution', { time_range: timeRange }),
  });

  const { data: decisionTrends } = useQuery({
    queryKey: ['analytics', 'decision-trends', timeRange],
    queryFn: () => api.get('/api/v1/analytics/decision-trends', { time_range: timeRange, granularity: 'hour' }),
  });

  const { data: topRisks } = useQuery({
    queryKey: ['analytics', 'top-risks', timeRange],
    queryFn: () => api.get('/api/v1/analytics/top-risks', { time_range: timeRange, limit: 10 }),
  });

  const { data: geoDistribution } = useQuery({
    queryKey: ['analytics', 'geo-distribution', timeRange],
    queryFn: () => api.get('/api/v1/analytics/geo-distribution', { time_range: timeRange }),
  });

  const { data: deviceDistribution } = useQuery({
    queryKey: ['analytics', 'device-distribution', timeRange],
    queryFn: () => api.get('/api/v1/analytics/device-distribution', { time_range: timeRange }),
  });

  const { data: threatIntelStats } = useQuery({
    queryKey: ['analytics', 'threat-intel', timeRange],
    queryFn: () => api.get('/api/v1/analytics/threat-intel', { time_range: timeRange }),
  });

  const handleExport = async (format: 'csv' | 'pdf' | 'xlsx') => {
    try {
      const blob = await api.post('/api/v1/analytics/export', {
        format,
        time_range: timeRange,
      }, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([blob]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `sessionlock-analytics-${timeRange}.${format}`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (error) {
      console.error('Export failed:', error);
    }
  };

  if (overviewLoading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
            <p className="text-muted-foreground">{t('subtitle')}</p>
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <Card key={i}><CardContent><div className="h-8 bg-muted animate-pulse rounded w-3/4" /><div className="h-4 bg-muted animate-pulse rounded w-1/2 mt-2" /></CardContent></Card>
          ))}
        </div>
        <div className="grid gap-4 lg:grid-cols-2">
          <Card><CardContent><div className="h-64 bg-muted animate-pulse rounded" /></CardContent></Card>
          <Card><CardContent><div className="h-64 bg-muted animate-pulse rounded" /></CardContent></Card>
        </div>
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
          <Select value={timeRange} onValueChange={setTimeRange}>
            <SelectTrigger className="w-[160px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1h">{t('timeRanges.1h')}</SelectItem>
              <SelectItem value="6h">{t('timeRanges.6h')}</SelectItem>
              <SelectItem value="24h">{t('timeRanges.24h')}</SelectItem>
              <SelectItem value="7d">{t('timeRanges.7d')}</SelectItem>
              <SelectItem value="30d">{t('timeRanges.30d')}</SelectItem>
              <SelectItem value="90d">{t('timeRanges.90d')}</SelectItem>
            </SelectContent>
          </Select>
          <Button variant="outline" size="icon" onClick={() => handleExport('csv')}>
            <Download className="h-4 w-4" />
          </Button>
          <Button variant="outline" size="icon" onClick={() => handleExport('pdf')}>
            <Download className="h-4 w-4" />
          </Button>
          <Button variant="outline" size="icon" onClick={() => handleExport('xlsx')}>
            <Download className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">{t('overview.totalSessions')}</CardTitle>
            <BarChart3 className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{overview?.total_sessions || 0}</div>
            <p className="text-xs text-muted-foreground">{t('overview.totalSessionsDesc')}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">{t('overview.activeSessions')}</CardTitle>
            <PieChart className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{overview?.active_sessions || 0}</div>
            <p className="text-xs text-muted-foreground">{t('overview.activeSessionsDesc')}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">{t('overview.avgRiskScore')}</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{((overview?.avg_risk_score || 0) * 100).toFixed(1)}%</div>
            <p className="text-xs text-muted-foreground">{t('overview.avgRiskScoreDesc')}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">{t('overview.threatIntelHits')}</CardTitle>
            <MapPin className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{overview?.threat_intel_hits || 0}</div>
            <p className="text-xs text-muted-foreground">{t('overview.threatIntelHitsDesc')}</p>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('charts.decisionTrends')}</CardTitle>
            <CardDescription>{t('charts.decisionTrendsDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="h-80">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={decisionTrends || []}>
                  <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => new Date(v).toLocaleTimeString()} className="text-xs" />
                  <YAxis className="text-xs" />
                  <Tooltip
                    contentStyle={{ backgroundColor: 'hsl(var(--background))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                    labelFormatter={(v) => new Date(v).toLocaleString()}
                  />
                  <Legend />
                  <Area type="monotone" dataKey="ALLOW" stroke={COLORS[0]} fill={COLORS[0]} fillOpacity={0.1} name={t('decisions.ALLOW')} />
                  <Area type="monotone" dataKey="STEP_UP" stroke={COLORS[1]} fill={COLORS[1]} fillOpacity={0.1} name={t('decisions.STEP_UP')} />
                  <Area type="monotone" dataKey="RESTRICT" stroke={COLORS[2]} fill={COLORS[2]} fillOpacity={0.1} name={t('decisions.RESTRICT')} />
                  <Area type="monotone" dataKey="REVOKE" stroke={COLORS[3]} fill={COLORS[3]} fillOpacity={0.1} name={t('decisions.REVOKE')} />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('charts.riskDistribution')}</CardTitle>
            <CardDescription>{t('charts.riskDistributionDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="h-80">
              <ResponsiveContainer width="100%" height="100%">
                <RechartsPieChart>
                  <Pie
                    data={[
                      { name: t('riskLevels.low'), value: riskDistribution?.low || 0, color: COLORS[0] },
                      { name: t('riskLevels.medium'), value: riskDistribution?.medium || 0, color: COLORS[1] },
                      { name: t('riskLevels.high'), value: riskDistribution?.high || 0, color: COLORS[3] },
                    ]}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={100}
                    paddingAngle={2}
                    dataKey="value"
                    label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                    labelLine={false}
                  >
                    {[
                      { name: t('riskLevels.low'), color: COLORS[0] },
                      { name: t('riskLevels.medium'), color: COLORS[1] },
                      { name: t('riskLevels.high'), color: COLORS[3] },
                    ].map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: 'hsl(var(--background))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                    formatter={(value: number) => [value, 'sessions']}
                  />
                  <Legend />
                </RechartsPieChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('charts.topRisks')}</CardTitle>
            <CardDescription>{t('charts.topRisksDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {(topRisks || []).map((risk, index) => (
                <div key={risk.user_id} className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                  <div className="flex items-center gap-3">
                    <span className="text-sm font-medium text-muted-foreground w-6">{index + 1}</span>
                    <div>
                      <p className="font-medium">{risk.user_email}</p>
                      <p className="text-xs text-muted-foreground">{risk.session_count} sessions</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="text-sm font-mono">{(risk.risk_score * 100).toFixed(1)}%</span>
                    <Badge variant={risk.last_decision.toLowerCase() as any}>
                      {t(`decisions.${risk.last_decision.toLowerCase()}`)}
                    </Badge>
                  </div>
                </div>
              ))}
              {(topRisks || []).length === 0 && (
                <p className="text-center text-muted-foreground py-8">{t('common.noData')}</p>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('charts.geoDistribution')}</CardTitle>
            <CardDescription>{t('charts.geoDistributionDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-3 max-h-80 overflow-y-auto">
              {(geoDistribution || []).slice(0, 10).map((geo, index) => (
                <div key={geo.country_code} className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                  <div className="flex items-center gap-3">
                    <span className="text-sm font-medium text-muted-foreground w-6">{index + 1}</span>
                    <div>
                      <p className="font-medium">{geo.country} ({geo.country_code})</p>
                      <p className="text-xs text-muted-foreground">{geo.session_count} sessions • {geo.threat_hits} threats</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <div className="h-2 w-24 bg-muted rounded-full overflow-hidden">
                      <div className="h-full bg-primary" style={{ width: `${Math.min(geo.risk_avg * 100, 100)}%` }} />
                    </div>
                    <span className="text-sm font-mono">{(geo.risk_avg * 100).toFixed(1)}%</span>
                  </div>
                </div>
              ))}
              {(geoDistribution || []).length === 0 && (
                <p className="text-center text-muted-foreground py-8">{t('common.noData')}</p>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('charts.deviceDistribution')}</CardTitle>
            <CardDescription>{t('charts.deviceDistributionDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="h-80">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={deviceDistribution || []} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                  <XAxis type="number" className="text-xs" />
                  <YAxis dataKey="name" type="category" width={120} className="text-xs" />
                  <Tooltip
                    contentStyle={{ backgroundColor: 'hsl(var(--background))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                  />
                  <Bar dataKey="count" fill={COLORS[0]} radius={[0, 4, 4, 0]} name={t('charts.sessions')} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('charts.threatIntelActivity')}</CardTitle>
            <CardDescription>{t('charts.threatIntelActivityDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-sm text-muted-foreground">{t('charts.totalFeeds')}</p>
                  <p className="text-2xl font-bold">{threatIntelStats?.total_feeds || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-sm text-muted-foreground">{t('charts.activeFeeds')}</p>
                  <p className="text-2xl font-bold">{threatIntelStats?.active_feeds || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-sm text-muted-foreground">{t('charts.totalIndicators')}</p>
                  <p className="text-2xl font-bold">{threatIntelStats?.total_indicators || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-sm text-muted-foreground">{t('charts.matches24h')}</p>
                  <p className="text-2xl font-bold text-destructive">{threatIntelStats?.matches_last_24h || 0}</p>
                </div>
              </div>
              <div>
                <p className="text-sm font-medium mb-3">{t('charts.topThreatTypes')}</p>
                <div className="space-y-2">
                  {(threatIntelStats?.top_threat_types || []).slice(0, 5).map((threat, index) => (
                    <div key={index} className="flex items-center justify-between p-2 rounded bg-muted/50">
                      <span className="text-sm">{threat.type}</span>
                      <span className="text-sm font-medium">{threat.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}