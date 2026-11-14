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
import { Dialog, DialogTrigger, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { FileCheck, Plus, RefreshCw, Download, Eye, Shield, AlertTriangle, CheckCircle, XCircle, Clock, FileText, BarChart3 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';

interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  control_count: number;
}

interface Assessment {
  id: string;
  framework: string;
  organization_id: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  score?: number;
  passed_controls?: number;
  failed_controls?: number;
  total_controls?: number;
  started_at: string;
  completed_at?: string;
}

interface Control {
  id: string;
  framework: string;
  title: string;
  description: string;
  requirement: string;
  status: 'pass' | 'fail' | 'not_applicable' | 'not_tested';
  evidence_count: number;
}

const assessmentSchema = z.object({
  organization_id: z.string().min(1, 'Organization is required'),
  framework: z.string().min(1, 'Framework is required'),
});

type AssessmentForm = z.infer<typeof assessmentSchema>;

export default function CompliancePage() {
  const { t } = useTranslation('compliance');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'frameworks' | 'assessments' | 'controls'>('frameworks');
  const [assessmentDialogOpen, setAssessmentDialogOpen] = React.useState(false);
  const [selectedAssessment, setSelectedAssessment] = React.useState<Assessment | null>(null);
  const [runningAssessment, setRunningAssessment] = React.useState(false);

  const { data: frameworks, isLoading: frameworksLoading } = useQuery({
    queryKey: ['compliance', 'frameworks'],
    queryFn: () => api.get<Framework[]>('/api/v1/compliance/frameworks'),
  });

  const { data: assessments, isLoading: assessmentsLoading } = useQuery({
    queryKey: ['compliance', 'assessments'],
    queryFn: () => api.get<Assessment[]>('/api/v1/compliance/assessments'),
  });

  const { data: controls } = useQuery({
    queryKey: ['compliance', 'controls', activeTab === 'controls' ? 'all' : ''],
    queryFn: () => api.get<Control[]>('/api/v1/compliance/frameworks/all/controls'),
    enabled: activeTab === 'controls',
  });

  const runAssessmentMutation = useMutation({
    mutationFn: (data: AssessmentForm) => api.post('/api/v1/compliance/assessments', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['compliance', 'assessments'] });
      setAssessmentDialogOpen(false);
    },
  });

  const generateReportMutation = useMutation({
    mutationFn: ({ assessmentId, format }: { assessmentId: string; format: 'pdf' | 'html' | 'xlsx' }) =>
      api.post(`/api/v1/compliance/assessments/${assessmentId}/report`, { format }, { responseType: 'blob' }),
    onSuccess: (blob, { format }) => {
      const url = window.URL.createObjectURL(new Blob([blob]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `compliance-report-${selectedAssessment?.id}.${format}`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    },
  });

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<AssessmentForm>({
    resolver: zodResolver(assessmentSchema),
  });

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'completed':
        return <Badge variant="success"><CheckCircle className="h-3 w-3 mr-1" /> {t('status.completed')}</Badge>;
      case 'running':
        return <Badge variant="info"><Clock className="h-3 w-3 mr-1 animate-spin" /> {t('status.running')}</Badge>;
      case 'pending':
        return <Badge variant="warning"><Clock className="h-3 w-3 mr-1" /> {t('status.pending')}</Badge>;
      case 'failed':
        return <Badge variant="destructive"><XCircle className="h-3 w-3 mr-1" /> {t('status.failed')}</Badge>;
      default:
        return <Badge variant="outline">{status}</Badge>;
    }
  };

  const getControlStatusBadge = (status: string) => {
    switch (status) {
      case 'pass':
        return <Badge variant="success"><CheckCircle className="h-3 w-3 mr-1" /> {t('controlStatus.pass')}</Badge>;
      case 'fail':
        return <Badge variant="destructive"><XCircle className="h-3 w-3 mr-1" /> {t('controlStatus.fail')}</Badge>;
      case 'not_applicable':
        return <Badge variant="outline"><Shield className="h-3 w-3 mr-1" /> {t('controlStatus.notApplicable')}</Badge>;
      case 'not_tested':
        return <Badge variant="secondary"><Clock className="h-3 w-3 mr-1" /> {t('controlStatus.notTested')}</Badge>;
      default:
        return <Badge variant="outline">{status}</Badge>;
    }
  };

  if (frameworksLoading || assessmentsLoading) {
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
          <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['compliance'] })}>
            <RefreshCw className="h-4 w-4" />
          </Button>
          {activeTab === 'assessments' && (
            <Button onClick={() => setAssessmentDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" />
              {t('runAssessment')}
            </Button>
          )}
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="frameworks">{t('tabs.frameworks')}</TabsTrigger>
          <TabsTrigger value="assessments">{t('tabs.assessments')}</TabsTrigger>
          <TabsTrigger value="controls">{t('tabs.controls')}</TabsTrigger>
        </TabsList>

        <TabsContent value="frameworks">
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {frameworks?.map((framework) => (
              <Card key={framework.id} className="hover:shadow-md transition-shadow">
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div>
                      <CardTitle>{framework.name} v{framework.version}</CardTitle>
                      <CardDescription>{framework.description}</CardDescription>
                    </div>
                    <Badge variant="outline">{framework.control_count} {t('controls')}</Badge>
                  </div>
                </CardHeader>
                <CardContent className="flex items-center justify-between">
                  <div className="space-y-1">
                    <p className="text-sm text-muted-foreground">{t('frameworks.controlsCount')}: {framework.control_count}</p>
                  </div>
                  <Button variant="outline" asChild>
                    <a href={`/dashboard/compliance/assessments?framework=${framework.id}`}>
                      <FileCheck className="h-4 w-4 mr-1" />
                      {t('runAssessment')}
                    </a>
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="assessments">
          <Card>
            <CardHeader>
              <CardTitle>{t('assessments.title')}</CardTitle>
              <CardDescription>{t('assessments.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {assessments?.length === 0 ? (
                <div className="text-center py-12">
                  <FileCheck className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-medium mb-2">{t('assessments.emptyTitle')}</h3>
                  <p className="text-muted-foreground mb-4">{t('assessments.emptyDesc')}</p>
                  <Button onClick={() => setAssessmentDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    {t('runAssessment')}
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('assessments.columns.framework')}</TableHead>
                      <TableHead>{t('assessments.columns.organization')}</TableHead>
                      <TableHead>{t('assessments.columns.status')}</TableHead>
                      <TableHead>{t('assessments.columns.score')}</TableHead>
                      <TableHead>{t('assessments.columns.passed')}</TableHead>
                      <TableHead>{t('assessments.columns.failed')}</TableHead>
                      <TableHead>{t('assessments.columns.started')}</TableHead>
                      <TableHead>{t('assessments.columns.completed')}</TableHead>
                      <TableHead className="text-right">{t('assessments.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {assessments?.map((assessment) => (
                      <TableRow key={assessment.id}>
                        <TableCell className="font-medium">{assessment.framework}</TableCell>
                        <TableCell>{assessment.organization_id}</TableCell>
                        <TableCell>{getStatusBadge(assessment.status)}</TableCell>
                        <TableCell>
                          {assessment.score !== undefined ? (
                            <span className={cn('font-mono', assessment.score >= 80 ? 'text-success' : assessment.score >= 60 ? 'text-warning' : 'text-destructive')}>
                              {assessment.score}%
                            </span>
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </TableCell>
                        <TableCell>{assessment.passed_controls || 0}</TableCell>
                        <TableCell>{assessment.failed_controls || 0}</TableCell>
                        <TableCell>{new Date(assessment.started_at).toLocaleString()}</TableCell>
                        <TableCell>{assessment.completed_at ? new Date(assessment.completed_at).toLocaleString() : '-'}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => setSelectedAssessment(assessment)} icon={<Eye className="h-4 w-4" />}>
                                {t('actions.viewDetails')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => generateReportMutation.mutate({ assessmentId: assessment.id, format: 'pdf' })} icon={<FileText className="h-4 w-4" }}>
                                {t('actions.exportPdf')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => generateReportMutation.mutate({ assessmentId: assessment.id, format: 'html' })} icon={<FileText className="h-4 w-4" }}>
                                {t('actions.exportHtml')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => generateReportMutation.mutate({ assessmentId: assessment.id, format: 'xlsx' })} icon={<BarChart3 className="h-4 w-4" }}>
                                {t('actions.exportXlsx')}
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

        <TabsContent value="controls">
          <Card>
            <CardHeader>
              <CardTitle>{t('controls.title')}</CardTitle>
              <CardDescription>{t('controls.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('controls.columns.framework')}</TableHead>
                    <TableHead>{t('controls.columns.id')}</TableHead>
                    <TableHead>{t('controls.columns.title')}</TableHead>
                    <TableHead>{t('controls.columns.status')}</TableHead>
                    <TableHead>{t('controls.columns.evidence')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {controls?.map((control) => (
                    <TableRow key={control.id}>
                      <TableCell><Badge variant="outline">{control.framework}</Badge></TableCell>
                      <TableCell><code>{control.id}</code></TableCell>
                      <TableCell className="max-w-md">{control.title}</TableCell>
                      <TableCell>{getControlStatusBadge(control.status)}</TableCell>
                      <TableCell>{control.evidence_count}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={assessmentDialogOpen} onOpenChange={setAssessmentDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('assessments.runTitle')}</DialogTitle>
            <DialogDescription>{t('assessments.runDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSubmit(runAssessmentMutation.mutate)} className="space-y-4">
            <Select onValueChange={register('organization_id').onChange} defaultValue={register('organization_id').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('assessments.organization')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="org-1">Organization 1</SelectItem>
                <SelectItem value="org-2">Organization 2</SelectItem>
              </SelectContent>
            </Select>
            <Select onValueChange={register('framework').onChange} defaultValue={register('framework').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('assessments.framework')} />
              </SelectTrigger>
              <SelectContent>
                {frameworks?.map((f) => (
                  <SelectItem key={f.id} value={f.id}>{f.name} v{f.version}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAssessmentDialogOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" loading={runningAssessment}>
                {runningAssessment ? t('assessments.running') : t('runAssessment')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {selectedAssessment && (
        <Dialog open={true} onOpenChange={() => setSelectedAssessment(null)}>
          <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{selectedAssessment.framework} Assessment</DialogTitle>
              <DialogDescription>Organization: {selectedAssessment.organization_id}</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="grid grid-cols-4 gap-4">
                <Card>
                  <CardContent className="text-center">
                    <p className="text-3xl font-bold text-success">{selectedAssessment.score || 0}%</p>
                    <p className="text-sm text-muted-foreground">{t('assessments.score')}</p>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="text-center">
                    <p className="text-3xl font-bold text-success">{selectedAssessment.passed_controls || 0}</p>
                    <p className="text-sm text-muted-foreground">{t('assessments.passed')}</p>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="text-center">
                    <p className="text-3xl font-bold text-destructive">{selectedAssessment.failed_controls || 0}</p>
                    <p className="text-sm text-muted-foreground">{t('assessments.failed')}</p>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="text-center">
                    <p className="text-3xl font-bold">{selectedAssessment.total_controls || 0}</p>
                    <p className="text-sm text-muted-foreground">{t('assessments.total')}</p>
                  </CardContent>
                </Card>
              </div>
              <div className="flex gap-2">
                <Button variant="outline" onClick={() => generateReportMutation.mutate({ assessmentId: selectedAssessment.id, format: 'pdf' })}>
                  <FileText className="h-4 w-4 mr-1" />
                  {t('actions.exportPdf')}
                </Button>
                <Button variant="outline" onClick={() => generateReportMutation.mutate({ assessmentId: selectedAssessment.id, format: 'html' })}>
                  <FileText className="h-4 w-4 mr-1" />
                  {t('actions.exportHtml')}
                </Button>
                <Button variant="outline" onClick={() => generateReportMutation.mutate({ assessmentId: selectedAssessment.id, format: 'xlsx' })}>
                  <BarChart3 className="h-4 w-4 mr-1" />
                  {t('actions.exportXlsx')}
                </Button>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setSelectedAssessment(null)}>{t('common.close')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}