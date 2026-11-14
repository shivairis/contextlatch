'use client';

import * as React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { useTranslation } from 'react-i18next';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { FileCheck, Plus, RefreshCw, CheckCircle, XCircle, Clock, Shield } from 'lucide-react';
import { AssessmentActionsDropdown } from './AssessmentActionsDropdown';
import { AssessmentDialog } from './AssessmentDialog';
import { AssessmentDetailDialog } from './AssessmentDetailDialog';

export interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  control_count: number;
}

export interface Assessment {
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

export interface Control {
  id: string;
  framework: string;
  title: string;
  description: string;
  requirement: string;
  status: 'pass' | 'fail' | 'not_applicable' | 'not_tested';
  evidence_count: number;
}

function runAssessmentFn(data: { organization_id: string; framework: string }) {
  return api.post('/api/v1/compliance/assessments', data);
}

function generateReportFn({ assessmentId, format }: { assessmentId: string; format: 'pdf' | 'html' | 'xlsx' }) {
  return api.post(`/api/v1/compliance/assessments/${assessmentId}/report`, { format }, { responseType: 'blob' });
}

function LoadingView() {
  return (
    <Card><CardContent><div className="h-64 bg-muted animate-pulse rounded" /></CardContent></Card>
  );
}

function StatusBadge({ status, t }: { status: string; t: (key: string) => string }) {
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
}

function ControlStatusBadge({ status, t }: { status: string; t: (key: string) => string }) {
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
}

export function ComplianceContent() {
  const { t } = useTranslation('compliance');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<string>('frameworks');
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
    mutationFn: runAssessmentFn,
  });

  const generateReportMutation = useMutation({
    mutationFn: generateReportFn,
  });

  const isLoading = frameworksLoading || assessmentsLoading;

  if (isLoading) {
    return <LoadingView />;
  }

  const handleViewDetails = (assessment: Assessment) => {
    setSelectedAssessment(assessment);
  };

  const handleExportReport = (assessmentId: string, format: 'pdf' | 'html' | 'xlsx') => {
    generateReportMutation.mutate(
      { assessmentId, format },
      {
        onSuccess: (blob) => {
          const url = window.URL.createObjectURL(new Blob([blob]));
          const link = document.createElement('a');
          link.href = url;
          link.setAttribute('download', `compliance-report-${assessmentId}.${format}`);
          document.body.appendChild(link);
          link.click();
          link.remove();
        },
      }
    );
  };

  const handleRunAssessment = () => {
    setRunningAssessment(true);
    runAssessmentMutation.mutate(
      { organization_id: 'org-1', framework: 'soc2' },
      {
        onSuccess: () => {
          setRunningAssessment(false);
          queryClient.invalidateQueries({ queryKey: ['compliance', 'assessments'] });
          setAssessmentDialogOpen(false);
        },
        onError: () => {
          setRunningAssessment(false);
        },
      }
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
          <p className="text-muted-foreground">{t('subtitle')}</p>
        </div>
        <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['compliance'] })}>
          <RefreshCw className="h-4 w-4" />
        </Button>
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
                        <TableCell><StatusBadge status={assessment.status} t={t} /></TableCell>
                        <TableCell>
                          {assessment.score !== undefined ? (
                            <span className={'font-mono ' + (assessment.score >= 80 ? 'text-success' : assessment.score >= 60 ? 'text-warning' : 'text-destructive')}>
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
                          <AssessmentActionsDropdown
                            onViewDetails={() => handleViewDetails(assessment)}
                            onExportReport={handleExportReport}
                            t={t}
                          />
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
                      <TableCell><ControlStatusBadge status={control.status} t={t} /></TableCell>
                      <TableCell>{control.evidence_count}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <AssessmentDialog
        open={assessmentDialogOpen}
        onOpenChange={setAssessmentDialogOpen}
        onSubmit={handleRunAssessment}
        frameworks={frameworks || []}
        t={t}
        runningAssessment={runningAssessment}
      />

      {selectedAssessment && (
        <AssessmentDetailDialog
          assessment={selectedAssessment}
          onClose={() => setSelectedAssessment(null)}
          onExportReport={handleExportReport}
          t={t}
        />
      )}
    </div>
  );
}

export default ComplianceContent;