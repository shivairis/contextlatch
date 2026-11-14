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
import { ClipboardList, Plus, RefreshCw, Eye, Trash2, Edit, Shield, Play, Copy, Code } from 'lucide-react';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';

interface Policy {
  id: string;
  name: string;
  description: string;
  organization_id: string;
  version: number;
  enabled: boolean;
  rules: unknown;
  created_at: string;
  updated_at: string;
}

interface Template {
  id: string;
  name: string;
  description: string;
  category: string;
  rules: unknown;
}

const policySchema = z.object({
  name: z.string().min(1, 'Name is required'),
  description: z.string().optional(),
  organization_id: z.string().min(1, 'Organization is required'),
  rules: z.any(),
});

type PolicyForm = z.infer<typeof policySchema>;

export default function PoliciesPage() {
  const { t } = useTranslation('policies');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'policies' | 'templates'>('policies');
  const [createDialogOpen, setCreateDialogOpen] = React.useState(false);
  const [editDialogOpen, setEditDialogOpen] = React.useState(false);
  const [selectedPolicy, setSelectedPolicy] = React.useState<Policy | null>(null);
  const [evaluateDialogOpen, setEvaluateDialogOpen] = React.useState(false);
  const [evaluationResult, setEvaluationResult] = React.useState<unknown>(null);

  const { data: policies, isLoading } = useQuery({
    queryKey: ['policies'],
    queryFn: () => api.get<Policy[]>('/api/v1/policies'),
  });

  const { data: templates } = useQuery({
    queryKey: ['policies', 'templates'],
    queryFn: () => api.get<Template[]>('/api/v1/policies/templates'),
    enabled: activeTab === 'templates',
  });

  const createPolicyMutation = useMutation({
    mutationFn: (data: PolicyForm) => api.post('/api/v1/policies', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      setCreateDialogOpen(false);
    },
  });

  const updatePolicyMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<PolicyForm> }) => api.patch(`/api/v1/policies/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      setEditDialogOpen(false);
    },
  });

  const deletePolicyMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/policies/${id}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['policies'] }),
  });

  const evaluatePolicyMutation = useMutation({
    mutationFn: (data: { policy_id: string; context: unknown }) => api.post('/api/v1/policies/evaluate', data),
    onSuccess: (data) => setEvaluationResult(data),
  });

  const {
    register: createRegister,
    handleSubmit: handleCreateSubmit,
    reset: resetCreateForm,
    formState: { errors: createErrors },
  } = useForm<PolicyForm>({
    resolver: zodResolver(policySchema),
  });

  const {
    register: editRegister,
    handleSubmit: handleEditSubmit,
    reset: resetEditForm,
    formState: { errors: editErrors },
  } = useForm<Partial<PolicyForm>>({
    resolver: zodResolver(policySchema.partial()),
  });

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
          <Button variant="outline" size="icon" onClick={() => queryClient.invalidateQueries({ queryKey: ['policies'] })}>
            <RefreshCw className="h-4 w-4" />
          </Button>
          {activeTab === 'policies' && (
            <Button onClick={() => setCreateDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" />
              {t('createPolicy')}
            </Button>
          )}
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="policies">{t('tabs.policies')}</TabsTrigger>
          <TabsTrigger value="templates">{t('tabs.templates')}</TabsTrigger>
        </TabsList>

        <TabsContent value="policies">
          <Card>
            <CardHeader>
              <CardTitle>{t('policies.title')}</CardTitle>
              <CardDescription>{t('policies.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {policies?.length === 0 ? (
                <div className="text-center py-12">
                  <ClipboardList className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-medium mb-2">{t('policies.emptyTitle')}</h3>
                  <p className="text-muted-foreground mb-4">{t('policies.emptyDesc')}</p>
                  <Button onClick={() => setCreateDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    {t('createPolicy')}
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('policies.columns.name')}</TableHead>
                      <TableHead>{t('policies.columns.organization')}</TableHead>
                      <TableHead>{t('policies.columns.version')}</TableHead>
                      <TableHead>{t('policies.columns.status')}</TableHead>
                      <TableHead>{t('policies.columns.created')}</TableHead>
                      <TableHead>{t('policies.columns.updated')}</TableHead>
                      <TableHead className="text-right">{t('policies.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {policies?.map((policy) => (
                      <TableRow key={policy.id}>
                        <TableCell className="font-medium">{policy.name}</TableCell>
                        <TableCell>{policy.organization_id}</TableCell>
                        <TableCell>v{policy.version}</TableCell>
                        <TableCell>
                          <Badge variant={policy.enabled ? 'success' : 'secondary'}>
                            {policy.enabled ? t('policies.status.enabled') : t('policies.status.disabled')}
                          </Badge>
                        </TableCell>
                        <TableCell>{new Date(policy.created_at).toLocaleDateString()}</TableCell>
                        <TableCell>{new Date(policy.updated_at).toLocaleDateString()}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => { setSelectedPolicy(policy); setEditDialogOpen(true); }} icon={<Edit className="h-4 w-4" />}>
                                {t('actions.edit')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => { setSelectedPolicy(policy); setEvaluateDialogOpen(true); }} icon={<Play className="h-4 w-4" />}>
                                {t('actions.evaluate')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => {}} icon={<Copy className="h-4 w-4" />}>
                                {t('actions.duplicate')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => {}} icon={<Code className="h-4 w-4" />}>
                                {t('actions.viewJson')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => { if (confirm(t('confirmDelete'))) deletePolicyMutation.mutate(policy.id); }} icon={<Trash2 className="h-4 w-4" />} className="text-destructive">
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

        <TabsContent value="templates">
          <Card>
            <CardHeader>
              <CardTitle>{t('templates.title')}</CardTitle>
              <CardDescription>{t('templates.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {templates?.map((template) => (
                  <Card key={template.id} className="hover:shadow-md transition-shadow">
                    <CardHeader>
                      <CardTitle>{template.name}</CardTitle>
                      <CardDescription>{template.description}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <Badge variant="outline">{template.category}</Badge>
                      <Button variant="outline" className="mt-4 w-full" onClick={() => { setCreateDialogOpen(true); }}>
                        {t('templates.useTemplate')}
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('policies.createTitle')}</DialogTitle>
            <DialogDescription>{t('policies.createDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateSubmit(createPolicyMutation.mutate)} className="space-y-4">
            <Input {...createRegister('name')} label={t('policies.name')} placeholder="My Policy" error={createErrors.name?.message} />
            <Input {...createRegister('description')} label={t('policies.description')} placeholder="Policy description" error={createErrors.description?.message} />
            <Select onValueChange={createRegister('organization_id').onChange} defaultValue={createRegister('organization_id').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('policies.organization')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="org-1">Organization 1</SelectItem>
                <SelectItem value="org-2">Organization 2</SelectItem>
              </SelectContent>
            </Select>
            <div>
              <label className="block text-sm font-medium text-foreground mb-1.5">{t('policies.rules')}</label>
              <textarea
                {...createRegister('rules')}
                className="w-full h-48 font-mono text-sm p-3 rounded-md border border-input bg-background"
                placeholder='{"signals": {"ip": {"weight": 0.6}, "user_agent": {"weight": 0.4}}, "thresholds": {"allow": 0.3, "step_up": 0.7}}'
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateDialogOpen(false)}>{t('common.cancel')}</Button>
              <Button type="submit">{t('common.create')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {selectedPolicy && editDialogOpen && (
        <Dialog open={true} onOpenChange={() => { setEditDialogOpen(false); setSelectedPolicy(null); }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>{t('policies.editTitle')}</DialogTitle>
              <DialogDescription>{t('policies.editDesc')}</DialogDescription>
            </DialogHeader>
            <form onSubmit={handleEditSubmit((data) => updatePolicyMutation.mutate({ id: selectedPolicy.id, data }))} className="space-y-4">
              <Input {...editRegister('name')} label={t('policies.name')} defaultValue={selectedPolicy.name} error={editErrors.name?.message} />
              <Input {...editRegister('description')} label={t('policies.description')} defaultValue={selectedPolicy.description} error={editErrors.description?.message} />
              <div>
                <label className="block text-sm font-medium text-foreground mb-1.5">{t('policies.rules')}</label>
                <textarea
                  {...editRegister('rules')}
                  className="w-full h-48 font-mono text-sm p-3 rounded-md border border-input bg-background"
                  defaultValue={JSON.stringify(selectedPolicy.rules, null, 2)}
                />
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => { setEditDialogOpen(false); setSelectedPolicy(null); }}>{t('common.cancel')}</Button>
                <Button type="submit">{t('common.save')}</Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}

      {selectedPolicy && evaluateDialogOpen && (
        <Dialog open={true} onOpenChange={() => { setEvaluateDialogOpen(false); setSelectedPolicy(null); }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>{t('policies.evaluateTitle')}</DialogTitle>
              <DialogDescription>{t('policies.evaluateDesc')}</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-foreground mb-1.5">{t('policies.context')}</label>
                <textarea
                  id="eval-context"
                  className="w-full h-48 font-mono text-sm p-3 rounded-md border border-input bg-background"
                  placeholder='{"ip": "192.168.1.1", "user_agent": "Mozilla/5.0...", "country": "US"}'
                />
              </div>
              <Button onClick={() => {
                const context = JSON.parse((document.getElementById('eval-context') as HTMLTextAreaElement).value);
                evaluatePolicyMutation.mutate({ policy_id: selectedPolicy.id, context });
              }} className="w-full">
                {t('policies.evaluate')}
              </Button>
              {evaluationResult && (
                <div className="p-4 rounded-lg bg-muted">
                  <pre className="text-sm font-mono max-h-60 overflow-auto">{JSON.stringify(evaluationResult, null, 2)}</pre>
                </div>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => { setEvaluateDialogOpen(false); setSelectedPolicy(null); }}>{t('common.close')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}