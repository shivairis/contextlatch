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
import { Building2, Plus, Users, Key, Trash2, Edit, Eye, Mail, Shield, Globe, Settings, RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';

interface Organization {
  id: string;
  name: string;
  slug: string;
  region: string;
  data_residency?: string;
  created_at: string;
  member_count: number;
  session_count: number;
}

interface Member {
  id: string;
  user_id: string;
  email: string;
  name: string;
  role: string;
  joined_at: string;
}

interface ApiKey {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  created_at: string;
  expires_at?: string;
  last_used?: string;
}

const orgSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  slug: z.string().min(1, 'Slug is required').regex(/^[a-z0-9-]+$/, 'Slug must be lowercase alphanumeric with hyphens'),
  region: z.string().min(1, 'Region is required'),
  data_residency: z.string().optional(),
});

const memberSchema = z.object({
  email: z.string().email('Invalid email'),
  role: z.string().min(1, 'Role is required'),
});

const apiKeySchema = z.object({
  name: z.string().min(1, 'Name is required'),
  scopes: z.array(z.string()).min(1, 'At least one scope required'),
  expires_at: z.string().optional(),
});

type OrgForm = z.infer<typeof orgSchema>;
type MemberForm = z.infer<typeof memberSchema>;
type ApiKeyForm = z.infer<typeof apiKeySchema>;

export default function OrganizationsPage() {
  const { t } = useTranslation('organizations');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'list' | 'members' | 'api-keys'>('list');
  const [selectedOrg, setSelectedOrg] = React.useState<Organization | null>(null);
  const [createDialogOpen, setCreateDialogOpen] = React.useState(false);
  const [memberDialogOpen, setMemberDialogOpen] = React.useState(false);
  const [apiKeyDialogOpen, setApiKeyDialogOpen] = React.useState(false);
  const [creating, setCreating] = React.useState(false);

  const { data: organizations, isLoading } = useQuery({
    queryKey: ['organizations'],
    queryFn: () => api.get<Organization[]>('/api/v1/organizations'),
  });

  const { data: members } = useQuery({
    queryKey: ['organizations', selectedOrg?.id, 'members'],
    queryFn: () => api.get<Member[]>(`/api/v1/organizations/${selectedOrg?.id}/members`),
    enabled: !!selectedOrg,
  });

  const { data: apiKeys } = useQuery({
    queryKey: ['organizations', selectedOrg?.id, 'api-keys'],
    queryFn: () => api.get<ApiKey[]>(`/api/v1/organizations/${selectedOrg?.id}/api-keys`),
    enabled: !!selectedOrg,
  });

  const createOrgMutation = useMutation({
    mutationFn: (data: OrgForm) => api.post('/api/v1/organizations', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['organizations'] });
      setCreateDialogOpen(false);
    },
  });

  const inviteMemberMutation = useMutation({
    mutationFn: (data: MemberForm) => api.post(`/api/v1/organizations/${selectedOrg?.id}/members`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['organizations', selectedOrg?.id, 'members'] });
      setMemberDialogOpen(false);
    },
  });

  const createApiKeyMutation = useMutation({
    mutationFn: (data: ApiKeyForm) => api.post(`/api/v1/organizations/${selectedOrg?.id}/api-keys`, data),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['organizations', selectedOrg?.id, 'api-keys'] });
      setApiKeyDialogOpen(false);
      alert(`API Key created: ${data.key}. Save it now - it won't be shown again.`);
    },
  });

  const deleteOrgMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/organizations/${id}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['organizations'] }),
  });

  const revokeApiKeyMutation = useMutation({
    mutationFn: (keyId: string) => api.delete(`/api/v1/organizations/${selectedOrg?.id}/api-keys/${keyId}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['organizations', selectedOrg?.id, 'api-keys'] }),
  });

  const {
    register: orgRegister,
    handleSubmit: handleOrgSubmit,
    reset: resetOrgForm,
    formState: { errors: orgErrors },
  } = useForm<OrgForm>({
    resolver: zodResolver(orgSchema),
  });

  const {
    register: memberRegister,
    handleSubmit: handleMemberSubmit,
    reset: resetMemberForm,
    formState: { errors: memberErrors },
  } = useForm<MemberForm>({
    resolver: zodResolver(memberSchema),
  });

  const {
    register: apiKeyRegister,
    handleSubmit: handleApiKeySubmit,
    reset: resetApiKeyForm,
    formState: { errors: apiKeyErrors },
  } = useForm<ApiKeyForm>({
    resolver: zodResolver(apiKeySchema),
  });

  const regions = [
    { value: 'us-east-1', label: 'US East (N. Virginia)' },
    { value: 'us-west-2', label: 'US West (Oregon)' },
    { value: 'eu-west-1', label: 'EU West (Ireland)' },
    { value: 'eu-central-1', label: 'EU Central (Frankfurt)' },
    { value: 'ap-southeast-1', label: 'Asia Pacific (Singapore)' },
    { value: 'ap-northeast-1', label: 'Asia Pacific (Tokyo)' },
  ];

  const roles = [
    { value: 'owner', label: 'Owner' },
    { value: 'admin', label: 'Admin' },
    { value: 'analyst', label: 'Analyst' },
    { value: 'viewer', label: 'Viewer' },
  ];

  const scopes = [
    { value: 'sessions:read', label: 'Read Sessions' },
    { value: 'sessions:write', label: 'Write Sessions' },
    { value: 'analytics:read', label: 'Read Analytics' },
    { value: 'webauthn:read', label: 'Read WebAuthn' },
    { value: 'webauthn:write', label: 'Write WebAuthn' },
    { value: 'compliance:read', label: 'Read Compliance' },
    { value: 'compliance:write', label: 'Write Compliance' },
    { value: 'threat-intel:read', label: 'Read Threat Intel' },
    { value: 'threat-intel:write', label: 'Write Threat Intel' },
    { value: 'devices:read', label: 'Read Devices' },
    { value: 'devices:write', label: 'Write Devices' },
    { value: 'policies:read', label: 'Read Policies' },
    { value: 'policies:write', label: 'Write Policies' },
    { value: 'audit:read', label: 'Read Audit Logs' },
    { value: 'organizations:read', label: 'Read Organizations' },
    { value: 'organizations:write', label: 'Write Organizations' },
  ];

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
        <Button onClick={() => setCreateDialogOpen(true)}>
          <Plus className="h-4 w-4 mr-2" />
          {t('addOrganization')}
        </Button>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="list">{t('tabs.organizations')}</TabsTrigger>
          {selectedOrg && (
            <>
              <TabsTrigger value="members">{t('tabs.members')}</TabsTrigger>
              <TabsTrigger value="api-keys">{t('tabs.apiKeys')}</TabsTrigger>
            </>
          )}
        </TabsList>

        <TabsContent value="list">
          <Card>
            <CardHeader>
              <CardTitle>{t('organizations.title')}</CardTitle>
              <CardDescription>{t('organizations.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {organizations?.length === 0 ? (
                <div className="text-center py-12">
                  <Building2 className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-medium mb-2">{t('organizations.emptyTitle')}</h3>
                  <p className="text-muted-foreground mb-4">{t('organizations.emptyDesc')}</p>
                  <Button onClick={() => setCreateDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    {t('addOrganization')}
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('organizations.columns.name')}</TableHead>
                      <TableHead>{t('organizations.columns.slug')}</TableHead>
                      <TableHead>{t('organizations.columns.region')}</TableHead>
                      <TableHead>{t('organizations.columns.dataResidency')}</TableHead>
                      <TableHead>{t('organizations.columns.members')}</TableHead>
                      <TableHead>{t('organizations.columns.sessions')}</TableHead>
                      <TableHead>{t('organizations.columns.created')}</TableHead>
                      <TableHead className="text-right">{t('organizations.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {organizations?.map((org) => (
                      <TableRow key={org.id}>
                        <TableCell className="font-medium">{org.name}</TableCell>
                        <TableCell><code>{org.slug}</code></TableCell>
                        <TableCell>
                          <Badge variant="outline">{org.region}</Badge>
                        </TableCell>
                        <TableCell>{org.data_residency || t('common.none')}</TableCell>
                        <TableCell>{org.member_count}</TableCell>
                        <TableCell>{org.session_count}</TableCell>
                        <TableCell>{new Date(org.created_at).toLocaleDateString()}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => setSelectedOrg(org)} icon={<Eye className="h-4 w-4" />}>
                                {t('actions.view')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => { setSelectedOrg(org); setActiveTab('members'); }} icon={<Users className="h-4 w-4" />}>
                                {t('actions.manageMembers')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => { setSelectedOrg(org); setActiveTab('api-keys'); }} icon={<Key className="h-4 w-4" />}>
                                {t('actions.manageApiKeys')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => { if (confirm(t('confirmDeleteOrg'))) deleteOrgMutation.mutate(org.id); }} icon={<Trash2 className="h-4 w-4" />} className="text-destructive">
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

        {selectedOrg && (
          <TabsContent value="members">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between">
                <div>
                  <CardTitle>{t('members.title')}</CardTitle>
                  <CardDescription>{t('members.description')}</CardDescription>
                </div>
                <Button onClick={() => setMemberDialogOpen(true)}>
                  <Plus className="h-4 w-4 mr-2" />
                  {t('inviteMember')}
                </Button>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('members.columns.name')}</TableHead>
                      <TableHead>{t('members.columns.email')}</TableHead>
                      <TableHead>{t('members.columns.role')}</TableHead>
                      <TableHead>{t('members.columns.joined')}</TableHead>
                      <TableHead className="text-right">{t('members.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {members?.map((member) => (
                      <TableRow key={member.id}>
                        <TableCell className="font-medium">{member.name}</TableCell>
                        <TableCell>{member.email}</TableCell>
                        <TableCell>
                          <Badge variant="outline">{member.role}</Badge>
                        </TableCell>
                        <TableCell>{new Date(member.joined_at).toLocaleDateString()}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem icon={<Edit className="h-4 w-4" />}>
                                {t('actions.changeRole')}
                              </DropdownMenuItem>
                              <DropdownMenuItem icon={<Trash2 className="h-4 w-4" />} className="text-destructive">
                                {t('actions.remove')}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>
        )}

        {selectedOrg && (
          <TabsContent value="api-keys">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between">
                <div>
                  <CardTitle>{t('apiKeys.title')}</CardTitle>
                  <CardDescription>{t('apiKeys.description')}</CardDescription>
                </div>
                <Button onClick={() => setApiKeyDialogOpen(true)}>
                  <Plus className="h-4 w-4 mr-2" />
                  {t('createApiKey')}
                </Button>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('apiKeys.columns.name')}</TableHead>
                      <TableHead>{t('apiKeys.columns.prefix')}</TableHead>
                      <TableHead>{t('apiKeys.columns.scopes')}</TableHead>
                      <TableHead>{t('apiKeys.columns.created')}</TableHead>
                      <TableHead>{t('apiKeys.columns.expires')}</TableHead>
                      <TableHead>{t('apiKeys.columns.lastUsed')}</TableHead>
                      <TableHead className="text-right">{t('apiKeys.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {apiKeys?.map((key) => (
                      <TableRow key={key.id}>
                        <TableCell className="font-medium">{key.name}</TableCell>
                        <TableCell><code>{key.key_prefix}••••</code></TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {key.scopes.map((scope) => (
                              <Badge key={scope} variant="outline" className="text-xs">{scope}</Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>{new Date(key.created_at).toLocaleDateString()}</TableCell>
                        <TableCell>{key.expires_at ? new Date(key.expires_at).toLocaleDateString() : t('common.never')}</TableCell>
                        <TableCell>{key.last_used ? new Date(key.last_used).toLocaleDateString() : t('common.never')}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Settings className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem
                                onClick={() => { if (confirm(t('confirmRevokeKey'))) revokeApiKeyMutation.mutate(key.id); }}
                                icon={<Trash2 className="h-4 w-4" />}
                                className="text-destructive"
                              >
                                {t('actions.revoke')}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>
        )}

      </Tabs>

      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('organizations.createTitle')}</DialogTitle>
            <DialogDescription>{t('organizations.createDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleOrgSubmit(createOrgMutation.mutate)} className="space-y-4">
            <Input {...orgRegister('name')} label={t('organizations.name')} placeholder="My Organization" error={orgErrors.name?.message} disabled={creating} />
            <Input {...orgRegister('slug')} label={t('organizations.slug')} placeholder="my-org" error={orgErrors.slug?.message} disabled={creating} />
            <Select onValueChange={orgRegister('region').onChange} defaultValue={orgRegister('region').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('organizations.region')} />
              </SelectTrigger>
              <SelectContent>
                {regions.map((r) => (
                  <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input {...orgRegister('data_residency')} label={t('organizations.dataResidency')} placeholder="US, EU" error={orgErrors.data_residency?.message} disabled={creating} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateDialogOpen(false)}>{t('common.cancel')}</Button>
              <Button type="submit" loading={creating}>{creating ? t('common.creating') : t('common.create')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={memberDialogOpen} onOpenChange={setMemberDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('members.inviteTitle')}</DialogTitle>
            <DialogDescription>{t('members.inviteDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleMemberSubmit(inviteMemberMutation.mutate)} className="space-y-4">
            <Input {...memberRegister('email')} label={t('members.email')} placeholder="user@example.com" error={memberErrors.email?.message} />
            <Select onValueChange={memberRegister('role').onChange} defaultValue={memberRegister('role').value}>
              <SelectTrigger>
                <SelectValue placeholder={t('members.role')} />
              </SelectTrigger>
              <SelectContent>
                {roles.map((r) => (
                  <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setMemberDialogOpen(false)}>{t('common.cancel')}</Button>
              <Button type="submit">{t('common.invite')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={apiKeyDialogOpen} onOpenChange={setApiKeyDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('apiKeys.createTitle')}</DialogTitle>
            <DialogDescription>{t('apiKeys.createDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleApiKeySubmit(createApiKeyMutation.mutate)} className="space-y-4">
            <Input {...apiKeyRegister('name')} label={t('apiKeys.name')} placeholder="Production API Key" error={apiKeyErrors.name?.message} />
            <div>
              <label className="block text-sm font-medium text-foreground mb-1.5">{t('apiKeys.scopes')}</label>
              <div className="flex flex-wrap gap-2">
                {scopes.map((scope) => (
                  <label key={scope.value} className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      {...apiKeyRegister('scopes')}
                      value={scope.value}
                      className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                    />
                    <span className="text-sm">{scope.label}</span>
                  </label>
                ))}
              </div>
            </div>
            <Input {...apiKeyRegister('expires_at')} label={t('apiKeys.expiresAt')} type="datetime-local" error={apiKeyErrors.expires_at?.message} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setApiKeyDialogOpen(false)}>{t('common.cancel')}</Button>
              <Button type="submit">{t('common.create')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}