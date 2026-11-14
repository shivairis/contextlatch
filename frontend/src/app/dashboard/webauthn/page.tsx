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
import { Shield, Key, Plus, Trash2, Eye, CheckCircle, Loader2, Fingerprint, Smartphone, Laptop, Tablet } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';
import { startRegistration, startAuthentication } from '@simplewebauthn/browser';

interface WebAuthnCredential {
  id: string;
  credential_id: string;
  name: string;
  type: 'platform' | 'cross-platform';
  aaguid: string;
  created_at: string;
  last_used: string;
  user_id: string;
  organization_id: string;
}

const registerSchema = z.object({
  username: z.string().min(1, 'Username is required'),
  displayName: z.string().min(1, 'Display name is required'),
});

type RegisterForm = z.infer<typeof registerSchema>;

export default function WebAuthnPage() {
  const { t } = useTranslation('webauthn');
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<'credentials' | 'register' | 'authenticate'>('credentials');
  const [registerDialogOpen, setRegisterDialogOpen] = React.useState(false);
  const [authDialogOpen, setAuthDialogOpen] = React.useState(false);
  const [registering, setRegistering] = React.useState(false);
  const [authenticating, setAuthenticating] = React.useState(false);

  const {
    register: registerForm,
    handleSubmit: handleRegisterSubmit,
    reset: resetRegisterForm,
    formState: { errors: registerErrors },
  } = useForm<RegisterForm>({
    resolver: zodResolver(registerSchema),
  });

  const { data: credentials, isLoading } = useQuery({
    queryKey: ['webauthn', 'credentials'],
    queryFn: () => api.get<WebAuthnCredential[]>('/api/v1/webauthn/credentials'),
  });

  const registerMutation = useMutation({
    mutationFn: async (data: RegisterForm) => {
      setRegistering(true);
      try {
        const options = await api.post('/api/v1/webauthn/register/start', data);
        const credential = await startRegistration(options);
        return api.post('/api/v1/webauthn/register/finish', { credential, username: data.username });
      } finally {
        setRegistering(false);
      }
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['webauthn', 'credentials'] });
      setRegisterDialogOpen(false);
      resetRegisterForm();
    },
  });

  const authMutation = useMutation({
    mutationFn: async () => {
      setAuthenticating(true);
      try {
        const options = await api.post('/api/v1/webauthn/authenticate/start', { username: 'current-user' });
        const credential = await startAuthentication(options);
        return api.post('/api/v1/webauthn/authenticate/finish', { credential, username: 'current-user' });
      } finally {
        setAuthenticating(false);
      }
    },
    onSuccess: () => {
      setAuthDialogOpen(false);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/webauthn/credentials/${id}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webauthn', 'credentials'] }),
  });

  const handleDelete = (id: string) => {
    if (confirm(t('confirmDelete'))) {
      deleteMutation.mutate(id);
    }
  };

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'platform':
        return <Laptop className="h-4 w-4" />;
      case 'cross-platform':
        return <Key className="h-4 w-4" />;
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
        <Button onClick={() => setRegisterDialogOpen(true)}>
          <Plus className="h-4 w-4 mr-2" />
          {t('addCredential')}
        </Button>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList>
          <TabsTrigger value="credentials">{t('tabs.credentials')}</TabsTrigger>
          <TabsTrigger value="register">{t('tabs.register')}</TabsTrigger>
          <TabsTrigger value="authenticate">{t('tabs.authenticate')}</TabsTrigger>
        </TabsList>

        <TabsContent value="credentials">
          <Card>
            <CardHeader>
              <CardTitle>{t('credentials.title')}</CardTitle>
              <CardDescription>{t('credentials.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {credentials?.length === 0 ? (
                <div className="text-center py-12">
                  <Shield className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-medium mb-2">{t('credentials.emptyTitle')}</h3>
                  <p className="text-muted-foreground mb-4">{t('credentials.emptyDesc')}</p>
                  <Button onClick={() => setRegisterDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    {t('addCredential')}
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('credentials.columns.name')}</TableHead>
                      <TableHead>{t('credentials.columns.type')}</TableHead>
                      <TableHead>{t('credentials.columns.aaguid')}</TableHead>
                      <TableHead>{t('credentials.columns.created')}</TableHead>
                      <TableHead>{t('credentials.columns.lastUsed')}</TableHead>
                      <TableHead>{t('credentials.columns.user')}</TableHead>
                      <TableHead className="text-right">{t('credentials.columns.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {credentials?.map((cred) => (
                      <TableRow key={cred.id}>
                        <TableCell className="font-medium">{cred.name}</TableCell>
                        <TableCell>
                          <Badge variant="outline" className="gap-1">
                            {getDeviceIcon(cred.type)}
                            {cred.type === 'platform' ? t('credentials.types.platform') : t('credentials.types.crossPlatform')}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <code className="text-xs">{cred.aaguid.slice(0, 8)}...</code>
                        </TableCell>
                        <TableCell>{new Date(cred.created_at).toLocaleDateString()}</TableCell>
                        <TableCell>{cred.last_used ? new Date(cred.last_used).toLocaleDateString() : t('common.never')}</TableCell>
                        <TableCell>{cred.user_id}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon">
                                <Eye className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem icon={<Trash2 className="h-4 w-4" />} className="text-destructive" onClick={() => handleDelete(cred.id)}>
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

        <TabsContent value="register">
          <Card>
            <CardHeader>
              <CardTitle>{t('register.title')}</CardTitle>
              <CardDescription>{t('register.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleRegisterSubmit(registerMutation.mutate)} className="space-y-4">
                <Input
                  {...registerForm('username')}
                  label={t('register.username')}
                  placeholder="john.doe"
                  error={registerErrors.username?.message}
                  disabled={registering}
                />
                <Input
                  {...registerForm('displayName')}
                  label={t('register.displayName')}
                  placeholder="John Doe"
                  error={registerErrors.displayName?.message}
                  disabled={registering}
                />
                <Button type="submit" className="w-full" loading={registering}>
                  {registering ? t('register.registering') : t('register.register')}
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="authenticate">
          <Card>
            <CardHeader>
              <CardTitle>{t('authenticate.title')}</CardTitle>
              <CardDescription>{t('authenticate.description')}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col items-center justify-center py-12">
              <Fingerprint className="h-16 w-16 text-muted-foreground mb-4" />
              <h3 className="text-lg font-medium mb-2">{t('authenticate.ready')}</h3>
              <p className="text-muted-foreground text-center mb-6">{t('authenticate.readyDesc')}</p>
              <Button onClick={() => authMutation.mutate()} loading={authenticating} size="lg">
                {authenticating ? t('authenticate.authenticating') : t('authenticate.authenticate')}
              </Button>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={registerDialogOpen} onOpenChange={setRegisterDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('register.title')}</DialogTitle>
            <DialogDescription>{t('register.description')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleRegisterSubmit(registerMutation.mutate)} className="space-y-4">
            <Input
              {...registerForm('username')}
              label={t('register.username')}
              placeholder="john.doe"
              error={registerErrors.username?.message}
              disabled={registering}
            />
            <Input
              {...registerForm('displayName')}
              label={t('register.displayName')}
              placeholder="John Doe"
              error={registerErrors.displayName?.message}
              disabled={registering}
            />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setRegisterDialogOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" loading={registering}>
                {registering ? t('register.registering') : t('register.register')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}