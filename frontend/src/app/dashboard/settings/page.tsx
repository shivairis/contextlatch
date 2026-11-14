'use client';

import * as React from 'react';
import { useSession } from 'next-auth/react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { User, Shield, Bell, Globe, Key, Moon, Sun, Monitor, Smartphone, Tablet, Laptop, Save, Loader2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';
import { useAppStore } from '@/lib/store';
import { toast } from 'react-hot-toast';

const profileSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  email: z.string().email('Invalid email'),
});

const passwordSchema = z.object({
  currentPassword: z.string().min(1, 'Current password is required'),
  newPassword: z.string().min(8, 'Password must be at least 8 characters'),
  confirmPassword: z.string(),
}).refine((data) => data.newPassword === data.confirmPassword, {
  message: 'Passwords do not match',
  path: ['confirmPassword'],
});

const totpSchema = z.object({
  totpCode: z.string().length(6, 'TOTP must be 6 digits'),
});

type ProfileForm = z.infer<typeof profileSchema>;
type PasswordForm = z.infer<typeof passwordSchema>;
type TotpForm = z.infer<typeof totpSchema>;

export default function SettingsPage() {
  const { data: session } = useSession();
  const { t } = useTranslation('settings');
  const { ui, setTheme, setLanguage } = useAppStore();
  const user = session?.user;

  const {
    register: profileRegister,
    handleSubmit: handleProfileSubmit,
    formState: { errors: profileErrors, isSubmitting: profileSubmitting },
  } = useForm<ProfileForm>({
    resolver: zodResolver(profileSchema),
    defaultValues: { name: user?.name || '', email: user?.email || '' },
  });

  const {
    register: passwordRegister,
    handleSubmit: handlePasswordSubmit,
    formState: { errors: passwordErrors, isSubmitting: passwordSubmitting },
  } = useForm<PasswordForm>({
    resolver: zodResolver(passwordSchema),
  });

  const {
    register: totpRegister,
    handleSubmit: handleTotpSubmit,
    formState: { errors: totpErrors, isSubmitting: totpSubmitting },
  } = useForm<TotpForm>({
    resolver: zodResolver(totpSchema),
  });

  const handleProfileUpdate = async (data: ProfileForm) => {
    try {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      toast.success(t('profileUpdated'));
    } catch {
      toast.error(t('error'));
    }
  };

  const handlePasswordChange = async (data: PasswordForm) => {
    try {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      toast.success(t('passwordChanged'));
    } catch {
      toast.error(t('error'));
    }
  };

  const handleTotpEnable = async (data: TotpForm) => {
    try {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      toast.success(t('totpEnabled'));
    } catch {
      toast.error(t('error'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">{t('title')}</h1>
        <p className="text-muted-foreground">{t('subtitle')}</p>
      </div>

      <Tabs defaultValue="profile" className="w-full">
        <TabsList>
          <TabsTrigger value="profile">{t('tabs.profile')}</TabsTrigger>
          <TabsTrigger value="security">{t('tabs.security')}</TabsTrigger>
          <TabsTrigger value="preferences">{t('tabs.preferences')}</TabsTrigger>
          <TabsTrigger value="notifications">{t('tabs.notifications')}</TabsTrigger>
        </TabsList>

        <TabsContent value="profile">
          <Card>
            <CardHeader>
              <CardTitle>{t('profile.title')}</CardTitle>
              <CardDescription>{t('profile.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleProfileSubmit(handleProfileUpdate)} className="space-y-6">
                <div className="flex items-center gap-6">
                  <div className="relative h-20 w-20 rounded-full bg-muted">
                    {user?.image ? (
                      <img src={user.image} alt={user.name || ''} className="h-20 w-20 rounded-full object-cover" />
                    ) : (
                      <div className="flex h-full w-full items-center justify-center">
                        <User className="h-10 w-10 text-muted-foreground" />
                      </div>
                    )}
                    <Button variant="outline" size="icon" className="absolute bottom-0 right-0 rounded-full">
                      <Camera className="h-4 w-4" />
                    </Button>
                  </div>
                  <div>
                    <h3 className="text-lg font-medium">{user?.name || 'User'}</h3>
                    <p className="text-muted-foreground">{user?.email}</p>
                    <p className="text-sm text-muted-foreground">{user?.role} • {user?.organization_id}</p>
                  </div>
                </div>
                <Separator />
                <div className="grid gap-4 md:grid-cols-2">
                  <Input {...profileRegister('name')} label={t('profile.name')} error={profileErrors.name?.message} disabled={profileSubmitting} />
                  <Input {...profileRegister('email')} label={t('profile.email')} type="email" error={profileErrors.email?.message} disabled={profileSubmitting} />
                </div>
                <div className="flex justify-end">
                  <Button type="submit" loading={profileSubmitting}>
                    <Save className="h-4 w-4 mr-2" />
                    {t('common.save')}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="security">
          <Card>
            <CardHeader>
              <CardTitle>{t('security.passwordTitle')}</CardTitle>
              <CardDescription>{t('security.passwordDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handlePasswordSubmit(handlePasswordChange)} className="space-y-4">
                <Input {...passwordRegister('currentPassword')} label={t('security.currentPassword')} type="password" error={passwordErrors.currentPassword?.message} disabled={passwordSubmitting} />
                <Input {...passwordRegister('newPassword')} label={t('security.newPassword')} type="password" error={passwordErrors.newPassword?.message} disabled={passwordSubmitting} />
                <Input {...passwordRegister('confirmPassword')} label={t('security.confirmPassword')} type="password" error={passwordErrors.confirmPassword?.message} disabled={passwordSubmitting} />
                <Button type="submit" loading={passwordSubmitting}>{t('security.changePassword')}</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="mt-6">
            <CardHeader>
              <CardTitle>{t('security.totpTitle')}</CardTitle>
              <CardDescription>{t('security.totpDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <div>
                  <h4 className="font-medium">{t('security.totpStatus')}</h4>
                  <p className="text-sm text-muted-foreground">{user?.totp_enabled ? t('security.totpEnabled') : t('security.totpDisabled')}</p>
                </div>
                {user?.totp_enabled ? (
                  <Button variant="outline">{t('security.disableTotp')}</Button>
                ) : (
                  <Button onClick={() => {}}>{t('security.enableTotp')}</Button>
                )}
              </div>
              <Separator className="my-4" />
              <form onSubmit={handleTotpSubmit(handleTotpEnable)} className="space-y-4">
                <div className="text-center">
                  <div className="inline-block p-4 bg-muted rounded-lg font-mono text-2xl tracking-widest mb-4">
                    JBSW Y3DP EQYS Y3DP
                  </div>
                  <p className="text-sm text-muted-foreground mb-4">{t('security.totpSecret')}</p>
                  <Input {...totpRegister('totpCode')} label={t('security.totpCode')} placeholder="123456" error={totpErrors.totpCode?.message} maxLength={6} inputMode="numeric" disabled={totpSubmitting} className="max-w-xs mx-auto" />
                  <Button type="submit" loading={totpSubmitting} className="w-full max-w-xs mx-auto">{t('security.verifyEnable')}</Button>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card className="mt-6">
            <CardHeader>
              <CardTitle>{t('security.webauthnTitle')}</CardTitle>
              <CardDescription>{t('security.webauthnDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <div>
                  <h4 className="font-medium">{t('security.webauthnStatus')}</h4>
                  <p className="text-sm text-muted-foreground">{user?.webauthn_enabled ? t('security.webauthnEnabled') : t('security.webauthnDisabled')}</p>
                </div>
                <Button onClick={() => {}}>{user?.webauthn_enabled ? t('security.manageKeys') : t('security.addKey')}</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="preferences">
          <Card>
            <CardHeader>
              <CardTitle>{t('preferences.themeTitle')}</CardTitle>
              <CardDescription>{t('preferences.themeDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 md:grid-cols-3">
                {['light', 'dark', 'system'].map((theme) => (
                  <Button
                    key={theme}
                    variant={ui.theme === theme ? 'default' : 'outline'}
                    className="h-24 flex-flex-col gap-2"
                    onClick={() => setTheme(theme as 'light' | 'dark' | 'system')}
                  >
                    {theme === 'light' && <Sun className="h-8 w-8" />}
                    {theme === 'dark' && <Moon className="h-8 w-8" />}
                    {theme === 'system' && <Monitor className="h-8 w-8" />}
                    <span className="capitalize">{theme}</span>
                  </Button>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="mt-6">
            <CardHeader>
              <CardTitle>{t('preferences.languageTitle')}</CardTitle>
              <CardDescription>{t('preferences.languageDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <Select onValueChange={setLanguage} defaultValue={ui.language}>
                <SelectTrigger>
                  <SelectValue placeholder={t('preferences.selectLanguage')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="en">English</SelectItem>
                  <SelectItem value="es">Español</SelectItem>
                  <SelectItem value="fr">Français</SelectItem>
                  <SelectItem value="de">Deutsch</SelectItem>
                  <SelectItem value="ja">日本語</SelectItem>
                  <SelectItem value="zh">中文</SelectItem>
                  <SelectItem value="pt">Português</SelectItem>
                  <SelectItem value="ar">العربية</SelectItem>
                </SelectContent>
              </Select>
            </CardContent>
          </Card>

          <Card className="mt-6">
            <CardHeader>
              <CardTitle>{t('preferences.sessionTitle')}</CardTitle>
              <CardDescription>{t('preferences.sessionDescription')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h4 className="font-medium">{t('preferences.autoRefresh')}</h4>
                    <p className="text-sm text-muted-foreground">{t('preferences.autoRefreshDesc')}</p>
                  </div>
                  <Switch defaultChecked />
                </div>
                <div className="flex items-center justify-between">
                  <div>
                    <h4 className="font-medium">{t('preferences.compactMode')}</h4>
                    <p className="text-sm text-muted-foreground">{t('preferences.compactModeDesc')}</p>
                  </div>
                  <Switch defaultChecked={false} />
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="notifications">
          <Card>
            <CardHeader>
              <CardTitle>{t('notifications.title')}</CardTitle>
              <CardDescription>{t('notifications.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {[
                  { id: 'security-alerts', title: t('notifications.securityAlerts'), desc: t('notifications.securityAlertsDesc') },
                  { id: 'compliance-reports', title: t('notifications.complianceReports'), desc: t('notifications.complianceReportsDesc') },
                  { id: 'threat-intel', title: t('notifications.threatIntel'), desc: t('notifications.threatIntelDesc') },
                  { id: 'session-events', title: t('notifications.sessionEvents'), desc: t('notifications.sessionEventsDesc') },
                  { id: 'weekly-summary', title: t('notifications.weeklySummary'), desc: t('notifications.weeklySummaryDesc') },
                ].map((item) => (
                  <div key={item.id} className="flex items-center justify-between p-4 rounded-lg bg-muted/50">
                    <div>
                      <h4 className="font-medium">{item.title}</h4>
                      <p className="text-sm text-muted-foreground">{item.desc}</p>
                    </div>
                    <Switch defaultChecked />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}