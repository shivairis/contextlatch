'use client';

import * as React from 'react';
import { signIn } from 'next-auth/react';
import { useSearchParams, useRouter } from 'next/navigation';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Card, CardHeader, CardTitle, CardDescription, CardContent, CardFooter } from '@/components/ui/card';
import { Shield, Mail, Lock, AlertCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { cn } from '@/lib/utils';

const loginSchema = z.object({
  email: z.string().email({ message: 'Invalid email address' }),
  password: z.string().min(8, { message: 'Password must be at least 8 characters' }),
  totp: z.string().length(6, { message: 'TOTP must be 6 digits' }).optional(),
  remember: z.boolean().default(false),
});

type LoginForm = z.infer<typeof loginSchema>;

export default function LoginPage() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const { t } = useTranslation('common');
  const callbackUrl = searchParams.get('callbackUrl') || '/dashboard';
  const error = searchParams.get('error');
  const [totpRequired, setTotpRequired] = React.useState(false);
  const [isLoading, setIsLoading] = React.useState(false);

  const {
    register,
    handleSubmit,
    watch,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
    defaultValues: { remember: false },
  });

  const password = watch('password');

  const onSubmit = async (data: LoginForm) => {
    setIsLoading(true);
    try {
      const result = await signIn('credentials', {
        email: data.email,
        password: data.password,
        totp: data.totp,
        remember: data.remember,
        redirect: false,
        callbackUrl,
      });

      if (result?.error) {
        if (result.error.includes('TOTP')) {
          setTotpRequired(true);
          setValue('totp', '');
        }
      } else if (result?.ok) {
        router.push(callbackUrl);
        router.refresh();
      }
    } catch {
      // Error handled by form
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-muted/50 px-4">
      <Card className="w-full max-w-md">
        <CardHeader className="text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-primary/10">
            <Shield className="h-8 w-8 text-primary" />
          </div>
          <CardTitle className="text-2xl">Welcome back</CardTitle>
          <CardDescription>Sign in to your SessionLock account</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            {error && (
              <div className={cn('p-3 text-sm text-destructive bg-destructive/10 rounded-lg flex items-center gap-2', 'animate-in slide-in-from-top-2')}>
                <AlertCircle className="h-4 w-4 flex-shrink-0" />
                <span>{error === 'CredentialsSignin' ? t('auth.invalidCredentials') : t('auth.error')}</span>
              </div>
            )}

            <Input
              {...register('email')}
              type="email"
              label={t('auth.email')}
              placeholder="admin@sessionlock.io"
              error={errors.email?.message}
              disabled={isSubmitting}
              autoComplete="email"
              icon={<Mail className="h-4 w-4" />}
            />

            <Input
              {...register('password')}
              type="password"
              label={t('auth.password')}
              placeholder="••••••••"
              error={errors.password?.message}
              disabled={isSubmitting}
              autoComplete="current-password"
              icon={<Lock className="h-4 w-4" />}
            />

            {totpRequired && (
              <Input
                {...register('totp')}
                type="text"
                label={t('auth.totp')}
                placeholder="123456"
                error={errors.totp?.message}
                disabled={isSubmitting}
                autoComplete="one-time-code"
                inputMode="numeric"
                maxLength={6}
                icon={<Shield className="h-4 w-4" />}
              />
            )}

            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  {...register('remember')}
                  className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                />
                <span className="text-sm text-muted-foreground">{t('auth.rememberMe')}</span>
              </label>
              <a href="/forgot-password" className="text-sm text-primary hover:underline">
                {t('auth.forgotPassword')}
              </a>
            </div>

            <Button type="submit" className="w-full" size="lg" loading={isLoading || isSubmitting}>
              {t('auth.signIn')}
            </Button>
          </form>
        </CardContent>
        <CardFooter className="flex flex-col space-y-4">
          <p className="text-center text-sm text-muted-foreground">
            {t('auth.noAccount')} <a href="/register" className="text-primary hover:underline font-medium">{t('auth.signUp')}</a>
          </p>
          <div className="text-center text-xs text-muted-foreground">
            {t('auth.demoCredentials')}: admin / admin123
          </div>
        </CardFooter>
      </Card>
    </div>
  );
}