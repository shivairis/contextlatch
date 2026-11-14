import type { Metadata, Viewport } from 'next';
import { Inter } from 'next/font/google';
import { Providers } from './providers';

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-sans',
  display: 'swap',
});

export const metadata: Metadata = {
  title: {
    default: 'SessionLock - Enterprise Session Security Platform',
    template: '%s | SessionLock',
  },
  description: 'Risk-adaptive session context checks with ML-powered anomaly detection, compliance frameworks, and SIEM integrations',
  keywords: ['session security', 'authentication', 'zero trust', 'compliance', 'SIEM', 'WebAuthn', 'threat intelligence'],
  authors: [{ name: 'SessionLock Team' }],
  creator: 'SessionLock',
  publisher: 'SessionLock',
  robots: 'index, follow',
  openGraph: {
    type: 'website',
    locale: 'en_US',
    url: 'https://sessionlock.io',
    siteName: 'SessionLock',
    title: 'SessionLock - Enterprise Session Security Platform',
    description: 'Risk-adaptive session context checks with ML-powered anomaly detection, compliance frameworks, and SIEM integrations',
    images: [
      {
        url: '/og-image.png',
        width: 1200,
        height: 630,
        alt: 'SessionLock Dashboard',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'SessionLock - Enterprise Session Security Platform',
    description: 'Risk-adaptive session context checks with ML-powered anomaly detection, compliance frameworks, and SIEM integrations',
    images: ['/og-image.png'],
  },
  icons: {
    icon: '/favicon.ico',
    shortcut: '/favicon-16x16.png',
    apple: '/apple-touch-icon.png',
  },
  manifest: '/site.webmanifest',
};

export const viewport: Viewport = {
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: 'white' },
    { media: '(prefers-color-scheme: dark)', color: '#0f172a' },
  ],
  width: 'device-width',
  initialScale: 1,
  maximumScale: 5,
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
      </head>
      <body className={`${inter.variable} font-sans antialiased`}>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}