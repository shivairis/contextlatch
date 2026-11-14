# SessionLock Enterprise Frontend

Next.js 14 + React 18 + TypeScript frontend for the SessionLock Enterprise session security platform.

## Features

- **Real-time Dashboard** - Live session monitoring with risk analytics
- **Session Management** - View, filter, and control active sessions
- **WebAuthn/Passkeys** - Register and manage security keys
- **Multi-tenant Organizations** - Organization, member, and API key management
- **Compliance Reporting** - GDPR, SOC2, ISO27001 assessments
- **Threat Intelligence** - Feed management, indicator search, enrichment
- **Device Fingerprinting** - Device trust and revocation
- **Adaptive Policies** - Policy editor with evaluation sandbox
- **Audit Logs** - Comprehensive audit trail with export
- **Internationalization** - 8 languages supported (EN, ES, FR, DE, JA, ZH, PT, AR)
- **Dark/Light Mode** - System-aware theme switching
- **Responsive Design** - Works on desktop, tablet, mobile

## Tech Stack

- **Framework**: Next.js 14 (App Router)
- **Language**: TypeScript 5
- **Styling**: Tailwind CSS + Radix UI primitives
- **State**: Zustand + TanStack Query
- **Forms**: React Hook Form + Zod
- **Charts**: Recharts
- **Auth**: NextAuth.js
- **i18n**: i18next + react-i18next
- **Testing**: Jest + React Testing Library
- **Storybook**: Component documentation

## Getting Started

### Prerequisites

- Node.js 18+
- pnpm (recommended) or npm
- Backend API running on `http://localhost:5000`

### Installation

```bash
cd frontend
pnpm install
cp .env.example .env.local
# Edit .env.local with your configuration
pnpm dev
```

Open http://localhost:3000

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `NEXTAUTH_URL` | Frontend URL | `http://localhost:3000` |
| `NEXTAUTH_SECRET` | NextAuth secret (min 32 chars) | Required |
| `NEXT_PUBLIC_API_URL` | Backend API URL | `http://localhost:5000` |
| `NEXT_PUBLIC_SOCKET_URL` | WebSocket URL | `http://localhost:5000` |

## Project Structure

```
frontend/
├── src/
│   ├── app/                    # Next.js App Router pages
│   │   ├── dashboard/          # Protected dashboard routes
│   │   │   ├── sessions/       # Session management
│   │   │   ├── analytics/      # Analytics & charts
│   │   │   ├── webauthn/       # WebAuthn management
│   │   │   ├── organizations/  # Multi-tenant orgs
│   │   │   ├── compliance/     # Compliance reporting
│   │   │   ├── threat-intel/   # Threat intelligence
│   │   │   ├── devices/        # Device fingerprinting
│   │   │   ├── policies/       # Adaptive policies
│   │   │   ├── audit/          # Audit logs
│   │   │   └── settings/       # User settings
│   │   ├── api/auth/           # NextAuth endpoints
│   │   ├── login/              # Login page
│   │   ├── layout.tsx          # Root layout
│   │   ├── page.tsx            # Redirect to dashboard
│   │   ├── providers.tsx       # Context providers
│   │   └── globals.css         # Global styles
│   ├── components/
│   │   ├── ui/                 # Reusable UI components
│   │   └── layout/             # Layout components
│   ├── lib/
│   │   ├── api.ts              # API client
│   │   ├── store.ts            # Zustand store
│   │   ├── auth.ts             # NextAuth config
│   │   ├── hooks.ts            # Custom hooks
│   │   ├── utils.ts            # Utilities
│   │   └── i18n.ts             # i18n config
│   └── styles/                 # Additional styles
├── public/
│   └── locales/                # Translation files
├── package.json
├── tsconfig.json
├── next.config.js
├── tailwind.config.ts
├── jest.config.ts
└── .eslintrc.json
```

## Available Scripts

```bash
pnpm dev          # Start development server
pnpm build        # Build for production
pnpm start        # Start production server
pnpm lint         # Run ESLint
pnpm type-check   # Run TypeScript check
pnpm test         # Run tests
pnpm test:watch   # Run tests in watch mode
pnpm test:coverage # Run tests with coverage
pnpm storybook    # Start Storybook
```

## Internationalization

Translations are stored in `public/locales/{lang}/{namespace}.json`.

Supported languages:
- English (en)
- Spanish (es)
- French (fr)
- German (de)
- Japanese (ja)
- Chinese (zh)
- Portuguese (pt)
- Arabic (ar)

Add new translations by creating JSON files in the appropriate locale directory.

## Deployment

### Docker

```bash
docker build -t sessionlock-frontend .
docker run -p 3000:3000 sessionlock-frontend
```

### Kubernetes

See `k8s/` directory for deployment manifests.

### Vercel

Connect your repository to Vercel for automatic deployments.

## Backend Integration

The frontend communicates with the SessionLock Enterprise backend API:

- REST API: `NEXT_PUBLIC_API_URL`
- WebSocket: `NEXT_PUBLIC_SOCKET_URL` (for real-time updates)
- Authentication: NextAuth.js with JWT tokens

## Contributing

1. Follow the existing code style
2. Add tests for new features
3. Update translations for new strings
4. Run `pnpm lint` and `pnpm type-check` before committing