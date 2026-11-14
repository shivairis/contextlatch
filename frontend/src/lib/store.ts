import { create } from 'zustand';
import { persist, devtools } from 'zustand/middleware';

interface User {
  id: string;
  email: string;
  name: string;
  role: string;
  organization_id: string;
  avatar_url?: string;
  webauthn_enabled: boolean;
  totp_enabled: boolean;
}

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

interface Session {
  id: string;
  user_id: string;
  organization_id: string;
  ip_address: string;
  user_agent: string;
  country?: string;
  city?: string;
  device_fingerprint?: string;
  risk_score: number;
  decision: 'ALLOW' | 'STEP_UP' | 'RESTRICT' | 'REVOKE';
  status: 'active' | 'revoked' | 'expired' | 'step_up_required';
  created_at: string;
  last_activity: string;
  expires_at: string;
}

interface AnalyticsOverview {
  total_sessions: number;
  active_sessions: number;
  step_up_sessions: number;
  revoked_sessions: number;
  avg_risk_score: number;
  total_users: number;
  total_organizations: number;
  threat_intel_hits: number;
}

interface RiskDistribution {
  low: number;
  medium: number;
  high: number;
}

interface DecisionTrend {
  timestamp: string;
  ALLOW: number;
  STEP_UP: number;
  RESTRICT: number;
  REVOKE: number;
}

interface TopRisk {
  user_id: string;
  user_email: string;
  risk_score: number;
  session_count: number;
  last_decision: string;
}

interface GeoDistribution {
  country: string;
  country_code: string;
  session_count: number;
  risk_avg: number;
  threat_hits: number;
}

interface DeviceDistribution {
  device_type: string;
  os: string;
  browser: string;
  count: number;
  risk_avg: number;
}

interface ThreatIntelStats {
  total_feeds: number;
  active_feeds: number;
  total_indicators: number;
  matches_last_24h: number;
  matches_last_7d: number;
  top_threat_types: Array<{ type: string; count: number }>;
  top_source_countries: Array<{ country: string; count: number }>;
}

interface DeviceFingerprintStats {
  total_devices: number;
  trusted_devices: number;
  revoked_devices: number;
  unique_fingerprints: number;
  avg_sessions_per_device: number;
  top_device_types: Array<{ type: string; count: number }>;
  top_os: Array<{ os: string; count: number }>;
  top_browsers: Array<{ browser: string; count: number }>;
}

interface AppState {
  user: User | null;
  organization: Organization | null;
  organizations: Organization[];
  sessions: Session[];
  analytics: {
    overview: AnalyticsOverview | null;
    riskDistribution: RiskDistribution | null;
    decisionTrends: DecisionTrend[];
    topRisks: TopRisk[];
    geoDistribution: GeoDistribution[];
    deviceDistribution: DeviceDistribution[];
    threatIntelStats: ThreatIntelStats | null;
    deviceFingerprintStats: DeviceFingerprintStats | null;
  };
  ui: {
    sidebarOpen: boolean;
    theme: 'light' | 'dark' | 'system';
    language: string;
    notifications: Array<{ id: string; type: 'success' | 'error' | 'warning' | 'info'; message: string }>;
  };
  setUser: (user: User | null) => void;
  setOrganization: (org: Organization | null) => void;
  setOrganizations: (orgs: Organization[]) => void;
  setSessions: (sessions: Session[]) => void;
  addSession: (session: Session) => void;
  updateSession: (id: string, updates: Partial<Session>) => void;
  removeSession: (id: string) => void;
  setAnalyticsOverview: (data: AnalyticsOverview) => void;
  setRiskDistribution: (data: RiskDistribution) => void;
  setDecisionTrends: (data: DecisionTrend[]) => void;
  setTopRisks: (data: TopRisk[]) => void;
  setGeoDistribution: (data: GeoDistribution[]) => void;
  setDeviceDistribution: (data: DeviceDistribution[]) => void;
  setThreatIntelStats: (data: ThreatIntelStats) => void;
  setDeviceFingerprintStats: (data: DeviceFingerprintStats) => void;
  toggleSidebar: () => void;
  setTheme: (theme: 'light' | 'dark' | 'system') => void;
  setLanguage: (lang: string) => void;
  addNotification: (notification: { type: 'success' | 'error' | 'warning' | 'info'; message: string }) => void;
  removeNotification: (id: string) => void;
  clearAll: () => void;
}

export const useAppStore = create<AppState>()(
  devtools(
    persist(
      (set) => ({
        user: null,
        organization: null,
        organizations: [],
        sessions: [],
        analytics: {
          overview: null,
          riskDistribution: null,
          decisionTrends: [],
          topRisks: [],
          geoDistribution: [],
          deviceDistribution: [],
          threatIntelStats: null,
          deviceFingerprintStats: null,
        },
        ui: {
          sidebarOpen: true,
          theme: 'system',
          language: 'en',
          notifications: [],
        },
        setUser: (user) => set({ user }),
        setOrganization: (organization) => set({ organization }),
        setOrganizations: (organizations) => set({ organizations }),
        setSessions: (sessions) => set({ sessions }),
        addSession: (session) => set((state) => ({ sessions: [session, ...state.sessions] })),
        updateSession: (id, updates) =>
          set((state) => ({
            sessions: state.sessions.map((s) => (s.id === id ? { ...s, ...updates } : s)),
          })),
        removeSession: (id) =>
          set((state) => ({ sessions: state.sessions.filter((s) => s.id !== id) })),
        setAnalyticsOverview: (overview) =>
          set((state) => ({ analytics: { ...state.analytics, overview } })),
        setRiskDistribution: (riskDistribution) =>
          set((state) => ({ analytics: { ...state.analytics, riskDistribution } })),
        setDecisionTrends: (decisionTrends) =>
          set((state) => ({ analytics: { ...state.analytics, decisionTrends } })),
        setTopRisks: (topRisks) => set((state) => ({ analytics: { ...state.analytics, topRisks } })),
        setGeoDistribution: (geoDistribution) =>
          set((state) => ({ analytics: { ...state.analytics, geoDistribution } })),
        setDeviceDistribution: (deviceDistribution) =>
          set((state) => ({ analytics: { ...state.analytics, deviceDistribution } })),
        setThreatIntelStats: (threatIntelStats) =>
          set((state) => ({ analytics: { ...state.analytics, threatIntelStats } })),
        setDeviceFingerprintStats: (deviceFingerprintStats) =>
          set((state) => ({ analytics: { ...state.analytics, deviceFingerprintStats } })),
        toggleSidebar: () => set((state) => ({ ui: { ...state.ui, sidebarOpen: !state.ui.sidebarOpen } })),
        setTheme: (theme) => set((state) => ({ ui: { ...state.ui, theme } })),
        setLanguage: (language) => set((state) => ({ ui: { ...state.ui, language } })),
        addNotification: (notification) =>
          set((state) => ({
            ui: {
              ...state.ui,
              notifications: [
                ...state.ui.notifications,
                { ...notification, id: Math.random().toString(36).slice(2) },
              ],
            },
          })),
        removeNotification: (id) =>
          set((state) => ({
            ui: {
              ...state.ui,
              notifications: state.ui.notifications.filter((n) => n.id !== id),
            },
          })),
        clearAll: () =>
          set({
            user: null,
            organization: null,
            organizations: [],
            sessions: [],
            analytics: {
              overview: null,
              riskDistribution: null,
              decisionTrends: [],
              topRisks: [],
              geoDistribution: [],
              deviceDistribution: [],
              threatIntelStats: null,
              deviceFingerprintStats: null,
            },
            ui: {
              sidebarOpen: true,
              theme: 'system',
              language: 'en',
              notifications: [],
            },
          }),
      }),
      {
        name: 'sessionlock-storage',
        partialize: (state) => ({
          ui: { theme: state.ui.theme, language: state.ui.language },
        }),
      }
    ),
    { name: 'SessionLock Store' }
  )
);