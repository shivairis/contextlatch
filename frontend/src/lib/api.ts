import axios, { AxiosInstance, AxiosError, InternalAxiosRequestConfig } from 'axios';
import { getSession, signOut } from 'next-auth/react';

const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:5000';

class ApiClient {
  private client: AxiosInstance;

  constructor() {
    this.client = axios.create({
      baseURL: API_URL,
      timeout: 30000,
      headers: {
        'Content-Type': 'application/json',
      },
    });

    this.client.interceptors.request.use(
      async (config: InternalAxiosRequestConfig) => {
        const session = await getSession();
        if (session?.accessToken) {
          config.headers.Authorization = `Bearer ${session.accessToken}`;
        }
        return config;
      },
      (error) => Promise.reject(error)
    );

    this.client.interceptors.response.use(
      (response) => response,
      async (error: AxiosError) => {
        if (error.response?.status === 401) {
          await signOut({ callbackUrl: '/login' });
        }
        return Promise.reject(error);
      }
    );
  }

  async get<T>(url: string, params?: Record<string, unknown>) {
    const response = await this.client.get<T>(url, { params });
    return response.data;
  }

  async post<T>(url: string, data?: unknown) {
    const response = await this.client.post<T>(url, data);
    return response.data;
  }

  async put<T>(url: string, data?: unknown) {
    const response = await this.client.put<T>(url, data);
    return response.data;
  }

  async patch<T>(url: string, data?: unknown) {
    const response = await this.client.patch<T>(url, data);
    return response.data;
  }

  async delete<T>(url: string) {
    const response = await this.client.delete<T>(url);
    return response.data;
  }
}

export const api = new ApiClient();

export const sessionApi = {
  getSessions: (params?: { organization_id?: string; status?: string; limit?: number; offset?: number }) =>
    api.get('/api/v1/sessions', params),
  getSession: (id: string) => api.get(`/api/v1/sessions/${id}`),
  revokeSession: (id: string) => api.post(`/api/v1/sessions/${id}/revoke`),
  stepUpSession: (id: string) => api.post(`/api/v1/sessions/${id}/step-up`),
  getSessionEvents: (id: string, params?: { limit?: number; offset?: number }) =>
    api.get(`/api/v1/sessions/${id}/events`, params),
};

export const analyticsApi = {
  getOverview: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/analytics/overview', params),
  getRiskDistribution: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/analytics/risk-distribution', params),
  getDecisionTrends: (params?: { organization_id?: string; time_range?: string; granularity?: string }) =>
    api.get('/api/v1/analytics/decision-trends', params),
  getTopRisks: (params?: { organization_id?: string; time_range?: string; limit?: number }) =>
    api.get('/api/v1/analytics/top-risks', params),
  getGeoDistribution: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/analytics/geo-distribution', params),
  getDeviceDistribution: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/analytics/device-distribution', params),
  getThreatIntelStats: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/analytics/threat-intel', params),
  exportReport: (params: { format: 'csv' | 'pdf' | 'xlsx'; organization_id?: string; time_range?: string }) =>
    api.post('/api/v1/analytics/export', params),
};

export const webauthnApi = {
  getCredentials: (params?: { organization_id?: string }) =>
    api.get('/api/v1/webauthn/credentials', params),
  startRegistration: (data: { username: string; displayName: string }) =>
    api.post('/api/v1/webauthn/register/start', data),
  finishRegistration: (data: { credential: unknown; username: string }) =>
    api.post('/api/v1/webauthn/register/finish', data),
  startAuthentication: (data: { username: string }) =>
    api.post('/api/v1/webauthn/authenticate/start', data),
  finishAuthentication: (data: { credential: unknown; username: string }) =>
    api.post('/api/v1/webauthn/authenticate/finish', data),
  deleteCredential: (id: string) => api.delete(`/api/v1/webauthn/credentials/${id}`),
  getRegistrationOptions: () => api.get('/api/v1/webauthn/register/options'),
  getAuthenticationOptions: () => api.get('/api/v1/webauthn/authenticate/options'),
};

export const organizationApi = {
  getOrganizations: () => api.get('/api/v1/organizations'),
  getOrganization: (id: string) => api.get(`/api/v1/organizations/${id}`),
  createOrganization: (data: { name: string; slug: string; region: string; data_residency?: string }) =>
    api.post('/api/v1/organizations', data),
  updateOrganization: (id: string, data: Partial<{ name: string; region: string; data_residency: string }>) =>
    api.patch(`/api/v1/organizations/${id}`, data),
  deleteOrganization: (id: string) => api.delete(`/api/v1/organizations/${id}`),
  getMembers: (id: string) => api.get(`/api/v1/organizations/${id}/members`),
  inviteMember: (id: string, data: { email: string; role: string }) =>
    api.post(`/api/v1/organizations/${id}/members`, data),
  updateMemberRole: (orgId: string, userId: string, role: string) =>
    api.patch(`/api/v1/organizations/${orgId}/members/${userId}`, { role }),
  removeMember: (orgId: string, userId: string) =>
    api.delete(`/api/v1/organizations/${orgId}/members/${userId}`),
  getApiKeys: (id: string) => api.get(`/api/v1/organizations/${id}/api-keys`),
  createApiKey: (id: string, data: { name: string; scopes: string[]; expires_at?: string }) =>
    api.post(`/api/v1/organizations/${id}/api-keys`, data),
  revokeApiKey: (orgId: string, keyId: string) =>
    api.delete(`/api/v1/organizations/${orgId}/api-keys/${keyId}`),
};

export const complianceApi = {
  getFrameworks: () => api.get('/api/v1/compliance/frameworks'),
  getAssessments: (params?: { organization_id?: string; framework?: string }) =>
    api.get('/api/v1/compliance/assessments', params),
  getAssessment: (id: string) => api.get(`/api/v1/compliance/assessments/${id}`),
  runAssessment: (data: { organization_id: string; framework: string }) =>
    api.post('/api/v1/compliance/assessments', data),
  getEvidence: (assessmentId: string) => api.get(`/api/v1/compliance/assessments/${assessmentId}/evidence`),
  uploadEvidence: (assessmentId: string, data: FormData) =>
    api.post(`/api/v1/compliance/assessments/${assessmentId}/evidence`, data, {
      headers: { 'Content-Type': 'multipart/form-data' },
    }),
  generateReport: (assessmentId: string, format: 'pdf' | 'html' | 'xlsx') =>
    api.post(`/api/v1/compliance/assessments/${assessmentId}/report`, { format }),
  getControls: (framework: string) => api.get(`/api/v1/compliance/frameworks/${framework}/controls`),
  getControl: (framework: string, controlId: string) => api.get(`/api/v1/compliance/frameworks/${framework}/controls/${controlId}`),
};

export const threatIntelApi = {
  getFeeds: () => api.get('/api/v1/threat-intel/feeds'),
  getFeed: (id: string) => api.get(`/api/v1/threat-intel/feeds/${id}`),
  createFeed: (data: { name: string; url: string; type: string; api_key?: string }) =>
    api.post('/api/v1/threat-intel/feeds', data),
  updateFeed: (id: string, data: Partial<{ name: string; url: string; type: string; api_key: string; enabled: boolean }>) =>
    api.patch(`/api/v1/threat-intel/feeds/${id}`, data),
  deleteFeed: (id: string) => api.delete(`/api/v1/threat-intel/feeds/${id}`),
  getIndicators: (params?: { feed_id?: string; type?: string; severity?: string; limit?: number }) =>
    api.get('/api/v1/threat-intel/indicators', params),
  getIndicator: (id: string) => api.get(`/api/v1/threat-intel/indicators/${id}`),
  enrichIp: (ip: string) => api.get(`/api/v1/threat-intel/enrich/ip/${ip}`),
  enrichDomain: (domain: string) => api.get(`/api/v1/threat-intel/enrich/domain/${domain}`),
  enrichHash: (hash: string) => api.get(`/api/v1/threat-intel/enrich/hash/${hash}`),
  getStats: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/threat-intel/stats', params),
};

export const deviceFingerprintApi = {
  getDevices: (params?: { organization_id?: string; user_id?: string; status?: string }) =>
    api.get('/api/v1/devices', params),
  getDevice: (id: string) => api.get(`/api/v1/devices/${id}`),
  trustDevice: (id: string) => api.post(`/api/v1/devices/${id}/trust`),
  revokeDevice: (id: string) => api.post(`/api/v1/devices/${id}/revoke`),
  getDeviceSessions: (id: string) => api.get(`/api/v1/devices/${id}/sessions`),
  getFingerprintStats: (params?: { organization_id?: string; time_range?: string }) =>
    api.get('/api/v1/devices/stats', params),
};

export const policyApi = {
  getPolicies: (params?: { organization_id?: string }) => api.get('/api/v1/policies', params),
  getPolicy: (id: string) => api.get(`/api/v1/policies/${id}`),
  createPolicy: (data: unknown) => api.post('/api/v1/policies', data),
  updatePolicy: (id: string, data: unknown) => api.patch(`/api/v1/policies/${id}`, data),
  deletePolicy: (id: string) => api.delete(`/api/v1/policies/${id}`),
  getPolicyTemplates: () => api.get('/api/v1/policies/templates'),
  evaluatePolicy: (data: { policy_id: string; context: unknown }) =>
    api.post('/api/v1/policies/evaluate', data),
};

export const auditApi = {
  getLogs: (params?: { organization_id?: string; user_id?: string; action?: string; start_date?: string; end_date?: string; limit?: number; offset?: number }) =>
    api.get('/api/v1/audit', params),
  getLog: (id: string) => api.get(`/api/v1/audit/${id}`),
  exportLogs: (params: { format: 'csv' | 'pdf' | 'xlsx'; organization_id?: string; start_date?: string; end_date?: string }) =>
    api.post('/api/v1/audit/export', params),
};