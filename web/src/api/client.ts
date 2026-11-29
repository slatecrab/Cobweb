import axios, { AxiosError } from 'axios'
import { ElMessage } from 'element-plus'
import { L, locale } from '../i18n'

let csrfTokenMem = sessionStorage.getItem('nettrap_csrf') || ''

export function setCSRFToken(token: string) {
  csrfTokenMem = token
  if (token) {
    sessionStorage.setItem('nettrap_csrf', token)
  } else {
    sessionStorage.removeItem('nettrap_csrf')
  }
}

export const http = axios.create({
  baseURL: '/api',
  timeout: 20000,
  withCredentials: true
})

http.interceptors.request.use((config) => {
  config.headers['Accept-Language'] = locale.value
  if (csrfTokenMem && config.method && !['get', 'head', 'options'].includes(config.method.toLowerCase())) {
    config.headers['X-CSRF-Token'] = csrfTokenMem
  }
  return config
})

http.interceptors.response.use(
  (resp) => {
    if (resp.config.responseType === 'blob') {
      return resp
    }
    const payload = resp.data
    if (payload && typeof payload.code === 'number' && payload.code !== 0) {
      return Promise.reject(new Error(payload.message || L('Request failed', '请求失败')))
    }
    return payload?.data !== undefined ? payload.data : payload
  },
  (err: AxiosError<any>) => {
    const status = err.response?.status
    const serverMsg = err.response?.data?.message || err.message || L('Network request error', '网络请求异常')
    if (status === 401 && !window.location.hash.includes('/login') && !window.location.hash.includes('/setup')) {
      setCSRFToken('')
      window.location.hash = '#/login'
    }
    return Promise.reject(new Error(serverMsg))
  }
)

export function notifyError(err: unknown, fallback?: string) {
  const defaultMsg = fallback || L('Operation failed', '操作失败')
  const msg = err instanceof Error ? err.message : defaultMsg
  ElMessage.error(msg)
}

export const api = {
  // Auth
  getSetupStatus: () => http.get<any, { initialized: boolean; system_name: string }>('/auth/setup-status'),
  setupAdmin: (data: { username: string; password: string }) => http.post<any, any>('/auth/setup', data),
  login: (data: { username: string; password: string }) => http.post<any, any>('/auth/login', data),
  logout: () => http.post<any, any>('/auth/logout'),
  me: () => http.get<any, any>('/auth/me'),
  changePassword: (data: { old_password: string; new_password: string }) => http.post<any, any>('/auth/change-password', data),
  listSessions: () => http.get<any, any[]>('/auth/sessions'),
  revokeSession: (id: string) => http.delete<any, any>(`/auth/sessions/${id}`),

  // Probes (50006 Hub & One-Click Deployment Packager)
  listProbes: () => http.get<any, any>('/probes'),
  getProbeDeployOptions: () => http.get<any, any>('/probes/deploy-options'),
  issueProbeToken: (data: { name: string; region: string; os_arch: string }) => http.post<any, any>('/probes/tokens', data),
  revokeProbeToken: (id: number) => http.delete<any, any>(`/probes/tokens/${id}`),
  downloadProbePackage: (data: any) => http.post<any, any>('/probes/package', data, { responseType: 'blob', timeout: 60000 }),
  getProbeDetail: (id: string) => http.get<any, any>(`/probes/${encodeURIComponent(id)}`),
  updateProbe: (id: string, data: { probe_name: string; region: string }) => http.put<any, any>(`/probes/${encodeURIComponent(id)}`, data),
  deleteProbe: (id: string) => http.delete<any, any>(`/probes/${encodeURIComponent(id)}`),

  // Dashboard
  dashboardOverview: (probe_id = '') => http.get<any, any>('/dashboard/overview', { params: { probe_id } }),
  dashboardTrends: (hours = 24, probe_id = '') => http.get<any, any[]>('/dashboard/trends', { params: { hours, probe_id } }),
  dashboardTopIPs: (limit = 10, probe_id = '') => http.get<any, any[]>('/dashboard/top-ips', { params: { limit, probe_id } }),
  dashboardTopPorts: (limit = 10, probe_id = '') => http.get<any, any[]>('/dashboard/top-ports', { params: { limit, probe_id } }),
  dashboardTopServices: (limit = 10, probe_id = '') => http.get<any, any[]>('/dashboard/top-services', { params: { limit, probe_id } }),
  dashboardRiskRanking: (limit = 10, probe_id = '') => http.get<any, any[]>('/dashboard/risk-ranking', { params: { limit, probe_id } }),

  // Events
  listEvents: (params: Record<string, any>) => http.get<any, any>('/events', { params }),
  getEventDetail: (id: string) => http.get<any, any>(`/events/${encodeURIComponent(id)}`),
  aggregateEvents: (params: Record<string, any>) => http.get<any, any>('/events/aggregate', { params }),
  exportEvents: (params: Record<string, any>) => http.get<any, any>('/events/export', { params, responseType: 'blob' }),

  // Alerts
  listAlerts: (params: Record<string, any>) => http.get<any, any>('/alerts', { params }),
  exportAlerts: (params: Record<string, any>) => http.get<any, any>('/alerts/export', { params, responseType: 'blob' }),
  aggregateAlerts: (groupBy: string, probe_id = '') => http.get<any, any[]>('/alerts/aggregate', { params: { group_by: groupBy, probe_id } }),
  getAlertDetail: (id: number) => http.get<any, any>(`/alerts/${id}`),
  updateAlert: (id: number, data: { status: string; notes: string }) => http.patch<any, any>(`/alerts/${id}`, data),
  getAlertEvents: (id: number) => http.get<any, any[]>(`/alerts/${id}/events`),

  // IP Profiles
  listIPProfiles: (params: Record<string, any>) => http.get<any, any>('/ip-profiles', { params }),
  getIPProfile: (ip: string, params?: Record<string, any>) => http.get<any, any>(`/ip-profiles/${encodeURIComponent(ip)}`, { params }),
  getIPEvents: (ip: string, params: Record<string, any>) => http.get<any, any>(`/ip-profiles/${encodeURIComponent(ip)}/events`, { params }),
  getIPTimeline: (ip: string, params?: Record<string, any>) => http.get<any, any[]>(`/ip-profiles/${encodeURIComponent(ip)}/timeline`, { params }),
  getIPRiskHistory: (ip: string) => http.get<any, any[]>(`/ip-profiles/${encodeURIComponent(ip)}/risk-history`),
  getIPScoreDetail: (ip: string) => http.get<any, any>(`/ip-profiles/${encodeURIComponent(ip)}/score-detail`),
  getIPPorts: (ip: string) => http.get<any, any>(`/ip-profiles/${encodeURIComponent(ip)}/ports`),
  getIPServices: (ip: string) => http.get<any, any[]>(`/ip-profiles/${encodeURIComponent(ip)}/services`),
  addIPTag: (ip: string, data: { tag: string; reason: string }) => http.post<any, any>(`/ip-profiles/${encodeURIComponent(ip)}/tags`, data),
  removeIPTag: (ip: string, tag: string) => http.delete<any, any>(`/ip-profiles/${encodeURIComponent(ip)}/tags/${encodeURIComponent(tag)}`),

  // Timeline
  listTimeline: (params: Record<string, any>) => http.get<any, any[]>('/timeline', { params }),
  getTimelineDetail: (id: number) => http.get<any, any>(`/timeline/${id}`),

  // Listeners
  listListeners: (probe_id = '') => http.get<any, any[]>('/listeners', { params: { probe_id } }),
  createListener: (data: any) => http.post<any, any>('/listeners', data),
  updateListener: (id: number, data: any) => http.put<any, any>(`/listeners/${id}`, data),
  deleteListener: (id: number) => http.delete<any, any>(`/listeners/${id}`),
  startListener: (id: number) => http.post<any, any>(`/listeners/${id}/start`),
  stopListener: (id: number) => http.post<any, any>(`/listeners/${id}/stop`),
  restartListener: (id: number) => http.post<any, any>(`/listeners/${id}/restart`),
  getCertInfo: () => http.get<any, any>('/listeners/certs'),
  updateCert: (data: { cert_pem: string; key_pem: string }) => http.post<any, any>('/listeners/certs', data),
  getWebHoneypotPage: (scope = 'global') => http.get<any, any>('/listeners/web-page', { params: { scope } }),
  uploadWebHoneypotFile: (file: File, scope = 'global') => {
    const fd = new FormData()
    fd.append('scope', scope)
    fd.append('file', file)
    return http.post<any, any>('/listeners/web-page', fd)
  },
  saveWebHoneypotHTML: (data: { scope: string; file_name: string; html_content: string }) =>
    http.post<any, any>('/listeners/web-page', data),
  resetWebHoneypotPage: (scope = 'global') => http.delete<any, any>('/listeners/web-page', { params: { scope } }),

  // Rules & Trusted IP Whitelist
  listRules: () => http.get<any, any[]>('/rules'),
  createRule: (data: any) => http.post<any, any>('/rules', data),
  updateRule: (id: number, data: any) => http.put<any, any>(`/rules/${id}`, data),
  deleteRule: (id: number) => http.delete<any, any>(`/rules/${id}`),
  listWhitelist: () => http.get<any, any[]>('/whitelist'),
  createWhitelist: (data: any) => http.post<any, any>('/whitelist', data),
  updateWhitelist: (id: number, data: any) => http.put<any, any>(`/whitelist/${id}`, data),
  deleteWhitelist: (id: number) => http.delete<any, any>(`/whitelist/${id}`),

  // Notifications
  listChannels: () => http.get<any, any[]>('/notifications/channels'),
  createChannel: (data: any) => http.post<any, any>('/notifications/channels', data),
  updateChannel: (id: number, data: any) => http.put<any, any>(`/notifications/channels/${id}`, data),
  deleteChannel: (id: number) => http.delete<any, any>(`/notifications/channels/${id}`),
  testChannel: (channel_id: number) => http.post<any, any>('/notifications/test', { channel_id }),
  listNotifyLogs: (params: Record<string, any>) => http.get<any, any>('/notifications/logs', { params }),
  retryNotifyLog: (id: number) => http.post<any, any>(`/notifications/logs/${id}/retry`),

  // Security Checks
  getSecurityChecks: () => http.get<any, any>('/security/checks'),
  runSecurityChecks: () => http.post<any, any>('/security/checks/run'),
  getSecurityHistory: () => http.get<any, any[]>('/security/checks/history'),

  // System
  getSystemStatus: () => http.get<any, any>('/system/status'),
  getSettings: () => http.get<any, any>('/system/settings'),
  updateSettings: (settings: Record<string, string>) => http.put<any, any>('/system/settings', { settings }),
  toggleWebHTTPS: (enabled: boolean) => http.post<any, any>('/system/https', { enabled }),
  listAuditLogs: (params: Record<string, any>) => http.get<any, any>('/system/audit', { params }),
  createBackup: (name?: string) => http.post<any, any>('/system/backup', { name: name || '' }),
  listBackups: () => http.get<any, any[]>('/system/backups'),
  restoreBackup: (name: string) => http.post<any, any>('/system/restore', { name }),
  runCleanup: (data: { target: string; before_days: number; probe_id?: string }) => http.post<any, any>('/system/cleanup', data),
  listTasks: () => http.get<any, any[]>('/system/tasks')
}
