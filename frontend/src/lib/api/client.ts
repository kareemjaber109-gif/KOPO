import { z } from 'zod'
import {
  DetectionResponse, DetectionResponseSchema,
  BatchDetectResponse, BatchDetectResponseSchema,
  FlowUploadResponse, FlowUploadResponseSchema,
  AlertListResponse, AlertListResponseSchema,
  AlertResponse,
  IncidentResponse,
  IncidentListResponse, IncidentListResponseSchema,
  IncidentDetailResponse, IncidentDetailResponseSchema,
  NoteResponse, NoteResponseSchema,
  StatsResponse, StatsResponseSchema,
  TimelineResponse, TimelineResponseSchema,
  HealthResponse, HealthResponseSchema,
  AgentApproval, AgentApprovalSchema,
  DriftCluster, DriftClusterSchema,
  AuthUser, AuthUserSchema,
  AuthResponse, AuthResponseSchema,
} from './types'

const BASE = import.meta.env.VITE_API_BASE_URL || '/api'


function readToken(): string | null {
  try { return localStorage.getItem('kopo_auth_token') } catch { return null }
}

function httpError(status: number, message: string) {
  const err = new Error(message) as Error & { status?: number }
  err.status = status
  return err
}

/** Let the app show one banner when the API is unreachable or failing, and hide it when it recovers. */
function signalApi(ok: boolean, message = '') {
  try { window.dispatchEvent(new CustomEvent(ok ? 'kopo:api-ok' : 'kopo:api-error', { detail: { message, base: BASE } })) } catch { /* non-browser */ }
}

/** Tell the app the session is no longer valid (expired / revoked token). */
function signalUnauthorized(token: string | null = readToken()) {
  if (!token) return  // nobody is signed in: nothing to end
  try { window.dispatchEvent(new CustomEvent('kopo:unauthorized', { detail: { token } })) } catch { /* non-browser */ }
}

class RealAdapter {
  private async request(path: string, options: RequestInit = {}) {
    const headers: Record<string, string> = options.body instanceof FormData
      ? {}
      : { 'Content-Type': 'application/json' }
    const token = readToken()
    if (token) headers.Authorization = `Bearer ${token}`
    let res: Response
    try {
      res = await fetch(`${BASE}${path}`, {
        ...options,
        headers: { ...headers, ...(options.headers as Record<string, string> | undefined) },
      })
    } catch {
      const msg = `Can't reach the KOPO API at ${BASE}. Check that the backend is running.`
      signalApi(false, msg)
      throw new Error(msg)
    }
    const unreachableMsg = `Can't reach the KOPO API at ${BASE}. Check that the backend is running.`
    if (res.status >= 500) {
      // A proxy or gateway answering for a stopped backend sends no JSON "detail".
      let detail: string | null = null
      try { detail = (await res.clone().json())?.detail ?? null } catch { /* not JSON */ }
      const down = res.status >= 502 || detail === null
      const msg = down ? unreachableMsg : `The KOPO API returned an error (HTTP ${res.status}): ${detail}`
      signalApi(false, msg)
      const err = new Error(msg) as Error & { status?: number }
      err.status = res.status
      throw err
    }
    signalApi(true)
    if (res.status === 401 && token && !path.startsWith('/auth/')) signalUnauthorized(token)
    if (!res.ok) {
      let msg = `HTTP ${res.status}: ${res.statusText}`
      try {
        const err = await res.json()
        if (err?.detail) {
          msg = Array.isArray(err.detail)
            ? err.detail.map((d: any) => d?.msg || JSON.stringify(d)).join('; ')
            : String(err.detail)
        }
      } catch {
        // ignore parse failure
      }
      const httpErr = new Error(msg) as Error & { status?: number }
      httpErr.status = res.status
      throw httpErr
    }
    return res.json()
  }

  async health(): Promise<HealthResponse> {
    return HealthResponseSchema.parse(await this.request('/health'))
  }

  async stats(): Promise<StatsResponse> {
    return StatsResponseSchema.parse(await this.request('/stats'))
  }

  async statsTimeline(hours = 24, bucket = '1h'): Promise<TimelineResponse> {
    const qs = new URLSearchParams({ hours: String(hours), bucket }).toString()
    return TimelineResponseSchema.parse(await this.request(`/stats/timeline?${qs}`))
  }

  async alerts(params: Record<string, any> = {}): Promise<AlertListResponse> {
    const clean = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    )
    const qs = new URLSearchParams(clean as Record<string, string>).toString()
    return AlertListResponseSchema.parse(await this.request(`/alerts${qs ? `?${qs}` : ''}`))
  }

  async detect(body: any): Promise<DetectionResponse> {
    return DetectionResponseSchema.parse(
      await this.request('/detect', { method: 'POST', body: JSON.stringify(body) })
    )
  }

  async detectBatch(flows: any[], aggregateIncidents = false): Promise<BatchDetectResponse> {
    return BatchDetectResponseSchema.parse(
      await this.request('/detect/batch', {
        method: 'POST',
        body: JSON.stringify({ flows, aggregate_incidents: aggregateIncidents }),
      })
    )
  }

  async uploadFlowsFile(file: File, aggregateIncidents = false): Promise<FlowUploadResponse> {
    const formData = new FormData()
    formData.append('file', file)
    formData.append('aggregate_incidents', String(aggregateIncidents))
    return FlowUploadResponseSchema.parse(
      await this.request('/flows/upload', { method: 'POST', body: formData })
    )
  }

  async acknowledge(id: number, analyst?: string): Promise<any> {
    return this.request(`/alerts/${id}/acknowledge`, {
      method: 'PATCH',
      body: JSON.stringify({ analyst: analyst || 'SOC Analyst' }),
    })
  }

  async bulkAcknowledge(ids: number[], analyst?: string): Promise<{ updated_count: number; count: number; alert_ids: number[] }> {
    const json = await this.request('/alerts/bulk-acknowledge', {
      method: 'PATCH',
      body: JSON.stringify({ alert_ids: ids, analyst: analyst || 'SOC Analyst' }),
    })
    return { ...json, count: json.updated_count }
  }

  async getAlertNotes(alertId: number): Promise<NoteResponse[]> {
    const json = await this.request(`/alerts/${alertId}/notes`)
    return z.array(NoteResponseSchema).parse(json)
  }

  async addAlertNote(alertId: number, note: string, author = 'SOC Analyst'): Promise<NoteResponse> {
    return NoteResponseSchema.parse(
      await this.request(`/alerts/${alertId}/notes`, {
        method: 'POST',
        body: JSON.stringify({ note, author }),
      })
    )
  }

  async incidents(params: Record<string, any> = {}): Promise<IncidentListResponse> {
    const clean = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    )
    const qs = new URLSearchParams(clean as Record<string, string>).toString()
    return IncidentListResponseSchema.parse(await this.request(`/incidents${qs ? `?${qs}` : ''}`))
  }

  async incidentDetail(id: number): Promise<IncidentDetailResponse> {
    return IncidentDetailResponseSchema.parse(await this.request(`/incidents/${id}`))
  }

  async aggregateIncidents(windowMinutes = 60, includeAcknowledged = false) {
    return this.request('/incidents/aggregate', {
      method: 'POST',
      body: JSON.stringify({
        window_minutes: windowMinutes,
        include_acknowledged: includeAcknowledged,
      }),
    })
  }

  async updateIncident(id: number, patch: any): Promise<IncidentDetailResponse> {
    return IncidentDetailResponseSchema.parse(
      await this.request(`/incidents/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      })
    )
  }

  async addIncidentNote(id: number, note: string, author = 'SOC Analyst'): Promise<NoteResponse> {
    return NoteResponseSchema.parse(
      await this.request(`/incidents/${id}/notes`, {
        method: 'POST',
        body: JSON.stringify({ note, author }),
      })
    )
  }

  async modelReport(): Promise<any> {
    return this.request('/model-report')
  }

  async getApprovals(): Promise<AgentApproval[]> {
    const json = await this.request('/approvals')
    return z.array(AgentApprovalSchema).parse(json)
  }

  async syncApprovals(): Promise<{ created: number }> {
    return this.request('/approvals/sync', { method: 'POST' })
  }

  async decideApproval(id: string, decision: 'approved' | 'denied', comment: string, analyst: string): Promise<AgentApproval> {
    const json = await this.request(`/approvals/${id}/decide`, {
      method: 'POST',
      body: JSON.stringify({ decision, comment, analyst }),
    })
    return AgentApprovalSchema.parse(json)
  }

  async getDriftClusters(): Promise<DriftCluster[]> {
    const json = await this.request('/drift-clusters')
    return z.array(DriftClusterSchema).parse(json)
  }

  async authRegister(body: {
    name: string
    email: string
    password: string
    confirm_password?: string
    role?: string
    portal?: 'user' | 'admin'
    invite_code?: string
  }): Promise<AuthResponse> {
    const json = await this.request('/auth/register', {
      method: 'POST',
      body: JSON.stringify(body),
    })
    return AuthResponseSchema.parse(json)
  }

  async authLogin(body: { email: string; password: string; portal?: 'user' | 'admin' }): Promise<AuthResponse> {
    const json = await this.request('/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    })
    return AuthResponseSchema.parse(json)
  }

  async authMe(token: string): Promise<AuthUser> {
    const json = await this.request('/auth/me', {
      headers: { Authorization: `Bearer ${token}` },
    })
    return AuthUserSchema.parse(json)
  }
}

const client = new RealAdapter()

/** Every call goes to the KOPO API. There is no demo data: errors reach the UI as they are. */
export const api = {
  health: () => client.health(),
  stats: () => client.stats(),
  statsTimeline: (hours = 24, bucket = '1h') => client.statsTimeline(hours, bucket),
  alerts: (params: Record<string, any> = {}) => client.alerts(params),
  detect: (body: any) => client.detect(body),
  detectBatch: (flows: any[], aggregateIncidents = false) => client.detectBatch(flows, aggregateIncidents),
  uploadFlowsFile: (file: File, aggregateIncidents = false) => client.uploadFlowsFile(file, aggregateIncidents),
  acknowledge: (id: number, analyst?: string) => client.acknowledge(id, analyst),
  bulkAcknowledge: (ids: number[], analyst?: string) => client.bulkAcknowledge(ids, analyst),
  getAlertNotes: (id: number) => client.getAlertNotes(id),
  addAlertNote: (id: number, note: string, author?: string) => client.addAlertNote(id, note, author),
  incidents: (params: Record<string, any> = {}) => client.incidents(params),
  incidentDetail: (id: number) => client.incidentDetail(id),
  aggregateIncidents: (windowMinutes = 60, includeAcknowledged = false) => client.aggregateIncidents(windowMinutes, includeAcknowledged),
  updateIncident: (id: number, patch: any) => client.updateIncident(id, patch),
  addIncidentNote: (id: number, note: string, author?: string) => client.addIncidentNote(id, note, author),
  modelReport: () => client.modelReport(),
  getApprovals: () => client.getApprovals(),
  syncApprovals: () => client.syncApprovals(),
  decideApproval: (id: string, decision: 'approved' | 'denied', comment: string, analyst: string) =>
    client.decideApproval(id, decision, comment, analyst),
  getDriftClusters: () => client.getDriftClusters(),
  authRegister: (body: {
    name: string
    email: string
    password: string
    confirm_password?: string
    portal?: 'user' | 'admin'
    invite_code?: string
  }) => client.authRegister(body),
  authLogin: (body: { email: string; password: string; portal?: 'user' | 'admin' }) => client.authLogin(body),
  authMe: (token: string) => client.authMe(token),
}
