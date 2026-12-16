import type {
  CaseExportPackage,
  CustodyVerification,
  FleetBlastRadius,
  IpOwnershipProfile,
  ScratchpadResult,
  SocRuleItem,
  WorkbenchPayload,
} from '../types/casebook';

const API = '/api/v1';

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...init?.headers,
    },
    ...init,
  });
  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail) {
        msg = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getWorkbench: () => req<WorkbenchPayload>('/workbench'),
  activateCase: (slug: string) =>
    req<WorkbenchPayload>(`/cases/${encodeURIComponent(slug)}/activate`, {
      method: 'POST',
    }),
  resetCase: (slug: string) =>
    req<WorkbenchPayload>(`/cases/${encodeURIComponent(slug)}/reset`, {
      method: 'POST',
    }),
  pinEvidence: (
    slug: string,
    payload: {
      artifact_type: string;
      label: string;
      content_excerpt: string;
      note?: string;
    },
  ) =>
    req<WorkbenchPayload>(`/cases/${encodeURIComponent(slug)}/pin-evidence`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyCustody: (slug: string) =>
    req<CustodyVerification>(`/cases/${encodeURIComponent(slug)}/verify-custody`),
  containCase: (slug: string, action_type: string, target: string) =>
    req<WorkbenchPayload>(`/cases/${encodeURIComponent(slug)}/contain`, {
      method: 'POST',
      body: JSON.stringify({ action_type, target }),
    }),
  updateDisposition: (
    slug: string,
    payload: {
      status?: string;
      disposition?: string;
      analyst_notes?: string;
    },
  ) =>
    req<WorkbenchPayload>(`/cases/${encodeURIComponent(slug)}/disposition`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createTuningRule: (payload: {
    rule_id: string;
    scope_field: string;
    scope_value: string;
    justification: string;
    expires_in_days: number;
  }) =>
    req<WorkbenchPayload>('/tuning-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteTuningRule: (id: number) =>
    req<WorkbenchPayload>(`/tuning-rules/${id}`, { method: 'DELETE' }),
  ingestCustomCase: (payload: {
    title: string;
    host_name: string;
    affected_user: string;
    raw_eml: string;
    edr_payload?: string;
  }) =>
    req<WorkbenchPayload>('/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getRules: () => req<SocRuleItem[]>('/rules'),
  toggleRule: (ruleId: string, enabled: boolean) =>
    req<{ rule_id: string; enabled: boolean; workbench: WorkbenchPayload }>(
      `/rules/${encodeURIComponent(ruleId)}/toggle`,
      {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      },
    ),
  exportCase: (slug: string) =>
    req<CaseExportPackage>(`/cases/${encodeURIComponent(slug)}/export`),
  lookupIp: (ip: string) =>
    req<IpOwnershipProfile>(`/intel/ip/${encodeURIComponent(ip.trim())}`),
  huntFleet: (indicator: string, activeSlug = '') =>
    req<FleetBlastRadius>(
      `/hunt?indicator=${encodeURIComponent(indicator.trim())}&active_slug=${encodeURIComponent(activeSlug)}`,
    ),
  decodeScratchpad: (raw_text: string) =>
    req<ScratchpadResult>('/scratchpad/decode', {
      method: 'POST',
      body: JSON.stringify({ raw_text }),
    }),
};
