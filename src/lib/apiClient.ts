import type {
  AuditLog,
  BlockedIdRecord,
  BlockedIp,
  DetectionRule,
  IpLocation,
  IpLookupStep,
  LoginEvent,
  MaintenanceReport,
  RuleAutoAction,
  ServerEnvironment,
  ServerNode,
  ThreatAlert,
  ThreatCategory,
  ThreatSeverity,
  ThreatStatus,
} from '../types/security';
import type { LogAnalysisMatch } from './detectionEngine';

const TOKEN_KEY = 'bastion-session-token';

export interface AuthAdmin {
  id: string;
  adminId: string;
  displayName: string;
}

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  admin: AuthAdmin | null;
}

export interface WorkspaceStateResponse {
  servers: ServerNode[];
  threats: ThreatAlert[];
  rules: DetectionRule[];
  blockedIps: BlockedIp[];
  blockedIds: BlockedIdRecord[];
  auditLogs: AuditLog[];
  loginEvents: LoginEvent[];
  ipLocations: Record<string, IpLocation>;
  maintenanceReports: MaintenanceReport[];
  currentIp: string;
}

export function getStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}

async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'include',
  });

  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  return apiRequest<AuthStatusResponse>('/api/auth/status');
}

export async function setupAdminAccount(
  adminId: string,
  password: string,
  displayName: string
): Promise<{ token: string; admin: AuthAdmin }> {
  const res = await apiRequest<{ token: string; admin: AuthAdmin }>('/api/auth/setup', {
    method: 'POST',
    body: JSON.stringify({ adminId, password, displayName }),
  });
  setStoredToken(res.token);
  return res;
}

export async function loginAdmin(
  adminId: string,
  password: string
): Promise<{ token: string; admin: AuthAdmin }> {
  const res = await apiRequest<{ token: string; admin: AuthAdmin }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ adminId, password }),
  });
  setStoredToken(res.token);
  return res;
}

export async function logoutAdmin(): Promise<void> {
  try {
    await apiRequest('/api/auth/logout', { method: 'POST' });
  } finally {
    setStoredToken(null);
  }
}

export async function fetchWorkspaceState(): Promise<WorkspaceStateResponse> {
  return apiRequest<WorkspaceStateResponse>('/api/state');
}

export async function seedSampleFleet(): Promise<void> {
  await apiRequest('/api/seed', { method: 'POST' });
}

export async function apiAddServer(input: {
  hostname: string;
  ipAddress: string;
  region: string;
  environment: ServerEnvironment;
  os: string;
  role: string;
  openPortsCount: number;
}): Promise<void> {
  await apiRequest('/api/servers', { method: 'POST', body: JSON.stringify(input) });
}

export async function apiUpdateServer(
  serverId: string,
  input: {
    hostname: string;
    ipAddress: string;
    region: string;
    environment: ServerEnvironment;
    os: string;
    role: string;
    openPortsCount: number;
  }
): Promise<void> {
  await apiRequest(`/api/servers/${encodeURIComponent(serverId)}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  });
}

export async function apiSetQuarantine(serverId: string, quarantine: boolean): Promise<void> {
  await apiRequest(`/api/servers/${encodeURIComponent(serverId)}/quarantine`, {
    method: 'POST',
    body: JSON.stringify({ quarantine }),
  });
}

export async function apiDeleteServer(serverId: string): Promise<void> {
  await apiRequest(`/api/servers/${encodeURIComponent(serverId)}`, { method: 'DELETE' });
}

export async function apiRunScan(
  serverId?: string
): Promise<{ scannedHosts: number; threatsCreated: number; ipsBlocked: number }> {
  return apiRequest('/api/scan', {
    method: 'POST',
    body: JSON.stringify(serverId ? { serverId } : {}),
  });
}

export async function apiIngestMatches(
  serverId: string,
  matches: LogAnalysisMatch[]
): Promise<{ threatsCreated: number; ipsBlocked: number }> {
  return apiRequest('/api/threats/ingest', {
    method: 'POST',
    body: JSON.stringify({ serverId, matches }),
  });
}

export async function apiUpdateThreatStatus(
  threatId: string,
  status: ThreatStatus
): Promise<void> {
  await apiRequest(`/api/threats/${encodeURIComponent(threatId)}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export async function apiBlockIpFromThreat(threatId: string): Promise<void> {
  await apiRequest(`/api/threats/${encodeURIComponent(threatId)}/block-ip`, {
    method: 'POST',
  });
}

export async function apiQuarantineFromThreat(threatId: string): Promise<void> {
  await apiRequest(`/api/threats/${encodeURIComponent(threatId)}/quarantine`, {
    method: 'POST',
  });
}

export async function apiSaveRule(
  input: {
    name: string;
    description: string;
    category: ThreatCategory;
    severity: ThreatSeverity;
    pattern: string;
    threshold: number;
    windowSeconds: number;
    autoAction: RuleAutoAction;
    mitreId: string;
    enabled: boolean;
  },
  existingId?: string
): Promise<void> {
  if (existingId) {
    await apiRequest(`/api/rules/${encodeURIComponent(existingId)}`, {
      method: 'PATCH',
      body: JSON.stringify(input),
    });
  } else {
    await apiRequest('/api/rules', { method: 'POST', body: JSON.stringify(input) });
  }
}

export async function apiToggleRule(ruleId: string, enabled: boolean): Promise<void> {
  await apiRequest(`/api/rules/${encodeURIComponent(ruleId)}`, {
    method: 'PATCH',
    body: JSON.stringify({ enabled }),
  });
}

export async function apiDeleteRule(ruleId: string): Promise<void> {
  await apiRequest(`/api/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
}

export async function apiAddFirewallBlock(input: {
  ipAddress: string;
  reason: string;
  serverHostname: string;
}): Promise<void> {
  await apiRequest('/api/firewall', { method: 'POST', body: JSON.stringify(input) });
}

export async function apiReleaseFirewallIp(blockId: string): Promise<void> {
  await apiRequest(`/api/firewall/${encodeURIComponent(blockId)}/release`, { method: 'POST' });
}

export async function apiLocateIp(
  ip: string,
  forceRefresh = false
): Promise<{ location: IpLocation; steps: IpLookupStep[] }> {
  const refreshParam = forceRefresh ? '&refresh=1' : '';
  return apiRequest<{ location: IpLocation; steps: IpLookupStep[] }>(
    `/api/ip/locate?ip=${encodeURIComponent(ip)}${refreshParam}`
  );
}

export async function apiCreateBlockedId(input: {
  targetType: 'login_id' | 'ip';
  targetValue: string;
  reason: string;
  serverHostname: string;
}): Promise<BlockedIdRecord> {
  return apiRequest<BlockedIdRecord>('/api/blocked-ids', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export async function apiReleaseBlockedId(id: string): Promise<BlockedIdRecord> {
  return apiRequest<BlockedIdRecord>(`/api/blocked-ids/${encodeURIComponent(id)}/release`, {
    method: 'POST',
  });
}

export async function apiRunAiMaintenance(focus?: string): Promise<MaintenanceReport> {
  return apiRequest<MaintenanceReport>('/api/ai/maintenance', {
    method: 'POST',
    body: JSON.stringify(focus ? { focus } : {}),
  });
}

export async function apiCompleteMaintenanceTask(
  reportId: string,
  taskId: string
): Promise<MaintenanceReport> {
  return apiRequest<MaintenanceReport>(
    `/api/ai/maintenance/${encodeURIComponent(reportId)}/tasks/${encodeURIComponent(taskId)}/complete`,
    { method: 'POST' }
  );
}

export async function apiChatWithAiAgent(
  message: string,
  history: Array<{ role: 'user' | 'assistant'; text: string }>
): Promise<{ reply: string }> {
  return apiRequest<{ reply: string }>('/api/ai/chat', {
    method: 'POST',
    body: JSON.stringify({ message, history }),
  });
}
