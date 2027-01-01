export type DateValue = string | null;

export type ServerEnvironment = 'production' | 'staging' | 'internal';
export type ServerStatus = 'healthy' | 'warning' | 'critical' | 'quarantined';
export type ThreatSeverity = 'critical' | 'high' | 'medium' | 'low';
export type ThreatCategory =
  | 'brute_force'
  | 'injection'
  | 'port_scan'
  | 'privilege_escalation'
  | 'malware'
  | 'exfiltration'
  | 'anomaly';
export type ThreatStatus = 'open' | 'investigating' | 'mitigated' | 'dismissed';
export type RuleAutoAction = 'alert_only' | 'block_ip' | 'quarantine_host';
export type ThreatAutoActionTaken = 'none' | 'alert_only' | 'ip_blocked' | 'host_quarantined';
export type BlockSource = 'automated' | 'manual';
export type BlockStatus = 'active' | 'released';
export type ActorType = 'operator' | 'automated';

export type NavSection =
  | 'overview'
  | 'servers'
  | 'threats'
  | 'iptracker'
  | 'blockid'
  | 'aiagent'
  | 'rules'
  | 'firewall';

export const VALIDATION = {
  ID_PATTERN: /^[a-zA-Z0-9_-]+$/,
  ID_MAX: 128,
  HOSTNAME_MIN: 2,
  HOSTNAME_MAX: 100,
  IP_MIN: 7,
  IP_MAX: 50,
  REGION_MIN: 2,
  REGION_MAX: 40,
  OS_MIN: 2,
  OS_MAX: 64,
  ROLE_MIN: 2,
  ROLE_MAX: 64,
  TITLE_MIN: 3,
  TITLE_MAX: 120,
  DESC_MIN: 3,
  DESC_MAX: 600,
  RULE_NAME_MIN: 2,
  RULE_NAME_MAX: 100,
  RULE_DESC_MIN: 3,
  RULE_DESC_MAX: 400,
  PATTERN_MIN: 2,
  PATTERN_MAX: 300,
  RAW_LOG_MAX: 1200,
  REASON_MIN: 3,
  REASON_MAX: 240,
  MITRE_MIN: 2,
  MITRE_MAX: 24,
  AUDIT_ACTION_MAX: 80,
  AUDIT_TARGET_MAX: 120,
  AUDIT_DETAILS_MAX: 320,
} as const;

export interface UserWorkspace {
  ownerId: string;
  displayName: string;
  workspaceName: string;
  seeded: boolean;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface ServerNode {
  id: string;
  ownerId: string;
  hostname: string;
  ipAddress: string;
  region: string;
  environment: ServerEnvironment;
  os: string;
  role: string;
  status: ServerStatus;
  cpuUsage: number;
  memoryUsage: number;
  openPortsCount: number;
  activeThreats: number;
  lastScanAt: DateValue;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface ThreatAlert {
  id: string;
  ownerId: string;
  serverId: string;
  serverHostname: string;
  ruleId: string;
  ruleName: string;
  title: string;
  description: string;
  severity: ThreatSeverity;
  category: ThreatCategory;
  sourceIp: string;
  targetPort: number;
  mitreId: string;
  rawLog: string;
  status: ThreatStatus;
  autoActionTaken: ThreatAutoActionTaken;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface DetectionRule {
  id: string;
  ownerId: string;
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
  matchCount: number;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface BlockedIp {
  id: string;
  blockCode?: string;
  ownerId: string;
  ipAddress: string;
  reason: string;
  source: BlockSource;
  threatId: string;
  serverHostname: string;
  status: BlockStatus;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface BlockedIdRecord {
  id: string;
  blockCode: string;
  ownerId: string;
  targetType: 'login_id' | 'ip';
  targetValue: string;
  reason: string;
  serverHostname: string;
  source: BlockSource;
  status: BlockStatus;
  createdAt: DateValue;
  updatedAt: DateValue;
}

export interface AuditLog {
  id: string;
  ownerId: string;
  action: string;
  target: string;
  details: string;
  actorType: ActorType;
  createdAt: DateValue;
}

export interface IpLocation {
  ip: string;
  city: string;
  region: string;
  country: string;
  countryCode: string;
  postal: string;
  latitude: number | null;
  longitude: number | null;
  timezone: string;
  isp: string;
  org: string;
  asn: string;
  isPrivate: boolean;
  isProxy: boolean;
  isHosting: boolean;
  summary: string;
  source: 'geoip' | 'private' | 'unavailable';
  resolvedAt: string;
}

export interface IpLookupStep {
  step: number;
  label: string;
  value: string;
  status: 'ok' | 'warn' | 'blocked';
}

export interface LoginEvent {
  id: string;
  ownerId: string;
  adminLabel: string;
  ipAddress: string;
  device: string;
  stepSummary: string;
  status: 'verified' | 'denied';
  location?: IpLocation | null;
  createdAt: DateValue;
}

export interface MaintenanceFinding {
  severity: ThreatSeverity;
  area: string;
  issue: string;
  recommendation: string;
}

export type MaintenanceActionType =
  | 'run_scan'
  | 'block_ip'
  | 'quarantine_host'
  | 'review_threats'
  | 'review_rules'
  | 'manual';

export interface MaintenanceTask {
  id: string;
  title: string;
  priority: ThreatSeverity;
  actionType: MaintenanceActionType;
  target: string;
  detail: string;
  completed?: boolean;
}

export interface MaintenanceReport {
  id: string;
  healthScore: number;
  summary: string;
  findings: MaintenanceFinding[];
  tasks: MaintenanceTask[];
  createdAt: string;
}

export const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  brute_force: 'Brute Force',
  injection: 'Injection',
  port_scan: 'Port Scan',
  privilege_escalation: 'Privilege Escalation',
  malware: 'Malware',
  exfiltration: 'Exfiltration',
  anomaly: 'Anomaly',
};

export const SEVERITY_LABELS: Record<ThreatSeverity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

export const SERVER_STATUS_LABELS: Record<ServerStatus, string> = {
  healthy: 'Healthy',
  warning: 'Warning',
  critical: 'Critical',
  quarantined: 'Quarantined',
};

export const THREAT_STATUS_LABELS: Record<ThreatStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  mitigated: 'Mitigated',
  dismissed: 'Dismissed',
};

export const AUTO_ACTION_LABELS: Record<RuleAutoAction, string> = {
  alert_only: 'Alert only',
  block_ip: 'Auto-block IP',
  quarantine_host: 'Quarantine host',
};

export function clampString(value: string, maxLen: number): string {
  return value.trim().slice(0, maxLen);
}

export function isValidIpv4OrCidr(input: string): boolean {
  const trimmed = input.trim();
  const ipv4Cidr =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]?\d))?$/;
  const ipv6Loose = /^[0-9a-fA-F:]{3,45}(\/(12[0-8]|1[01]\d|[1-9]?\d))?$/;
  return ipv4Cidr.test(trimmed) || (trimmed.includes(':') && ipv6Loose.test(trimmed));
}

export function toTimestampMs(value: DateValue | undefined): number {
  if (!value) return 0;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? 0 : ms;
}

export function formatRelativeTime(timestamp: DateValue | undefined): string {
  if (!timestamp) return 'Just now';
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return 'Just now';
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 45) return 'Just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 7) return `${diffDay}d ago`;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

export function formatExactTimestamp(timestamp: DateValue | undefined): string {
  if (!timestamp) return 'Pending';
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return 'Pending';
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
