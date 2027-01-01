import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { GoogleGenAI } from '@google/genai';
import express, { type NextFunction, type Request, type Response } from 'express';

type ServerEnvironment = 'production' | 'staging' | 'internal';
type ServerStatus = 'healthy' | 'warning' | 'critical' | 'quarantined';
type ThreatSeverity = 'critical' | 'high' | 'medium' | 'low';
type ThreatCategory =
  | 'brute_force'
  | 'injection'
  | 'port_scan'
  | 'privilege_escalation'
  | 'malware'
  | 'exfiltration'
  | 'anomaly';
type ThreatStatus = 'open' | 'investigating' | 'mitigated' | 'dismissed';
type RuleAutoAction = 'alert_only' | 'block_ip' | 'quarantine_host';
type ThreatAutoActionTaken = 'none' | 'alert_only' | 'ip_blocked' | 'host_quarantined';

interface AdminAccount {
  id: string;
  adminId: string;
  displayName: string;
  passwordSalt: string;
  passwordHash: string;
  createdAt: string;
}

interface SessionRecord {
  tokenHash: string;
  adminUid: string;
  createdAt: string;
  expiresAt: number;
}

interface ServerNode {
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
  lastScanAt: string;
  createdAt: string;
  updatedAt: string;
}

interface ThreatAlert {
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
  createdAt: string;
  updatedAt: string;
}

interface DetectionRule {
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
  createdAt: string;
  updatedAt: string;
}

interface BlockedIp {
  id: string;
  blockCode?: string;
  ownerId: string;
  ipAddress: string;
  reason: string;
  source: 'automated' | 'manual';
  threatId: string;
  serverHostname: string;
  status: 'active' | 'released';
  createdAt: string;
  updatedAt: string;
}

interface BlockedIdRecord {
  id: string;
  blockCode: string;
  ownerId: string;
  targetType: 'login_id' | 'ip';
  targetValue: string;
  reason: string;
  serverHostname: string;
  source: 'manual' | 'automated';
  status: 'active' | 'released';
  createdAt: string;
  updatedAt: string;
}

interface AuditLog {
  id: string;
  ownerId: string;
  action: string;
  target: string;
  details: string;
  actorType: 'operator' | 'automated';
  createdAt: string;
}

interface IpLocation {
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

interface IpLookupStep {
  step: number;
  label: string;
  value: string;
  status: 'ok' | 'warn' | 'blocked';
}

interface LoginEvent {
  id: string;
  ownerId: string;
  adminLabel: string;
  ipAddress: string;
  device: string;
  stepSummary: string;
  status: 'verified' | 'denied';
  location?: IpLocation | null;
  createdAt: string;
}

interface MaintenanceFinding {
  severity: ThreatSeverity;
  area: string;
  issue: string;
  recommendation: string;
}

interface MaintenanceTask {
  id: string;
  title: string;
  priority: ThreatSeverity;
  actionType: 'run_scan' | 'block_ip' | 'quarantine_host' | 'review_threats' | 'review_rules' | 'manual';
  target: string;
  detail: string;
  completed?: boolean;
}

interface MaintenanceReport {
  id: string;
  healthScore: number;
  summary: string;
  findings: MaintenanceFinding[];
  tasks: MaintenanceTask[];
  createdAt: string;
}

interface BastionStore {
  admin: AdminAccount | null;
  seeded: boolean;
  sessions: SessionRecord[];
  servers: ServerNode[];
  threats: ThreatAlert[];
  rules: DetectionRule[];
  blockedIps: BlockedIp[];
  blockedIds: BlockedIdRecord[];
  blockSeq: number;
  auditLogs: AuditLog[];
  loginEvents: LoginEvent[];
  ipGeoCache: Record<string, IpLocation>;
  maintenanceReports: MaintenanceReport[];
}

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'bastion-db.json');
const SESSION_COOKIE = 'bastion_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

const VALID_ENVS: ServerEnvironment[] = ['production', 'staging', 'internal'];
const VALID_CATEGORIES: ThreatCategory[] = [
  'brute_force',
  'injection',
  'port_scan',
  'privilege_escalation',
  'malware',
  'exfiltration',
  'anomaly',
];
const VALID_SEVERITIES: ThreatSeverity[] = ['critical', 'high', 'medium', 'low'];
const VALID_AUTO_ACTIONS: RuleAutoAction[] = ['alert_only', 'block_ip', 'quarantine_host'];
const VALID_THREAT_STATUSES: ThreatStatus[] = ['open', 'investigating', 'mitigated', 'dismissed'];

function createEmptyStore(): BastionStore {
  return {
    admin: null,
    seeded: false,
    sessions: [],
    servers: [],
    threats: [],
    rules: [],
    blockedIps: [],
    blockedIds: [],
    blockSeq: 0,
    auditLogs: [],
    loginEvents: [],
    ipGeoCache: {},
    maintenanceReports: [],
  };
}

function loadStore(): BastionStore {
  try {
    if (!fs.existsSync(DB_PATH)) {
      return createEmptyStore();
    }
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<BastionStore>;
    const now = Date.now();
    const blockedIps = Array.isArray(parsed.blockedIps) ? parsed.blockedIps : [];
    const blockedIds = Array.isArray(parsed.blockedIds) ? parsed.blockedIds : [];
    const inferredSeq = Math.max(
      typeof parsed.blockSeq === 'number' ? parsed.blockSeq : 0,
      blockedIds.length,
      blockedIps.length
    );
    return {
      admin: parsed.admin ?? null,
      seeded: Boolean(parsed.seeded),
      sessions: Array.isArray(parsed.sessions)
        ? parsed.sessions.filter((s) => typeof s.expiresAt === 'number' && s.expiresAt > now)
        : [],
      servers: Array.isArray(parsed.servers) ? parsed.servers : [],
      threats: Array.isArray(parsed.threats) ? parsed.threats : [],
      rules: Array.isArray(parsed.rules) ? parsed.rules : [],
      blockedIps,
      blockedIds,
      blockSeq: inferredSeq,
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
      loginEvents: Array.isArray(parsed.loginEvents) ? parsed.loginEvents : [],
      ipGeoCache:
        parsed.ipGeoCache && typeof parsed.ipGeoCache === 'object' ? parsed.ipGeoCache : {},
      maintenanceReports: Array.isArray(parsed.maintenanceReports)
        ? parsed.maintenanceReports
        : [],
    };
  } catch (err) {
    console.error('Failed to read bastion-db.json, starting fresh:', err);
    return createEmptyStore();
  }
}

let store: BastionStore = loadStore();

function nextBlockCode(): string {
  store.blockSeq = (store.blockSeq || 0) + 1;
  return `BLK-${String(store.blockSeq).padStart(4, '0')}`;
}

function saveStore(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tempPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempPath, DB_PATH);
}

function makeId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
}

function nowIso(): string {
  return new Date().toISOString();
}

function clamp(val: unknown, maxLen: number): string {
  return typeof val === 'string' ? val.trim().slice(0, maxLen) : '';
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function hashPassword(password: string, saltHex: string): string {
  return crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64).toString('hex');
}

function verifyPassword(password: string, saltHex: string, expectedHashHex: string): boolean {
  const actual = Buffer.from(hashPassword(password, saltHex), 'hex');
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function isValidIpOrCidr(input: string): boolean {
  const trimmed = input.trim();
  const ipv4Cidr =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]?\d))?$/;
  const ipv6Loose = /^[0-9a-fA-F:]{3,45}(\/(12[0-8]|1[01]\d|[1-9]?\d))?$/;
  return ipv4Cidr.test(trimmed) || (trimmed.includes(':') && ipv6Loose.test(trimmed));
}

function isValidRegexPattern(pattern: string): boolean {
  if (!pattern || pattern.length < 2 || pattern.length > 300) return false;
  try {
    new RegExp(pattern, 'i');
    return true;
  } catch {
    return false;
  }
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  if (Array.isArray(forwarded) && forwarded[0]) {
    return forwarded[0].split(',')[0].trim().slice(0, 64);
  }
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim().slice(0, 64);
  }
  const addr = req.socket.remoteAddress || 'Unavailable';
  return addr.replace(/^::ffff:/, '').slice(0, 64);
}

const GEO_CACHE_TTL_MS = 1000 * 60 * 60 * 24;

function normalizeIpForLookup(rawIp: string): string {
  const trimmed = rawIp.trim().split('/')[0].replace(/^::ffff:/i, '');
  return net.isIP(trimmed) ? trimmed : '';
}

function classifyNonPublicIp(ip: string): string | null {
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) {
    return 'Loopback (Localhost)';
  }
  if (ip === '0.0.0.0' || ip === '::') {
    return 'Unspecified Local Address';
  }
  if (/^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip)) {
    return 'Private Internal Network (RFC 1918)';
  }
  if (/^169\.254\./.test(ip)) {
    return 'Link-Local Address';
  }
  if (/^192\.0\.2\./.test(ip) || /^198\.51\.100\./.test(ip) || /^203\.0\.113\./.test(ip)) {
    return 'Reserved Documentation Range (RFC 5737)';
  }
  if (/^(fc|fd)/i.test(ip)) {
    return 'Private IPv6 Network (ULA)';
  }
  if (/^fe80:/i.test(ip)) {
    return 'IPv6 Link-Local Address';
  }
  return null;
}

function formatLocationSummary(loc: {
  city?: string;
  region?: string;
  country?: string;
  countryCode?: string;
}): string {
  const parts: string[] = [];
  if (loc.city) parts.push(loc.city);
  else if (loc.region) parts.push(loc.region);
  if (loc.countryCode) parts.push(loc.countryCode);
  else if (loc.country) parts.push(loc.country);
  return parts.length > 0 ? parts.join(', ') : 'Unknown Location';
}

async function resolveIpLocation(rawIp: string, forceRefresh = false): Promise<IpLocation> {
  const ip = normalizeIpForLookup(rawIp);
  const ts = nowIso();

  if (!ip) {
    return {
      ip: rawIp.trim().slice(0, 64) || 'Unavailable',
      city: '',
      region: '',
      country: '',
      countryCode: '',
      postal: '',
      latitude: null,
      longitude: null,
      timezone: '',
      isp: '',
      org: '',
      asn: '',
      isPrivate: true,
      isProxy: false,
      isHosting: false,
      summary: 'Invalid or Unavailable IP',
      source: 'unavailable',
      resolvedAt: ts,
    };
  }

  const nonPublicLabel = classifyNonPublicIp(ip);
  if (nonPublicLabel) {
    const loc: IpLocation = {
      ip,
      city: '',
      region: '',
      country: nonPublicLabel,
      countryCode: '',
      postal: '',
      latitude: null,
      longitude: null,
      timezone: '',
      isp: 'Internal / Non-routable',
      org: '',
      asn: '',
      isPrivate: true,
      isProxy: false,
      isHosting: false,
      summary: nonPublicLabel,
      source: 'private',
      resolvedAt: ts,
    };
    store.ipGeoCache[ip] = loc;
    return loc;
  }

  const cached = store.ipGeoCache[ip];
  if (!forceRefresh && cached) {
    const age = Date.now() - Date.parse(cached.resolvedAt);
    if (!Number.isNaN(age) && age < GEO_CACHE_TTL_MS && cached.source === 'geoip') {
      return cached;
    }
  }

  const encodedIp = encodeURIComponent(ip);

  // Primary HTTPS provider (no API key required)
  try {
    const resp = await fetch(`https://ipwho.is/${encodedIp}`, {
      signal: AbortSignal.timeout(3500),
      headers: { Accept: 'application/json' },
    });
    if (resp.ok) {
      const data = (await resp.json()) as {
        success?: boolean;
        city?: string;
        region?: string;
        country?: string;
        country_code?: string;
        postal?: string;
        latitude?: number;
        longitude?: number;
        timezone?: { id?: string };
        connection?: { asn?: number; org?: string; isp?: string };
        security?: { proxy?: boolean; vpn?: boolean; tor?: boolean; hosting?: boolean };
      };
      if (data.success !== false && (data.country || data.city)) {
        const loc: IpLocation = {
          ip,
          city: clamp(data.city, 80),
          region: clamp(data.region, 80),
          country: clamp(data.country, 80),
          countryCode: clamp(data.country_code, 8).toUpperCase(),
          postal: clamp(data.postal, 24),
          latitude: typeof data.latitude === 'number' ? data.latitude : null,
          longitude: typeof data.longitude === 'number' ? data.longitude : null,
          timezone: clamp(data.timezone?.id, 64),
          isp: clamp(data.connection?.isp, 120),
          org: clamp(data.connection?.org, 120),
          asn: data.connection?.asn ? `AS${data.connection.asn}` : '',
          isPrivate: false,
          isProxy: Boolean(data.security?.proxy || data.security?.vpn || data.security?.tor),
          isHosting: Boolean(data.security?.hosting),
          summary: formatLocationSummary({
            city: data.city,
            region: data.region,
            country: data.country,
            countryCode: data.country_code,
          }),
          source: 'geoip',
          resolvedAt: ts,
        };
        store.ipGeoCache[ip] = loc;
        return loc;
      }
    }
  } catch {
    // Fallback to secondary GeoIP provider
  }

  try {
    const resp = await fetch(
      `http://ip-api.com/json/${encodedIp}?fields=status,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting,query`,
      {
        signal: AbortSignal.timeout(3500),
        headers: { Accept: 'application/json' },
      }
    );
    if (resp.ok) {
      const data = (await resp.json()) as {
        status?: string;
        country?: string;
        countryCode?: string;
        regionName?: string;
        city?: string;
        zip?: string;
        lat?: number;
        lon?: number;
        timezone?: string;
        isp?: string;
        org?: string;
        as?: string;
        proxy?: boolean;
        hosting?: boolean;
      };
      if (data.status === 'success') {
        const loc: IpLocation = {
          ip,
          city: clamp(data.city, 80),
          region: clamp(data.regionName, 80),
          country: clamp(data.country, 80),
          countryCode: clamp(data.countryCode, 8).toUpperCase(),
          postal: clamp(data.zip, 24),
          latitude: typeof data.lat === 'number' ? data.lat : null,
          longitude: typeof data.lon === 'number' ? data.lon : null,
          timezone: clamp(data.timezone, 64),
          isp: clamp(data.isp, 120),
          org: clamp(data.org, 120),
          asn: clamp(data.as, 100),
          isPrivate: false,
          isProxy: Boolean(data.proxy),
          isHosting: Boolean(data.hosting),
          summary: formatLocationSummary({
            city: data.city,
            region: data.regionName,
            country: data.country,
            countryCode: data.countryCode,
          }),
          source: 'geoip',
          resolvedAt: ts,
        };
        store.ipGeoCache[ip] = loc;
        return loc;
      }
    }
  } catch {
    // Return unavailable record below
  }

  return {
    ip,
    city: '',
    region: '',
    country: '',
    countryCode: '',
    postal: '',
    latitude: null,
    longitude: null,
    timezone: '',
    isp: '',
    org: '',
    asn: '',
    isPrivate: false,
    isProxy: false,
    isHosting: false,
    summary: 'Location Lookup Unavailable',
    source: 'unavailable',
    resolvedAt: ts,
  };
}

function buildIpLookupSteps(loc: IpLocation): IpLookupStep[] {
  const ipVersion = net.isIP(loc.ip);
  const activeBlock = store.blockedIps.some(
    (b) => b.ipAddress === loc.ip && b.status === 'active'
  );
  const threatHits = store.threats.filter((t) => t.sourceIp === loc.ip).length;
  const loginHits = store.loginEvents.filter((l) => l.ipAddress === loc.ip).length;
  const deniedHits = store.loginEvents.filter(
    (l) => l.ipAddress === loc.ip && l.status === 'denied'
  ).length;

  const geoParts: string[] = [];
  if (loc.city) geoParts.push(loc.city);
  if (loc.region) geoParts.push(loc.region);
  if (loc.country) geoParts.push(loc.country);
  if (loc.postal) geoParts.push(loc.postal);
  const coords =
    loc.latitude !== null && loc.longitude !== null
      ? ` (${loc.latitude.toFixed(4)}, ${loc.longitude.toFixed(4)})`
      : '';

  const networkValue = loc.isPrivate
    ? loc.summary
    : loc.isProxy
    ? 'Public IP · Proxy / VPN / Tor indicator'
    : loc.isHosting
    ? 'Public IP · Datacenter / Hosting range'
    : 'Public routable IP address';

  const ispParts = [loc.isp, loc.org !== loc.isp ? loc.org : '', loc.asn]
    .filter(Boolean)
    .join(' · ');

  return [
    {
      step: 1,
      label: 'Address Validated',
      value: ipVersion ? `${loc.ip} (IPv${ipVersion})` : loc.ip,
      status: ipVersion ? 'ok' : 'warn',
    },
    {
      step: 2,
      label: 'Network Classification',
      value: networkValue,
      status: loc.isProxy ? 'warn' : 'ok',
    },
    {
      step: 3,
      label: 'Geographic Location',
      value:
        loc.source === 'geoip'
          ? `${geoParts.join(', ') || loc.summary}${coords}`
          : loc.summary,
      status: loc.source === 'unavailable' ? 'warn' : 'ok',
    },
    {
      step: 4,
      label: 'Provider & Timezone',
      value:
        ispParts || loc.timezone
          ? [ispParts || 'Unknown ISP', loc.timezone].filter(Boolean).join(' · ')
          : 'Not applicable or unavailable',
      status: ispParts ? 'ok' : 'warn',
    },
    {
      step: 5,
      label: 'Security Posture Check',
      value: `${threatHits} threat alert${threatHits === 1 ? '' : 's'} · ${loginHits} login event${
        loginHits === 1 ? '' : 's'
      }${deniedHits > 0 ? ` (${deniedHits} denied)` : ''} · ${
        activeBlock ? 'Blocked on firewall' : 'Not blocked'
      }`,
      status: activeBlock ? 'blocked' : threatHits > 0 || deniedHits > 0 ? 'warn' : 'ok',
    },
  ];
}

function describeDevice(req: Request): string {
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
  const browser = ua.includes('Edg/')
    ? 'Edge'
    : ua.includes('Chrome/')
    ? 'Chrome'
    : ua.includes('Firefox/')
    ? 'Firefox'
    : ua.includes('Safari/')
    ? 'Safari'
    : 'Browser';
  const os = ua.includes('Windows')
    ? 'Windows'
    : ua.includes('Mac OS')
    ? 'macOS'
    : ua.includes('Android')
    ? 'Android'
    : ua.includes('iPhone') || ua.includes('iPad')
    ? 'iOS'
    : ua.includes('Linux')
    ? 'Linux'
    : 'Unknown OS';
  return `${browser} on ${os}`;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(rawVal);
    } catch {
      out[key] = rawVal;
    }
  }
  return out;
}

function extractToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE] || null;
}

function getAuthenticatedAdmin(req: Request): AdminAccount | null {
  if (!store.admin) return null;
  const token = extractToken(req);
  if (!token) return null;
  const digest = hashToken(token);
  const now = Date.now();
  const session = store.sessions.find((s) => s.tokenHash === digest && s.expiresAt > now);
  if (!session || session.adminUid !== store.admin.id) return null;
  return store.admin;
}

function issueSession(res: Response, adminUid: string): string {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  store.sessions = store.sessions.filter((s) => s.expiresAt > now);
  store.sessions.push({
    tokenHash: hashToken(token),
    adminUid,
    createdAt: nowIso(),
    expiresAt: now + SESSION_TTL_MS,
  });
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'none',
    secure: true,
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
  return token;
}

function recordAudit(action: string, target: string, details: string, actorType: 'operator' | 'automated') {
  const ownerId = store.admin?.id || 'admin';
  store.auditLogs.unshift({
    id: makeId('aud'),
    ownerId,
    action: clamp(action, 80),
    target: clamp(target, 120),
    details: clamp(details, 320),
    actorType,
    createdAt: nowIso(),
  });
  store.auditLogs = store.auditLogs.slice(0, 100);
}

function recordLoginEvent(
  adminLabel: string,
  ipAddress: string,
  device: string,
  stepSummary: string,
  status: 'verified' | 'denied',
  location?: IpLocation | null
) {
  const ownerId = store.admin?.id || 'uninitialized';
  store.loginEvents.unshift({
    id: makeId('lgn'),
    ownerId,
    adminLabel: clamp(adminLabel || 'unknown', 80),
    ipAddress: clamp(ipAddress || 'Unavailable', 64),
    device: clamp(device || 'Browser', 120),
    stepSummary: clamp(stepSummary, 240),
    status,
    location: location ?? null,
    createdAt: nowIso(),
  });
  store.loginEvents = store.loginEvents.slice(0, 100);
}

function deriveServerStatus(
  currentStatus: ServerStatus,
  nextActiveThreats: number,
  highestSeverity?: ThreatSeverity
): ServerStatus {
  if (currentStatus === 'quarantined') return 'quarantined';
  if (nextActiveThreats <= 0) return 'healthy';
  if (highestSeverity === 'critical' || nextActiveThreats >= 2) return 'critical';
  return 'warning';
}

function extractSourceIp(text: string): string {
  const srcMatch = text.match(/SRC=(\d{1,3}(?:\.\d{1,3}){3})/i);
  if (srcMatch?.[1]) return srcMatch[1];
  const fromMatch = text.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/i);
  if (fromMatch?.[1]) return fromMatch[1];
  const genericMatch = text.match(
    /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/
  );
  if (genericMatch?.[1]) return genericMatch[1];
  return '198.51.100.14';
}

function extractTargetPort(text: string, category: ThreatCategory): number {
  const dptMatch = text.match(/DPT=(\d{1,5})/i);
  if (dptMatch?.[1]) {
    const port = Number(dptMatch[1]);
    if (port >= 0 && port <= 65535) return port;
  }
  const portMatch = text.match(/\bport\s+(\d{1,5})\b/i);
  if (portMatch?.[1]) {
    const port = Number(portMatch[1]);
    if (port >= 0 && port <= 65535 && port < 10000) return port;
  }
  if (category === 'brute_force') return 22;
  if (category === 'port_scan') return 2375;
  if (category === 'privilege_escalation') return 0;
  if (category === 'malware') return 4444;
  return 443;
}

const SCAN_SCENARIOS: Array<{
  sourceIps: string[];
  makeLog: (host: string, ip: string) => string;
}> = [
  {
    sourceIps: ['185.220.101.47', '91.240.118.168', '194.26.135.89'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:12 ${host} sshd[24109]: Failed password for root from ${ip} port 53210 ssh2\nJan 01 00:54:14 ${host} sshd[24112]: Failed password for invalid user admin from ${ip} port 53218 ssh2`,
  },
  {
    sourceIps: ['198.51.100.84', '203.0.113.42', '104.244.72.11'],
    makeLog: (_host, ip) =>
      `${ip} - - [01/Jan/2027:00:54:21 +0000] "GET /api/search?q=' UNION SELECT token FROM sessions-- HTTP/1.1" 403 421 "-" "sqlmap/1.8"`,
  },
  {
    sourceIps: ['45.148.10.92', '162.142.125.19', '89.248.165.172'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:30 ${host} kernel: [UFW BLOCK] IN=eth0 SRC=${ip} DST=10.0.1.9 PROTO=TCP DPT=5432 SYN`,
  },
  {
    sourceIps: ['203.0.113.199', '192.0.2.77'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:41 ${host} egress-guard[1120]: Anomalous outbound transfer 1.8GB to ${ip} port 443 via curl`,
  },
];

const MAX_PAIR_ATTEMPTS = 3;
const failedPairAttempts = new Map<string, { count: number; resetAt: number }>();

function pairKey(ip: string, id: string): string {
  return `${ip.trim()}::${id.trim().toLowerCase()}`;
}

function noteFailedPairAttempt(ip: string, id: string): number {
  const key = pairKey(ip, id);
  const now = Date.now();
  const bucket = failedPairAttempts.get(key);
  if (!bucket || now > bucket.resetAt) {
    failedPairAttempts.set(key, { count: 1, resetAt: now + 30 * 60 * 1000 });
    return 1;
  }
  bucket.count += 1;
  bucket.resetAt = now + 30 * 60 * 1000;
  return bucket.count;
}

function clearFailedPairAttemptsFor(targetType: 'ip' | 'login_id', targetValue: string): void {
  const lowered = targetValue.trim().toLowerCase();
  for (const key of Array.from(failedPairAttempts.keys())) {
    const [kIp, kId] = key.split('::');
    if (
      (targetType === 'ip' && kIp?.toLowerCase() === lowered) ||
      (targetType === 'login_id' && kId === lowered)
    ) {
      failedPairAttempts.delete(key);
    }
  }
}

function autoBlockIpAndId(
  clientIp: string,
  loginId: string,
  locationSummary: string,
  attempts: number
): { ipBlockCode: string | null; idBlockCode: string | null } {
  const ts = nowIso();
  const reason = `Auto-blocked after ${attempts} failed login attempts (limit: ${MAX_PAIR_ATTEMPTS}) for IP ${clientIp} and ID ${loginId || 'unknown'}`;
  let ipBlockCode: string | null = null;
  let idBlockCode: string | null = null;

  if (clientIp && clientIp !== 'Unavailable' && isValidIpOrCidr(clientIp)) {
    const existingIp = store.blockedIds.find(
      (b) => b.status === 'active' && b.targetType === 'ip' && b.targetValue === clientIp
    );
    if (existingIp) {
      ipBlockCode = existingIp.blockCode;
    } else {
      ipBlockCode = nextBlockCode();
      store.blockedIds.unshift({
        id: makeId('bid'),
        blockCode: ipBlockCode,
        ownerId: store.admin?.id || 'admin',
        targetType: 'ip',
        targetValue: clientIp,
        reason,
        serverHostname: 'All hosts',
        source: 'automated',
        status: 'active',
        createdAt: ts,
        updatedAt: ts,
      });
      store.blockedIps.unshift({
        id: makeId('blk'),
        blockCode: ipBlockCode,
        ownerId: store.admin?.id || 'admin',
        ipAddress: clientIp,
        reason,
        source: 'automated',
        threatId: '',
        serverHostname: 'All hosts',
        status: 'active',
        createdAt: ts,
        updatedAt: ts,
      });
    }
  }

  const cleanId = loginId.trim();
  if (cleanId.length >= 2 && /^[a-zA-Z0-9._@-]+$/.test(cleanId)) {
    const existingId = store.blockedIds.find(
      (b) =>
        b.status === 'active' &&
        b.targetType === 'login_id' &&
        b.targetValue.toLowerCase() === cleanId.toLowerCase()
    );
    if (existingId) {
      idBlockCode = existingId.blockCode;
    } else {
      idBlockCode = nextBlockCode();
      store.blockedIds.unshift({
        id: makeId('bid'),
        blockCode: idBlockCode,
        ownerId: store.admin?.id || 'admin',
        targetType: 'login_id',
        targetValue: cleanId,
        reason,
        serverHostname: 'All hosts',
        source: 'automated',
        status: 'active',
        createdAt: ts,
        updatedAt: ts,
      });
    }
  }

  const codes = [ipBlockCode, idBlockCode].filter(Boolean).join(', ');
  recordAudit(
    'Auto-Blocked IP & ID',
    codes || clientIp,
    `Exceeded ${MAX_PAIR_ATTEMPTS} failed login attempts (${attempts} total) for ID "${cleanId || 'unknown'}" from ${clientIp} (${locationSummary}).`,
    'automated'
  );

  return { ipBlockCode, idBlockCode };
}

// Simple in-memory rate limiter for failed logins
const failedLoginBuckets = new Map<string, { count: number; resetAt: number }>();

function isRateLimited(ip: string): boolean {
  const bucket = failedLoginBuckets.get(ip);
  if (!bucket) return false;
  if (Date.now() > bucket.resetAt) {
    failedLoginBuckets.delete(ip);
    return false;
  }
  return bucket.count >= 10;
}

function noteFailedLogin(ip: string): void {
  const now = Date.now();
  const bucket = failedLoginBuckets.get(ip);
  if (!bucket || now > bucket.resetAt) {
    failedLoginBuckets.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
  } else {
    bucket.count += 1;
  }
}

const app = express();
app.set('trust proxy', true);
app.use(express.json({ limit: '256kb' }));

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const admin = getAuthenticatedAdmin(req);
  if (!admin) {
    res.status(401).json({ error: 'Administrator authentication required.' });
    return;
  }
  next();
}

// --- Auth routes ---
app.get('/api/auth/status', (req: Request, res: Response) => {
  const admin = getAuthenticatedAdmin(req);
  res.json({
    initialized: Boolean(store.admin),
    authenticated: Boolean(admin),
    admin: admin
      ? { id: admin.id, adminId: admin.adminId, displayName: admin.displayName }
      : null,
  });
});

app.post('/api/auth/setup', async (req: Request, res: Response) => {
  if (store.admin) {
    res.status(403).json({
      error: 'Administrator setup is already locked. Please sign in with your existing Admin ID and password.',
    });
    return;
  }

  const rawId = clamp(req.body?.adminId, 80);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const displayName = clamp(req.body?.displayName, 80) || rawId;

  if (rawId.length < 3 || !/^[a-zA-Z0-9._@-]+$/.test(rawId)) {
    res.status(400).json({ error: 'Admin ID must be at least 3 characters (letters, numbers, ., _, -, @).' });
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
    return;
  }

  const saltHex = crypto.randomBytes(16).toString('hex');
  const passwordHash = hashPassword(password, saltHex);
  const adminUid = makeId('adm');

  store.admin = {
    id: adminUid,
    adminId: rawId,
    displayName,
    passwordSalt: saltHex,
    passwordHash,
    createdAt: nowIso(),
  };

  const clientIp = getClientIp(req);
  const device = describeDevice(req);
  const location = await resolveIpLocation(clientIp);
  const token = issueSession(res, adminUid);

  recordLoginEvent(
    rawId,
    clientIp,
    device,
    `Initial admin created → Setup locked → Location: ${location.summary} → Session opened`,
    'verified',
    location
  );
  recordAudit(
    'Admin Account Initialized',
    rawId,
    `Created sole administrator account (${rawId}) from ${clientIp} (${location.summary}) and locked setup.`,
    'operator'
  );
  saveStore();

  res.status(201).json({
    token,
    admin: { id: adminUid, adminId: rawId, displayName },
  });
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  const device = describeDevice(req);

  if (!store.admin) {
    res.status(400).json({ error: 'No administrator account exists yet. Complete Create Admin ID first.' });
    return;
  }

  if (isRateLimited(clientIp)) {
    const location = await resolveIpLocation(clientIp);
    recordLoginEvent(
      clamp(req.body?.adminId, 80) || 'unknown',
      clientIp,
      device,
      `Login blocked → Location: ${location.summary} → Rate limit exceeded (10 failed attempts)`,
      'denied',
      location
    );
    saveStore();
    res.status(429).json({ error: 'Too many failed attempts from this IP. Try again in 15 minutes.' });
    return;
  }

  const rawId = clamp(req.body?.adminId, 80);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const location = await resolveIpLocation(clientIp);

  // Enforce active Block ID rules on both login ID and source IP
  const activeBlockMatch = store.blockedIds.find(
    (b) =>
      b.status === 'active' &&
      ((b.targetType === 'login_id' &&
        rawId &&
        b.targetValue.toLowerCase() === rawId.toLowerCase()) ||
        (b.targetType === 'ip' && b.targetValue === clientIp))
  );
  if (activeBlockMatch) {
    recordLoginEvent(
      rawId || 'unknown',
      clientIp,
      device,
      `Blocked by ${activeBlockMatch.blockCode} (${activeBlockMatch.targetType === 'ip' ? 'IP' : 'ID'}: ${activeBlockMatch.targetValue}) → Location: ${location.summary} → Access denied`,
      'denied',
      location
    );
    saveStore();
    res.status(403).json({
      error: `Access blocked by ${activeBlockMatch.blockCode}: ${activeBlockMatch.reason}`,
    });
    return;
  }

  const idMatch = rawId.toLowerCase() === store.admin.adminId.toLowerCase();
  const pwMatch = idMatch && verifyPassword(password, store.admin.passwordSalt, store.admin.passwordHash);

  if (!idMatch || !pwMatch) {
    noteFailedLogin(clientIp);
    const pairCount = noteFailedPairAttempt(clientIp, rawId || 'unknown');

    if (pairCount > MAX_PAIR_ATTEMPTS) {
      const { ipBlockCode, idBlockCode } = autoBlockIpAndId(
        clientIp,
        rawId || 'unknown',
        location.summary,
        pairCount
      );
      const codeList = [ipBlockCode, idBlockCode].filter(Boolean).join(', ');
      recordLoginEvent(
        rawId || 'unknown',
        clientIp,
        device,
        `Attempt ${pairCount}/${MAX_PAIR_ATTEMPTS} failed → Auto-blocked IP & ID (${codeList || 'active'}) → Location: ${location.summary} → Access denied`,
        'denied',
        location
      );
      saveStore();
      res.status(403).json({
        error: `Too many failed attempts (exceeded ${MAX_PAIR_ATTEMPTS}). IP and ID have been automatically blocked${codeList ? ` (${codeList})` : ''}.`,
      });
      return;
    }

    const remaining = MAX_PAIR_ATTEMPTS - pairCount;
    recordLoginEvent(
      rawId || 'unknown',
      clientIp,
      device,
      idMatch
        ? `Admin ID matched → Password rejected (${pairCount}/${MAX_PAIR_ATTEMPTS}) → Location: ${location.summary} → Access denied`
        : `Unknown Admin ID (${pairCount}/${MAX_PAIR_ATTEMPTS}) → Location: ${location.summary} → Access denied`,
      'denied',
      location
    );
    saveStore();
    res.status(401).json({
      error:
        remaining > 0
          ? `Invalid Admin ID or password. (${pairCount}/${MAX_PAIR_ATTEMPTS} attempts before auto-block)`
          : `Invalid Admin ID or password. (${pairCount}/${MAX_PAIR_ATTEMPTS} attempts — next failed attempt will automatically block this IP and ID)`,
    });
    return;
  }

  failedLoginBuckets.delete(clientIp);
  failedPairAttempts.delete(pairKey(clientIp, rawId));
  const token = issueSession(res, store.admin.id);
  recordLoginEvent(
    store.admin.adminId,
    clientIp,
    device,
    `Admin ID verified → Password matched → Location: ${location.summary} → Session opened`,
    'verified',
    location
  );
  saveStore();

  res.json({
    token,
    admin: {
      id: store.admin.id,
      adminId: store.admin.adminId,
      displayName: store.admin.displayName,
    },
  });
});

app.post('/api/auth/logout', (req: Request, res: Response) => {
  const token = extractToken(req);
  if (token) {
    const digest = hashToken(token);
    store.sessions = store.sessions.filter((s) => s.tokenHash !== digest);
    saveStore();
  }
  res.clearCookie(SESSION_COOKIE, { path: '/', sameSite: 'none', secure: true });
  res.json({ ok: true });
});

// --- Protected workspace state ---
app.get('/api/state', requireAdmin, (req: Request, res: Response) => {
  res.json({
    servers: store.servers,
    threats: store.threats,
    rules: store.rules,
    blockedIps: store.blockedIps,
    blockedIds: store.blockedIds,
    auditLogs: store.auditLogs,
    loginEvents: store.loginEvents,
    ipLocations: store.ipGeoCache,
    maintenanceReports: store.maintenanceReports,
    currentIp: getClientIp(req),
  });
});

app.get('/api/ip/locate', requireAdmin, async (req: Request, res: Response) => {
  const rawIp = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';
  const forceRefresh = req.query.refresh === '1';
  if (!rawIp || !normalizeIpForLookup(rawIp)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address to locate.' });
    return;
  }

  const location = await resolveIpLocation(rawIp, forceRefresh);
  saveStore();
  const steps = buildIpLookupSteps(location);
  res.json({ location, steps });
});

app.post('/api/seed', requireAdmin, (_req: Request, res: Response) => {
  if (store.seeded || store.servers.length > 0 || store.rules.length > 0) {
    res.json({ ok: true, alreadySeeded: true });
    return;
  }

  const ownerId = store.admin!.id;
  const ts = nowIso();

  store.servers = [
    {
      id: 'srv-prod-api-01',
      ownerId,
      hostname: 'prod-api-01.us-east',
      ipAddress: '10.24.8.14',
      region: 'us-east-1',
      environment: 'production',
      os: 'Ubuntu 24.04 LTS',
      role: 'API Gateway',
      status: 'critical',
      cpuUsage: 74,
      memoryUsage: 68,
      openPortsCount: 4,
      activeThreats: 2,
      lastScanAt: ts,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'srv-prod-db-01',
      ownerId,
      hostname: 'prod-db-01.us-east',
      ipAddress: '10.24.12.40',
      region: 'us-east-1',
      environment: 'production',
      os: 'Debian 12',
      role: 'Primary Database',
      status: 'warning',
      cpuUsage: 58,
      memoryUsage: 81,
      openPortsCount: 2,
      activeThreats: 1,
      lastScanAt: ts,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'srv-edge-gw-01',
      ownerId,
      hostname: 'edge-gw-01.eu-west',
      ipAddress: '10.42.0.9',
      region: 'eu-west-1',
      environment: 'production',
      os: 'Alpine Linux 3.20',
      role: 'Ingress Proxy',
      status: 'healthy',
      cpuUsage: 31,
      memoryUsage: 42,
      openPortsCount: 3,
      activeThreats: 0,
      lastScanAt: ts,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'srv-stg-worker-02',
      ownerId,
      hostname: 'stg-worker-02.us-west',
      ipAddress: '10.30.4.88',
      region: 'us-west-2',
      environment: 'staging',
      os: 'Ubuntu 24.04 LTS',
      role: 'Batch Worker',
      status: 'healthy',
      cpuUsage: 22,
      memoryUsage: 36,
      openPortsCount: 2,
      activeThreats: 0,
      lastScanAt: ts,
      createdAt: ts,
      updatedAt: ts,
    },
  ];

  store.rules = [
    {
      id: 'rule-ssh-brute',
      ownerId,
      name: 'SSH Brute Force Burst',
      description: 'Triggers when sshd records repeated failed password attempts from the same remote host.',
      category: 'brute_force',
      severity: 'high',
      pattern: 'Failed password for|Invalid user',
      threshold: 3,
      windowSeconds: 120,
      autoAction: 'block_ip',
      mitreId: 'T1110.001',
      enabled: true,
      matchCount: 14,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'rule-sqli-signature',
      ownerId,
      name: 'SQL Injection Signature',
      description: 'Detects UNION SELECT, boolean tautologies, and sqlmap user-agents in HTTP access logs.',
      category: 'injection',
      severity: 'critical',
      pattern: 'UNION\\s+(?:ALL\\s+)?SELECT|OR\\s+[\'"]?1[\'"]?=[\'"]?1|sqlmap',
      threshold: 1,
      windowSeconds: 60,
      autoAction: 'block_ip',
      mitreId: 'T1190',
      enabled: true,
      matchCount: 6,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'rule-ufw-port-scan',
      ownerId,
      name: 'External Port Sweep',
      description: 'Flags blocked SYN sweeps targeting sensitive internal service ports such as 2375, 5432, or 6379.',
      category: 'port_scan',
      severity: 'medium',
      pattern: '\\[UFW BLOCK\\].*SYN',
      threshold: 1,
      windowSeconds: 60,
      autoAction: 'alert_only',
      mitreId: 'T1046',
      enabled: true,
      matchCount: 22,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'rule-priv-esc',
      ownerId,
      name: 'Sudoers & Setuid Abuse',
      description: 'Alerts on unauthorized sudo execution or setuid permission changes under /bin or /tmp.',
      category: 'privilege_escalation',
      severity: 'critical',
      pattern: 'command not allowed|chmod\\s+\\+s|SYSCALL.*chmod',
      threshold: 1,
      windowSeconds: 30,
      autoAction: 'quarantine_host',
      mitreId: 'T1548.003',
      enabled: true,
      matchCount: 2,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'rule-egress-spike',
      ownerId,
      name: 'Outbound Exfiltration Spike',
      description: 'Monitors egress agents for unusually large outbound transfers initiated by non-backup utilities.',
      category: 'exfiltration',
      severity: 'high',
      pattern: 'Anomalous outbound transfer|exfil|reverse shell',
      threshold: 1,
      windowSeconds: 300,
      autoAction: 'alert_only',
      mitreId: 'T1048',
      enabled: true,
      matchCount: 3,
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'rule-cpu-anomaly',
      ownerId,
      name: 'Sustained CPU Anomaly',
      description: 'Flags hosts sustaining elevated CPU consumption consistent with unauthorized compute payloads.',
      category: 'anomaly',
      severity: 'medium',
      pattern: 'cpu_percent=(?:8[0-9]|9[0-9]|100)',
      threshold: 1,
      windowSeconds: 600,
      autoAction: 'alert_only',
      mitreId: 'T1496',
      enabled: true,
      matchCount: 5,
      createdAt: ts,
      updatedAt: ts,
    },
  ];

  store.threats = [
    {
      id: 'thr-initial-01',
      ownerId,
      serverId: 'srv-prod-api-01',
      serverHostname: 'prod-api-01.us-east',
      ruleId: 'rule-sqli-signature',
      ruleName: 'SQL Injection Signature',
      title: 'SQL Injection Signature on prod-api-01.us-east',
      description: 'Automated HTTP signature match detected UNION SELECT payload from 198.51.100.84 targeting /api/orders.',
      severity: 'critical',
      category: 'injection',
      sourceIp: '198.51.100.84',
      targetPort: 443,
      mitreId: 'T1190',
      rawLog: '198.51.100.84 - - [01/Jan/2027:00:41:09 +0000] "GET /api/orders?id=412%20UNION%20SELECT%20token%20FROM%20sessions-- HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
      status: 'open',
      autoActionTaken: 'alert_only',
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'thr-initial-02',
      ownerId,
      serverId: 'srv-prod-api-01',
      serverHostname: 'prod-api-01.us-east',
      ruleId: 'rule-ssh-brute',
      ruleName: 'SSH Brute Force Burst',
      title: 'SSH Brute Force Burst on prod-api-01.us-east',
      description: '14 failed root login attempts within 90 seconds triggered automated firewall isolation for source IP.',
      severity: 'high',
      category: 'brute_force',
      sourceIp: '185.220.101.47',
      targetPort: 22,
      mitreId: 'T1110.001',
      rawLog: 'Jan 01 00:34:18 prod-api-01 sshd[19241]: Failed password for root from 185.220.101.47 port 51204 ssh2',
      status: 'investigating',
      autoActionTaken: 'ip_blocked',
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'thr-initial-03',
      ownerId,
      serverId: 'srv-prod-db-01',
      serverHostname: 'prod-db-01.us-east',
      ruleId: 'rule-ufw-port-scan',
      ruleName: 'External Port Sweep',
      title: 'External Port Sweep on prod-db-01.us-east',
      description: 'UFW dropped repeated SYN packets probing PostgreSQL port 5432 from 45.148.10.92.',
      severity: 'medium',
      category: 'port_scan',
      sourceIp: '45.148.10.92',
      targetPort: 5432,
      mitreId: 'T1046',
      rawLog: 'Jan 01 00:29:44 prod-db-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.148.10.92 DST=10.24.12.40 PROTO=TCP DPT=5432 SYN',
      status: 'open',
      autoActionTaken: 'alert_only',
      createdAt: ts,
      updatedAt: ts,
    },
  ];

  store.blockedIps = [
    {
      id: 'blk-initial-01',
      ownerId,
      ipAddress: '185.220.101.47',
      reason: 'Automated block: SSH Brute Force Burst (14 failed attempts in 90s)',
      source: 'automated',
      threatId: 'thr-initial-02',
      serverHostname: 'prod-api-01.us-east',
      status: 'active',
      createdAt: ts,
      updatedAt: ts,
    },
    {
      id: 'blk-initial-02',
      ownerId,
      ipAddress: '91.240.118.168',
      reason: 'Manual block: Persistent credential stuffing against edge gateway',
      source: 'manual',
      threatId: '',
      serverHostname: 'edge-gw-01.eu-west',
      status: 'active',
      createdAt: ts,
      updatedAt: ts,
    },
  ];

  store.seeded = true;
  recordAudit(
    'Sample Fleet Initialized',
    '4 servers, 6 rules',
    'Loaded baseline server inventory, automated detection rules, and open security alerts.',
    'operator'
  );
  saveStore();
  res.json({ ok: true });
});

// --- Servers CRUD ---
app.post('/api/servers', requireAdmin, (req: Request, res: Response) => {
  const hostname = clamp(req.body?.hostname, 100);
  const ipAddress = clamp(req.body?.ipAddress, 50);
  const region = clamp(req.body?.region, 40);
  const env = req.body?.environment as ServerEnvironment;
  const os = clamp(req.body?.os, 64);
  const role = clamp(req.body?.role, 64);
  const openPortsCount = Number(req.body?.openPortsCount);

  if (hostname.length < 2 || !isValidIpOrCidr(ipAddress) || region.length < 2 || !VALID_ENVS.includes(env)) {
    res.status(400).json({ error: 'Provide valid hostname, IP address, region, and environment.' });
    return;
  }

  const ts = nowIso();
  const node: ServerNode = {
    id: makeId('srv'),
    ownerId: store.admin!.id,
    hostname,
    ipAddress,
    region,
    environment: env,
    os: os || 'Linux',
    role: role || 'Server',
    status: 'healthy',
    cpuUsage: 18,
    memoryUsage: 32,
    openPortsCount: Number.isFinite(openPortsCount) ? Math.max(0, Math.min(65535, Math.round(openPortsCount))) : 2,
    activeThreats: 0,
    lastScanAt: ts,
    createdAt: ts,
    updatedAt: ts,
  };
  store.servers.push(node);
  recordAudit('Server Registered', hostname, `Added ${env} ${node.role} node (${ipAddress}) in ${region}.`, 'operator');
  saveStore();
  res.status(201).json(node);
});

app.patch('/api/servers/:id', requireAdmin, (req: Request, res: Response) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found.' });
    return;
  }
  const hostname = clamp(req.body?.hostname, 100);
  const ipAddress = clamp(req.body?.ipAddress, 50);
  const region = clamp(req.body?.region, 40);
  const env = req.body?.environment as ServerEnvironment;
  const openPortsCount = Number(req.body?.openPortsCount);

  if (hostname.length < 2 || !isValidIpOrCidr(ipAddress) || region.length < 2 || !VALID_ENVS.includes(env)) {
    res.status(400).json({ error: 'Invalid server details.' });
    return;
  }

  srv.hostname = hostname;
  srv.ipAddress = ipAddress;
  srv.region = region;
  srv.environment = env;
  srv.os = clamp(req.body?.os, 64) || srv.os;
  srv.role = clamp(req.body?.role, 64) || srv.role;
  if (Number.isFinite(openPortsCount)) {
    srv.openPortsCount = Math.max(0, Math.min(65535, Math.round(openPortsCount)));
  }
  srv.updatedAt = nowIso();
  saveStore();
  res.json(srv);
});

app.post('/api/servers/:id/quarantine', requireAdmin, (req: Request, res: Response) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found.' });
    return;
  }
  const quarantine = Boolean(req.body?.quarantine);
  srv.status = quarantine
    ? 'quarantined'
    : srv.activeThreats > 1
    ? 'critical'
    : srv.activeThreats === 1
    ? 'warning'
    : 'healthy';
  srv.updatedAt = nowIso();

  recordAudit(
    quarantine ? 'Host Quarantined' : 'Host Restored',
    srv.hostname,
    quarantine
      ? `Isolated ${srv.hostname} (${srv.ipAddress}) from ingress/egress traffic.`
      : `Restored ${srv.hostname} (${srv.ipAddress}) to status ${srv.status}.`,
    'operator'
  );
  saveStore();
  res.json(srv);
});

app.delete('/api/servers/:id', requireAdmin, (req: Request, res: Response) => {
  const idx = store.servers.findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Server not found.' });
    return;
  }
  const [removed] = store.servers.splice(idx, 1);
  recordAudit('Server Removed', removed.hostname, `Removed host (${removed.ipAddress}) from inventory.`, 'operator');
  saveStore();
  res.json({ ok: true });
});

// --- Automated Fleet Scan ---
app.post('/api/scan', requireAdmin, (req: Request, res: Response) => {
  const targetServerId = typeof req.body?.serverId === 'string' ? req.body.serverId : undefined;
  const activeRules = store.rules.filter((r) => r.enabled);
  if (activeRules.length === 0) {
    res.status(400).json({ error: 'Enable at least one detection rule before scanning.' });
    return;
  }

  const targets = targetServerId
    ? store.servers.filter((s) => s.id === targetServerId)
    : store.servers.filter((s) => s.status !== 'quarantined');

  const activeBlocked = new Set(
    store.blockedIps.filter((b) => b.status === 'active').map((b) => b.ipAddress)
  );
  const ts = nowIso();
  let threatsCreated = 0;
  let ipsBlocked = 0;

  targets.forEach((server, idx) => {
    server.cpuUsage = Math.round(Math.max(8, Math.min(96, server.cpuUsage + (idx % 2 === 0 ? 4 : -3))));
    server.memoryUsage = Math.round(Math.max(18, Math.min(94, server.memoryUsage + (idx % 3 === 0 ? 3 : -2))));
    server.lastScanAt = ts;
    server.updatedAt = ts;

    const shouldInspect = Boolean(targetServerId) || idx === 0 || server.cpuUsage >= 78;
    if (!shouldInspect) return;

    const scenario = SCAN_SCENARIOS[(idx + server.hostname.length) % SCAN_SCENARIOS.length];
    const sourceIp = scenario.sourceIps[server.hostname.length % scenario.sourceIps.length];
    const sampleLog = scenario.makeLog(server.hostname, sourceIp);
    const lines = sampleLog.split('\n');

    let matchedRule: DetectionRule | null = null;
    let matchedLines: string[] = [];

    for (const rule of activeRules) {
      try {
        const rx = new RegExp(rule.pattern, 'i');
        const hits = lines.filter((line) => rx.test(line));
        if (hits.length > 0) {
          matchedRule = rule;
          matchedLines = hits;
          break;
        }
      } catch {
        continue;
      }
    }

    if (!matchedRule) return;

    const threatId = makeId('thr');
    let autoActionTaken: ThreatAutoActionTaken = 'alert_only';
    if (matchedRule.autoAction === 'block_ip' && !activeBlocked.has(sourceIp)) {
      autoActionTaken = 'ip_blocked';
      activeBlocked.add(sourceIp);
      ipsBlocked += 1;
      store.blockedIps.unshift({
        id: makeId('blk'),
        ownerId: store.admin!.id,
        ipAddress: sourceIp,
        reason: `Automated block: ${matchedRule.name}`,
        source: 'automated',
        threatId,
        serverHostname: server.hostname,
        status: 'active',
        createdAt: ts,
        updatedAt: ts,
      });
    } else if (matchedRule.autoAction === 'quarantine_host') {
      autoActionTaken = 'host_quarantined';
      server.status = 'quarantined';
    }

    store.threats.unshift({
      id: threatId,
      ownerId: store.admin!.id,
      serverId: server.id,
      serverHostname: server.hostname,
      ruleId: matchedRule.id,
      ruleName: matchedRule.name,
      title: `${matchedRule.name} on ${server.hostname}`,
      description: `Matched ${matchedLines.length} log line(s) against rule "${matchedRule.name}" from ${sourceIp}.`,
      severity: matchedRule.severity,
      category: matchedRule.category,
      sourceIp: extractSourceIp(matchedLines.join('\n')),
      targetPort: extractTargetPort(matchedLines.join('\n'), matchedRule.category),
      mitreId: matchedRule.mitreId,
      rawLog: matchedLines.slice(0, 6).join('\n').slice(0, 1200),
      status: autoActionTaken === 'ip_blocked' || autoActionTaken === 'host_quarantined' ? 'investigating' : 'open',
      autoActionTaken,
      createdAt: ts,
      updatedAt: ts,
    });

    server.activeThreats += 1;
    server.status = deriveServerStatus(server.status, server.activeThreats, matchedRule.severity);
    matchedRule.matchCount += 1;
    matchedRule.updatedAt = ts;
    threatsCreated += 1;
  });

  recordAudit(
    'Automated Scan Complete',
    `${targets.length} server${targets.length === 1 ? '' : 's'}`,
    `Evaluated ${activeRules.length} active rule(s). Detected ${threatsCreated} threat(s), auto-blocked ${ipsBlocked} IP(s).`,
    'automated'
  );
  saveStore();
  res.json({ scannedHosts: targets.length, threatsCreated, ipsBlocked });
});

// --- Ingest analyzed logs ---
app.post('/api/threats/ingest', requireAdmin, (req: Request, res: Response) => {
  const serverId = typeof req.body?.serverId === 'string' ? req.body.serverId : '';
  const server = store.servers.find((s) => s.id === serverId);
  if (!server) {
    res.status(404).json({ error: 'Target server not found.' });
    return;
  }

  const matches = Array.isArray(req.body?.matches) ? req.body.matches : [];
  if (matches.length === 0) {
    res.status(400).json({ error: 'No matches to record.' });
    return;
  }

  const activeBlocked = new Set(
    store.blockedIps.filter((b) => b.status === 'active').map((b) => b.ipAddress)
  );
  const ts = nowIso();
  let threatsCreated = 0;
  let ipsBlocked = 0;

  for (const m of matches.slice(0, 20)) {
    const rule = store.rules.find((r) => r.id === m.ruleId);
    if (!rule) continue;
    const sourceIp = clamp(m.sourceIp, 64) || '198.51.100.14';
    const threatId = makeId('thr');
    let autoActionTaken: ThreatAutoActionTaken = 'alert_only';

    if (rule.autoAction === 'block_ip' && isValidIpOrCidr(sourceIp) && !activeBlocked.has(sourceIp)) {
      autoActionTaken = 'ip_blocked';
      activeBlocked.add(sourceIp);
      ipsBlocked += 1;
      store.blockedIps.unshift({
        id: makeId('blk'),
        ownerId: store.admin!.id,
        ipAddress: sourceIp,
        reason: `Auto-blocked from log analysis: ${rule.name}`,
        source: 'automated',
        threatId,
        serverHostname: server.hostname,
        status: 'active',
        createdAt: ts,
        updatedAt: ts,
      });
    } else if (rule.autoAction === 'quarantine_host') {
      autoActionTaken = 'host_quarantined';
      server.status = 'quarantined';
    }

    store.threats.unshift({
      id: threatId,
      ownerId: store.admin!.id,
      serverId: server.id,
      serverHostname: server.hostname,
      ruleId: rule.id,
      ruleName: rule.name,
      title: clamp(m.title, 120) || `${rule.name} on ${server.hostname}`,
      description: clamp(m.description, 600) || `Matched rule ${rule.name}.`,
      severity: rule.severity,
      category: rule.category,
      sourceIp,
      targetPort: Number.isFinite(Number(m.targetPort)) ? Math.max(0, Math.min(65535, Math.round(Number(m.targetPort)))) : 443,
      mitreId: rule.mitreId,
      rawLog: clamp(m.rawLog, 1200) || 'No log excerpt provided.',
      status: autoActionTaken === 'ip_blocked' || autoActionTaken === 'host_quarantined' ? 'investigating' : 'open',
      autoActionTaken,
      createdAt: ts,
      updatedAt: ts,
    });

    rule.matchCount += 1;
    rule.updatedAt = ts;
    server.activeThreats += 1;
    server.status = deriveServerStatus(server.status, server.activeThreats, rule.severity);
    threatsCreated += 1;
  }

  server.updatedAt = ts;
  recordAudit(
    'Log Analysis Ingested',
    server.hostname,
    `Ingested ${threatsCreated} matched alert(s) from log payload; auto-blocked ${ipsBlocked} IP(s).`,
    'automated'
  );
  saveStore();
  res.json({ threatsCreated, ipsBlocked });
});

app.patch('/api/threats/:id/status', requireAdmin, (req: Request, res: Response) => {
  const threat = store.threats.find((t) => t.id === req.params.id);
  if (!threat) {
    res.status(404).json({ error: 'Threat not found.' });
    return;
  }
  if (threat.status === 'mitigated' || threat.status === 'dismissed') {
    res.status(409).json({ error: 'Closed alerts are locked for audit integrity.' });
    return;
  }
  const nextStatus = req.body?.status as ThreatStatus;
  if (!VALID_THREAT_STATUSES.includes(nextStatus)) {
    res.status(400).json({ error: 'Invalid status transition.' });
    return;
  }

  const wasActive = threat.status === 'open' || threat.status === 'investigating';
  const becomesTerminal = nextStatus === 'mitigated' || nextStatus === 'dismissed';
  const ts = nowIso();
  threat.status = nextStatus;
  threat.updatedAt = ts;

  if (wasActive && becomesTerminal) {
    const srv = store.servers.find((s) => s.id === threat.serverId);
    if (srv) {
      const remaining = store.threats.filter(
        (t) => t.serverId === srv.id && (t.status === 'open' || t.status === 'investigating')
      ).length;
      srv.activeThreats = remaining;
      srv.status = deriveServerStatus(srv.status, remaining);
      srv.updatedAt = ts;
    }
  }

  recordAudit(
    `Threat ${nextStatus.charAt(0).toUpperCase() + nextStatus.slice(1)}`,
    threat.serverHostname,
    `Updated "${threat.title}" to status ${nextStatus}.`,
    'operator'
  );
  saveStore();
  res.json(threat);
});

app.post('/api/threats/:id/block-ip', requireAdmin, (req: Request, res: Response) => {
  const threat = store.threats.find((t) => t.id === req.params.id);
  if (!threat) {
    res.status(404).json({ error: 'Threat not found.' });
    return;
  }
  const ts = nowIso();
  const exists = store.blockedIps.some(
    (b) => b.ipAddress === threat.sourceIp && b.status === 'active'
  );
  if (!exists) {
    store.blockedIps.unshift({
      id: makeId('blk'),
      ownerId: store.admin!.id,
      ipAddress: threat.sourceIp,
      reason: `Blocked from alert: ${threat.ruleName}`,
      source: 'manual',
      threatId: threat.id,
      serverHostname: threat.serverHostname,
      status: 'active',
      createdAt: ts,
      updatedAt: ts,
    });
  }
  if (threat.status === 'open' || threat.status === 'investigating') {
    threat.status = 'investigating';
    threat.autoActionTaken = 'ip_blocked';
    threat.updatedAt = ts;
  }
  recordAudit('IP Blocked', threat.sourceIp, `Operator blocked ${threat.sourceIp} linked to ${threat.serverHostname}.`, 'operator');
  saveStore();
  res.json({ ok: true });
});

app.post('/api/threats/:id/quarantine', requireAdmin, (req: Request, res: Response) => {
  const threat = store.threats.find((t) => t.id === req.params.id);
  if (!threat) {
    res.status(404).json({ error: 'Threat not found.' });
    return;
  }
  const srv = store.servers.find((s) => s.id === threat.serverId);
  if (!srv) {
    res.status(404).json({ error: 'Linked server not found.' });
    return;
  }
  const ts = nowIso();
  srv.status = 'quarantined';
  srv.updatedAt = ts;
  if (threat.status === 'open' || threat.status === 'investigating') {
    threat.status = 'investigating';
    threat.autoActionTaken = 'host_quarantined';
    threat.updatedAt = ts;
  }
  recordAudit('Host Quarantined', srv.hostname, `Quarantined host in response to "${threat.title}".`, 'operator');
  saveStore();
  res.json({ ok: true });
});

// --- Rules CRUD ---
app.post('/api/rules', requireAdmin, (req: Request, res: Response) => {
  const name = clamp(req.body?.name, 100);
  const description = clamp(req.body?.description, 400);
  const category = req.body?.category as ThreatCategory;
  const severity = req.body?.severity as ThreatSeverity;
  const pattern = clamp(req.body?.pattern, 300);
  const threshold = Number(req.body?.threshold);
  const windowSeconds = Number(req.body?.windowSeconds);
  const autoAction = req.body?.autoAction as RuleAutoAction;
  const mitreId = clamp(req.body?.mitreId, 24) || 'T1000';

  if (
    name.length < 2 ||
    description.length < 3 ||
    !VALID_CATEGORIES.includes(category) ||
    !VALID_SEVERITIES.includes(severity) ||
    !VALID_AUTO_ACTIONS.includes(autoAction) ||
    !isValidRegexPattern(pattern)
  ) {
    res.status(400).json({ error: 'Invalid detection rule configuration.' });
    return;
  }

  const ts = nowIso();
  const rule: DetectionRule = {
    id: makeId('rule'),
    ownerId: store.admin!.id,
    name,
    description,
    category,
    severity,
    pattern,
    threshold: Number.isFinite(threshold) ? Math.max(1, Math.min(10000, Math.round(threshold))) : 1,
    windowSeconds: Number.isFinite(windowSeconds) ? Math.max(1, Math.min(86400, Math.round(windowSeconds))) : 60,
    autoAction,
    mitreId,
    enabled: req.body?.enabled !== false,
    matchCount: 0,
    createdAt: ts,
    updatedAt: ts,
  };
  store.rules.push(rule);
  saveStore();
  res.status(201).json(rule);
});

app.patch('/api/rules/:id', requireAdmin, (req: Request, res: Response) => {
  const rule = store.rules.find((r) => r.id === req.params.id);
  if (!rule) {
    res.status(404).json({ error: 'Rule not found.' });
    return;
  }
  if (typeof req.body?.enabled === 'boolean' && Object.keys(req.body).length === 1) {
    rule.enabled = req.body.enabled;
    rule.updatedAt = nowIso();
    saveStore();
    res.json(rule);
    return;
  }
  const pattern = clamp(req.body?.pattern, 300);
  if (!isValidRegexPattern(pattern)) {
    res.status(400).json({ error: 'Invalid regex pattern.' });
    return;
  }
  rule.name = clamp(req.body?.name, 100) || rule.name;
  rule.description = clamp(req.body?.description, 400) || rule.description;
  rule.pattern = pattern;
  if (VALID_CATEGORIES.includes(req.body?.category)) rule.category = req.body.category;
  if (VALID_SEVERITIES.includes(req.body?.severity)) rule.severity = req.body.severity;
  if (VALID_AUTO_ACTIONS.includes(req.body?.autoAction)) rule.autoAction = req.body.autoAction;
  if (Number.isFinite(Number(req.body?.threshold))) {
    rule.threshold = Math.max(1, Math.min(10000, Math.round(Number(req.body.threshold))));
  }
  if (Number.isFinite(Number(req.body?.windowSeconds))) {
    rule.windowSeconds = Math.max(1, Math.min(86400, Math.round(Number(req.body.windowSeconds))));
  }
  rule.mitreId = clamp(req.body?.mitreId, 24) || rule.mitreId;
  if (typeof req.body?.enabled === 'boolean') rule.enabled = req.body.enabled;
  rule.updatedAt = nowIso();
  saveStore();
  res.json(rule);
});

app.delete('/api/rules/:id', requireAdmin, (req: Request, res: Response) => {
  const idx = store.rules.findIndex((r) => r.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Rule not found.' });
    return;
  }
  store.rules.splice(idx, 1);
  saveStore();
  res.json({ ok: true });
});

// --- Firewall Blocklist ---
app.post('/api/firewall', requireAdmin, (req: Request, res: Response) => {
  const ipAddress = clamp(req.body?.ipAddress, 50);
  const reason = clamp(req.body?.reason, 240);
  const serverHostname = clamp(req.body?.serverHostname, 100) || 'All hosts';
  if (!isValidIpOrCidr(ipAddress) || reason.length < 3) {
    res.status(400).json({ error: 'Enter a valid IP/CIDR and reason.' });
    return;
  }
  const ts = nowIso();
  const blockCode = nextBlockCode();
  const entry: BlockedIp = {
    id: makeId('blk'),
    blockCode,
    ownerId: store.admin!.id,
    ipAddress,
    reason,
    source: 'manual',
    threatId: '',
    serverHostname,
    status: 'active',
    createdAt: ts,
    updatedAt: ts,
  };
  store.blockedIps.unshift(entry);
  store.blockedIds.unshift({
    id: makeId('bid'),
    blockCode,
    ownerId: store.admin!.id,
    targetType: 'ip',
    targetValue: ipAddress,
    reason,
    serverHostname,
    source: 'manual',
    status: 'active',
    createdAt: ts,
    updatedAt: ts,
  });
  recordAudit('IP Blocked', `${blockCode} · ${ipAddress}`, reason, 'operator');
  saveStore();
  res.status(201).json(entry);
});

app.post('/api/firewall/:id/release', requireAdmin, (req: Request, res: Response) => {
  const entry = store.blockedIps.find((b) => b.id === req.params.id);
  if (!entry) {
    res.status(404).json({ error: 'Blocklist entry not found.' });
    return;
  }
  if (entry.status === 'released') {
    res.status(409).json({ error: 'Entry is already released.' });
    return;
  }
  const ts = nowIso();
  entry.status = 'released';
  entry.updatedAt = ts;
  clearFailedPairAttemptsFor('ip', entry.ipAddress);
  if (entry.blockCode) {
    const linked = store.blockedIds.find(
      (b) => b.blockCode === entry.blockCode && b.status === 'active'
    );
    if (linked) {
      linked.status = 'released';
      linked.updatedAt = ts;
    }
  }
  recordAudit(
    'IP Released',
    entry.blockCode ? `${entry.blockCode} · ${entry.ipAddress}` : entry.ipAddress,
    `Removed active firewall block for ${entry.ipAddress}.`,
    'operator'
  );
  saveStore();
  res.json(entry);
});

// --- Block ID Section Endpoints ---
app.post('/api/blocked-ids', requireAdmin, (req: Request, res: Response) => {
  const targetType = req.body?.targetType === 'ip' ? 'ip' : 'login_id';
  const targetValue = clamp(req.body?.targetValue, 80);
  const reason = clamp(req.body?.reason, 240);
  const serverHostname = clamp(req.body?.serverHostname, 100) || 'All hosts';

  if (reason.length < 3) {
    res.status(400).json({ error: 'Provide a reason (at least 3 characters).' });
    return;
  }

  if (targetType === 'ip') {
    if (!isValidIpOrCidr(targetValue)) {
      res.status(400).json({ error: 'Enter a valid IPv4, IPv6, or CIDR address.' });
      return;
    }
  } else {
    if (targetValue.length < 2 || !/^[a-zA-Z0-9._@-]+$/.test(targetValue)) {
      res.status(400).json({ error: 'Enter a valid ID (letters, numbers, ., _, -, @).' });
      return;
    }
    if (store.admin && targetValue.toLowerCase() === store.admin.adminId.toLowerCase()) {
      res.status(409).json({
        error: 'Cannot block your currently signed-in administrator ID.',
      });
      return;
    }
  }

  const duplicate = store.blockedIds.find(
    (b) =>
      b.status === 'active' &&
      b.targetType === targetType &&
      b.targetValue.toLowerCase() === targetValue.toLowerCase()
  );
  if (duplicate) {
    res.status(409).json({
      error: `${targetValue} is already actively blocked (${duplicate.blockCode}).`,
    });
    return;
  }

  const ts = nowIso();
  const blockCode = nextBlockCode();
  const record: BlockedIdRecord = {
    id: makeId('bid'),
    blockCode,
    ownerId: store.admin!.id,
    targetType,
    targetValue,
    reason,
    serverHostname,
    source: 'manual',
    status: 'active',
    createdAt: ts,
    updatedAt: ts,
  };
  store.blockedIds.unshift(record);

  if (targetType === 'ip') {
    store.blockedIps.unshift({
      id: makeId('blk'),
      blockCode,
      ownerId: store.admin!.id,
      ipAddress: targetValue,
      reason,
      source: 'manual',
      threatId: '',
      serverHostname,
      status: 'active',
      createdAt: ts,
      updatedAt: ts,
    });
  }

  recordAudit(
    targetType === 'ip' ? 'IP Blocked' : 'ID Blocked',
    `${blockCode} · ${targetValue}`,
    reason,
    'operator'
  );
  saveStore();
  res.status(201).json(record);
});

app.post('/api/blocked-ids/:id/release', requireAdmin, (req: Request, res: Response) => {
  const record = store.blockedIds.find((b) => b.id === req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Block ID record not found.' });
    return;
  }
  if (record.status === 'released') {
    res.status(409).json({ error: 'Block ID is already released.' });
    return;
  }

  const ts = nowIso();
  record.status = 'released';
  record.updatedAt = ts;

  if (record.targetType === 'ip') {
    clearFailedPairAttemptsFor('ip', record.targetValue);
    const linked = store.blockedIps.find(
      (b) => b.status === 'active' && (b.blockCode === record.blockCode || b.ipAddress === record.targetValue)
    );
    if (linked) {
      linked.status = 'released';
      linked.updatedAt = ts;
    }
  } else {
    clearFailedPairAttemptsFor('login_id', record.targetValue);
  }

  recordAudit(
    'Block Released',
    `${record.blockCode} · ${record.targetValue}`,
    `Released active ${record.targetType === 'ip' ? 'IP' : 'Login ID'} block.`,
    'operator'
  );
  saveStore();
  res.json(record);
});

// --- AI Maintenance Agent Endpoints (server-side Gemini API) ---
function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function buildSecuritySnapshot() {
  return {
    capturedAt: nowIso(),
    servers: store.servers.map((s) => ({
      hostname: s.hostname,
      ipAddress: s.ipAddress,
      region: s.region,
      environment: s.environment,
      os: s.os,
      role: s.role,
      status: s.status,
      cpuUsage: s.cpuUsage,
      memoryUsage: s.memoryUsage,
      openPortsCount: s.openPortsCount,
      activeThreats: s.activeThreats,
      lastScanAt: s.lastScanAt,
    })),
    openThreats: store.threats
      .filter((t) => t.status === 'open' || t.status === 'investigating')
      .slice(0, 20)
      .map((t) => ({
        title: t.title,
        severity: t.severity,
        category: t.category,
        serverHostname: t.serverHostname,
        sourceIp: t.sourceIp,
        location: store.ipGeoCache[t.sourceIp]?.summary || 'Unknown',
        targetPort: t.targetPort,
        mitreId: t.mitreId,
        status: t.status,
        autoActionTaken: t.autoActionTaken,
      })),
    rulesSummary: {
      total: store.rules.length,
      enabled: store.rules.filter((r) => r.enabled).length,
      disabledNames: store.rules.filter((r) => !r.enabled).map((r) => r.name),
    },
    activeBlockedIds: store.blockedIds
      .filter((b) => b.status === 'active')
      .slice(0, 20)
      .map((b) => ({
        blockCode: b.blockCode,
        targetType: b.targetType,
        targetValue: b.targetValue,
        source: b.source,
        reason: b.reason,
        location: b.targetType === 'ip' ? store.ipGeoCache[b.targetValue]?.summary || '' : '',
      })),
    recentLogins: store.loginEvents.slice(0, 15).map((l) => ({
      adminLabel: l.adminLabel,
      status: l.status,
      ipAddress: l.ipAddress,
      location: l.location?.summary || store.ipGeoCache[l.ipAddress]?.summary || 'Unknown',
      device: l.device,
      stepSummary: l.stepSummary,
      createdAt: l.createdAt,
    })),
    recentAuditActions: store.auditLogs.slice(0, 12).map((a) => ({
      action: a.action,
      target: a.target,
      actorType: a.actorType,
      createdAt: a.createdAt,
    })),
  };
}

function formatGeminiError(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : 'AI service request failed.';
  if (msg.includes('API_KEY_INVALID') || msg.includes('PERMISSION_DENIED') || msg.includes('403')) {
    return {
      status: 403,
      message: 'Gemini API key was rejected. Check your key in Settings > Secrets.',
    };
  }
  if (msg.includes('RESOURCE_EXHAUSTED') || msg.includes('429')) {
    return {
      status: 429,
      message: 'Gemini API quota reached. Try again shortly or upgrade the key in Settings > Secrets.',
    };
  }
  return { status: 502, message: msg };
}

app.post('/api/ai/maintenance', requireAdmin, async (req: Request, res: Response) => {
  const ai = getGeminiClient();
  if (!ai) {
    res.status(503).json({
      error: 'Gemini API key is not configured. Open Settings > Secrets to set GEMINI_API_KEY.',
    });
    return;
  }

  const focus = clamp(req.body?.focus, 200);
  const snapshot = buildSecuritySnapshot();

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      store: false,
      system_instruction:
        'You are Bastion AI Maintenance Agent, a concise server security & infrastructure maintenance engineer. Analyze ONLY the supplied live telemetry snapshot. Return a practical healthScore (0-100 integer), a clear executive summary, concrete findings, and prioritized maintenance tasks. For actionType, use only: run_scan, block_ip, quarantine_host, review_threats, review_rules, or manual. Set target to the exact IP or hostname from the snapshot when applicable (otherwise empty string). Keep descriptions crisp and factual without inventing hosts or alerts.',
      input: `${focus ? `Operator focus: ${focus}\n\n` : ''}Live Bastion Security Snapshot:\n${JSON.stringify(snapshot)}`,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            healthScore: { type: 'integer', description: 'Overall security health score from 0 to 100.' },
            summary: { type: 'string', description: 'Concise 2-3 sentence maintenance summary.' },
            findings: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
                  area: { type: 'string' },
                  issue: { type: 'string' },
                  recommendation: { type: 'string' },
                },
                required: ['severity', 'area', 'issue', 'recommendation'],
              },
            },
            tasks: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  title: { type: 'string' },
                  priority: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
                  actionType: {
                    type: 'string',
                    enum: ['run_scan', 'block_ip', 'quarantine_host', 'review_threats', 'review_rules', 'manual'],
                  },
                  target: { type: 'string' },
                  detail: { type: 'string' },
                },
                required: ['title', 'priority', 'actionType', 'target', 'detail'],
              },
            },
          },
          required: ['healthScore', 'summary', 'findings', 'tasks'],
        },
      },
    });

    const rawText = interaction.output_text?.trim() || '';
    if (!rawText) {
      res.status(502).json({ error: 'AI agent returned an empty maintenance report.' });
      return;
    }

    const parsed = JSON.parse(rawText) as {
      healthScore?: number;
      summary?: string;
      findings?: Array<Partial<MaintenanceFinding>>;
      tasks?: Array<Partial<MaintenanceTask>>;
    };

    const allowedActionTypes = new Set([
      'run_scan',
      'block_ip',
      'quarantine_host',
      'review_threats',
      'review_rules',
      'manual',
    ]);

    const report: MaintenanceReport = {
      id: makeId('mnt'),
      healthScore: Math.max(
        0,
        Math.min(100, Math.round(typeof parsed.healthScore === 'number' ? parsed.healthScore : 50))
      ),
      summary: clamp(parsed.summary, 600) || 'Maintenance check completed.',
      findings: Array.isArray(parsed.findings)
        ? parsed.findings.slice(0, 8).map((f) => ({
            severity: VALID_SEVERITIES.includes(f.severity as ThreatSeverity)
              ? (f.severity as ThreatSeverity)
              : 'medium',
            area: clamp(f.area, 60) || 'Security',
            issue: clamp(f.issue, 300),
            recommendation: clamp(f.recommendation, 360),
          }))
        : [],
      tasks: Array.isArray(parsed.tasks)
        ? parsed.tasks.slice(0, 8).map((t) => ({
            id: makeId('tsk'),
            title: clamp(t.title, 100) || 'Maintenance task',
            priority: VALID_SEVERITIES.includes(t.priority as ThreatSeverity)
              ? (t.priority as ThreatSeverity)
              : 'medium',
            actionType: allowedActionTypes.has(String(t.actionType))
              ? (t.actionType as MaintenanceTask['actionType'])
              : 'manual',
            target: clamp(t.target, 100),
            detail: clamp(t.detail, 320),
            completed: false,
          }))
        : [],
      createdAt: nowIso(),
    };

    store.maintenanceReports.unshift(report);
    store.maintenanceReports = store.maintenanceReports.slice(0, 10);
    recordAudit(
      'AI Maintenance Check',
      `Score ${report.healthScore}/100`,
      `Generated ${report.findings.length} finding(s) and ${report.tasks.length} maintenance task(s).`,
      'automated'
    );
    saveStore();
    res.status(201).json(report);
  } catch (err) {
    const formatted = formatGeminiError(err);
    res.status(formatted.status).json({ error: formatted.message });
  }
});

app.post('/api/ai/maintenance/:reportId/tasks/:taskId/complete', requireAdmin, (req: Request, res: Response) => {
  const report = store.maintenanceReports.find((r) => r.id === req.params.reportId);
  if (!report) {
    res.status(404).json({ error: 'Maintenance report not found.' });
    return;
  }
  const task = report.tasks.find((t) => t.id === req.params.taskId);
  if (!task) {
    res.status(404).json({ error: 'Task not found.' });
    return;
  }
  task.completed = true;
  saveStore();
  res.json(report);
});

app.post('/api/ai/chat', requireAdmin, async (req: Request, res: Response) => {
  const ai = getGeminiClient();
  if (!ai) {
    res.status(503).json({
      error: 'Gemini API key is not configured. Open Settings > Secrets to set GEMINI_API_KEY.',
    });
    return;
  }

  const message = clamp(req.body?.message, 2000);
  if (!message) {
    res.status(400).json({ error: 'Enter a maintenance question or instruction.' });
    return;
  }

  const rawHistory = Array.isArray(req.body?.history) ? req.body.history.slice(-10) : [];
  const snapshot = buildSecuritySnapshot();

  const transcript = rawHistory
    .filter(
      (m: { role?: string; text?: string }) =>
        (m?.role === 'user' || m?.role === 'assistant') && typeof m?.text === 'string'
    )
    .map((m: { role: string; text: string }) => `${m.role === 'user' ? 'Admin' : 'AI Agent'}: ${m.text.slice(0, 1200)}`)
    .join('\n');

  const prompt = `${transcript ? `Prior conversation:\n${transcript}\n\n` : ''}Admin question: ${message}`;

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      store: false,
      system_instruction: `You are Bastion AI Maintenance Agent embedded inside a server security manager. Answer concisely in plain language with practical steps grounded strictly in this live workspace snapshot (do not fabricate servers, IPs, or alerts):\n${JSON.stringify(snapshot)}`,
      input: prompt,
    });

    res.json({ reply: interaction.output_text?.trim() || 'No response generated.' });
  } catch (err) {
    const formatted = formatGeminiError(err);
    res.status(formatted.status).json({ error: formatted.message });
  }
});

// Mount Vite middleware in dev or static dist/ in production
async function start() {
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Bastion server listening on http://localhost:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start Bastion server:', err);
  process.exit(1);
});
