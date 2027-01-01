import type { DetectionRule, ServerNode, ThreatCategory, ThreatSeverity } from '../types/security';
import { clampString, VALIDATION } from '../types/security';

export interface LogAnalysisMatch {
  ruleId: string;
  ruleName: string;
  severity: ThreatSeverity;
  category: ThreatCategory;
  mitreId: string;
  autoAction: DetectionRule['autoAction'];
  matchedLines: string[];
  matchCount: number;
  thresholdMet: boolean;
  sourceIp: string;
  targetPort: number;
  title: string;
  description: string;
  rawLog: string;
}

export interface LogPreset {
  id: string;
  label: string;
  summary: string;
  content: string;
}

export const LOG_PRESETS: LogPreset[] = [
  {
    id: 'ssh-brute',
    label: 'SSH Brute Force',
    summary: 'Repeated failed root login attempts from 185.220.101.47',
    content: [
      'Jan 01 00:48:11 prod-api-01 sshd[19241]: Failed password for invalid user admin from 185.220.101.47 port 51204 ssh2',
      'Jan 01 00:48:13 prod-api-01 sshd[19244]: Failed password for root from 185.220.101.47 port 51218 ssh2',
      'Jan 01 00:48:15 prod-api-01 sshd[19249]: Failed password for root from 185.220.101.47 port 51225 ssh2',
      'Jan 01 00:48:18 prod-api-01 sshd[19252]: Failed password for invalid user deploy from 185.220.101.47 port 51240 ssh2',
      'Jan 01 00:48:20 prod-api-01 sshd[19256]: Failed password for root from 185.220.101.47 port 51251 ssh2',
    ].join('\n'),
  },
  {
    id: 'sqli-probe',
    label: 'SQL Injection',
    summary: 'Union-based SQL injection attempts against /api/orders',
    content: [
      '198.51.100.84 - - [01/Jan/2027:00:50:02 +0000] "GET /api/orders?id=412%20UNION%20SELECT%20username,password_hash%20FROM%20users-- HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
      '198.51.100.84 - - [01/Jan/2027:00:50:04 +0000] "POST /api/login HTTP/1.1" 401 214 "-" "Mozilla/5.0" body="user=admin\' OR \'1\'=\'1"',
    ].join('\n'),
  },
  {
    id: 'priv-esc',
    label: 'Privilege Escalation',
    summary: 'Unauthorized sudoers modification and shell spawn',
    content: [
      'Jan 01 00:51:09 prod-db-01 sudo[28411]: svc-backup : command not allowed ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c chmod +s /bin/bash',
      'Jan 01 00:51:10 prod-db-01 auditd[902]: type=SYSCALL msg=audit(1798793470.112:894): arch=c000003e syscall=chmod success=yes exe="/usr/bin/chmod" subj=unconfined',
    ].join('\n'),
  },
  {
    id: 'port-scan',
    label: 'Port Sweep',
    summary: 'Rapid SYN scan probing internal service ports',
    content: [
      'Jan 01 00:52:01 edge-gw-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.148.10.92 DST=10.0.1.4 PROTO=TCP SPT=41822 DPT=22 SYN',
      'Jan 01 00:52:01 edge-gw-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.148.10.92 DST=10.0.1.4 PROTO=TCP SPT=41823 DPT=2375 SYN',
      'Jan 01 00:52:01 edge-gw-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.148.10.92 DST=10.0.1.4 PROTO=TCP SPT=41824 DPT=5432 SYN',
      'Jan 01 00:52:02 edge-gw-01 kernel: [UFW BLOCK] IN=eth0 SRC=45.148.10.92 DST=10.0.1.4 PROTO=TCP SPT=41825 DPT=6379 SYN',
    ].join('\n'),
  },
  {
    id: 'clean',
    label: 'Clean Traffic',
    summary: 'Routine health checks with zero rule matches',
    content: [
      '10.0.0.12 - - [01/Jan/2027:00:53:00 +0000] "GET /healthz HTTP/1.1" 200 15 "-" "kube-probe/1.30"',
      'Jan 01 00:53:04 prod-api-01 systemd[1]: Started Logrotate maintenance task.',
    ].join('\n'),
  },
];

export function isValidRegexPattern(pattern: string): boolean {
  if (!pattern || pattern.length < 2 || pattern.length > VALIDATION.PATTERN_MAX) return false;
  try {
    new RegExp(pattern, 'i');
    return true;
  } catch {
    return false;
  }
}

export function extractSourceIp(text: string): string {
  const srcMatch = text.match(/SRC=(\d{1,3}(?:\.\d{1,3}){3})/i);
  if (srcMatch?.[1]) return srcMatch[1];

  const fromMatch = text.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/i);
  if (fromMatch?.[1]) return fromMatch[1];

  const genericMatch = text.match(/\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/);
  if (genericMatch?.[1]) return genericMatch[1];

  return '198.51.100.14';
}

export function extractTargetPort(text: string, category: ThreatCategory): number {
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

  switch (category) {
    case 'brute_force':
      return 22;
    case 'injection':
      return 443;
    case 'port_scan':
      return 2375;
    case 'privilege_escalation':
      return 0;
    case 'exfiltration':
      return 443;
    case 'malware':
      return 4444;
    default:
      return 443;
  }
}

export function analyzeLogPayload(
  rawInput: string,
  rules: DetectionRule[],
  serverHostname: string
): LogAnalysisMatch[] {
  const lines = rawInput
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) return [];

  const matches: LogAnalysisMatch[] = [];

  for (const rule of rules) {
    if (!rule.enabled) continue;
    let regex: RegExp;
    try {
      regex = new RegExp(rule.pattern, 'i');
    } catch {
      continue;
    }

    const matchedLines = lines.filter((line) => regex.test(line));
    if (matchedLines.length === 0) continue;

    const sampleText = matchedLines.join('\n');
    const sourceIp = extractSourceIp(sampleText);
    const targetPort = extractTargetPort(sampleText, rule.category);
    const thresholdMet = matchedLines.length >= rule.threshold;

    matches.push({
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      category: rule.category,
      mitreId: rule.mitreId,
      autoAction: rule.autoAction,
      matchedLines,
      matchCount: matchedLines.length,
      thresholdMet,
      sourceIp,
      targetPort,
      title: clampString(`${rule.name} on ${serverHostname}`, VALIDATION.TITLE_MAX),
      description: clampString(
        `Matched ${matchedLines.length} log line${matchedLines.length === 1 ? '' : 's'} against rule "${rule.name}" (threshold ${rule.threshold}/${rule.windowSeconds}s) from ${sourceIp}.`,
        VALIDATION.DESC_MAX
      ),
      rawLog: clampString(matchedLines.slice(0, 6).join('\n'), VALIDATION.RAW_LOG_MAX),
    });
  }

  return matches;
}

export interface FleetScanResult {
  server: ServerNode;
  nextCpu: number;
  nextMemory: number;
  detectedMatch: LogAnalysisMatch | null;
}

const SCAN_SCENARIOS: Array<{
  category: ThreatCategory;
  sourceIps: string[];
  makeLog: (host: string, ip: string) => string;
}> = [
  {
    category: 'brute_force',
    sourceIps: ['185.220.101.47', '91.240.118.168', '194.26.135.89'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:12 ${host} sshd[24109]: Failed password for root from ${ip} port 53210 ssh2\nJan 01 00:54:14 ${host} sshd[24112]: Failed password for invalid user admin from ${ip} port 53218 ssh2`,
  },
  {
    category: 'injection',
    sourceIps: ['198.51.100.84', '203.0.113.42', '104.244.72.11'],
    makeLog: (_host, ip) =>
      `${ip} - - [01/Jan/2027:00:54:21 +0000] "GET /api/search?q=' UNION SELECT token FROM sessions-- HTTP/1.1" 403 421 "-" "sqlmap/1.8"`,
  },
  {
    category: 'port_scan',
    sourceIps: ['45.148.10.92', '162.142.125.19', '89.248.165.172'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:30 ${host} kernel: [UFW BLOCK] IN=eth0 SRC=${ip} DST=10.0.1.9 PROTO=TCP DPT=5432 SYN`,
  },
  {
    category: 'exfiltration',
    sourceIps: ['203.0.113.199', '192.0.2.77'],
    makeLog: (host, ip) =>
      `Jan 01 00:54:41 ${host} egress-guard[1120]: Anomalous outbound transfer 1.8GB to ${ip} port 443 via curl`,
  },
];

export function evaluateFleetScan(
  servers: ServerNode[],
  rules: DetectionRule[],
  targetServerId?: string
): FleetScanResult[] {
  const activeRules = rules.filter((r) => r.enabled);
  const targets = targetServerId
    ? servers.filter((s) => s.id === targetServerId)
    : servers.filter((s) => s.status !== 'quarantined');

  return targets.map((server, idx) => {
    const jitterCpu = Math.round(Math.max(8, Math.min(96, server.cpuUsage + ((idx % 2 === 0 ? 1 : -1) * 4))));
    const jitterMem = Math.round(Math.max(18, Math.min(94, server.memoryUsage + ((idx % 3 === 0 ? 2 : -1) * 3))));

    // Produce a deterministic finding on the primary scanned target (or every 3rd host during fleet scans)
    const shouldInspectScenario = Boolean(targetServerId) || idx === 0 || server.cpuUsage >= 78;
    let detectedMatch: LogAnalysisMatch | null = null;

    if (shouldInspectScenario && activeRules.length > 0) {
      const scenario = SCAN_SCENARIOS[(idx + server.hostname.length) % SCAN_SCENARIOS.length];
      const sourceIp = scenario.sourceIps[server.hostname.length % scenario.sourceIps.length];
      const log = scenario.makeLog(server.hostname, sourceIp);
      const ruleMatches = analyzeLogPayload(log, activeRules, server.hostname);
      if (ruleMatches.length > 0) {
        detectedMatch = ruleMatches[0];
      } else if (server.cpuUsage >= 80) {
        const anomalyRule = activeRules.find((r) => r.category === 'anomaly') || activeRules[0];
        detectedMatch = {
          ruleId: anomalyRule.id,
          ruleName: anomalyRule.name,
          severity: anomalyRule.severity,
          category: anomalyRule.category,
          mitreId: anomalyRule.mitreId,
          autoAction: anomalyRule.autoAction,
          matchedLines: [`cpu=${jitterCpu}% baseline=34% host=${server.hostname}`],
          matchCount: 1,
          thresholdMet: true,
          sourceIp: server.ipAddress,
          targetPort: 0,
          title: clampString(`High CPU anomaly on ${server.hostname}`, VALIDATION.TITLE_MAX),
          description: clampString(
            `Host utilization reached ${jitterCpu}% during automated posture sweep, exceeding baseline expectations.`,
            VALIDATION.DESC_MAX
          ),
          rawLog: clampString(
            `Jan 01 00:54:55 ${server.hostname} node-agent[440]: ALERT cpu_percent=${jitterCpu} mem_percent=${jitterMem} open_ports=${server.openPortsCount}`,
            VALIDATION.RAW_LOG_MAX
          ),
        };
      }
    }

    return {
      server,
      nextCpu: jitterCpu,
      nextMemory: jitterMem,
      detectedMatch,
    };
  });
}
