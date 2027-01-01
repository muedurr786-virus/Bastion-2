import { ArrowRight, Plus, Radar, Server as ServerIcon, ShieldAlert } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  AuditLog,
  BlockedIp,
  DetectionRule,
  NavSection,
  ServerNode,
  ThreatAlert,
  ThreatCategory,
} from '../types/security';
import { CATEGORY_LABELS, formatRelativeTime } from '../types/security';
import { ServerStatusText, SeverityText, ThreatStatusText } from './StatusText';

interface OverviewViewProps {
  servers: ServerNode[];
  threats: ThreatAlert[];
  rules: DetectionRule[];
  blockedIps: BlockedIp[];
  auditLogs: AuditLog[];
  isSeeding: boolean;
  isScanning: boolean;
  onLoadSampleFleet: () => Promise<void>;
  onOpenAddServer: () => void;
  onRunFleetScan: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
  onInspectThreat: (threat: ThreatAlert) => void;
  onInspectServer: (server: ServerNode) => void;
  theme: 'light' | 'dark';
}

export function OverviewView({
  servers,
  threats,
  rules,
  blockedIps,
  auditLogs,
  isSeeding,
  isScanning,
  onLoadSampleFleet,
  onOpenAddServer,
  onRunFleetScan,
  onNavigate,
  onInspectThreat,
  onInspectServer,
  theme,
}: OverviewViewProps) {
  const openThreats = threats.filter((t) => t.status === 'open' || t.status === 'investigating');
  const criticalCount = openThreats.filter((t) => t.severity === 'critical').length;
  const healthyServers = servers.filter((s) => s.status === 'healthy').length;
  const quarantinedServers = servers.filter((s) => s.status === 'quarantined').length;
  const activeBlocks = blockedIps.filter((b) => b.status === 'active').length;
  const enabledRules = rules.filter((r) => r.enabled).length;

  const isEmpty = servers.length === 0 && rules.length === 0 && threats.length === 0;

  if (isEmpty) {
    return (
      <div className="max-w-3xl mx-auto py-16 px-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl p-10">
          <div className="w-11 h-11 rounded-lg bg-blue-600/10 text-blue-600 dark:text-blue-400 flex items-center justify-center mb-6">
            <ServerIcon className="w-5 h-5" />
          </div>
          <h2 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-50 mb-3">
            Initialize your security workspace
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-8 max-w-xl">
            Your workspace is empty and isolated to your account. Register your first server node
            manually, or load a sample fleet with 4 monitored servers, 6 automated detection rules,
            and active alerts to test rule scanning and containment workflows.
          </p>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onLoadSampleFleet}
              disabled={isSeeding}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              <Radar className="w-4 h-4" />
              {isSeeding ? 'Loading Sample Fleet...' : 'Load Sample Fleet'}
            </button>
            <button
              type="button"
              onClick={onOpenAddServer}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              <Plus className="w-4 h-4" />
              Add First Server
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Category distribution derived strictly from real Firestore threats
  const categoryMap = new Map<ThreatCategory, number>();
  for (const t of threats) {
    categoryMap.set(t.category, (categoryMap.get(t.category) || 0) + 1);
  }
  const categoryData = Array.from(categoryMap.entries())
    .map(([cat, count]) => ({
      category: CATEGORY_LABELS[cat],
      count,
      fill:
        cat === 'injection' || cat === 'privilege_escalation'
          ? '#DC2626'
          : cat === 'brute_force' || cat === 'exfiltration'
          ? '#D97706'
          : '#2563EB',
    }))
    .sort((a, b) => b.count - a.count);

  const severityBreakdown = [
    { label: 'Critical', count: openThreats.filter((t) => t.severity === 'critical').length, bar: 'bg-red-600' },
    { label: 'High', count: openThreats.filter((t) => t.severity === 'high').length, bar: 'bg-amber-500' },
    { label: 'Medium', count: openThreats.filter((t) => t.severity === 'medium').length, bar: 'bg-blue-500' },
    { label: 'Low', count: openThreats.filter((t) => t.severity === 'low').length, bar: 'bg-slate-400' },
  ];

  const topThreats = openThreats.slice(0, 5);
  const gridStroke = theme === 'dark' ? '#1E293B' : '#E2E8F0';
  const tickColor = theme === 'dark' ? '#94A3B8' : '#64748B';

  return (
    <div className="space-y-6">
      {/* KPI strip (single-elevation hairline surface) */}
      <section
        aria-label="Security posture summary"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800"
      >
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            Monitored Servers
          </p>
          <p className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {servers.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
            {healthyServers} healthy
            {quarantinedServers > 0 ? ` · ${quarantinedServers} quarantined` : ''}
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            Active Threats
          </p>
          <p className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {openThreats.length}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
            {criticalCount > 0 ? (
              <span className="text-red-600 dark:text-red-400 font-medium">
                {criticalCount} critical requiring action
              </span>
            ) : (
              'No critical open alerts'
            )}
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            Blocked IPs
          </p>
          <p className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {activeBlocks}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
            Active firewall denials
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            Enabled Rules
          </p>
          <p className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {enabledRules}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
            of {rules.length} configured signatures
          </p>
        </div>
      </section>

      {/* Main analytics split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <section className="xl:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl p-6 flex flex-col">
          <div className="flex items-center justify-between gap-4 mb-6">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Detections by Category
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Distribution across all recorded threat alerts in this workspace
              </p>
            </div>
            <button
              type="button"
              onClick={onRunFleetScan}
              disabled={isScanning || servers.length === 0 || enabledRules === 0}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Radar className="w-3.5 h-3.5" />
              {isScanning ? 'Scanning...' : 'Scan Fleet'}
            </button>
          </div>

          {categoryData.length > 0 ? (
            <div className="h-[240px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke={gridStroke} />
                  <XAxis
                    dataKey="category"
                    tick={{ fill: tickColor, fontSize: 12 }}
                    axisLine={{ stroke: gridStroke }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: tickColor, fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: theme === 'dark' ? 'rgba(30,41,59,0.5)' : 'rgba(241,245,249,0.8)' }}
                    contentStyle={{
                      backgroundColor: theme === 'dark' ? '#0F172A' : '#FFFFFF',
                      borderColor: theme === 'dark' ? '#334155' : '#CBD5E1',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: theme === 'dark' ? '#F8FAFC' : '#0F172A',
                    }}
                  />
                  <Bar dataKey="count" name="Detections" radius={[4, 4, 0, 0]} maxBarSize={56}>
                    {categoryData.map((entry) => (
                      <Cell key={entry.category} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex-1 min-h-[220px] flex flex-col items-center justify-center text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg p-6">
              <ShieldAlert className="w-6 h-6 text-slate-400 mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                No detections recorded yet
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Run a fleet scan or analyze a server log payload to evaluate active rules.
              </p>
            </div>
          )}
        </section>

        <section className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl p-6 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 mb-1">
              Open Alert Severity
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-6">
              Active items awaiting mitigation or dismissal
            </p>
            <div className="space-y-4">
              {severityBreakdown.map((item) => {
                const ratio = openThreats.length > 0 ? Math.round((item.count / openThreats.length) * 100) : 0;
                return (
                  <div key={item.label}>
                    <div className="flex items-center justify-between text-xs mb-1.5">
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        {item.label}
                      </span>
                      <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {item.count}
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${item.bar} transition-all duration-200`}
                        style={{ width: `${ratio}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Total recorded alerts: <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{threats.length}</span>
            </span>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              View queue
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </section>
      </div>

      {/* Priority Threat Queue & Audit Timeline */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
          <div className="px-6 py-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Priority Active Threats
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              All threats
            </button>
          </div>
          {topThreats.length === 0 ? (
            <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
              No active threats open. All monitored hosts are clear.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-6">Severity</th>
                    <th className="py-2.5 px-4">Detection</th>
                    <th className="py-2.5 px-4">Source IP</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-6 text-right">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                  {topThreats.map((threat) => (
                    <tr
                      key={threat.id}
                      onClick={() => onInspectThreat(threat)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-6">
                        <SeverityText severity={threat.severity} />
                      </td>
                      <td className="py-3 px-4 min-w-[200px]">
                        <p className="font-medium text-slate-900 dark:text-slate-100 truncate max-w-[300px]">
                          {threat.ruleName}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[300px]">
                          {threat.serverHostname} · {threat.mitreId}
                        </p>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {threat.sourceIp}
                      </td>
                      <td className="py-3 px-4">
                        <ThreatStatusText status={threat.status} />
                      </td>
                      <td className="py-3 px-6 text-right font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatRelativeTime(threat.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden flex flex-col">
          <div className="px-6 py-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Recent Activity
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('firewall')}
              className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              Audit log
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 flex-1">
            {auditLogs.length === 0 ? (
              <p className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                No security actions logged yet.
              </p>
            ) : (
              auditLogs.slice(0, 5).map((log) => (
                <div key={log.id} className="px-6 py-3.5">
                  <div className="flex items-center justify-between gap-3 mb-1">
                    <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {log.action}
                    </p>
                    <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                      {formatRelativeTime(log.createdAt)}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed line-clamp-2">
                    {log.details}
                  </p>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Fleet posture summary */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        <div className="px-6 py-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Server Fleet Posture
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('servers')}
            className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
          >
            Manage fleet
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-6">Hostname</th>
                <th className="py-2.5 px-4">Environment</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4 text-right">CPU</th>
                <th className="py-2.5 px-4 text-right">Memory</th>
                <th className="py-2.5 px-6 text-right">Open Threats</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
              {servers.slice(0, 6).map((srv) => (
                <tr
                  key={srv.id}
                  onClick={() => onInspectServer(srv)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                >
                  <td className="py-3 px-6">
                    <p className="font-medium text-slate-900 dark:text-slate-100">{srv.hostname}</p>
                    <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {srv.ipAddress} · {srv.region}
                    </p>
                  </td>
                  <td className="py-3 px-4 text-xs capitalize text-slate-600 dark:text-slate-400">
                    {srv.environment}
                  </td>
                  <td className="py-3 px-4">
                    <ServerStatusText status={srv.status} />
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                    {srv.cpuUsage}%
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                    {srv.memoryUsage}%
                  </td>
                  <td className="py-3 px-6 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                    {srv.activeThreats}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
