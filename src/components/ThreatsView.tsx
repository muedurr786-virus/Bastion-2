import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  FileSearch,
  Search,
  ShieldAlert,
  ShieldOff,
  X,
  XCircle,
} from 'lucide-react';
import {
  analyzeLogPayload,
  LOG_PRESETS,
  type LogAnalysisMatch,
} from '../lib/detectionEngine';
import type {
  BlockedIp,
  DetectionRule,
  ServerNode,
  ThreatAlert,
  ThreatSeverity,
  ThreatStatus,
} from '../types/security';
import {
  AUTO_ACTION_LABELS,
  CATEGORY_LABELS,
  formatExactTimestamp,
  formatRelativeTime,
} from '../types/security';
import { SeverityText, ThreatStatusText } from './StatusText';

interface ThreatsViewProps {
  threats: ThreatAlert[];
  servers: ServerNode[];
  rules: DetectionRule[];
  blockedIps: BlockedIp[];
  selectedThreat: ThreatAlert | null;
  onSelectThreat: (threat: ThreatAlert | null) => void;
  onUpdateStatus: (threat: ThreatAlert, nextStatus: ThreatStatus) => Promise<void>;
  onBlockIp: (threat: ThreatAlert) => Promise<void>;
  onQuarantineHost: (threat: ThreatAlert) => Promise<void>;
  onTrackIp: (ipAddress: string) => void;
  onIngestAnalysis: (server: ServerNode, matches: LogAnalysisMatch[]) => Promise<void>;
  analyzerOpen: boolean;
  onSetAnalyzerOpen: (open: boolean) => void;
}

export function ThreatsView({
  threats,
  servers,
  rules,
  blockedIps,
  selectedThreat,
  onSelectThreat,
  onUpdateStatus,
  onBlockIp,
  onQuarantineHost,
  onTrackIp,
  onIngestAnalysis,
  analyzerOpen,
  onSetAnalyzerOpen,
}: ThreatsViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | ThreatStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | ThreatSeverity>('all');
  const [actionBusy, setActionBusy] = useState(false);

  // Log analyzer modal state
  const [targetServerId, setTargetServerId] = useState('');
  const [rawLogInput, setRawLogInput] = useState(LOG_PRESETS[0].content);
  const [analysisResults, setAnalysisResults] = useState<LogAnalysisMatch[] | null>(null);
  const [isIngesting, setIsIngesting] = useState(false);

  const activeBlockedSet = useMemo(() => {
    const set = new Set<string>();
    for (const blk of blockedIps) {
      if (blk.status === 'active') set.add(blk.ipAddress);
    }
    return set;
  }, [blockedIps]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return threats.filter((t) => {
      if (statusFilter !== 'all' && t.status !== statusFilter) return false;
      if (severityFilter !== 'all' && t.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        t.title.toLowerCase().includes(q) ||
        t.ruleName.toLowerCase().includes(q) ||
        t.serverHostname.toLowerCase().includes(q) ||
        t.sourceIp.toLowerCase().includes(q) ||
        t.mitreId.toLowerCase().includes(q)
      );
    });
  }, [threats, search, statusFilter, severityFilter]);

  const resolvedTargetServer =
    servers.find((s) => s.id === targetServerId) || servers[0] || null;

  const handleRunAnalysis = () => {
    if (!resolvedTargetServer) return;
    const matches = analyzeLogPayload(rawLogInput, rules, resolvedTargetServer.hostname);
    setAnalysisResults(matches);
  };

  const handleCommitAnalysis = async () => {
    if (!resolvedTargetServer || !analysisResults || analysisResults.length === 0) return;
    setIsIngesting(true);
    try {
      await onIngestAnalysis(resolvedTargetServer, analysisResults);
      setAnalysisResults(null);
      onSetAnalyzerOpen(false);
    } finally {
      setIsIngesting(false);
    }
  };

  const isSelectedTerminal =
    selectedThreat?.status === 'mitigated' || selectedThreat?.status === 'dismissed';

  const selectedIpBlocked = selectedThreat
    ? activeBlockedSet.has(selectedThreat.sourceIp)
    : false;

  const selectedServerObj = selectedThreat
    ? servers.find((s) => s.id === selectedThreat.serverId)
    : undefined;

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 flex-1">
          <div className="relative flex-1 min-w-[220px] max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rule, host, IP, MITRE..."
              className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/70 overflow-x-auto max-w-full">
            {(['all', 'open', 'investigating', 'mitigated', 'dismissed'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 capitalize ${
                  statusFilter === st
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <select
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as 'all' | ThreatSeverity)}
          className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500 shrink-0"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      {/* Table */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <ShieldAlert className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {threats.length === 0 ? 'No threats detected' : 'No threats match these filters'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-5">
              {threats.length === 0
                ? 'Paste raw server logs into the analyzer or run a fleet scan to test your rules.'
                : 'Try clearing the search query or switching status filter.'}
            </p>
            {threats.length === 0 && servers.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setAnalysisResults(null);
                  onSetAnalyzerOpen(true);
                }}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <FileSearch className="w-4 h-4" />
                Analyze Log Payload
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Severity</th>
                  <th className="py-3 px-4">Threat</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Source IP</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-6 text-right">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                {filtered.map((threat) => (
                  <tr
                    key={threat.id}
                    onClick={() => onSelectThreat(threat)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-6">
                      <SeverityText severity={threat.severity} />
                    </td>
                    <td className="py-3 px-4 min-w-[220px]">
                      <p className="font-medium text-slate-900 dark:text-slate-100 truncate max-w-[320px]">
                        {threat.ruleName}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[320px]">
                        {threat.serverHostname} · {threat.mitreId}
                        {threat.autoActionTaken === 'ip_blocked' ? ' · IP blocked' : ''}
                        {threat.autoActionTaken === 'host_quarantined' ? ' · Host quarantined' : ''}
                      </p>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {CATEGORY_LABELS[threat.category]}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {threat.sourceIp}
                      {threat.targetPort > 0 ? `:${threat.targetPort}` : ''}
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
      </div>

      {/* Threat Detail Drawer */}
      {selectedThreat && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => onSelectThreat(null)}
            aria-hidden="true"
          />
          <div className="relative z-10 w-full max-w-xl h-full bg-white dark:bg-[#0F172A] border-l border-slate-200 dark:border-slate-800 overflow-y-auto p-6 flex flex-col">
            <div className="flex items-start justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
              <div className="min-w-0">
                <div className="flex items-center gap-3 text-xs">
                  <SeverityText severity={selectedThreat.severity} />
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                  <ThreatStatusText status={selectedThreat.status} />
                </div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-50 mt-2.5">
                  {selectedThreat.title}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {CATEGORY_LABELS[selectedThreat.category]} · {selectedThreat.mitreId} · {formatExactTimestamp(selectedThreat.createdAt)}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close threat inspector"
                onClick={() => onSelectThreat(null)}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="py-5 border-b border-slate-200 dark:border-slate-800">
              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                {selectedThreat.description}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-4 py-5 border-b border-slate-200 dark:border-slate-800 text-xs">
              <div>
                <p className="text-slate-500 dark:text-slate-400">Target Host</p>
                <p className="font-medium text-slate-900 dark:text-slate-100 mt-1">
                  {selectedThreat.serverHostname}
                </p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Source IP / Port</p>
                <div className="flex items-center gap-2 mt-1">
                  <p className="font-mono text-slate-900 dark:text-slate-100">
                    {selectedThreat.sourceIp}
                    {selectedThreat.targetPort > 0 ? `:${selectedThreat.targetPort}` : ''}
                  </p>
                  <button
                    type="button"
                    onClick={() => onTrackIp(selectedThreat.sourceIp)}
                    className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                  >
                    Trace IP
                  </button>
                </div>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Matched Rule</p>
                <p className="font-medium text-slate-900 dark:text-slate-100 mt-1">
                  {selectedThreat.ruleName}
                </p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Response State</p>
                <p className="font-medium text-slate-900 dark:text-slate-100 mt-1">
                  {selectedThreat.autoActionTaken === 'ip_blocked'
                    ? 'Source IP blocked'
                    : selectedThreat.autoActionTaken === 'host_quarantined'
                    ? 'Host quarantined'
                    : 'Alert raised'}
                </p>
              </div>
            </div>

            {/* Raw log excerpt */}
            <div className="py-5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-2.5">
                Raw Log Evidence
              </h3>
              <pre className="p-4 rounded-lg bg-slate-900 text-slate-100 font-mono text-xs leading-relaxed overflow-x-auto whitespace-pre-wrap break-all border border-slate-800">
                {selectedThreat.rawLog}
              </pre>
            </div>

            {/* Containment & triage actions */}
            <div className="py-5 space-y-4">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Response Actions
              </h3>

              {isSelectedTerminal ? (
                <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  This alert is closed as <span className="font-medium">{selectedThreat.status}</span> and locked for audit integrity.
                </p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {selectedThreat.status === 'open' && (
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={async () => {
                        setActionBusy(true);
                        try {
                          await onUpdateStatus(selectedThreat, 'investigating');
                        } finally {
                          setActionBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-950/30 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      Mark Investigating
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={actionBusy || selectedIpBlocked}
                    onClick={async () => {
                      setActionBusy(true);
                      try {
                        await onBlockIp(selectedThreat);
                      } finally {
                        setActionBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    <ShieldOff className="w-3.5 h-3.5" />
                    {selectedIpBlocked ? 'Source IP Blocked' : 'Block Source IP'}
                  </button>

                  {selectedServerObj && selectedServerObj.status !== 'quarantined' && (
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={async () => {
                        setActionBusy(true);
                        try {
                          await onQuarantineHost(selectedThreat);
                        } finally {
                          setActionBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      Quarantine Host
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={async () => {
                      setActionBusy(true);
                      try {
                        await onUpdateStatus(selectedThreat, 'mitigated');
                      } finally {
                        setActionBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Mark Mitigated
                  </button>

                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={async () => {
                      setActionBusy(true);
                      try {
                        await onUpdateStatus(selectedThreat, 'dismissed');
                      } finally {
                        setActionBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    Dismiss
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Interactive Log Analyzer Modal */}
      {analyzerOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => onSetAnalyzerOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex items-start justify-between gap-4 pb-3 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
                  Analyze Server Log Payload
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Evaluate raw log lines against your enabled detection rules and auto-block policies.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close log analyzer"
                onClick={() => onSetAnalyzerOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {servers.length === 0 ? (
              <p className="text-sm text-amber-600 dark:text-amber-400">
                Add at least one server before ingesting log analysis results.
              </p>
            ) : (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <label className="block">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Target Server
                    </span>
                    <select
                      value={resolvedTargetServer?.id || ''}
                      onChange={(e) => setTargetServerId(e.target.value)}
                      className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                    >
                      {servers.map((srv) => (
                        <option key={srv.id} value={srv.id}>
                          {srv.hostname} ({srv.ipAddress})
                        </option>
                      ))}
                    </select>
                  </label>

                  <div>
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300 block mb-1">
                      Sample Log Scenarios
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {LOG_PRESETS.map((preset) => (
                        <button
                          key={preset.id}
                          type="button"
                          onClick={() => {
                            setRawLogInput(preset.content);
                            setAnalysisResults(null);
                          }}
                          className="px-2.5 py-1.5 text-[11px] font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <label className="block">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Raw Logs (syslog, nginx, sshd, auditd, ufw)
                  </span>
                  <textarea
                    rows={6}
                    value={rawLogInput}
                    onChange={(e) => {
                      setRawLogInput(e.target.value);
                      setAnalysisResults(null);
                    }}
                    className="mt-1 w-full p-3 text-xs font-mono leading-relaxed rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </label>

                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Evaluating {rules.filter((r) => r.enabled).length} enabled rule(s)
                  </span>
                  <button
                    type="button"
                    onClick={handleRunAnalysis}
                    className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    <FileSearch className="w-4 h-4" />
                    Evaluate Rules
                  </button>
                </div>

                {analysisResults !== null && (
                  <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                    {analysisResults.length === 0 ? (
                      <div className="p-4 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 text-xs text-emerald-800 dark:text-emerald-300">
                        No enabled detection rules matched this log payload. Traffic appears clean.
                      </div>
                    ) : (
                      <>
                        <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          Matched {analysisResults.length} detection rule{analysisResults.length === 1 ? '' : 's'}
                        </p>
                        <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                          {analysisResults.map((match) => (
                            <div key={match.ruleId} className="p-4 space-y-1.5">
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2.5">
                                  <SeverityText severity={match.severity} />
                                  <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                                    {match.ruleName}
                                  </span>
                                </div>
                                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                                  {match.mitreId}
                                </span>
                              </div>
                              <p className="text-xs text-slate-600 dark:text-slate-400">
                                Source IP <span className="font-mono text-slate-900 dark:text-slate-200">{match.sourceIp}</span>
                                {' · '}
                                {match.matchCount} matched line{match.matchCount === 1 ? '' : 's'}
                                {' · '}
                                Policy: {AUTO_ACTION_LABELS[match.autoAction]}
                              </p>
                            </div>
                          ))}
                        </div>
                        <div className="flex justify-end pt-2">
                          <button
                            type="button"
                            disabled={isIngesting}
                            onClick={handleCommitAnalysis}
                            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-red-600 hover:bg-red-700 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
                          >
                            {isIngesting ? 'Ingesting...' : 'Record Alerts & Apply Policies'}
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
