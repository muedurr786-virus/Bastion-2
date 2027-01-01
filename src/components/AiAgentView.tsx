import { useMemo, useState } from 'react';
import {
  Bot,
  CheckCircle2,
  Play,
  Search,
  Send,
  ShieldAlert,
  Sparkles,
  XCircle,
} from 'lucide-react';
import type {
  AuditLog,
  IpLocation,
  LoginEvent,
  MaintenanceReport,
  MaintenanceTask,
  NavSection,
  ThreatAlert,
} from '../types/security';
import { formatExactTimestamp } from '../types/security';
import { SeverityText } from './StatusText';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
}

interface AiAgentViewProps {
  reports: MaintenanceReport[];
  auditLogs: AuditLog[];
  loginEvents: LoginEvent[];
  threats: ThreatAlert[];
  ipLocations: Record<string, IpLocation>;
  onTrackIp: (ip: string) => void;
  onRunMaintenance: (focus?: string) => Promise<MaintenanceReport>;
  onExecuteTask: (report: MaintenanceReport, task: MaintenanceTask) => Promise<void>;
  onChat: (
    message: string,
    history: Array<{ role: 'user' | 'assistant'; text: string }>
  ) => Promise<string>;
  onNavigate: (section: NavSection) => void;
  isRunningCheck: boolean;
}

const STARTER_PROMPTS = [
  'Summarize recent denied logins and locations',
  'Which server needs maintenance first?',
  'Review active Block IDs and firewall posture',
  'Suggest a daily security hardening checklist',
];

export function AiAgentView({
  reports,
  auditLogs,
  loginEvents,
  threats,
  ipLocations,
  onTrackIp,
  onRunMaintenance,
  onExecuteTask,
  onChat,
  onNavigate,
  isRunningCheck,
}: AiAgentViewProps) {
  const [focusInput, setFocusInput] = useState('');
  const [activeReportId, setActiveReportId] = useState<string>(reports[0]?.id || '');
  const [checkError, setCheckError] = useState<string | null>(null);
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);

  const [logTab, setLogTab] = useState<'audit' | 'login' | 'threat'>('audit');
  const [logQuery, setLogQuery] = useState('');

  const filteredAuditLogs = useMemo(() => {
    const q = logQuery.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter(
      (l) =>
        l.action.toLowerCase().includes(q) ||
        l.target.toLowerCase().includes(q) ||
        l.details.toLowerCase().includes(q) ||
        l.actorType.toLowerCase().includes(q)
    );
  }, [auditLogs, logQuery]);

  const filteredLoginLogs = useMemo(() => {
    const q = logQuery.trim().toLowerCase();
    if (!q) return loginEvents;
    return loginEvents.filter((l) => {
      const loc = l.location?.summary || ipLocations[l.ipAddress]?.summary || '';
      return (
        l.adminLabel.toLowerCase().includes(q) ||
        l.ipAddress.toLowerCase().includes(q) ||
        l.status.toLowerCase().includes(q) ||
        l.stepSummary.toLowerCase().includes(q) ||
        l.device.toLowerCase().includes(q) ||
        loc.toLowerCase().includes(q)
      );
    });
  }, [loginEvents, ipLocations, logQuery]);

  const filteredThreatLogs = useMemo(() => {
    const q = logQuery.trim().toLowerCase();
    if (!q) return threats;
    return threats.filter(
      (t) =>
        t.title.toLowerCase().includes(q) ||
        t.serverHostname.toLowerCase().includes(q) ||
        t.sourceIp.toLowerCase().includes(q) ||
        t.ruleName.toLowerCase().includes(q) ||
        t.rawLog.toLowerCase().includes(q)
    );
  }, [threats, logQuery]);

  const activeReport =
    reports.find((r) => r.id === activeReportId) || reports[0] || null;

  const handleRunCheck = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setCheckError(null);
    try {
      const next = await onRunMaintenance(focusInput.trim() || undefined);
      setActiveReportId(next.id);
      setFocusInput('');
    } catch (err) {
      setCheckError(err instanceof Error ? err.message : 'AI maintenance check failed.');
    }
  };

  const handleSendChat = async (overrideText?: string) => {
    const text = (overrideText ?? chatInput).trim();
    if (!text || chatLoading) return;
    setChatError(null);
    if (!overrideText) setChatInput('');

    const userMsg: ChatMessage = {
      id: `usr-${Date.now()}`,
      role: 'user',
      text,
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setChatLoading(true);
    try {
      const reply = await onChat(
        text,
        messages.slice(-8).map((m) => ({ role: m.role, text: m.text }))
      );
      setMessages((prev) => [
        ...prev,
        { id: `ast-${Date.now()}`, role: 'assistant', text: reply },
      ]);
    } catch (err) {
      setChatError(err instanceof Error ? err.message : 'Unable to reach AI maintenance agent.');
    } finally {
      setChatLoading(false);
    }
  };

  const actionButtonLabel = (task: MaintenanceTask): string => {
    if (task.actionType === 'run_scan') return 'Run Scan';
    if (task.actionType === 'block_ip') return 'Block IP';
    if (task.actionType === 'quarantine_host') return 'Quarantine Host';
    if (task.actionType === 'review_threats') return 'Open Threats';
    if (task.actionType === 'review_rules') return 'Open Rules';
    return 'Mark Done';
  };

  const scoreTone = (score: number) =>
    score >= 80
      ? 'text-emerald-600 dark:text-emerald-400'
      : score >= 55
      ? 'text-amber-600 dark:text-amber-400'
      : 'text-red-600 dark:text-red-400';

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleRunCheck}
        className="flex flex-col sm:flex-row sm:items-center gap-3"
      >
        <input
          type="text"
          value={focusInput}
          onChange={(e) => setFocusInput(e.target.value)}
          placeholder="Optional focus (e.g. brute-force logins, open ports, staging hosts)"
          className="flex-1 max-w-xl px-3.5 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
        />
        <button
          type="submit"
          disabled={isRunningCheck}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Sparkles className="w-3.5 h-3.5" />
          {isRunningCheck ? 'Analyzing Fleet...' : 'Run AI Maintenance Check'}
        </button>
      </form>

      {checkError && (
        <div
          role="alert"
          className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300"
        >
          {checkError}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Maintenance Health Report
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  AI analysis of live servers, threats, login history, and active Block IDs
                </p>
              </div>
              {reports.length > 1 && (
                <select
                  aria-label="Select maintenance report"
                  value={activeReport?.id || ''}
                  onChange={(e) => setActiveReportId(e.target.value)}
                  className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
                >
                  {reports.map((r) => (
                    <option key={r.id} value={r.id}>
                      {formatExactTimestamp(r.createdAt)} · Score {r.healthScore}
                    </option>
                  ))}
                </select>
              )}
            </div>

            {!activeReport ? (
              <div className="py-16 px-6 text-center">
                <Bot className="w-8 h-8 text-slate-400 mx-auto mb-3" />
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  No maintenance report generated yet
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-sm mx-auto">
                  Run an AI maintenance check to audit your fleet health, detect risk patterns, and produce actionable maintenance tasks.
                </p>
              </div>
            ) : (
              <div>
                <div className="px-6 py-5 border-b border-slate-100 dark:border-slate-800/80 flex flex-col sm:flex-row sm:items-center gap-5">
                  <div className="shrink-0">
                    <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      Health Score
                    </p>
                    <p
                      className={`font-display text-3xl font-semibold tabular-nums ${scoreTone(
                        activeReport.healthScore
                      )}`}
                    >
                      {activeReport.healthScore}
                      <span className="text-sm font-normal text-slate-400 dark:text-slate-500">
                        /100
                      </span>
                    </p>
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed">
                      {activeReport.summary}
                    </p>
                    <p className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-1.5">
                      Generated {formatExactTimestamp(activeReport.createdAt)}
                    </p>
                  </div>
                </div>

                {activeReport.findings.length > 0 && (
                  <div className="border-b border-slate-100 dark:border-slate-800/80">
                    <div className="px-6 py-3 border-b border-slate-100 dark:border-slate-800/70">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Findings ({activeReport.findings.length})
                      </h3>
                    </div>
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {activeReport.findings.map((f, idx) => (
                        <li key={idx} className="px-6 py-3.5 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                              {f.area}
                            </span>
                            <SeverityText severity={f.severity} />
                          </div>
                          <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                            {f.issue}
                          </p>
                          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                            Recommendation: {f.recommendation}
                          </p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div>
                  <div className="px-6 py-3 border-b border-slate-100 dark:border-slate-800/70">
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Maintenance Action Plan ({activeReport.tasks.length})
                    </h3>
                  </div>
                  {activeReport.tasks.length === 0 ? (
                    <p className="px-6 py-6 text-xs text-slate-500 dark:text-slate-400">
                      No urgent tasks identified.
                    </p>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {activeReport.tasks.map((task) => {
                        const isBusy = busyTaskId === task.id;
                        return (
                          <li
                            key={task.id}
                            className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                          >
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2.5">
                                <span
                                  className={`text-xs font-semibold ${
                                    task.completed
                                      ? 'line-through text-slate-400 dark:text-slate-500'
                                      : 'text-slate-900 dark:text-slate-100'
                                  }`}
                                >
                                  {task.title}
                                </span>
                                <SeverityText severity={task.priority} />
                              </div>
                              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                                {task.detail}
                                {task.target ? (
                                  <span className="font-mono text-slate-500 dark:text-slate-400">
                                    {' '}
                                    ({task.target})
                                  </span>
                                ) : null}
                              </p>
                            </div>
                            <div className="shrink-0">
                              {task.completed ? (
                                <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  Completed
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={async () => {
                                    if (task.actionType === 'review_threats') {
                                      onNavigate('threats');
                                      return;
                                    }
                                    if (task.actionType === 'review_rules') {
                                      onNavigate('rules');
                                      return;
                                    }
                                    setBusyTaskId(task.id);
                                    try {
                                      await onExecuteTask(activeReport, task);
                                    } finally {
                                      setBusyTaskId(null);
                                    }
                                  }}
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                                >
                                  <Play className="w-3 h-3" />
                                  {isBusy ? 'Applying...' : actionButtonLabel(task)}
                                </button>
                              )}
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </section>
        </div>

        <section className="xl:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl flex flex-col min-h-[540px] max-h-[700px] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              AI Maintenance Console
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Ask questions grounded in your live Bastion security data
            </p>
          </div>

          <div className="flex-1 p-5 space-y-4 overflow-y-auto">
            {messages.length === 0 ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Suggested checks:
                </p>
                <div className="space-y-2">
                  {STARTER_PROMPTS.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      onClick={() => void handleSendChat(prompt)}
                      className="w-full text-left px-3.5 py-2.5 text-xs text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 rounded-lg transition-colors"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  className={`text-xs leading-relaxed rounded-lg px-3.5 py-2.5 whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-blue-600 text-white ml-8'
                      : 'bg-slate-100 dark:bg-slate-800/80 text-slate-800 dark:text-slate-200 mr-4'
                  }`}
                >
                  {m.text}
                </div>
              ))
            )}
            {chatLoading && (
              <div className="text-xs text-slate-500 dark:text-slate-400">
                AI Agent is reviewing live telemetry...
              </div>
            )}
            {chatError && (
              <div className="flex items-start gap-2 text-xs text-red-600 dark:text-red-400">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{chatError}</span>
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSendChat();
            }}
            className="p-3 border-t border-slate-200 dark:border-slate-800 flex items-center gap-2"
          >
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about threats, blocked IPs, or maintenance..."
              className="flex-1 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
            <button
              type="submit"
              disabled={chatLoading || !chatInput.trim()}
              aria-label="Send message"
              className="inline-flex items-center justify-center w-9 h-9 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white shrink-0 transition-colors"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </section>
      </div>

      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Live Maintenance &amp; Security Logs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Full audit actions, login attempts with locations, and raw threat event logs
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={logQuery}
                onChange={(e) => setLogQuery(e.target.value)}
                placeholder="Filter logs..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 w-44"
              />
            </div>

            <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
              {(
                [
                  { id: 'audit', label: `Audit (${auditLogs.length})` },
                  { id: 'login', label: `Logins (${loginEvents.length})` },
                  { id: 'threat', label: `Threats (${threats.length})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setLogTab(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    logTab === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {logTab === 'audit' ? (
          filteredAuditLogs.length === 0 ? (
            <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching audit log entries.
            </p>
          ) : (
            <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-white dark:bg-[#111827] border-b border-slate-200 dark:border-slate-800">
                  <tr className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-6">Action</th>
                    <th className="py-2.5 px-4">Target</th>
                    <th className="py-2.5 px-4">Details</th>
                    <th className="py-2.5 px-4">Actor</th>
                    <th className="py-2.5 px-6 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
                  {filteredAuditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {log.action}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {log.target}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400 min-w-[260px]">
                        {log.details}
                      </td>
                      <td className="py-3 px-4 capitalize text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {log.actorType}
                      </td>
                      <td className="py-3 px-6 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatExactTimestamp(log.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : logTab === 'login' ? (
          filteredLoginLogs.length === 0 ? (
            <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching login log entries.
            </p>
          ) : (
            <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-white dark:bg-[#111827] border-b border-slate-200 dark:border-slate-800">
                  <tr className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-6">Admin ID</th>
                    <th className="py-2.5 px-4">Outcome</th>
                    <th className="py-2.5 px-4">IP Address</th>
                    <th className="py-2.5 px-4">Location</th>
                    <th className="py-2.5 px-4">Steps</th>
                    <th className="py-2.5 px-6 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
                  {filteredLoginLogs.map((ev) => {
                    const loc = ev.location?.summary || ipLocations[ev.ipAddress]?.summary || '—';
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => onTrackIp(ev.ipAddress)}
                        className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 cursor-pointer"
                      >
                        <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {ev.adminLabel}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          {ev.status === 'denied' ? (
                            <span className="inline-flex items-center gap-1 font-medium text-red-600 dark:text-red-400">
                              <XCircle className="w-3.5 h-3.5" />
                              Denied
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Verified
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {ev.ipAddress}
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {loc}
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-400 min-w-[260px]">
                          {ev.stepSummary}
                        </td>
                        <td className="py-3 px-6 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatExactTimestamp(ev.createdAt)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : filteredThreatLogs.length === 0 ? (
          <p className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
            No matching threat log entries.
          </p>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-[420px] overflow-y-auto">
            {filteredThreatLogs.map((t) => (
              <div key={t.id} className="px-6 py-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2.5 text-xs">
                    <SeverityText severity={t.severity} />
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {t.ruleName}
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400">
                      {t.serverHostname}
                    </span>
                    <button
                      type="button"
                      onClick={() => onTrackIp(t.sourceIp)}
                      className="font-mono text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      {t.sourceIp}
                    </button>
                  </div>
                  <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {formatExactTimestamp(t.createdAt)}
                  </span>
                </div>
                <pre className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
                  {t.rawLog}
                </pre>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
