import { useMemo, useState } from 'react';
import { Plus, Search, ShieldOff, X } from 'lucide-react';
import type { AuditLog, BlockedIp, BlockStatus, ServerNode } from '../types/security';
import {
  formatExactTimestamp,
  formatRelativeTime,
  isValidIpv4OrCidr,
  VALIDATION,
} from '../types/security';
import { BlockStatusText } from './StatusText';

interface FirewallViewProps {
  blockedIps: BlockedIp[];
  auditLogs: AuditLog[];
  servers: ServerNode[];
  onAddManualBlock: (input: {
    ipAddress: string;
    reason: string;
    serverHostname: string;
  }) => Promise<void>;
  onReleaseIp: (entry: BlockedIp) => Promise<void>;
  modalOpen: boolean;
  onSetModalOpen: (open: boolean) => void;
}

export function FirewallView({
  blockedIps,
  auditLogs,
  servers,
  onAddManualBlock,
  onReleaseIp,
  modalOpen,
  onSetModalOpen,
}: FirewallViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | BlockStatus>('all');
  const [ipInput, setIpInput] = useState('');
  const [reason, setReason] = useState('');
  const [serverHostname, setServerHostname] = useState('All hosts');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return blockedIps.filter((blk) => {
      if (statusFilter !== 'all' && blk.status !== statusFilter) return false;
      if (!q) return true;
      return (
        (blk.blockCode || '').toLowerCase().includes(q) ||
        blk.ipAddress.toLowerCase().includes(q) ||
        blk.reason.toLowerCase().includes(q) ||
        blk.serverHostname.toLowerCase().includes(q)
      );
    });
  }, [blockedIps, search, statusFilter]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const ip = ipInput.trim();
    const r = reason.trim();

    if (!isValidIpv4OrCidr(ip)) {
      setFormError('Enter a valid IPv4, IPv6, or CIDR address (e.g. 203.0.113.0/24).');
      return;
    }
    if (r.length < VALIDATION.REASON_MIN) {
      setFormError('Provide a brief reason for blocking this address.');
      return;
    }

    setIsSaving(true);
    try {
      await onAddManualBlock({
        ipAddress: ip,
        reason: r,
        serverHostname: serverHostname || 'All hosts',
      });
      setIpInput('');
      setReason('');
      setServerHostname('All hosts');
      onSetModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to block IP address.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Block ID, IP, CIDR, reason..."
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>

        <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/70">
          {(['all', 'active', 'released'] as const).map((st) => (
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

      {/* Blocklist Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <ShieldOff className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {blockedIps.length === 0 ? 'Firewall blocklist is empty' : 'No matching entries'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-5">
              Automated block policies and manual firewall denials appear here.
            </p>
            {blockedIps.length === 0 && (
              <button
                type="button"
                onClick={() => onSetModalOpen(true)}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-4 h-4" />
                Block IP Address
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Block ID</th>
                  <th className="py-3 px-4">IP / CIDR</th>
                  <th className="py-3 px-4">Reason</th>
                  <th className="py-3 px-4">Origin</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Added</th>
                  <th className="py-3 px-6 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                {filtered.map((entry) => (
                  <tr
                    key={entry.id}
                    className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                  >
                    <td className="py-3 px-6 font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {entry.blockCode || entry.id.slice(0, 10).toUpperCase()}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {entry.ipAddress}
                    </td>
                    <td className="py-3 px-4 min-w-[220px]">
                      <p className="text-xs text-slate-700 dark:text-slate-300">{entry.reason}</p>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Scope: {entry.serverHostname}
                      </p>
                    </td>
                    <td className="py-3 px-4 text-xs capitalize text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {entry.source}
                    </td>
                    <td className="py-3 px-4">
                      <BlockStatusText status={entry.status} />
                    </td>
                    <td className="py-3 px-4 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(entry.createdAt)}
                    </td>
                    <td className="py-3 px-6 text-right">
                      {entry.status === 'active' ? (
                        <button
                          type="button"
                          onClick={() => onReleaseIp(entry)}
                          className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                        >
                          Release
                        </button>
                      ) : (
                        <span className="text-xs text-slate-400 dark:text-slate-500">Closed</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Append-only Audit Trail */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Security Action Audit Log
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Append-only history of automated detections and operator containment actions
          </p>
        </div>
        {auditLogs.length === 0 ? (
          <p className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No audit events recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-6">Action</th>
                  <th className="py-2.5 px-4">Target</th>
                  <th className="py-2.5 px-4">Details</th>
                  <th className="py-2.5 px-4">Actor</th>
                  <th className="py-2.5 px-6 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {log.target}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400 min-w-[240px]">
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
        )}
      </section>

      {/* Add Manual Block Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => onSetModalOpen(false)}
            aria-hidden="true"
          />
          <form
            onSubmit={handleSubmit}
            className="relative z-10 w-full max-w-md bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
                Block IP Address
              </h2>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => onSetModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                IP Address or CIDR Block
              </span>
              <input
                type="text"
                required
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder="203.0.113.45"
                className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Scope
              </span>
              <select
                value={serverHostname}
                onChange={(e) => setServerHostname(e.target.value)}
                className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                <option value="All hosts">All hosts</option>
                {servers.map((srv) => (
                  <option key={srv.id} value={srv.hostname}>
                    {srv.hostname}
                  </option>
                ))}
              </select>
            </label>

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Reason
              </span>
              <textarea
                rows={3}
                required
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Repeated unauthorized scanning against public ingress."
                className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
            </label>

            {formError && (
              <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                {formError}
              </p>
            )}

            <div className="pt-2 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => onSetModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSaving}
                className="px-4 py-2 text-sm font-semibold text-white bg-red-600 hover:bg-red-700 disabled:opacity-60 rounded-lg transition-colors"
              >
                {isSaving ? 'Blocking...' : 'Add Block'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
