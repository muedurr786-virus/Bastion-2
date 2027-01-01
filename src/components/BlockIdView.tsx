import { useMemo, useState } from 'react';
import {
  Ban,
  Check,
  Copy,
  Crosshair,
  MapPin,
  Plus,
  Search,
  UserX,
  X,
} from 'lucide-react';
import type {
  BlockedIdRecord,
  BlockStatus,
  IpLocation,
  ServerNode,
} from '../types/security';
import {
  formatExactTimestamp,
  isValidIpv4OrCidr,
  VALIDATION,
} from '../types/security';
import { BlockStatusText } from './StatusText';

interface BlockIdViewProps {
  blockedIds: BlockedIdRecord[];
  servers: ServerNode[];
  ipLocations: Record<string, IpLocation>;
  onCreateBlock: (input: {
    targetType: 'login_id' | 'ip';
    targetValue: string;
    reason: string;
    serverHostname: string;
  }) => Promise<void>;
  onReleaseBlock: (record: BlockedIdRecord) => Promise<void>;
  onTrackIp: (ip: string) => void;
  modalOpen: boolean;
  onSetModalOpen: (open: boolean) => void;
}

export function BlockIdView({
  blockedIds,
  servers,
  ipLocations,
  onCreateBlock,
  onReleaseBlock,
  onTrackIp,
  modalOpen,
  onSetModalOpen,
}: BlockIdViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | BlockStatus>('all');
  const [typeFilter, setTypeFilter] = useState<'all' | 'login_id' | 'ip'>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [targetType, setTargetType] = useState<'login_id' | 'ip'>('login_id');
  const [targetValue, setTargetValue] = useState('');
  const [serverHostname, setServerHostname] = useState('All hosts');
  const [reason, setReason] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  const activeCount = useMemo(
    () => blockedIds.filter((b) => b.status === 'active').length,
    [blockedIds]
  );
  const activeLoginIdCount = useMemo(
    () => blockedIds.filter((b) => b.status === 'active' && b.targetType === 'login_id').length,
    [blockedIds]
  );
  const activeIpCount = useMemo(
    () => blockedIds.filter((b) => b.status === 'active' && b.targetType === 'ip').length,
    [blockedIds]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return blockedIds.filter((rec) => {
      if (statusFilter !== 'all' && rec.status !== statusFilter) return false;
      if (typeFilter !== 'all' && rec.targetType !== typeFilter) return false;
      if (!q) return true;
      return (
        rec.blockCode.toLowerCase().includes(q) ||
        rec.targetValue.toLowerCase().includes(q) ||
        rec.reason.toLowerCase().includes(q) ||
        rec.serverHostname.toLowerCase().includes(q)
      );
    });
  }, [blockedIds, search, statusFilter, typeFilter]);

  const handleCopyCode = async (code: string) => {
    try {
      await navigator.clipboard?.writeText(code);
      setCopiedId(code);
      window.setTimeout(() => setCopiedId((prev) => (prev === code ? null : prev)), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const val = targetValue.trim();
    const r = reason.trim();

    if (targetType === 'ip') {
      if (!isValidIpv4OrCidr(val)) {
        setFormError('Enter a valid IPv4, IPv6, or CIDR address (e.g. 185.220.101.47).');
        return;
      }
    } else if (val.length < 2 || !/^[a-zA-Z0-9._@-]+$/.test(val)) {
      setFormError('Enter a valid Login ID (letters, numbers, ., _, -, @).');
      return;
    }

    if (r.length < VALIDATION.REASON_MIN) {
      setFormError('Provide a short reason for this block entry.');
      return;
    }

    setIsSaving(true);
    try {
      await onCreateBlock({
        targetType,
        targetValue: val,
        reason: r,
        serverHostname: serverHostname || 'All hosts',
      });
      setTargetValue('');
      setReason('');
      setServerHostname('All hosts');
      onSetModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to create Block ID.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-3 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="px-6 py-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active Block IDs
          </p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {activeCount}
          </p>
        </div>
        <div className="px-6 py-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Blocked Login IDs
          </p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {activeLoginIdCount}
          </p>
        </div>
        <div className="px-6 py-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Blocked IP Addresses
          </p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
            {activeIpCount}
          </p>
        </div>
      </div>

      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Block ID (BLK-0001), ID, IP, reason..."
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/70">
            {(
              [
                { id: 'all', label: 'All Types' },
                { id: 'login_id', label: 'Login IDs' },
                { id: 'ip', label: 'IPs' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTypeFilter(opt.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  typeFilter === opt.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {opt.label}
              </button>
            ))}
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
      </div>

      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Block ID Registry
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Every blocked Login ID and IP address is assigned a unique Block ID and enforced on sign-in
            </p>
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <Ban className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {blockedIds.length === 0 ? 'No Block IDs created yet' : 'No matching Block IDs'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-5">
              Block a specific Login ID or IP address to generate a tracked Block ID and deny access.
            </p>
            {blockedIds.length === 0 && (
              <button
                type="button"
                onClick={() => onSetModalOpen(true)}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-4 h-4" />
                Add Block ID
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Block ID</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Target ID / IP</th>
                  <th className="py-3 px-4">Reason &amp; Scope</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Created</th>
                  <th className="py-3 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
                {filtered.map((rec) => {
                  const isIp = rec.targetType === 'ip';
                  const loc = isIp ? ipLocations[rec.targetValue] : null;
                  return (
                    <tr
                      key={rec.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <td className="py-3 px-6 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          <span>{rec.blockCode}</span>
                          <button
                            type="button"
                            onClick={() => void handleCopyCode(rec.blockCode)}
                            aria-label={`Copy ${rec.blockCode}`}
                            title="Copy Block ID"
                            className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          >
                            {copiedId === rec.blockCode ? (
                              <Check className="w-3.5 h-3.5 text-emerald-500" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-slate-600 dark:text-slate-300">
                        <span className="inline-flex items-center gap-1.5 font-medium">
                          {isIp ? (
                            <>
                              <Crosshair className="w-3.5 h-3.5 text-slate-400" />
                              IP Address
                            </>
                          ) : (
                            <>
                              <UserX className="w-3.5 h-3.5 text-slate-400" />
                              Login ID
                            </>
                          )}
                        </span>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <p className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {rec.targetValue}
                        </p>
                        {loc && (
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 inline-flex items-center gap-1 mt-0.5">
                            <MapPin className="w-3 h-3" />
                            {loc.summary}
                          </p>
                        )}
                      </td>
                      <td className="py-3 px-4 min-w-[220px]">
                        <p className="text-slate-700 dark:text-slate-300">{rec.reason}</p>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 capitalize">
                          Scope: {rec.serverHostname} · Origin: {rec.source}
                        </p>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <BlockStatusText status={rec.status} />
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatExactTimestamp(rec.createdAt)}
                      </td>
                      <td className="py-3 px-6 text-right whitespace-nowrap space-x-3">
                        {isIp && (
                          <button
                            type="button"
                            onClick={() => onTrackIp(rec.targetValue)}
                            className="font-medium text-slate-600 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400"
                          >
                            Trace
                          </button>
                        )}
                        {rec.status === 'active' ? (
                          <button
                            type="button"
                            onClick={() => void onReleaseBlock(rec)}
                            className="font-medium text-blue-600 dark:text-blue-400 hover:underline"
                          >
                            Release
                          </button>
                        ) : (
                          <span className="text-slate-400 dark:text-slate-500">Closed</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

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
                Create Block ID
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

            <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 w-full">
              <button
                type="button"
                onClick={() => {
                  setTargetType('login_id');
                  setFormError(null);
                }}
                className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  targetType === 'login_id'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                Block Login ID
              </button>
              <button
                type="button"
                onClick={() => {
                  setTargetType('ip');
                  setFormError(null);
                }}
                className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  targetType === 'ip'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                Block IP Address
              </button>
            </div>

            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                {targetType === 'ip' ? 'IP Address or CIDR' : 'Login ID / Username'}
              </span>
              <input
                type="text"
                required
                value={targetValue}
                onChange={(e) => setTargetValue(e.target.value)}
                placeholder={targetType === 'ip' ? '185.220.101.47' : 'IT009 or guest'}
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
                placeholder="Unauthorized login attempts detected."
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
                {isSaving ? 'Blocking...' : 'Create Block ID'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
