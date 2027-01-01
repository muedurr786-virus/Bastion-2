import { useEffect, useMemo, useState } from 'react';
import {
  Pencil,
  Plus,
  Radar,
  Search,
  Server as ServerIcon,
  ShieldCheck,
  ShieldOff,
  Trash2,
  X,
} from 'lucide-react';
import type {
  ServerEnvironment,
  ServerNode,
  ServerStatus,
  ThreatAlert,
} from '../types/security';
import {
  formatRelativeTime,
  isValidIpv4OrCidr,
  VALIDATION,
} from '../types/security';
import { ServerStatusText, SeverityText, ThreatStatusText } from './StatusText';

interface ServersViewProps {
  servers: ServerNode[];
  threats: ThreatAlert[];
  selectedServer: ServerNode | null;
  onSelectServer: (server: ServerNode | null) => void;
  onAddServer: (input: {
    hostname: string;
    ipAddress: string;
    region: string;
    environment: ServerEnvironment;
    os: string;
    role: string;
    openPortsCount: number;
  }) => Promise<void>;
  onUpdateServer: (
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
  ) => Promise<void>;
  onToggleQuarantine: (server: ServerNode, quarantine: boolean) => Promise<void>;
  onDeleteServer: (serverId: string) => Promise<void>;
  onScanServer: (serverId: string) => Promise<void>;
  onInspectThreat: (threat: ThreatAlert) => void;
  addModalOpen: boolean;
  onSetAddModalOpen: (open: boolean) => void;
  isScanning: boolean;
}

export function ServersView({
  servers,
  threats,
  selectedServer,
  onSelectServer,
  onAddServer,
  onUpdateServer,
  onToggleQuarantine,
  onDeleteServer,
  onScanServer,
  onInspectThreat,
  addModalOpen,
  onSetAddModalOpen,
  isScanning,
}: ServersViewProps) {
  const [search, setSearch] = useState('');
  const [envFilter, setEnvFilter] = useState<'all' | ServerEnvironment>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | ServerStatus>('all');
  const [editingServer, setEditingServer] = useState<ServerNode | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Form state
  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [region, setRegion] = useState('us-east-1');
  const [environment, setEnvironment] = useState<ServerEnvironment>('production');
  const [os, setOs] = useState('Ubuntu 24.04 LTS');
  const [role, setRole] = useState('Application Server');
  const [openPortsCount, setOpenPortsCount] = useState('3');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    if (!addModalOpen) {
      setEditingServer(null);
      setHostname('');
      setIpAddress('');
      setRegion('us-east-1');
      setEnvironment('production');
      setOs('Ubuntu 24.04 LTS');
      setRole('Application Server');
      setOpenPortsCount('3');
      setFormError(null);
    }
  }, [addModalOpen]);

  const openCreateModal = () => {
    setEditingServer(null);
    setHostname('');
    setIpAddress('');
    setRegion('us-east-1');
    setEnvironment('production');
    setOs('Ubuntu 24.04 LTS');
    setRole('Application Server');
    setOpenPortsCount('3');
    setFormError(null);
    onSetAddModalOpen(true);
  };

  const openEditModal = (srv: ServerNode) => {
    setEditingServer(srv);
    setHostname(srv.hostname);
    setIpAddress(srv.ipAddress);
    setRegion(srv.region);
    setEnvironment(srv.environment);
    setOs(srv.os);
    setRole(srv.role);
    setOpenPortsCount(String(srv.openPortsCount));
    setFormError(null);
    onSetAddModalOpen(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const h = hostname.trim();
    const ip = ipAddress.trim();
    const r = region.trim();
    const o = os.trim();
    const rl = role.trim();
    const ports = Number(openPortsCount);

    if (h.length < VALIDATION.HOSTNAME_MIN || h.length > VALIDATION.HOSTNAME_MAX) {
      setFormError(`Hostname must be between ${VALIDATION.HOSTNAME_MIN} and ${VALIDATION.HOSTNAME_MAX} characters.`);
      return;
    }
    if (!isValidIpv4OrCidr(ip)) {
      setFormError('Enter a valid IPv4 or IPv6 address (e.g. 10.24.8.14).');
      return;
    }
    if (r.length < VALIDATION.REGION_MIN || o.length < VALIDATION.OS_MIN || rl.length < VALIDATION.ROLE_MIN) {
      setFormError('Region, OS, and role are required.');
      return;
    }
    if (!Number.isFinite(ports) || ports < 0 || ports > 65535) {
      setFormError('Open ports must be between 0 and 65535.');
      return;
    }

    setIsSaving(true);
    try {
      const payload = { hostname: h, ipAddress: ip, region: r, environment, os: o, role: rl, openPortsCount: ports };
      if (editingServer) {
        await onUpdateServer(editingServer.id, payload);
      } else {
        await onAddServer(payload);
      }
      onSetAddModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save server.');
    } finally {
      setIsSaving(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return servers.filter((srv) => {
      if (envFilter !== 'all' && srv.environment !== envFilter) return false;
      if (statusFilter !== 'all' && srv.status !== statusFilter) return false;
      if (!q) return true;
      return (
        srv.hostname.toLowerCase().includes(q) ||
        srv.ipAddress.toLowerCase().includes(q) ||
        srv.region.toLowerCase().includes(q) ||
        srv.role.toLowerCase().includes(q)
      );
    });
  }, [servers, search, envFilter, statusFilter]);

  const linkedThreats = useMemo(() => {
    if (!selectedServer) return [];
    return threats.filter((t) => t.serverId === selectedServer.id);
  }, [selectedServer, threats]);

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 flex-1">
          <div className="relative flex-1 min-w-[220px] max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search hostname, IP, region..."
              className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/70">
            {(['all', 'production', 'staging', 'internal'] as const).map((env) => (
              <button
                key={env}
                type="button"
                onClick={() => setEnvFilter(env)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 capitalize ${
                  envFilter === env
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {env === 'all' ? 'All envs' : env}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <select
            aria-label="Filter by server status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | ServerStatus)}
            className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="all">All statuses</option>
            <option value="healthy">Healthy</option>
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
            <option value="quarantined">Quarantined</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <ServerIcon className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {servers.length === 0 ? 'No servers registered' : 'No matching servers'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-5">
              {servers.length === 0
                ? 'Register your first managed host to begin monitoring threats and posture.'
                : 'Adjust your search query or filters to view matching nodes.'}
            </p>
            {servers.length === 0 && (
              <button
                type="button"
                onClick={openCreateModal}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-4 h-4" />
                Add Server
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Host</th>
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">CPU</th>
                  <th className="py-3 px-4 text-right">Mem</th>
                  <th className="py-3 px-4 text-right">Ports</th>
                  <th className="py-3 px-4 text-right">Threats</th>
                  <th className="py-3 px-6 text-right">Last Scan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-sm">
                {filtered.map((srv) => (
                  <tr
                    key={srv.id}
                    onClick={() => onSelectServer(srv)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-6">
                      <p className="font-medium text-slate-900 dark:text-slate-100">
                        {srv.hostname}
                      </p>
                      <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {srv.ipAddress} · {srv.region} · {srv.environment}
                      </p>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {srv.role}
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
                    <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                      {srv.openPortsCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs tabular-nums">
                      <span
                        className={
                          srv.activeThreats > 0
                            ? 'text-red-600 dark:text-red-400 font-semibold'
                            : 'text-slate-500 dark:text-slate-400'
                        }
                      >
                        {srv.activeThreats}
                      </span>
                    </td>
                    <td className="py-3 px-6 text-right font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(srv.lastScanAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Slide-over server detail drawer */}
      {selectedServer && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => {
              setConfirmDeleteId(null);
              onSelectServer(null);
            }}
            aria-hidden="true"
          />
          <div className="relative z-10 w-full max-w-lg h-full bg-white dark:bg-[#0F172A] border-l border-slate-200 dark:border-slate-800 overflow-y-auto p-6 flex flex-col">
            <div className="flex items-start justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
              <div className="min-w-0">
                <ServerStatusText status={selectedServer.status} />
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-50 mt-2 break-words">
                  {selectedServer.hostname}
                </h2>
                <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-1">
                  {selectedServer.ipAddress} · {selectedServer.region} · {selectedServer.environment}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close server inspector"
                onClick={() => {
                  setConfirmDeleteId(null);
                  onSelectServer(null);
                }}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Host metrics */}
            <div className="grid grid-cols-3 gap-4 py-5 border-b border-slate-200 dark:border-slate-800">
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">CPU</p>
                <p className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {selectedServer.cpuUsage}%
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Memory</p>
                <p className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {selectedServer.memoryUsage}%
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Open Ports</p>
                <p className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                  {selectedServer.openPortsCount}
                </p>
              </div>
            </div>

            {/* Specs */}
            <div className="py-5 border-b border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-500 dark:text-slate-400">Operating System</span>
                <span className="font-medium text-slate-900 dark:text-slate-100">{selectedServer.os}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500 dark:text-slate-400">Role</span>
                <span className="font-medium text-slate-900 dark:text-slate-100">{selectedServer.role}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500 dark:text-slate-400">Last Automated Scan</span>
                <span className="font-mono text-slate-900 dark:text-slate-100">
                  {formatRelativeTime(selectedServer.lastScanAt)}
                </span>
              </div>
            </div>

            {/* Actions */}
            <div className="py-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onScanServer(selectedServer.id)}
                disabled={isScanning || selectedServer.status === 'quarantined'}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Radar className="w-3.5 h-3.5" />
                {isScanning ? 'Scanning...' : 'Scan Host'}
              </button>

              <button
                type="button"
                onClick={() =>
                  onToggleQuarantine(selectedServer, selectedServer.status !== 'quarantined')
                }
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                  selectedServer.status === 'quarantined'
                    ? 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/30'
                    : 'border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-950/30'
                }`}
              >
                {selectedServer.status === 'quarantined' ? (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Restore Host
                  </>
                ) : (
                  <>
                    <ShieldOff className="w-3.5 h-3.5" />
                    Quarantine Host
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => openEditModal(selectedServer)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Pencil className="w-3.5 h-3.5" />
                Edit
              </button>
            </div>

            {/* Linked threats */}
            <div className="py-5 flex-1">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-3">
                Linked Threats ({linkedThreats.length})
              </h3>
              {linkedThreats.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No threat alerts associated with this host.
                </p>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                  {linkedThreats.map((thr) => (
                    <button
                      key={thr.id}
                      type="button"
                      onClick={() => onInspectThreat(thr)}
                      className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <SeverityText severity={thr.severity} />
                        <ThreatStatusText status={thr.status} />
                      </div>
                      <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                        {thr.ruleName}
                      </p>
                      <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                        {thr.sourceIp} · {formatRelativeTime(thr.createdAt)}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Delete host */}
            <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
              {confirmDeleteId === selectedServer.id ? (
                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs text-red-600 dark:text-red-400">
                    Remove this host from inventory?
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(null)}
                      className="px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await onDeleteServer(selectedServer.id);
                        setConfirmDeleteId(null);
                        onSelectServer(null);
                      }}
                      className="px-3 py-1.5 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md"
                    >
                      Confirm Remove
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmDeleteId(selectedServer.id)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-red-600 dark:text-red-400 hover:underline"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Remove server
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Add / Edit server modal */}
      {addModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => onSetAddModalOpen(false)}
            aria-hidden="true"
          />
          <form
            onSubmit={handleSubmit}
            className="relative z-10 w-full max-w-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
                {editingServer ? 'Edit Server' : 'Add Server Node'}
              </h2>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => onSetAddModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Hostname
                </span>
                <input
                  type="text"
                  required
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="prod-web-02.us-east"
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  IP Address
                </span>
                <input
                  type="text"
                  required
                  value={ipAddress}
                  onChange={(e) => setIpAddress(e.target.value)}
                  placeholder="10.24.14.22"
                  className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Region
                </span>
                <input
                  type="text"
                  required
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder="us-east-1"
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Environment
                </span>
                <select
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value as ServerEnvironment)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="internal">Internal</option>
                </select>
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Open Ports
                </span>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  required
                  value={openPortsCount}
                  onChange={(e) => setOpenPortsCount(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Operating System
                </span>
                <input
                  type="text"
                  required
                  value={os}
                  onChange={(e) => setOs(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Role
                </span>
                <input
                  type="text"
                  required
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>
            </div>

            {formError && (
              <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                {formError}
              </p>
            )}

            <div className="pt-3 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => onSetAddModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSaving}
                className="px-4 py-2 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-lg transition-colors"
              >
                {isSaving ? 'Saving...' : editingServer ? 'Save Changes' : 'Add Server'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
