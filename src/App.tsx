import { useCallback, useEffect, useMemo, useState } from 'react';
import { FileSearch, Menu, Plus, Radar } from 'lucide-react';
import { AiAgentView } from './components/AiAgentView';
import { BlockIdView } from './components/BlockIdView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { FirewallView } from './components/FirewallView';
import { IpTrackerView } from './components/IpTrackerView';
import { OverviewView } from './components/OverviewView';
import { RulesView } from './components/RulesView';
import { ServersView } from './components/ServersView';
import { Sidebar } from './components/Sidebar';
import { SignInScreen } from './components/SignInScreen';
import { ThreatsView } from './components/ThreatsView';
import {
  apiAddFirewallBlock,
  apiAddServer,
  apiBlockIpFromThreat,
  apiChatWithAiAgent,
  apiCompleteMaintenanceTask,
  apiCreateBlockedId,
  apiDeleteRule,
  apiDeleteServer,
  apiIngestMatches,
  apiLocateIp,
  apiQuarantineFromThreat,
  apiReleaseBlockedId,
  apiReleaseFirewallIp,
  apiRunAiMaintenance,
  apiRunScan,
  apiSaveRule,
  apiSetQuarantine,
  apiToggleRule,
  apiUpdateServer,
  apiUpdateThreatStatus,
  fetchAuthStatus,
  fetchWorkspaceState,
  loginAdmin,
  logoutAdmin,
  seedSampleFleet,
  setupAdminAccount,
  type AuthAdmin,
} from './lib/apiClient';
import type { LogAnalysisMatch } from './lib/detectionEngine';
import type {
  AuditLog,
  BlockedIdRecord,
  BlockedIp,
  DetectionRule,
  IpLocation,
  LoginEvent,
  MaintenanceReport,
  MaintenanceTask,
  NavSection,
  ServerNode,
  ThreatAlert,
  ThreatStatus,
} from './types/security';

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Overview',
  servers: 'Servers',
  threats: 'Threats',
  iptracker: 'IP Tracker',
  blockid: 'Block ID',
  aiagent: 'AI Agent',
  rules: 'Detection Rules',
  firewall: 'Firewall',
};

function SecurityConsole() {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try {
      const saved = localStorage.getItem('bastion-theme');
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {
      // ignore storage errors
    }
    return 'dark';
  });

  const [authReady, setAuthReady] = useState(false);
  const [initialized, setInitialized] = useState(false);
  const [admin, setAdmin] = useState<AuthAdmin | null>(null);
  const [isSubmittingAuth, setIsSubmittingAuth] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [servers, setServers] = useState<ServerNode[]>([]);
  const [threats, setThreats] = useState<ThreatAlert[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIp[]>([]);
  const [blockedIds, setBlockedIds] = useState<BlockedIdRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loginEvents, setLoginEvents] = useState<LoginEvent[]>([]);
  const [ipLocations, setIpLocations] = useState<Record<string, IpLocation>>({});
  const [maintenanceReports, setMaintenanceReports] = useState<MaintenanceReport[]>([]);
  const [isRunningAiCheck, setIsRunningAiCheck] = useState(false);
  const [currentAdminIp, setCurrentAdminIp] = useState('');
  const [trackedIp, setTrackedIp] = useState('');
  const [dataLoading, setDataLoading] = useState(false);

  const [selectedServerId, setSelectedServerId] = useState<string | null>(null);
  const [selectedThreatId, setSelectedThreatId] = useState<string | null>(null);
  const [addServerModalOpen, setAddServerModalOpen] = useState(false);
  const [analyzerOpen, setAnalyzerOpen] = useState(false);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [blockModalOpen, setBlockModalOpen] = useState(false);
  const [blockIdModalOpen, setBlockIdModalOpen] = useState(false);

  const [isSeeding, setIsSeeding] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [notice, setNotice] = useState<{ text: string; tone: 'info' | 'error' } | null>(null);

  const showNotice = useCallback((text: string, tone: 'info' | 'error' = 'info') => {
    setNotice({ text, tone });
  }, []);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 4000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem('bastion-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const clearWorkspaceData = useCallback(() => {
    setServers([]);
    setThreats([]);
    setRules([]);
    setBlockedIps([]);
    setBlockedIds([]);
    setAuditLogs([]);
    setLoginEvents([]);
    setIpLocations({});
    setMaintenanceReports([]);
    setCurrentAdminIp('');
    setSelectedServerId(null);
    setSelectedThreatId(null);
  }, []);

  const refreshState = useCallback(async () => {
    const state = await fetchWorkspaceState();
    setServers([...state.servers].sort((a, b) => a.hostname.localeCompare(b.hostname)));
    setThreats(state.threats);
    setRules([...state.rules].sort((a, b) => a.name.localeCompare(b.name)));
    setBlockedIps(state.blockedIps);
    setBlockedIds(state.blockedIds || []);
    setAuditLogs(state.auditLogs);
    setLoginEvents(state.loginEvents);
    setIpLocations(state.ipLocations || {});
    setMaintenanceReports(state.maintenanceReports || []);
    setCurrentAdminIp(state.currentIp);
  }, []);

  const handleLocateIp = useCallback(async (ip: string, forceRefresh = false) => {
    const result = await apiLocateIp(ip, forceRefresh);
    setIpLocations((prev) => ({ ...prev, [result.location.ip]: result.location }));
    return result;
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchAuthStatus()
      .then(async (status) => {
        if (cancelled) return;
        setInitialized(status.initialized);
        if (status.authenticated && status.admin) {
          setAdmin(status.admin);
          setDataLoading(true);
          try {
            await refreshState();
          } catch (err) {
            if (!cancelled) {
              showNotice(err instanceof Error ? err.message : 'Unable to load workspace.', 'error');
            }
          } finally {
            if (!cancelled) setDataLoading(false);
          }
        }
      })
      .catch(() => {
        if (!cancelled) {
          setAuthError('Unable to reach Bastion server. Refresh the page and try again.');
        }
      })
      .finally(() => {
        if (!cancelled) setAuthReady(true);
      });

    return () => {
      cancelled = true;
    };
  }, [refreshState, showNotice]);

  const handleSetupAdmin = async (
    identifier: string,
    password: string,
    displayName: string
  ) => {
    setAuthError(null);
    setIsSubmittingAuth(true);
    try {
      const res = await setupAdminAccount(identifier, password, displayName);
      setInitialized(true);
      setAdmin(res.admin);
      setDataLoading(true);
      await refreshState();
      showNotice(`Admin ID "${res.admin.adminId}" created and setup locked.`);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Failed to create admin account.');
    } finally {
      setDataLoading(false);
      setIsSubmittingAuth(false);
    }
  };

  const handleSignIn = async (identifier: string, password: string) => {
    setAuthError(null);
    setIsSubmittingAuth(true);
    try {
      const res = await loginAdmin(identifier, password);
      setAdmin(res.admin);
      setDataLoading(true);
      await refreshState();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setDataLoading(false);
      setIsSubmittingAuth(false);
    }
  };

  const handleSignOut = async () => {
    await logoutAdmin();
    setAdmin(null);
    clearWorkspaceData();
    try {
      const status = await fetchAuthStatus();
      setInitialized(status.initialized);
    } catch {
      // keep existing initialized value
    }
  };

  const openThreatsCount = useMemo(
    () => threats.filter((t) => t.status === 'open' || t.status === 'investigating').length,
    [threats]
  );

  const activeBlockedIdsCount = useMemo(
    () => blockedIds.filter((b) => b.status === 'active').length,
    [blockedIds]
  );

  const selectedServer = useMemo(
    () => servers.find((s) => s.id === selectedServerId) ?? null,
    [servers, selectedServerId]
  );

  const selectedThreat = useMemo(
    () => threats.find((t) => t.id === selectedThreatId) ?? null,
    [threats, selectedThreatId]
  );

  const handleLoadSampleFleet = async () => {
    setIsSeeding(true);
    try {
      await seedSampleFleet();
      await refreshState();
      showNotice('Loaded 4 servers, 6 detection rules, and baseline alerts.');
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Unable to load sample fleet.', 'error');
    } finally {
      setIsSeeding(false);
    }
  };

  const handleRunScan = async (targetServerId?: string) => {
    if (servers.length === 0) return;
    if (rules.filter((r) => r.enabled).length === 0) {
      showNotice('Enable at least one detection rule before running a scan.', 'error');
      return;
    }
    setIsScanning(true);
    try {
      const outcome = await apiRunScan(targetServerId);
      await refreshState();
      showNotice(
        `Scan complete: ${outcome.scannedHosts} host(s) checked, ${outcome.threatsCreated} threat(s) detected, ${outcome.ipsBlocked} IP(s) blocked.`
      );
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Automated scan failed.', 'error');
    } finally {
      setIsScanning(false);
    }
  };

  const handleUpdateThreatStatus = async (threat: ThreatAlert, nextStatus: ThreatStatus) => {
    await apiUpdateThreatStatus(threat.id, nextStatus);
    await refreshState();
    showNotice(`Threat marked as ${nextStatus}.`);
  };

  const handleBlockFromThreat = async (threat: ThreatAlert) => {
    await apiBlockIpFromThreat(threat.id);
    await refreshState();
    showNotice(`Blocked ${threat.sourceIp} on firewall.`);
  };

  const handleQuarantineFromThreat = async (threat: ThreatAlert) => {
    await apiQuarantineFromThreat(threat.id);
    await refreshState();
    showNotice(`Quarantined ${threat.serverHostname}.`);
  };

  const handleIngestAnalysis = async (server: ServerNode, matches: LogAnalysisMatch[]) => {
    const outcome = await apiIngestMatches(server.id, matches);
    await refreshState();
    showNotice(
      `Recorded ${outcome.threatsCreated} alert(s) on ${server.hostname}; blocked ${outcome.ipsBlocked} IP(s).`
    );
  };

  const handleRunAiMaintenance = async (focus?: string): Promise<MaintenanceReport> => {
    setIsRunningAiCheck(true);
    try {
      const report = await apiRunAiMaintenance(focus);
      await refreshState();
      showNotice(`AI Maintenance Check complete (Score ${report.healthScore}/100).`);
      return report;
    } finally {
      setIsRunningAiCheck(false);
    }
  };

  const handleExecuteMaintenanceTask = async (
    report: MaintenanceReport,
    task: MaintenanceTask
  ) => {
    if (task.actionType === 'run_scan') {
      const srv = task.target ? servers.find((s) => s.hostname === task.target) : undefined;
      await handleRunScan(srv?.id);
    } else if (task.actionType === 'block_ip' && task.target) {
      await apiCreateBlockedId({
        targetType: 'ip',
        targetValue: task.target,
        reason: `AI Maintenance action: ${task.title}`,
        serverHostname: 'All hosts',
      });
    } else if (task.actionType === 'quarantine_host' && task.target) {
      const srv = servers.find((s) => s.hostname === task.target);
      if (srv) {
        await apiSetQuarantine(srv.id, true);
      } else {
        showNotice(`Server "${task.target}" not found for quarantine.`, 'error');
        return;
      }
    }
    await apiCompleteMaintenanceTask(report.id, task.id);
    await refreshState();
    showNotice(`Completed maintenance task: ${task.title}`);
  };

  if (!authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B1120]">
        <div className="w-6 h-6 rounded-full border-2 border-blue-600 border-t-transparent animate-spin" />
      </div>
    );
  }

  if (!admin) {
    return (
      <SignInScreen
        initialized={initialized}
        onSignIn={handleSignIn}
        onSetupAdmin={handleSetupAdmin}
        isSubmitting={isSubmittingAuth}
        error={authError}
        onClearError={() => setAuthError(null)}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
      />
    );
  }

  const renderPrimaryAction = () => {
    if (activeSection === 'overview') {
      return (
        <button
          type="button"
          onClick={() => handleRunScan()}
          disabled={isScanning || servers.length === 0}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Radar className="w-3.5 h-3.5" />
          {isScanning ? 'Scanning...' : 'Run Scan'}
        </button>
      );
    }
    if (activeSection === 'servers') {
      return (
        <button
          type="button"
          onClick={() => {
            setSelectedServerId(null);
            setAddServerModalOpen(true);
          }}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Server
        </button>
      );
    }
    if (activeSection === 'threats') {
      return (
        <button
          type="button"
          onClick={() => setAnalyzerOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <FileSearch className="w-3.5 h-3.5" />
          Analyze Log
        </button>
      );
    }
    if (activeSection === 'rules') {
      return (
        <button
          type="button"
          onClick={() => setRuleModalOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Plus className="w-3.5 h-3.5" />
          New Rule
        </button>
      );
    }
    if (activeSection === 'iptracker') {
      return (
        <button
          type="button"
          onClick={() => setActiveSection('firewall')}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          Manage Firewall
        </button>
      );
    }
    if (activeSection === 'blockid') {
      return (
        <button
          type="button"
          onClick={() => setBlockIdModalOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Block ID
        </button>
      );
    }
    if (activeSection === 'aiagent') {
      return (
        <button
          type="button"
          disabled={isRunningAiCheck}
          onClick={() => void handleRunAiMaintenance().catch((err) => showNotice(err instanceof Error ? err.message : 'AI check failed.', 'error'))}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Radar className="w-3.5 h-3.5" />
          {isRunningAiCheck ? 'Analyzing...' : 'Run AI Check'}
        </button>
      );
    }
    return (
      <button
        type="button"
        onClick={() => setBlockModalOpen(true)}
        className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
      >
        <Plus className="w-3.5 h-3.5" />
        Block IP
      </button>
    );
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        openThreatsCount={openThreatsCount}
        serversCount={servers.length}
        blockedIdsCount={activeBlockedIdsCount}
        admin={admin}
        onSignOut={handleSignOut}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 sticky top-0 z-30 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B1120]/95 backdrop-blur-sm">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden inline-flex items-center justify-center w-9 h-9 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">Bastion</span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-slate-50 truncate">
                {SECTION_TITLES[activeSection]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">{renderPrimaryAction()}</div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {dataLoading ? (
            <div className="space-y-6 animate-pulse">
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-28 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]"
                  />
                ))}
              </div>
              <div className="h-72 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]" />
            </div>
          ) : activeSection === 'overview' ? (
            <OverviewView
              servers={servers}
              threats={threats}
              rules={rules}
              blockedIps={blockedIps}
              auditLogs={auditLogs}
              isSeeding={isSeeding}
              isScanning={isScanning}
              onLoadSampleFleet={handleLoadSampleFleet}
              onOpenAddServer={() => {
                setActiveSection('servers');
                setAddServerModalOpen(true);
              }}
              onRunFleetScan={() => handleRunScan()}
              onNavigate={setActiveSection}
              onInspectThreat={(t) => {
                setActiveSection('threats');
                setSelectedThreatId(t.id);
              }}
              onInspectServer={(s) => {
                setActiveSection('servers');
                setSelectedServerId(s.id);
              }}
              theme={theme}
            />
          ) : activeSection === 'servers' ? (
            <ServersView
              servers={servers}
              threats={threats}
              selectedServer={selectedServer}
              onSelectServer={(s) => setSelectedServerId(s?.id ?? null)}
              onAddServer={async (input) => {
                await apiAddServer(input);
                await refreshState();
                showNotice(`Added ${input.hostname} to inventory.`);
              }}
              onUpdateServer={async (serverId, input) => {
                await apiUpdateServer(serverId, input);
                await refreshState();
                showNotice(`Updated ${input.hostname}.`);
              }}
              onToggleQuarantine={async (srv, quarantine) => {
                await apiSetQuarantine(srv.id, quarantine);
                await refreshState();
                showNotice(quarantine ? `Quarantined ${srv.hostname}.` : `Restored ${srv.hostname}.`);
              }}
              onDeleteServer={async (serverId) => {
                await apiDeleteServer(serverId);
                await refreshState();
                showNotice('Server removed from inventory.');
              }}
              onScanServer={handleRunScan}
              onInspectThreat={(t) => {
                setSelectedServerId(null);
                setActiveSection('threats');
                setSelectedThreatId(t.id);
              }}
              addModalOpen={addServerModalOpen}
              onSetAddModalOpen={setAddServerModalOpen}
              isScanning={isScanning}
            />
          ) : activeSection === 'threats' ? (
            <ThreatsView
              threats={threats}
              servers={servers}
              rules={rules}
              blockedIps={blockedIps}
              selectedThreat={selectedThreat}
              onSelectThreat={(t) => setSelectedThreatId(t?.id ?? null)}
              onUpdateStatus={handleUpdateThreatStatus}
              onBlockIp={handleBlockFromThreat}
              onQuarantineHost={handleQuarantineFromThreat}
              onTrackIp={(ip) => {
                setSelectedThreatId(null);
                setTrackedIp(ip);
                setActiveSection('iptracker');
              }}
              onIngestAnalysis={handleIngestAnalysis}
              analyzerOpen={analyzerOpen}
              onSetAnalyzerOpen={setAnalyzerOpen}
            />
          ) : activeSection === 'iptracker' ? (
            <IpTrackerView
              trackedIp={trackedIp}
              onChangeTrackedIp={setTrackedIp}
              threats={threats}
              blockedIps={blockedIps}
              auditLogs={auditLogs}
              loginEvents={loginEvents}
              ipLocations={ipLocations}
              onLocateIp={handleLocateIp}
              currentAdminIp={currentAdminIp}
              onBlockIp={async (ipAddress, reason) => {
                await apiAddFirewallBlock({
                  ipAddress,
                  reason,
                  serverHostname: 'All hosts',
                });
                await refreshState();
                showNotice(`Blocked ${ipAddress} from IP Tracker.`);
              }}
              onReleaseIp={async (entry) => {
                await apiReleaseFirewallIp(entry.id);
                await refreshState();
                showNotice(`Released ${entry.ipAddress}.`);
              }}
              onInspectThreat={(t) => {
                setActiveSection('threats');
                setSelectedThreatId(t.id);
              }}
            />
          ) : activeSection === 'blockid' ? (
            <BlockIdView
              blockedIds={blockedIds}
              servers={servers}
              ipLocations={ipLocations}
              onCreateBlock={async (input) => {
                const created = await apiCreateBlockedId(input);
                await refreshState();
                showNotice(`Created ${created.blockCode} blocking ${created.targetValue}.`);
              }}
              onReleaseBlock={async (record) => {
                await apiReleaseBlockedId(record.id);
                await refreshState();
                showNotice(`Released ${record.blockCode} (${record.targetValue}).`);
              }}
              onTrackIp={(ip) => {
                setTrackedIp(ip);
                setActiveSection('iptracker');
              }}
              modalOpen={blockIdModalOpen}
              onSetModalOpen={setBlockIdModalOpen}
            />
          ) : activeSection === 'aiagent' ? (
            <AiAgentView
              reports={maintenanceReports}
              auditLogs={auditLogs}
              loginEvents={loginEvents}
              threats={threats}
              ipLocations={ipLocations}
              onTrackIp={(ip) => {
                setTrackedIp(ip);
                setActiveSection('iptracker');
              }}
              onRunMaintenance={handleRunAiMaintenance}
              onExecuteTask={handleExecuteMaintenanceTask}
              onChat={async (message, history) => {
                const res = await apiChatWithAiAgent(message, history);
                return res.reply;
              }}
              onNavigate={setActiveSection}
              isRunningCheck={isRunningAiCheck}
            />
          ) : activeSection === 'rules' ? (
            <RulesView
              rules={rules}
              onSaveRule={async (input, existingId) => {
                await apiSaveRule(input, existingId);
                await refreshState();
                showNotice(existingId ? `Updated rule "${input.name}".` : `Created rule "${input.name}".`);
              }}
              onToggleRule={async (rule, enabled) => {
                await apiToggleRule(rule.id, enabled);
                await refreshState();
                showNotice(`${enabled ? 'Enabled' : 'Disabled'} "${rule.name}".`);
              }}
              onDeleteRule={async (ruleId) => {
                await apiDeleteRule(ruleId);
                await refreshState();
                showNotice('Detection rule deleted.');
              }}
              modalOpen={ruleModalOpen}
              onSetModalOpen={setRuleModalOpen}
            />
          ) : (
            <FirewallView
              blockedIps={blockedIps}
              auditLogs={auditLogs}
              servers={servers}
              onAddManualBlock={async (input) => {
                await apiAddFirewallBlock(input);
                await refreshState();
                showNotice(`Blocked ${input.ipAddress}.`);
              }}
              onReleaseIp={async (entry) => {
                await apiReleaseFirewallIp(entry.id);
                await refreshState();
                showNotice(`Released ${entry.ipAddress}.`);
              }}
              modalOpen={blockModalOpen}
              onSetModalOpen={setBlockModalOpen}
            />
          )}
        </main>
      </div>

      {notice && (
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-5 right-5 z-50 max-w-sm px-4 py-3 rounded-lg border text-xs font-medium shadow-lg transition-opacity ${
            notice.tone === 'error'
              ? 'bg-red-50 dark:bg-red-950 border-red-200 dark:border-red-800 text-red-800 dark:text-red-200'
              : 'bg-slate-900 dark:bg-slate-100 border-slate-800 dark:border-slate-200 text-white dark:text-slate-900'
          }`}
        >
          {notice.text}
        </div>
      )}
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <SecurityConsole />
    </ErrorBoundary>
  );
}
