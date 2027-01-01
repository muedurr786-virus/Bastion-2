import { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Crosshair,
  ExternalLink,
  Globe,
  MapPin,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import type {
  AuditLog,
  BlockedIp,
  IpLocation,
  IpLookupStep,
  LoginEvent,
  ThreatAlert,
} from '../types/security';
import {
  formatExactTimestamp,
  formatRelativeTime,
  isValidIpv4OrCidr,
  toTimestampMs,
} from '../types/security';
import { BlockStatusText, SeverityText } from './StatusText';

interface IpTrackerViewProps {
  trackedIp: string;
  onChangeTrackedIp: (ip: string) => void;
  threats: ThreatAlert[];
  blockedIps: BlockedIp[];
  auditLogs: AuditLog[];
  loginEvents: LoginEvent[];
  ipLocations: Record<string, IpLocation>;
  onLocateIp: (
    ip: string,
    forceRefresh?: boolean
  ) => Promise<{ location: IpLocation; steps: IpLookupStep[] }>;
  currentAdminIp: string;
  onBlockIp: (ipAddress: string, reason: string) => Promise<void>;
  onReleaseIp: (entry: BlockedIp) => Promise<void>;
  onInspectThreat: (threat: ThreatAlert) => void;
}

interface TimelineStep {
  id: string;
  timestampMs: number;
  timeLabel: string;
  title: string;
  detail: string;
  kind: 'login' | 'threat' | 'block' | 'audit';
  loginStatus?: 'verified' | 'denied';
  threat?: ThreatAlert;
}

export function IpTrackerView({
  trackedIp,
  onChangeTrackedIp,
  threats,
  blockedIps,
  auditLogs,
  loginEvents,
  ipLocations,
  onLocateIp,
  currentAdminIp,
  onBlockIp,
  onReleaseIp,
  onInspectThreat,
}: IpTrackerViewProps) {
  const [searchInput, setSearchInput] = useState(trackedIp);
  const [blockingBusy, setBlockingBusy] = useState(false);
  const [locating, setLocating] = useState(false);
  const [locateError, setLocateError] = useState<string | null>(null);
  const [lookupStepsByIp, setLookupStepsByIp] = useState<Record<string, IpLookupStep[]>>({});

  const normalizedQuery = trackedIp.trim();

  const observedIps = useMemo(() => {
    const map = new Map<
      string,
      {
        ip: string;
        threatCount: number;
        loginCount: number;
        blockStatus: 'active' | 'released' | 'none';
        lastSeenMs: number;
        locationSummary: string;
      }
    >();

    const touch = (ip: string, tsMs: number) => {
      if (!ip || ip === 'Unavailable') return null;
      const existing = map.get(ip) || {
        ip,
        threatCount: 0,
        loginCount: 0,
        blockStatus: 'none' as const,
        lastSeenMs: 0,
        locationSummary: ipLocations[ip]?.summary || '',
      };
      if (tsMs > existing.lastSeenMs) existing.lastSeenMs = tsMs;
      if (!existing.locationSummary && ipLocations[ip]?.summary) {
        existing.locationSummary = ipLocations[ip].summary;
      }
      map.set(ip, existing);
      return existing;
    };

    for (const t of threats) {
      const entry = touch(t.sourceIp, toTimestampMs(t.createdAt));
      if (entry) entry.threatCount += 1;
    }
    for (const l of loginEvents) {
      const entry = touch(l.ipAddress, toTimestampMs(l.createdAt));
      if (entry) {
        entry.loginCount += 1;
        if (!entry.locationSummary && l.location?.summary) {
          entry.locationSummary = l.location.summary;
        }
      }
    }
    for (const b of blockedIps) {
      const entry = touch(b.ipAddress, toTimestampMs(b.createdAt));
      if (entry) {
        if (b.status === 'active') entry.blockStatus = 'active';
        else if (entry.blockStatus === 'none') entry.blockStatus = 'released';
      }
    }

    return Array.from(map.values()).sort((a, b) => b.lastSeenMs - a.lastSeenMs);
  }, [threats, loginEvents, blockedIps, ipLocations]);

  const activeIp = normalizedQuery || observedIps[0]?.ip || '';

  const activeLocation: IpLocation | null = useMemo(() => {
    if (!activeIp) return null;
    if (ipLocations[activeIp]) return ipLocations[activeIp];
    const fromLogin = loginEvents.find((l) => l.ipAddress === activeIp && l.location)?.location;
    return fromLogin ?? null;
  }, [activeIp, ipLocations, loginEvents]);

  const activeLookupSteps = activeIp ? lookupStepsByIp[activeIp] ?? [] : [];

  const runLocate = async (ip: string, forceRefresh = false) => {
    if (!ip || ip === 'Unavailable') return;
    setLocateError(null);
    setLocating(true);
    try {
      const result = await onLocateIp(ip, forceRefresh);
      setLookupStepsByIp((prev) => ({ ...prev, [ip]: result.steps }));
    } catch (err) {
      setLocateError(err instanceof Error ? err.message : 'Unable to resolve IP location.');
    } finally {
      setLocating(false);
    }
  };

  useEffect(() => {
    if (!activeIp || activeIp === 'Unavailable') return;
    if (lookupStepsByIp[activeIp]) return;
    if (!isValidIpv4OrCidr(activeIp)) return;
    let cancelled = false;
    setLocateError(null);
    setLocating(true);
    onLocateIp(activeIp, false)
      .then((result) => {
        if (!cancelled) {
          setLookupStepsByIp((prev) => ({ ...prev, [activeIp]: result.steps }));
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setLocateError(err instanceof Error ? err.message : 'Unable to resolve IP location.');
        }
      })
      .finally(() => {
        if (!cancelled) setLocating(false);
      });

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeIp]);

  const matchingBlock = useMemo(
    () => blockedIps.find((b) => b.ipAddress === activeIp && b.status === 'active') ?? null,
    [blockedIps, activeIp]
  );

  const timelineSteps = useMemo<TimelineStep[]>(() => {
    if (!activeIp) return [];
    const steps: TimelineStep[] = [];

    for (const ev of loginEvents) {
      if (ev.ipAddress === activeIp) {
        const denied = ev.status === 'denied';
        const locLabel = ev.location?.summary || ipLocations[ev.ipAddress]?.summary;
        steps.push({
          id: `lgn-${ev.id}`,
          timestampMs: toTimestampMs(ev.createdAt) || Date.now(),
          timeLabel: formatExactTimestamp(ev.createdAt),
          title: denied
            ? `Admin sign-in denied (${ev.adminLabel})`
            : `Admin sign-in verified (${ev.adminLabel})`,
          detail: `${ev.device}${locLabel ? ` · ${locLabel}` : ''} · ${ev.stepSummary}`,
          kind: 'login',
          loginStatus: ev.status,
        });
      }
    }

    for (const t of threats) {
      if (t.sourceIp === activeIp) {
        steps.push({
          id: `thr-${t.id}`,
          timestampMs: toTimestampMs(t.createdAt) || Date.now(),
          timeLabel: formatExactTimestamp(t.createdAt),
          title: `Rule matched: ${t.ruleName}`,
          detail: `Target ${t.serverHostname}${t.targetPort > 0 ? `:${t.targetPort}` : ''} · ${t.mitreId} · Status: ${t.status}`,
          kind: 'threat',
          threat: t,
        });
      }
    }

    for (const b of blockedIps) {
      if (b.ipAddress === activeIp) {
        steps.push({
          id: `blk-${b.id}`,
          timestampMs: toTimestampMs(b.createdAt) || Date.now(),
          timeLabel: formatExactTimestamp(b.createdAt),
          title: b.status === 'active' ? 'Firewall block applied' : 'Firewall block released',
          detail: `${b.source === 'automated' ? 'Automated policy' : 'Operator action'} · ${b.reason}`,
          kind: 'block',
        });
      }
    }

    for (const a of auditLogs) {
      if (a.target === activeIp || a.details.includes(activeIp)) {
        const isDuplicateBlock =
          (a.action === 'IP Blocked' || a.action === 'IP Released') &&
          blockedIps.some((b) => b.ipAddress === activeIp);
        if (!isDuplicateBlock) {
          steps.push({
            id: `aud-${a.id}`,
            timestampMs: toTimestampMs(a.createdAt) || Date.now(),
            timeLabel: formatExactTimestamp(a.createdAt),
            title: a.action,
            detail: a.details,
            kind: 'audit',
          });
        }
      }
    }

    return steps.sort((a, b) => a.timestampMs - b.timestampMs);
  }, [activeIp, loginEvents, threats, blockedIps, auditLogs, ipLocations]);

  const handleLookup = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = searchInput.trim();
    onChangeTrackedIp(cleaned);
    if (cleaned && cleaned === activeIp) {
      void runLocate(cleaned, true);
    }
  };

  const selectIp = (ip: string) => {
    setSearchInput(ip);
    onChangeTrackedIp(ip);
  };

  const canBlockActiveIp =
    Boolean(activeIp) &&
    activeIp !== 'Unavailable' &&
    isValidIpv4OrCidr(activeIp) &&
    !matchingBlock;

  const hasCoords =
    activeLocation !== null &&
    activeLocation.latitude !== null &&
    activeLocation.longitude !== null;

  const mapUrl = hasCoords
    ? `https://www.openstreetmap.org/?mlat=${encodeURIComponent(
        String(activeLocation!.latitude)
      )}&mlon=${encodeURIComponent(String(activeLocation!.longitude))}#map=10/${encodeURIComponent(
        String(activeLocation!.latitude)
      )}/${encodeURIComponent(String(activeLocation!.longitude))}`
    : null;

  const fullPlace = activeLocation
    ? [activeLocation.city, activeLocation.region, activeLocation.country]
        .filter(Boolean)
        .join(', ') || activeLocation.summary
    : locating
    ? 'Resolving location...'
    : 'Not resolved yet';

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleLookup}
        className="flex flex-col sm:flex-row sm:items-center gap-3"
      >
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Enter IP address to locate & trace (e.g. 185.220.101.47)"
            className="w-full pl-9 pr-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Crosshair className="w-3.5 h-3.5" />
          Trace &amp; Locate
        </button>
        {currentAdminIp && currentAdminIp !== 'Unavailable' && (
          <button
            type="button"
            onClick={() => selectIp(currentAdminIp)}
            className="inline-flex items-center justify-center px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] hover:bg-slate-50 dark:hover:bg-slate-800/60 rounded-lg transition-colors whitespace-nowrap shrink-0 font-mono"
          >
            My session: {currentAdminIp}
          </button>
        )}
      </form>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Observed Addresses
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Select any IP to inspect location and full step trace
            </p>
          </div>
          {observedIps.length === 0 ? (
            <p className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No IP activity recorded yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-[580px] overflow-y-auto">
              {observedIps.map((item) => {
                const selected = item.ip === activeIp;
                return (
                  <button
                    key={item.ip}
                    type="button"
                    onClick={() => selectIp(item.ip)}
                    className={`w-full text-left px-5 py-3.5 transition-colors ${
                      selected
                        ? 'bg-slate-100 dark:bg-slate-800/80'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                        {item.ip}
                      </span>
                      {item.blockStatus !== 'none' && (
                        <BlockStatusText status={item.blockStatus} />
                      )}
                    </div>
                    {item.locationSummary && (
                      <p className="flex items-center gap-1 text-[11px] text-slate-600 dark:text-slate-300 mb-0.5 truncate">
                        <MapPin className="w-3 h-3 text-slate-400 shrink-0" />
                        <span className="truncate">{item.locationSummary}</span>
                      </p>
                    )}
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {item.threatCount} alert{item.threatCount === 1 ? '' : 's'}
                      {' · '}
                      {item.loginCount} login{item.loginCount === 1 ? '' : 's'}
                      {' · '}
                      {formatRelativeTime(
                        threats.find((t) => t.sourceIp === item.ip)?.createdAt ||
                          loginEvents.find((l) => l.ipAddress === item.ip)?.createdAt ||
                          blockedIps.find((b) => b.ipAddress === item.ip)?.createdAt ||
                          null
                      )}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        <section className="xl:col-span-8 space-y-6">
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  {activeIp ? (
                    <>
                      IP Location &amp; Intake:{' '}
                      <span className="font-mono">{activeIp}</span>
                    </>
                  ) : (
                    'IP Location & Intake'
                  )}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Real-time geolocation, network provider, and step-by-step verification
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {activeIp && isValidIpv4OrCidr(activeIp) && (
                  <button
                    type="button"
                    disabled={locating}
                    onClick={() => void runLocate(activeIp, true)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${locating ? 'animate-spin' : ''}`} />
                    {locating ? 'Locating...' : 'Refresh Location'}
                  </button>
                )}
                {matchingBlock ? (
                  <button
                    type="button"
                    disabled={blockingBusy}
                    onClick={async () => {
                      setBlockingBusy(true);
                      try {
                        await onReleaseIp(matchingBlock);
                      } finally {
                        setBlockingBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Release Block
                  </button>
                ) : canBlockActiveIp ? (
                  <button
                    type="button"
                    disabled={blockingBusy}
                    onClick={async () => {
                      setBlockingBusy(true);
                      try {
                        await onBlockIp(activeIp, `Manual block from IP Tracker trace for ${activeIp}`);
                      } finally {
                        setBlockingBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-50 rounded-lg whitespace-nowrap"
                  >
                    <ShieldOff className="w-3.5 h-3.5" />
                    Block IP
                  </button>
                ) : null}
              </div>
            </div>

            {locateError && (
              <div className="mx-6 mt-4 p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
                {locateError}
              </div>
            )}

            {activeIp && (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-100 dark:divide-slate-800/80 border-b border-slate-100 dark:border-slate-800/80">
                <div className="px-6 py-4">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5 mb-1">
                    <MapPin className="w-3.5 h-3.5" />
                    Location
                  </p>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 leading-snug">
                    {fullPlace}
                  </p>
                  {activeLocation?.postal && (
                    <p className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                      Postal {activeLocation.postal}
                    </p>
                  )}
                </div>

                <div className="px-6 py-4">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5 mb-1">
                    <Globe className="w-3.5 h-3.5" />
                    Coordinates
                  </p>
                  <p className="text-sm font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {hasCoords
                      ? `${activeLocation!.latitude!.toFixed(4)}, ${activeLocation!.longitude!.toFixed(4)}`
                      : 'Unavailable'}
                  </p>
                  {mapUrl && (
                    <a
                      href={mapUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline mt-0.5"
                    >
                      Open on Map
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>

                <div className="px-6 py-4">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                    ISP &amp; ASN
                  </p>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                    {activeLocation?.isp || 'Unknown'}
                  </p>
                  <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {activeLocation?.asn || activeLocation?.org || '—'}
                  </p>
                </div>

                <div className="px-6 py-4">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                    Timezone &amp; Type
                  </p>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                    {activeLocation?.timezone || '—'}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    {activeLocation?.isPrivate
                      ? 'Private / Local'
                      : activeLocation?.isProxy
                      ? 'Proxy / VPN / Tor'
                      : activeLocation?.isHosting
                      ? 'Datacenter / Hosting'
                      : activeLocation?.source === 'geoip'
                      ? 'Public Network'
                      : '—'}
                  </p>
                </div>
              </div>
            )}

            {activeLookupSteps.length > 0 && (
              <ol className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {activeLookupSteps.map((s) => (
                  <li
                    key={s.step}
                    className="px-6 py-3 flex items-start justify-between gap-4 text-xs"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <span className="font-mono font-semibold tabular-nums text-slate-400 dark:text-slate-500 w-6 shrink-0 pt-0.5">
                        {String(s.step).padStart(2, '0')}.
                      </span>
                      <div className="min-w-0">
                        <p className="font-medium text-slate-900 dark:text-slate-100">
                          {s.label}
                        </p>
                        <p className="text-slate-600 dark:text-slate-400 mt-0.5 break-words">
                          {s.value}
                        </p>
                      </div>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1 font-medium whitespace-nowrap shrink-0 pt-0.5 ${
                        s.status === 'blocked'
                          ? 'text-red-600 dark:text-red-400'
                          : s.status === 'warn'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-emerald-700 dark:text-emerald-400'
                      }`}
                    >
                      {s.status === 'blocked' ? (
                        <>
                          <ShieldOff className="w-3.5 h-3.5" />
                          Blocked
                        </>
                      ) : s.status === 'warn' ? (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Notice
                        </>
                      ) : (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Verified
                        </>
                      )}
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Chronological Activity Timeline
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Every login, alert, firewall action, and audit entry recorded for this IP
              </p>
            </div>

            {timelineSteps.length === 0 ? (
              <div className="py-12 px-6 text-center">
                <ShieldAlert className="w-7 h-7 text-slate-400 mx-auto mb-3" />
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  No recorded activity for this address
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Location lookup still works for any valid public IP entered above.
                </p>
              </div>
            ) : (
              <ol className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {timelineSteps.map((step, index) => (
                  <li
                    key={step.id}
                    className="px-6 py-4 flex items-start gap-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                  >
                    <span className="font-mono text-xs font-semibold tabular-nums text-slate-400 dark:text-slate-500 pt-0.5 w-7 shrink-0">
                      {String(index + 1).padStart(2, '0')}.
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                            {step.title}
                          </p>
                          {step.loginStatus === 'verified' && (
                            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Verified
                            </span>
                          )}
                          {step.loginStatus === 'denied' && (
                            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-red-600 dark:text-red-400 whitespace-nowrap shrink-0">
                              <XCircle className="w-3.5 h-3.5" />
                              Denied
                            </span>
                          )}
                          {step.threat && <SeverityText severity={step.threat.severity} />}
                        </div>
                        <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                          {step.timeLabel}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
                        {step.detail}
                      </p>
                      {step.threat && (
                        <button
                          type="button"
                          onClick={() => onInspectThreat(step.threat!)}
                          className="mt-2 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                        >
                          Inspect alert evidence
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </div>
        </section>
      </div>

      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Admin Sign-In IP &amp; Location History
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Append-only log of verified and denied administrator sign-in attempts with resolved locations
          </p>
        </div>
        {loginEvents.length === 0 ? (
          <p className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No sign-in records captured yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-6">Admin ID</th>
                  <th className="py-2.5 px-4">Outcome</th>
                  <th className="py-2.5 px-4">Source IP</th>
                  <th className="py-2.5 px-4">Location</th>
                  <th className="py-2.5 px-4">Device</th>
                  <th className="py-2.5 px-4">Verification Steps</th>
                  <th className="py-2.5 px-6 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs">
                {loginEvents.map((ev) => {
                  const loc = ev.location || ipLocations[ev.ipAddress] || null;
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => selectIp(ev.ipAddress)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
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
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {loc ? loc.summary : '—'}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ev.device}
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
        )}
      </section>
    </div>
  );
}
